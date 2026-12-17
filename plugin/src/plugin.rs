//! The diagnostics Plugin: a report of the host made on asking, and the programs that crashed.
//!
//! - **A report is made by a command**, one at a time, its progress in `diagnostics.status`, a question and a
//!   stream of the same record. It is kept in the unit's storage, the oldest removed first.
//! - **What passes 1 MiB is read in pages the asker names**: `diagnostics.read` and `diagnostics.core.read` answer
//!   the bytes from an `offset`, 512 KiB at most, raw. Only the asker reads an answer, and the client pulls it.
//! - **The crashes are the journal's** where `systemd-coredump` keeps them, or the files of the directory
//!   `core_pattern` names; a new one is reported as `diagnostics.crashed`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Notify;
use yoke_sdk::plugin::{Capability, Command, Declaration, Event, Object, Outcome, Question, Severity, Stream, Unit};

use crate::crashes::{self, Source};
use crate::host::{Host, Unread};
use crate::report::{self, Progress, Request, PARTS, YOKE};
use crate::store::{valid_id, Store};

type SdkError = yoke_sdk::base::Error;

pub const PLUGIN: &str = "com.yoke.diagnostics";
pub const SCHEMA: u32 = 1;
/// The need whose directory holds the reports.
pub const STORAGE: &str = "reports";

pub const STATUS: &str = "diagnostics.status";
pub const PARTS_Q: &str = "diagnostics.parts";
pub const REPORTS: &str = "diagnostics.reports";
pub const READ: &str = "diagnostics.read";
pub const CRASHES: &str = "diagnostics.crashes";
pub const CRASH: &str = "diagnostics.crash";
pub const CORE_READ: &str = "diagnostics.core.read";
pub const QUERIES: [&str; 7] = [STATUS, PARTS_Q, REPORTS, READ, CRASHES, CRASH, CORE_READ];

pub const CREATE: &str = "diagnostics.create";
pub const CANCEL: &str = "diagnostics.cancel";
pub const DELETE: &str = "diagnostics.delete";
pub const CRASH_DELETE: &str = "diagnostics.crash.delete";
pub const COMMANDS: [&str; 4] = [CREATE, CANCEL, DELETE, CRASH_DELETE];

pub const STREAMS: [&str; 1] = [STATUS];

pub const CRASHED: &str = "diagnostics.crashed";
pub const OCCURRENCES: [&str; 1] = [CRASHED];

/// The largest page a read answers.
pub const PAGE: usize = 512 * 1024;
/// How far back the log goes, in hours: at least, at most, where nothing is said.
pub const SINCE_HOURS: (u32, u32, u32) = (1, 720, 24);
/// The log's megabytes: at least, at most, where nothing is said.
pub const LOG_MIB: (u32, u32, u32) = (1, 64, 8);
/// The least room a report starts with.
pub const LEAST_ROOM: u64 = 2 << 20;
/// A page of crashes: at most, and where nothing is said.
pub const CRASH_PAGE: (usize, usize) = (200, 50);

pub fn declaration() -> Declaration {
    let answer = |q: &&str| Capability { name: format!("query.{q}.answer"), governs: Object::Query(q.to_string()) };
    let accept = |c: &&str| Capability { name: format!("command.{c}.accept"), governs: Object::Command(c.to_string()) };
    let publish = |s: &&str| Capability { name: format!("stream.{s}.publish"), governs: Object::Stream(s.to_string()) };
    let report = |o: &&str| Capability { name: format!("event.{o}.report"), governs: Object::Occurrence(o.to_string()) };
    Declaration {
        id: PLUGIN.into(),
        needs: vec![format!("storage:{STORAGE}")],
        queries: QUERIES.iter().map(|q| q.to_string()).collect(),
        commands: COMMANDS.iter().map(|c| c.to_string()).collect(),
        streams: vec![Stream { id: STATUS.into(), tolerates_loss: false, tolerates_reorder: false, max_frame: 0 }],
        occurrences: OCCURRENCES.iter().map(|o| o.to_string()).collect(),
        capabilities: QUERIES
            .iter()
            .map(answer)
            .chain(COMMANDS.iter().map(accept))
            .chain(STREAMS.iter().map(publish))
            .chain(OCCURRENCES.iter().map(report))
            .collect(),
        ..Default::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
}

fn error(code: &'static str, message: impl Into<String>) -> Error {
    Error { code, message: message.into() }
}

impl From<Unread> for Error {
    fn from(u: Unread) -> Self {
        match u.state {
            "missing" => error("not_found", u.reason),
            "refused" => error("permission_denied", u.reason),
            _ => error("backend", u.reason),
        }
    }
}

fn io_error(e: std::io::Error, what: &str) -> Error {
    match e.kind() {
        std::io::ErrorKind::NotFound => error("not_found", format!("{what} is not there")),
        std::io::ErrorKind::PermissionDenied => error("permission_denied", format!("the unit's account may not reach {what}")),
        _ => error("backend", format!("{what}: {e}")),
    }
}

fn input<T: DeserializeOwned>(what: &str, payload: &[u8]) -> Result<T, Error> {
    let payload = if payload.iter().all(u8::is_ascii_whitespace) { b"{}".as_slice() } else { payload };
    serde_json::from_slice(payload).map_err(|e| {
        let kind = match e.classify() {
            serde_json::error::Category::Data => "a field is missing, unknown or of the wrong type",
            _ => "it is not JSON",
        };
        error("invalid", format!("the payload is not what {what} takes: {kind}, at line {} column {}", e.line(), e.column()))
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoInput {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    parts: Option<Vec<String>>,
    since_hours: Option<u32>,
    log_mib: Option<u32>,
    yoke: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdInput {
    id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadInput {
    id: String,
    offset: u64,
    length: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CrashesInput {
    limit: Option<usize>,
    before: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CrashDeleteInput {
    id: String,
    confirm: String,
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

pub trait Acts: Send + Sync + 'static {
    fn answer(&self, q: &Question, payload: Vec<u8>) -> impl std::future::Future<Output = Result<(), SdkError>> + Send;
    fn fail(&self, q: &Question, code: &str, message: &str) -> impl std::future::Future<Output = Result<(), SdkError>> + Send;
    fn ack(&self, c: &Command, outcome: Outcome, line: &str) -> impl std::future::Future<Output = Result<(), SdkError>> + Send;
    fn report(&self, occurrence: &str, severity: u8, line: &str, detail: Value) -> impl std::future::Future<Output = Result<(), SdkError>> + Send;
    fn emit(&self, stream: &str, payload: Vec<u8>) -> impl std::future::Future<Output = Result<(), SdkError>> + Send;
}

impl Acts for Unit {
    async fn answer(&self, q: &Question, payload: Vec<u8>) -> Result<(), SdkError> {
        Unit::answer(self, q, payload).await
    }
    async fn fail(&self, q: &Question, code: &str, message: &str) -> Result<(), SdkError> {
        Unit::fail(self, &q.id, code, message).await
    }
    async fn ack(&self, c: &Command, outcome: Outcome, line: &str) -> Result<(), SdkError> {
        Unit::ack(self, c, outcome, line).await
    }
    async fn report(&self, occurrence: &str, severity: u8, line: &str, detail: Value) -> Result<(), SdkError> {
        Unit::report(self, occurrence, Some(Severity::of(severity)), line, detail.to_string().into_bytes()).await
    }
    async fn emit(&self, stream: &str, payload: Vec<u8>) -> Result<(), SdkError> {
        Unit::emit(self, stream, payload).await
    }
}

/// The report being made.
#[derive(Debug, Clone)]
struct Making {
    id: String,
    parts: Vec<String>,
    started: u64,
    progress: Progress,
    cancel: Arc<AtomicBool>,
}

#[derive(Debug, Default)]
struct State {
    sequence: u64,
    making: Option<Making>,
    last: Option<Value>,
    crash_count: Option<usize>,
    crash_failed: Option<String>,
}

pub struct Options {
    pub host: Host,
    pub store: Option<Store>,
    /// Files and directories the application names for `config`.
    pub config: Vec<String>,
}

pub struct DiagnosticsPlugin {
    host: Host,
    store: Option<Store>,
    config: Vec<String>,
    source: Source,
    pattern: Option<String>,
    reads_all: bool,
    state: Mutex<State>,
    /// The core files found, by crash: a download asks for one page after another.
    cores: Mutex<std::collections::HashMap<String, std::path::PathBuf>>,
    flowing: AtomicBool,
    /// Rung whenever the status changed.
    pub changed: Notify,
}

/// Whether the unit reads every file: root, or `CAP_DAC_READ_SEARCH` in force.
pub fn reads_all(host: &Host) -> bool {
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    let status = host.read("/proc/self/status", crate::host::Keep::Head(16384)).map(|(b, _)| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|h| u64::from_str_radix(h.trim(), 16).ok())
        .map(|caps| caps & (1 << 2) != 0)
        .unwrap_or(false)
}

impl DiagnosticsPlugin {
    pub fn new(o: Options) -> Arc<Self> {
        let (source, pattern) = crashes::source(&o.host);
        if let Some(s) = &o.store {
            s.clean();
        }
        Arc::new(DiagnosticsPlugin {
            reads_all: reads_all(&o.host),
            host: o.host,
            store: o.store,
            config: o.config,
            source,
            pattern,
            state: Mutex::new(State::default()),
            cores: Mutex::new(Default::default()),
            flowing: AtomicBool::new(false),
            changed: Notify::new(),
        })
    }

    /// The unit's health, which the Session repeats as its heartbeat: 50 where no report can be made.
    pub fn health(&self) -> (u8, String) {
        let crashes = match &self.source {
            Source::Journal => "the crashes from systemd-coredump".to_string(),
            Source::Directory { dir, .. } => format!("the cores in {dir}"),
            Source::None { said } => format!("no crashes to list: {said}"),
        };
        let reads = if self.reads_all { "reading every file" } else { "reading what its account may" };
        match &self.store {
            None => (50, format!("no report can be made: the unit has no --state; {crashes}")),
            Some(st) => (0, format!("reports kept in {}, {reads}; {crashes}", st.dir.display())),
        }
    }

    pub fn source(&self) -> &Source {
        &self.source
    }

    pub fn host(&self) -> &Host {
        &self.host
    }

    /// Counts the crashes, once, as the unit starts.
    pub async fn count_crashes(&self) {
        let r = crashes::list(&self.host, &self.source).await;
        let mut s = self.state.lock().unwrap();
        match r {
            Ok(v) => s.crash_count = Some(v.len()),
            Err(u) => s.crash_failed = Some(u.reason),
        }
        drop(s);
        self.changed.notify_one();
    }

    fn status(&self, s: &mut State) -> Value {
        s.sequence += 1;
        let kept = self.store.as_ref().map(|st| {
            let list = st.list();
            json!({ "count": list.len(), "bytes": list.iter().map(|k| k.bytes).sum::<u64>(), "max_count": st.keep, "max_bytes": st.max_bytes })
        });
        let making = s.making.as_ref().map(|m| {
            json!({
                "id": m.id, "parts": m.parts, "started": m.started, "part": m.progress.part,
                "done": m.progress.done, "total": m.progress.total, "bytes": m.progress.bytes,
                "cancelling": m.cancel.load(Ordering::SeqCst),
            })
        });
        let said = match &self.source {
            Source::None { said } => Some(said.clone()),
            _ => s.crash_failed.clone(),
        };
        json!({
            "schema": SCHEMA,
            "sequence": s.sequence,
            "at": now_ms(),
            "refuses": if self.store.is_none() { json!({ "code": "unsupported", "message": "the unit has no --state, and keeps no report" }) } else { Value::Null },
            "reads_all": self.reads_all,
            "making": making,
            "last": s.last,
            "kept": kept,
            "crashes": {
                "source": self.source.name(),
                "pattern": self.pattern,
                "directory": match &self.source { Source::Directory { dir, .. } => Some(dir.clone()), _ => None },
                "said": said,
                "count": s.crash_count,
            },
        })
    }

    /// The status, published where the stream flows.
    pub async fn publish(&self, u: &impl Acts) {
        if !self.flowing.load(Ordering::SeqCst) {
            return;
        }
        let body = {
            let mut s = self.state.lock().unwrap();
            self.status(&mut s)
        };
        let _ = u.emit(STATUS, body.to_string().into_bytes()).await;
    }

    pub async fn activated(&self, u: &impl Acts, stream: &str) {
        if stream == STATUS {
            self.flowing.store(true, Ordering::SeqCst);
            self.publish(u).await;
        }
    }

    pub fn stopped(&self, stream: &str) {
        if stream == STATUS {
            self.flowing.store(false, Ordering::SeqCst);
        }
    }

    /// A crash just recorded.
    pub async fn crashed(&self, u: &impl Acts, c: Value) {
        {
            let mut s = self.state.lock().unwrap();
            if let Some(n) = s.crash_count.as_mut() {
                *n += 1;
            }
        }
        let who = c["comm"].as_str().or(c["exe"].as_str()).unwrap_or("a program").to_string();
        let sig = c["signal_name"].as_str().unwrap_or("a signal").to_string();
        let pid = c["pid"].as_u64().map(|p| format!(" ({p})")).unwrap_or_default();
        let detail = json!({
            "schema": SCHEMA, "id": c["id"], "pid": c["pid"], "uid": c["uid"], "user": c["user"], "exe": c["exe"],
            "comm": c["comm"], "signal_name": c["signal_name"], "unit": c["unit"], "at": c["at"], "core": c["core"]["kept"],
        });
        let _ = u.report(CRASHED, 50, &format!("{who}{pid} crashed with {sig}"), detail).await;
        self.changed.notify_one();
    }

    /// Answers a question: JSON, or raw bytes for a page.
    pub async fn answer(&self, kind: &str, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let j = |v: Value| Ok(v.to_string().into_bytes());
        match kind {
            STATUS => {
                input::<NoInput>(kind, payload)?;
                let mut s = self.state.lock().unwrap();
                j(self.status(&mut s))
            }
            PARTS_Q => {
                input::<NoInput>(kind, payload)?;
                let config: Vec<&str> = report::CONFIG.iter().copied().chain(self.config.iter().map(String::as_str)).collect();
                j(json!({
                    "schema": SCHEMA,
                    "parts": PARTS.iter().map(|(id, holds)| json!({ "id": id, "holds": holds })).collect::<Vec<_>>(),
                    "config": config,
                    "since_hours": { "min": SINCE_HOURS.0, "max": SINCE_HOURS.1, "default": SINCE_HOURS.2 },
                    "log_mib": { "min": LOG_MIB.0, "max": LOG_MIB.1, "default": LOG_MIB.2 },
                }))
            }
            REPORTS => {
                input::<NoInput>(kind, payload)?;
                let store = self.store()?;
                let list = store.list();
                let reports: Vec<Value> = list
                    .iter()
                    .map(|k| {
                        let parts: Vec<Value> = k.index["parts"].as_array().into_iter().flatten().map(|p| json!({ "id": p["id"], "state": p["state"] })).collect();
                        json!({
                            "id": k.id, "file": format!("{}.tar.gz", k.id), "bytes": k.bytes, "made": k.made,
                            "parts": parts, "masked": k.index["masked"], "cancelled": k.index["cancelled"].as_bool().unwrap_or(false),
                        })
                    })
                    .collect();
                j(json!({
                    "schema": SCHEMA, "reports": reports,
                    "kept": { "count": list.len(), "bytes": list.iter().map(|k| k.bytes).sum::<u64>(), "max_count": store.keep, "max_bytes": store.max_bytes },
                }))
            }
            READ => {
                let i: ReadInput = input(kind, payload)?;
                let store = self.store()?;
                if !valid_id(&i.id) {
                    return Err(error("invalid", format!("{} is not a report's id", i.id)));
                }
                if self.state.lock().unwrap().making.as_ref().is_some_and(|m| m.id == i.id) {
                    return Err(error("busy", "the report is being made"));
                }
                page(&store.archive(&i.id), i.offset, i.length, "the report")
            }
            CRASHES => {
                let i: CrashesInput = input(kind, payload)?;
                let limit = i.limit.unwrap_or(CRASH_PAGE.1);
                if limit == 0 || limit > CRASH_PAGE.0 {
                    return Err(error("invalid", format!("limit runs from 1 to {}", CRASH_PAGE.0)));
                }
                let all = crashes::list(&self.host, &self.source).await?;
                let start = match &i.before {
                    None => 0,
                    Some(b) => match all.iter().position(|c| c["id"] == *b) {
                        Some(p) => p + 1,
                        None => return Err(error("not_found", format!("no crash {b}"))),
                    },
                };
                let page: Vec<Value> = all.iter().skip(start).take(limit).cloned().collect();
                let more = all.len() > start + page.len();
                let said = match &self.source {
                    Source::None { said } => Some(said.clone()),
                    _ => None,
                };
                j(json!({ "schema": SCHEMA, "source": self.source.name(), "said": said, "crashes": page, "more": more }))
            }
            CRASH => {
                let i: IdInput = input(kind, payload)?;
                match crashes::one(&self.host, &self.source, &i.id).await? {
                    Some(c) => j(json!({ "schema": SCHEMA, "crash": c })),
                    None => Err(error("not_found", format!("no crash {}", i.id))),
                }
            }
            CORE_READ => {
                let i: ReadInput = input(kind, payload)?;
                match self.core_file(&i.id).await? {
                    Some(p) => page(&p, i.offset, i.length, "the core"),
                    None => Err(error("not_found", format!("no core is kept for {}", i.id))),
                }
            }
            _ => Err(error("invalid", format!("{kind} is not a question of this Plugin"))),
        }
    }

    /// A crash's core file, found once and kept while it is there.
    async fn core_file(&self, id: &str) -> Result<Option<std::path::PathBuf>, Error> {
        let known = self.cores.lock().unwrap().get(id).cloned();
        if let Some(p) = known.filter(|p| p.exists()) {
            return Ok(Some(p));
        }
        let found = crashes::core_file(&self.host, &self.source, id).await?;
        let mut cores = self.cores.lock().unwrap();
        cores.retain(|_, p| p.exists());
        if let Some(p) = &found {
            if cores.len() < 64 {
                cores.insert(id.to_string(), p.clone());
            }
        }
        Ok(found)
    }

    fn store(&self) -> Result<&Store, Error> {
        self.store.as_ref().ok_or(error("unsupported", "the unit has no --state, and keeps no report"))
    }

    /// Carries out a command; a report is made after the acknowledgement.
    pub async fn act<U: Acts>(self: &Arc<Self>, _u: &Arc<U>, kind: &str, payload: &[u8]) -> Result<String, Error> {
        match kind {
            CREATE => self.create(input(kind, payload)?),
            CANCEL => {
                let i: IdInput = input(kind, payload)?;
                let s = self.state.lock().unwrap();
                match &s.making {
                    Some(m) if m.id == i.id => {
                        m.cancel.store(true, Ordering::SeqCst);
                        drop(s);
                        self.changed.notify_one();
                        Ok(format!("{} is being cancelled", i.id))
                    }
                    _ => Err(error("not_found", format!("{} is not being made", i.id))),
                }
            }
            DELETE => {
                let i: IdInput = input(kind, payload)?;
                let store = self.store()?;
                if !valid_id(&i.id) {
                    return Err(error("invalid", format!("{} is not a report's id", i.id)));
                }
                if self.state.lock().unwrap().making.as_ref().is_some_and(|m| m.id == i.id) {
                    return Err(error("busy", "the report is being made: cancel it"));
                }
                store.delete(&i.id).map_err(|e| io_error(e, &format!("report {}", i.id)))?;
                self.changed.notify_one();
                Ok(format!("{} deleted", i.id))
            }
            CRASH_DELETE => {
                let i: CrashDeleteInput = input(kind, payload)?;
                let Some(c) = crashes::one(&self.host, &self.source, &i.id).await? else {
                    return Err(error("not_found", format!("no crash {}", i.id)));
                };
                let names: Vec<String> = [c["comm"].as_str(), c["exe"].as_str().and_then(|e| e.rsplit('/').next())].into_iter().flatten().map(String::from).collect();
                if names.is_empty() || !names.contains(&i.confirm) {
                    return Err(error("invalid", format!("confirm is the program's name, {}", names.first().map(String::as_str).unwrap_or("which this crash does not say"))));
                }
                let Some(p) = self.core_file(&i.id).await? else {
                    return Err(error("not_found", format!("no core is kept for {}", i.id)));
                };
                std::fs::remove_file(&p).map_err(|e| io_error(e, "the core"))?;
                Ok(format!("the core of {} ({}) deleted", i.confirm, i.id))
            }
            _ => Err(error("invalid", format!("{kind} is not a command of this Plugin"))),
        }
    }

    fn create(self: &Arc<Self>, i: CreateInput) -> Result<String, Error> {
        let store = self.store()?.clone();
        let parts: Vec<String> = match i.parts {
            None => PARTS.iter().map(|(p, _)| p.to_string()).collect(),
            Some(p) if p.is_empty() => return Err(error("invalid", "parts names at least one")),
            Some(p) => {
                if let Some(bad) = p.iter().find(|x| !report::part_known(x)) {
                    return Err(error("invalid", format!("{bad} is not a part; the parts are {}", PARTS.map(|(p, _)| p).join(", "))));
                }
                PARTS.iter().map(|(p, _)| p.to_string()).filter(|x| p.contains(x)).collect()
            }
        };
        let since_hours = i.since_hours.unwrap_or(SINCE_HOURS.2);
        if !(SINCE_HOURS.0..=SINCE_HOURS.1).contains(&since_hours) {
            return Err(error("invalid", format!("since_hours runs from {} to {}", SINCE_HOURS.0, SINCE_HOURS.1)));
        }
        let log_mib = i.log_mib.unwrap_or(LOG_MIB.2);
        if !(LOG_MIB.0..=LOG_MIB.1).contains(&log_mib) {
            return Err(error("invalid", format!("log_mib runs from {} to {}", LOG_MIB.0, LOG_MIB.1)));
        }
        if let Some(y) = &i.yoke {
            if y.to_string().len() > YOKE {
                return Err(error("invalid", format!("yoke holds {} KiB at most", YOKE / 1024)));
            }
        }
        let mut s = self.state.lock().unwrap();
        if let Some(m) = &s.making {
            return Err(error("busy", format!("{} is being made", m.id)));
        }
        let at = now_ms();
        let host_name = self
            .host
            .read("/proc/sys/kernel/hostname", crate::host::Keep::Head(256))
            .map(|(b, _)| String::from_utf8_lossy(&b).trim().to_string())
            .unwrap_or_else(|_| "host".into());
        let mut id = report::name_for(&host_name, at);
        let mut n = 2;
        while store.archive(&id).exists() {
            id = format!("{}-{n}", report::name_for(&host_name, at));
            n += 1;
        }
        std::fs::create_dir_all(&store.dir).map_err(|e| io_error(e, "the reports' directory"))?;
        let gone = store.make_room();
        let used = store.used();
        let room = store.max_bytes.saturating_sub(used);
        if room < LEAST_ROOM {
            return Err(error(
                "no_room",
                format!("{} KiB are free of the {} MiB the reports may hold: delete one", room / 1024, store.max_bytes >> 20),
            ));
        }
        let cancel = Arc::new(AtomicBool::new(false));
        s.making = Some(Making { id: id.clone(), parts: parts.clone(), started: at, progress: Progress::default(), cancel: cancel.clone() });
        drop(s);
        let request =
            Request { id: id.clone(), parts, since_hours, log_bytes: (log_mib as usize) << 20, yoke: i.yoke, config: self.config.clone(), at, host_name };
        // A thread of its own, with a runtime of its own: masking and compressing megabytes is work that would
        // hold a worker of the unit's runtime, and with it the Session's heartbeat.
        let p = self.clone();
        let spawned = std::thread::Builder::new().name("report".into()).spawn(move || {
            match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt.block_on(p.run(store, request, room, cancel)),
                Err(e) => p.failed(&request.id, &format!("no runtime for the report: {e}")),
            }
        });
        if let Err(e) = spawned {
            self.failed(&id, &format!("no thread for the report: {e}"));
            return Err(error("backend", format!("no thread for the report: {e}")));
        }
        self.changed.notify_one();
        let removed = if gone.is_empty() { String::new() } else { format!("; {} removed to make room", gone.join(", ")) };
        Ok(format!("{id} is being made: its progress is in {STATUS}{removed}"))
    }

    fn failed(&self, id: &str, reason: &str) {
        let mut s = self.state.lock().unwrap();
        s.making = None;
        s.last = Some(json!({ "id": id, "state": "failed", "reason": reason, "bytes": null }));
        drop(s);
        self.changed.notify_one();
    }

    async fn run(self: Arc<Self>, store: Store, r: Request, room: u64, cancel: Arc<AtomicBool>) {
        let part = store.part(&r.id);
        let me = self.clone();
        let made = report::make(&self.host, &r, &self.source, &part, room, cancel.clone(), move |pr| {
            if let Some(m) = me.state.lock().unwrap().making.as_mut() {
                m.progress = pr.clone();
            }
            me.changed.notify_one();
        })
        .await;
        let last = match made {
            Ok(_) if cancel.load(Ordering::SeqCst) => {
                let _ = std::fs::remove_file(&part);
                json!({ "id": r.id, "state": "cancelled", "reason": null, "bytes": null })
            }
            Ok(index) => match std::fs::rename(&part, store.archive(&r.id)).and_then(|_| store.save_index(&r.id, &index)) {
                Ok(()) => {
                    let bytes = std::fs::metadata(store.archive(&r.id)).map(|m| m.len()).ok();
                    json!({ "id": r.id, "state": "made", "reason": null, "bytes": bytes })
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&part);
                    json!({ "id": r.id, "state": "failed", "reason": e.to_string(), "bytes": null })
                }
            },
            Err(e) => {
                let _ = std::fs::remove_file(&part);
                json!({ "id": r.id, "state": "failed", "reason": e.to_string(), "bytes": null })
            }
        };
        let mut s = self.state.lock().unwrap();
        s.making = None;
        s.last = Some(last);
        drop(s);
        self.changed.notify_one();
    }

    /// Cancels what is being made, as the unit ends; what is half written is removed when it next starts.
    pub fn ending(&self) {
        if let Some(m) = &self.state.lock().unwrap().making {
            m.cancel.store(true, Ordering::SeqCst);
        }
    }

    /// Whether a report is being made, for tests.
    pub fn making(&self) -> bool {
        self.state.lock().unwrap().making.is_some()
    }
}

/// A page of a file: the bytes from `offset`, `length` at most and [`PAGE`] where it is not said.
fn page(path: &std::path::Path, offset: u64, length: Option<usize>, what: &str) -> Result<Vec<u8>, Error> {
    let len = length.unwrap_or(PAGE);
    if len == 0 || len > PAGE {
        return Err(error("invalid", format!("length runs from 1 to {PAGE}")));
    }
    match Store::read_at(path, offset, len).map_err(|e| io_error(e, what))? {
        Some(b) => Ok(b),
        None => Err(error("invalid", format!("{what} is shorter than offset {offset}"))),
    }
}

pub async fn handle<U: Acts>(u: &Arc<U>, event: &Event, p: &Arc<DiagnosticsPlugin>) -> Result<(), SdkError> {
    match event {
        Event::Question(q) if QUERIES.contains(&q.r#type.as_str()) => match p.answer(&q.r#type, &q.payload).await {
            Ok(answer) => u.answer(q, answer).await,
            Err(e) => u.fail(q, e.code, &e.message).await,
        },
        Event::Command(c) if COMMANDS.contains(&c.r#type.as_str()) => match p.act(u, &c.r#type, &c.payload).await {
            Ok(line) => u.ack(c, Outcome::Done, &line).await,
            Err(e) => u.ack(c, Outcome::Failed, &format!("{}: {}", e.code, e.message)).await,
        },
        _ => Ok(()),
    }
}
