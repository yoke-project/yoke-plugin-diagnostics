//! The programs that crashed.
//!
//! - **Where `systemd-coredump` keeps them**, the journal records each with its fields and its stack, symbolised
//!   when it happened: the list and a crash are the journal's, read by `journalctl`, and nothing is run on a core.
//! - **Elsewhere `core_pattern` says where cores go.** A path writes a file: the cores in its directory are listed
//!   with what their own notes say, and no stack. A program, or a name with no directory, leaves nothing to list,
//!   and the status says why.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};
use tokio::io::AsyncBufReadExt;
use tokio::sync::mpsc;

use crate::elf;
use crate::host::{Host, Keep, Unread};

/// The journal's message for a crash `systemd-coredump` recorded.
pub const MESSAGE_ID: &str = "fc2e22bc6ee647b6b90729ab34a250b1";
/// The fields a list carries.
const LISTED: &str = "COREDUMP_PID,COREDUMP_UID,COREDUMP_SIGNAL,COREDUMP_SIGNAL_NAME,COREDUMP_EXE,COREDUMP_COMM,COREDUMP_CMDLINE,COREDUMP_UNIT,COREDUMP_USER_UNIT,COREDUMP_TIMESTAMP,COREDUMP_FILENAME,COREDUMP_TRUNCATED";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Journal,
    Directory { dir: String, prefix: String },
    None { said: String },
}

impl Source {
    pub fn name(&self) -> Option<&'static str> {
        match self {
            Source::Journal => Some("systemd-coredump"),
            Source::Directory { .. } => Some("core_pattern"),
            Source::None { .. } => None,
        }
    }
}

/// What `core_pattern` says, and so where crashes are read.
pub fn source(host: &Host) -> (Source, Option<String>) {
    let pattern = host.read("/proc/sys/kernel/core_pattern", Keep::Head(4096)).ok().map(|(b, _)| String::from_utf8_lossy(&b).trim().to_string());
    let Some(p) = pattern.clone().filter(|p| !p.is_empty()) else {
        return (Source::None { said: "the kernel's core_pattern cannot be read".into() }, pattern);
    };
    let s = if let Some(program) = p.strip_prefix('|') {
        let program = program.split_whitespace().next().unwrap_or("").to_string();
        if program.ends_with("systemd-coredump") {
            if host.program("journalctl").is_some() {
                Source::Journal
            } else {
                Source::None { said: "systemd-coredump keeps the cores, and journalctl is not on this host to read them".into() }
            }
        } else {
            Source::None { said: format!("the cores are handed to {program}, which keeps them its own way") }
        }
    } else if let Some((dir, name)) = p.rsplit_once('/') {
        if dir.contains('%') || !dir.starts_with('/') {
            Source::None { said: format!("the cores go to a directory named for each crash, {p}") }
        } else {
            let prefix = name.split('%').next().unwrap_or("").to_string();
            Source::Directory { dir: if dir.is_empty() { "/".into() } else { dir.into() }, prefix }
        }
    } else {
        Source::None { said: format!("the cores are written in each program's working directory, as {p}") }
    };
    (s, pattern)
}

fn field(e: &Map<String, Value>, k: &str) -> Option<String> {
    match e.get(k)? {
        Value::String(s) => Some(s.clone()),
        Value::Array(a) => match a.first()? {
            Value::String(s) => Some(s.clone()),
            Value::Number(_) => Some(String::from_utf8_lossy(&a.iter().filter_map(|n| n.as_u64().map(|n| n as u8)).collect::<Vec<u8>>()).into_owned()),
            _ => None,
        },
        _ => None,
    }
}

fn number(e: &Map<String, Value>, k: &str) -> Option<u64> {
    field(e, k)?.trim().parse().ok()
}

/// A crash's name: its PID and when it happened, in microseconds.
pub fn id_of(pid: u64, at_us: u64) -> String {
    format!("{pid}-{at_us}")
}

fn parse_id(id: &str) -> Option<(u64, u64)> {
    let (p, t) = id.split_once('-')?;
    Some((p.parse().ok()?, t.parse().ok()?))
}

pub fn users(host: &Host) -> BTreeMap<u32, String> {
    let Ok((b, _)) = host.read("/etc/passwd", Keep::Head(4 << 20)) else { return BTreeMap::new() };
    String::from_utf8_lossy(&b)
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let uid = f.nth(1)?.parse().ok()?;
            Some((uid, name.to_string()))
        })
        .collect()
}

pub fn signal_name(n: u64) -> Option<&'static str> {
    Some(match n {
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        11 => "SIGSEGV",
        24 => "SIGXCPU",
        25 => "SIGXFSZ",
        31 => "SIGSYS",
        _ => return None,
    })
}

/// A crash as a list says it.
fn from_journal(host: &Host, e: &Map<String, Value>, names: &BTreeMap<u32, String>) -> Option<Value> {
    let pid = number(e, "COREDUMP_PID")?;
    let at_us = number(e, "COREDUMP_TIMESTAMP").or_else(|| number(e, "__REALTIME_TIMESTAMP"))?;
    let uid = number(e, "COREDUMP_UID");
    let file = field(e, "COREDUMP_FILENAME");
    let meta = file.as_deref().and_then(|f| std::fs::metadata(host.path(f)).ok());
    let readable = file.as_deref().map(|f| std::fs::File::open(host.path(f)).is_ok()).unwrap_or(false);
    let signal = number(e, "COREDUMP_SIGNAL");
    Some(json!({
        "id": id_of(pid, at_us),
        "pid": pid,
        "uid": uid,
        "user": uid.and_then(|u| names.get(&(u as u32)).cloned()),
        "signal": signal,
        "signal_name": field(e, "COREDUMP_SIGNAL_NAME").or_else(|| signal.and_then(signal_name).map(String::from)),
        "exe": field(e, "COREDUMP_EXE"),
        "comm": field(e, "COREDUMP_COMM"),
        "cmdline": field(e, "COREDUMP_CMDLINE"),
        "unit": field(e, "COREDUMP_UNIT").or_else(|| field(e, "COREDUMP_USER_UNIT")),
        "at": at_us / 1000,
        "core": {
            "kept": meta.is_some(),
            "bytes": meta.as_ref().map(|m| m.len()),
            "readable": readable,
            "truncated": field(e, "COREDUMP_TRUNCATED").map(|t| t == "1" || t == "yes").unwrap_or(false),
        },
    }))
}

fn from_file(host: &Host, path: &Path, names: &BTreeMap<u32, String>) -> Option<Value> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let at_us = meta.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_micros() as u64;
    let notes = elf::read(path);
    let readable = std::fs::File::open(path).is_ok();
    let name = path.file_name()?.to_string_lossy().into_owned();
    let pid = notes.as_ref().and_then(|c| c.pid).map(u64::from);
    let signal = notes.as_ref().and_then(|c| c.signal).map(u64::from);
    let uid = notes.as_ref().and_then(|c| c.uid);
    Some(json!({
        "id": name,
        "pid": pid,
        "uid": uid,
        "user": uid.and_then(|u| names.get(&u).cloned()),
        "signal": signal,
        "signal_name": signal.and_then(signal_name),
        "exe": null,
        "comm": notes.as_ref().and_then(|c| c.comm.clone()),
        "cmdline": notes.as_ref().and_then(|c| c.args.clone()),
        "unit": null,
        "at": at_us / 1000,
        "core": { "kept": true, "bytes": meta.len(), "readable": readable, "truncated": false, "file": host.host_path(path) },
    }))
}

fn in_directory(host: &Host, dir: &str, prefix: &str) -> Vec<PathBuf> {
    host.list(dir)
        .into_iter()
        .filter(|p| p.file_name().map(|n| n.to_string_lossy().starts_with(prefix)).unwrap_or(false))
        .filter(|p| p.is_file())
        .collect()
}

/// Every crash, newest first.
pub async fn list(host: &Host, source: &Source) -> Result<Vec<Value>, Unread> {
    let names = users(host);
    match source {
        Source::Journal => {
            let out = host
                .run("journalctl", &["-o", "json", "--no-pager", "-r", &format!("--output-fields={LISTED}"), &format!("MESSAGE_ID={MESSAGE_ID}")], Keep::Head(64 << 20))
                .await?;
            if out.code != Some(0) && out.stdout.is_empty() {
                let said = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(Unread::failed(if said.is_empty() { "journalctl failed".into() } else { said }));
            }
            let mut v: Vec<Value> = out
                .stdout
                .split(|b| *b == b'\n')
                .filter_map(|l| serde_json::from_slice::<Map<String, Value>>(l).ok())
                .filter_map(|e| from_journal(host, &e, &names))
                .collect();
            v.sort_by_key(|c| std::cmp::Reverse(c["at"].as_u64()));
            Ok(v)
        }
        Source::Directory { dir, prefix } => {
            let mut v: Vec<Value> = in_directory(host, dir, prefix).iter().filter_map(|p| from_file(host, p, &names)).collect();
            v.sort_by_key(|c| std::cmp::Reverse(c["at"].as_u64()));
            Ok(v)
        }
        Source::None { .. } => Ok(vec![]),
    }
}

/// One crash: what a list says, every field recorded, and the stack where there is one.
pub async fn one(host: &Host, source: &Source, id: &str) -> Result<Option<Value>, Unread> {
    let names = users(host);
    match source {
        Source::Journal => {
            let Some((pid, at)) = parse_id(id) else { return Ok(None) };
            let out = host
                .run(
                    "journalctl",
                    &["-o", "json", "--no-pager", &format!("MESSAGE_ID={MESSAGE_ID}"), &format!("COREDUMP_PID={pid}")],
                    Keep::Head(64 << 20),
                )
                .await?;
            let entry = out
                .stdout
                .split(|b| *b == b'\n')
                .filter_map(|l| serde_json::from_slice::<Map<String, Value>>(l).ok())
                .find(|e| number(e, "COREDUMP_TIMESTAMP").or_else(|| number(e, "__REALTIME_TIMESTAMP")) == Some(at));
            let Some(e) = entry else { return Ok(None) };
            let mut c = from_journal(host, &e, &names).unwrap_or(json!({}));
            let fields: Map<String, Value> =
                e.keys().filter(|k| k.starts_with("COREDUMP_")).filter_map(|k| field(&e, k).map(|v| (k.clone(), Value::String(v)))).collect();
            let message = field(&e, "MESSAGE").unwrap_or_default();
            let stack = message.find("\n\n").map(|i| message[i + 2..].trim_end().to_string()).filter(|s| !s.is_empty());
            c["fields"] = Value::Object(fields);
            c["message"] = json!(message.lines().next().unwrap_or(""));
            c["stack"] = json!(stack);
            Ok(Some(c))
        }
        Source::Directory { dir, prefix } => {
            let p = in_directory(host, dir, prefix).into_iter().find(|p| p.file_name().map(|n| n.to_string_lossy() == id).unwrap_or(false));
            Ok(p.and_then(|p| from_file(host, &p, &names)).map(|mut c| {
                c["fields"] = json!({});
                c["message"] = json!(null);
                c["stack"] = json!(null);
                c
            }))
        }
        Source::None { .. } => Ok(None),
    }
}

/// The core's file of a crash, where one was kept.
pub async fn core_file(host: &Host, source: &Source, id: &str) -> Result<Option<PathBuf>, Unread> {
    match source {
        Source::Journal => {
            let c = one(host, source, id).await?;
            Ok(c.and_then(|c| c["fields"]["COREDUMP_FILENAME"].as_str().map(|f| host.path(f))).filter(|p| p.exists()))
        }
        Source::Directory { dir, prefix } => {
            Ok(in_directory(host, dir, prefix).into_iter().find(|p| p.file_name().map(|n| n.to_string_lossy() == id).unwrap_or(false)))
        }
        Source::None { .. } => Ok(None),
    }
}

/// Crashes as they come, for as long as the receiver is held: the journal followed, or the directory watched by
/// inotify. Never read at an interval.
pub fn follow(host: Host, source: Source) -> mpsc::Receiver<Value> {
    let (tx, rx) = mpsc::channel(64);
    match source {
        Source::Journal => {
            tokio::spawn(async move {
                let Some(program) = host.program("journalctl") else { return };
                let child = tokio::process::Command::new(program)
                    .args(["-f", "-n", "0", "-o", "json", "--no-pager", &format!("--output-fields={LISTED}"), &format!("MESSAGE_ID={MESSAGE_ID}")])
                    .env_clear()
                    .env("LC_ALL", "C")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .spawn();
                let Ok(mut child) = child else { return };
                let mut lines = tokio::io::BufReader::new(child.stdout.take().expect("piped")).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let names = users(&host);
                    if let Some(c) = serde_json::from_str::<Map<String, Value>>(&line).ok().and_then(|e| from_journal(&host, &e, &names)) {
                        if tx.send(c).await.is_err() {
                            break;
                        }
                    }
                }
                let _ = child.kill().await;
            });
        }
        Source::Directory { dir, prefix } => {
            tokio::spawn(async move {
                let Ok(watch) = Watch::new(&host.path(&dir)) else { return };
                loop {
                    let Some(written) = watch.next().await else { return };
                    let names = users(&host);
                    for name in written.iter().filter(|n| n.starts_with(&prefix)) {
                        if let Some(c) = from_file(&host, &host.path(&dir).join(name), &names) {
                            if tx.send(c).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
        Source::None { .. } => {}
    }
    rx
}

/// A directory watched for files written and closed, or moved in.
struct Watch {
    fd: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
}

impl Watch {
    fn new(dir: &Path) -> std::io::Result<Self> {
        use std::os::fd::FromRawFd;
        use std::os::unix::ffi::OsStrExt;
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
        let w = unsafe { libc::inotify_add_watch(std::os::fd::AsRawFd::as_raw_fd(&fd), path.as_ptr(), libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO) };
        if w < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // The descriptor is owned here and lives as long as the watch.
        let fd = unsafe { tokio::io::unix::AsyncFd::register(fd) }.map_err(|_| std::io::Error::other("inotify cannot be watched"))?;
        Ok(Watch { fd })
    }

    async fn next(&self) -> Option<Vec<String>> {
        loop {
            let mut guard = self.fd.readable().await.ok()?;
            let mut buf = [0u8; 4096];
            let r = guard.try_io(|fd| {
                let n = unsafe { libc::read(std::os::fd::AsRawFd::as_raw_fd(fd.get_ref()), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            let Ok(Ok(n)) = r else { continue };
            let head = std::mem::size_of::<libc::inotify_event>();
            let mut names = vec![];
            let mut at = 0;
            while at + head <= n {
                let len = u32::from_ne_bytes(buf[at + 12..at + 16].try_into().ok()?) as usize;
                let name = &buf[at + head..(at + head + len).min(n)];
                let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
                names.push(String::from_utf8_lossy(&name[..end]).into_owned());
                at += head + len;
            }
            if !names.is_empty() {
                return Some(names);
            }
        }
    }
}
