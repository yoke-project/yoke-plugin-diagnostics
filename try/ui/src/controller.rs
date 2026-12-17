//! Bridges the window and the diagnostics Plugin, through the interface contract alone.
//!
//! - **Reading.** `diagnostics.status` is a stream of changes with a sequence: the panel subscribes first, then
//!   asks it, and drops every frame at or below the sequence it was answered with. The reports kept are asked
//!   again whenever the status says their count or bytes changed; the crashes whenever one is reported.
//! - **Saving.** A report or a core is read in pages, `diagnostics.read` or `diagnostics.core.read` from an
//!   offset, 512 KiB at a time, into a file of the directory it saves to.
//! - **Deleting a core** is confirmed with its program's name, which the panel sends as the list gave it.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{json, Value};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use tokio::runtime::Handle;
use tokio::time::sleep;
use yoke_sdk::interface::subscribed::Carries;
use yoke_sdk::interface::{Attachment, Filter, Options};

use crate::{Line, MainWindow};

const STATUS: &str = "diagnostics.status";
const PAGE: usize = 512 * 1024;
const AGAIN: Duration = Duration::from_secs(2);

pub struct Shared {
    unit: String,
    attachment: OnceLock<Arc<Attachment>>,
    started: Mutex<Vec<String>>,
    /// The report being made, which Cancel names.
    making: Mutex<Option<String>>,
}

#[derive(Clone)]
struct Ctx {
    at: Arc<Attachment>,
    unit: String,
    ui: Weak<MainWindow>,
    shared: Arc<Shared>,
    save_to: PathBuf,
}

fn say(ui: &Weak<MainWindow>, msg: impl Into<String>) {
    let m = msg.into();
    // Also on stderr, so that a run nobody looks at — the watch's — can read what the panel showed.
    eprintln!("diagnostics-ui: {m}");
    let _ = ui.upgrade_in_event_loop(move |u| u.set_message(m.into()));
}

pub fn start(rt: Handle, address: String, unit: String, save_to: PathBuf, ui: &MainWindow) -> Arc<Shared> {
    let shared = Arc::new(Shared { unit: unit.clone(), attachment: OnceLock::new(), started: Mutex::new(vec![]), making: Mutex::new(None) });
    let weak = ui.as_weak();
    let ready: Arc<OnceLock<Ctx>> = Arc::new(OnceLock::new());
    let with = {
        let (ready, rt, weak) = (ready.clone(), rt.clone(), weak.clone());
        Arc::new(move |job: Box<dyn FnOnce(Ctx) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send>| match ready.get().cloned() {
            Some(c) => {
                rt.spawn(job(c));
            }
            None => say(&weak, "Not attached to the application yet"),
        })
    };
    let w = with.clone();
    ui.on_make(move || w(Box::new(|c| Box::pin(async move { command(&c, "diagnostics.create", json!({})).await }))));
    let w = with.clone();
    ui.on_cancel(move || {
        w(Box::new(|c| {
            Box::pin(async move {
                let id = c.shared.making.lock().unwrap().clone();
                if let Some(id) = id {
                    command(&c, "diagnostics.cancel", json!({ "id": id })).await;
                }
            })
        }))
    });
    let w = with.clone();
    ui.on_delete(move |id| {
        let id = id.to_string();
        w(Box::new(move |c| Box::pin(async move { command(&c, "diagnostics.delete", json!({ "id": id })).await })))
    });
    let w = with.clone();
    ui.on_save(move |id| {
        let id = id.to_string();
        w(Box::new(move |c| Box::pin(async move { save(&c, "diagnostics.read", &id, &format!("{id}.tar.gz")).await })))
    });
    let w = with.clone();
    ui.on_save_core(move |id| {
        let id = id.to_string();
        w(Box::new(move |c| Box::pin(async move { save(&c, "diagnostics.core.read", &id, &format!("core-{id}")).await })))
    });
    ui.on_delete_core(move |id, name| {
        let (id, name) = (id.to_string(), name.to_string());
        with(Box::new(move |c| {
            Box::pin(async move {
                command(&c, "diagnostics.crash.delete", json!({ "id": id, "confirm": name })).await;
                crashes(&c).await;
            })
        }))
    });
    let shared2 = shared.clone();
    rt.spawn(async move {
        let at = match Attachment::attach(&address, Options::new()).await {
            Ok(at) => Arc::new(at),
            Err(e) => {
                say(&weak, format!("Cannot attach to {address}: {e}"));
                return;
            }
        };
        let _ = shared2.attachment.set(at.clone());
        let c = Ctx { at, unit, ui: weak, shared: shared2, save_to };
        let _ = ready.set(c.clone());
        say(&c.ui, "Attached");
        tokio::spawn(events(c.clone()));
        crashes(&c).await;
        follow(c).await;
    });
    shared
}

/// Once the window has closed: the streams this panel started are stopped.
pub async fn finish(shared: Arc<Shared>) {
    let Some(at) = shared.attachment.get() else { return };
    let started = std::mem::take(&mut *shared.started.lock().unwrap());
    for stream in started {
        let _ = tokio::time::timeout(Duration::from_secs(2), at.stop_stream(&shared.unit, &stream)).await;
    }
}

async fn command(c: &Ctx, kind: &str, payload: Value) {
    match c.at.command(&c.unit, kind, payload.to_string().as_bytes()).await {
        Ok(ack) => say(&c.ui, ack.line),
        Err(e) => say(&c.ui, format!("{kind}: {e}")),
    }
}

async fn ask(c: &Ctx, kind: &str, payload: Value) -> Result<Value, String> {
    let b = c.at.ask(&c.unit, kind, payload.to_string().as_bytes()).await.map_err(|e| e.to_string())?;
    serde_json::from_slice(&b).map_err(|e| e.to_string())
}

/// Reads a report or a core in pages into a file of the directory it saves to.
async fn save(c: &Ctx, kind: &str, id: &str, name: &str) {
    let mut all: Vec<u8> = vec![];
    loop {
        let q = json!({ "id": id, "offset": all.len(), "length": PAGE });
        match c.at.ask(&c.unit, kind, q.to_string().as_bytes()).await {
            Ok(b) => {
                let n = b.len();
                all.extend(b);
                say(&c.ui, format!("Saving {name}: {} KiB", all.len() / 1024));
                if n < PAGE {
                    break;
                }
            }
            Err(e) => return say(&c.ui, format!("{name} cannot be read: {e}")),
        }
    }
    let path = c.save_to.join(name);
    match std::fs::write(&path, &all) {
        Ok(()) => say(&c.ui, format!("Saved {} bytes to {}", all.len(), path.display())),
        Err(e) => say(&c.ui, format!("{} cannot be written: {e}", path.display())),
    }
}

async fn follow(c: Ctx) {
    loop {
        match c.at.subscribe_stream(&c.unit, STATUS).await {
            Ok(mut delivery) => {
                if !delivery.flowing {
                    match c.at.start_stream(&c.unit, STATUS).await {
                        Ok(_) => c.shared.started.lock().unwrap().push(STATUS.to_string()),
                        Err(e) => say(&c.ui, format!("{STATUS} cannot be started: {e}")),
                    }
                }
                let mut seen = 0u64;
                let mut kept = Value::Null;
                match ask(&c, STATUS, json!({})).await {
                    Ok(v) => {
                        seen = v["sequence"].as_u64().unwrap_or(0);
                        show(&c, &v, &mut kept).await;
                    }
                    Err(e) => say(&c.ui, format!("{STATUS} cannot be asked: {e}")),
                }
                while let Ok(Some(frame)) = delivery.next().await {
                    let Ok(v) = serde_json::from_slice::<Value>(&frame.payload) else { continue };
                    let sequence = v["sequence"].as_u64().unwrap_or(0);
                    if sequence > seen {
                        seen = sequence;
                        show(&c, &v, &mut kept).await;
                    }
                }
            }
            Err(e) => say(&c.ui, format!("{STATUS} cannot be subscribed to: {e}")),
        }
        sleep(AGAIN).await;
    }
}

fn size(bytes: u64) -> String {
    if bytes >= 1 << 20 {
        format!("{:.1} MiB", bytes as f64 / 1048576.0)
    } else {
        format!("{} KiB", bytes.div_ceil(1024))
    }
}

async fn show(c: &Ctx, v: &Value, kept: &mut Value) {
    let making = &v["making"];
    *c.shared.making.lock().unwrap() = making["id"].as_str().map(String::from);
    let state = if let Some(m) = v["refuses"]["message"].as_str() {
        format!("No report can be made: {m}")
    } else if !making.is_null() {
        format!("Making {}: {}, {} of {}", making["id"].as_str().unwrap_or(""), making["part"].as_str().unwrap_or(""), making["done"], making["total"])
    } else {
        match (v["last"]["state"].as_str(), v["last"]["id"].as_str()) {
            (Some(s), Some(id)) => format!("{id}: {s}"),
            _ => "No report made since the unit started".into(),
        }
    };
    if !v["reads_all"].as_bool().unwrap_or(false) {
        say(&c.ui, "The unit is neither root nor given CAP_DAC_READ_SEARCH: a report holds what its account may read");
    }
    let progress = if making["total"].as_u64().unwrap_or(0) > 0 {
        making["done"].as_f64().unwrap_or(0.0) / making["total"].as_f64().unwrap_or(1.0)
    } else {
        0.0
    };
    let is_making = !making.is_null();
    let said = v["crashes"]["said"].as_str().unwrap_or("").to_string();
    let _ = c.ui.upgrade_in_event_loop(move |u| {
        u.set_state(state.into());
        u.set_making(is_making);
        u.set_progress(progress as f32);
        u.set_crashes_said(said.into());
    });
    if v["kept"] != *kept {
        *kept = v["kept"].clone();
        reports(c).await;
    }
}

async fn reports(c: &Ctx) {
    let Ok(r) = ask(c, "diagnostics.reports", json!({})).await else { return };
    let lines: Vec<Line> = r["reports"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|k| {
            let not_ok = k["parts"].as_array().into_iter().flatten().filter(|p| p["state"] != "ok").count();
            let text = format!("{} · {} · {} values masked{}", k["id"].as_str().unwrap_or(""), size(k["bytes"].as_u64().unwrap_or(0)), k["masked"], if not_ok > 0 { format!(" · {not_ok} parts not whole") } else { String::new() });
            Line { id: k["id"].as_str().unwrap_or("").into(), text: text.into(), name: SharedString::new(), kept: true }
        })
        .collect();
    let _ = c.ui.upgrade_in_event_loop(move |u| u.set_reports(ModelRc::new(VecModel::from(lines))));
}

async fn crashes(c: &Ctx) {
    let r = match ask(c, "diagnostics.crashes", json!({ "limit": 50 })).await {
        Ok(r) => r,
        Err(e) => return say(&c.ui, format!("diagnostics.crashes: {e}")),
    };
    let lines: Vec<Line> = r["crashes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|k| {
            let name = k["comm"].as_str().unwrap_or("").to_string();
            let core = match (k["core"]["kept"].as_bool(), k["core"]["bytes"].as_u64()) {
                (Some(true), Some(b)) => size(b),
                _ => "no core".into(),
            };
            let text = format!(
                "{} {} · pid {} · {} · {} · {}",
                name,
                k["signal_name"].as_str().unwrap_or(""),
                k["pid"],
                k["user"].as_str().map(String::from).unwrap_or_else(|| k["uid"].to_string()),
                k["at"].as_u64().map(|ms| ago(now_ms().saturating_sub(ms) / 1000)).unwrap_or_default(),
                core
            );
            Line { id: k["id"].as_str().unwrap_or("").into(), text: text.into(), name: name.into(), kept: k["core"]["kept"].as_bool().unwrap_or(false) && k["core"]["readable"].as_bool().unwrap_or(false) }
        })
        .collect();
    let _ = c.ui.upgrade_in_event_loop(move |u| u.set_crashes(ModelRc::new(VecModel::from(lines))));
}

fn ago(s: u64) -> String {
    match s {
        0..=59 => format!("{s} s ago"),
        60..=3599 => format!("{} min ago", s / 60),
        3600..=86399 => format!("{} h ago", s / 3600),
        _ => format!("{} days ago", s / 86400),
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

async fn events(c: Ctx) {
    let filter = Filter { subject_kind: "unit".into(), subject_identity: c.unit.clone(), ..Default::default() };
    let Ok(mut sub) = c.at.subscribe(filter).await else { return };
    while let Ok(Some(sub)) = sub.next().await {
        if let Some(Carries::Event(e)) = sub.carries {
            if e.occurrence == "diagnostics.crashed" {
                say(&c.ui, if e.line.is_empty() { e.occurrence.clone() } else { e.line.clone() });
                crashes(&c).await;
            }
        }
    }
}
