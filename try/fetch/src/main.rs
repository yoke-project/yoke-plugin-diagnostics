//! fetch: has a report made, or names a crash's core, and reads it page by page into a file.
//!
//!   fetch --instance I --channel C --unit U [--parts a,b] [--log-mib N] [--page BYTES] --out FILE
//!   fetch --instance I --channel C --unit U --report ID [--page BYTES] --out FILE
//!   fetch --instance I --channel C --unit U --core CRASH [--page BYTES] --out FILE
//!
//! With neither --report nor --core it asks for a report, follows its progress in diagnostics.status and reads it
//! once it is made. It prints how many pages it read, how long they took and how fast.

use std::time::{Duration, Instant};

use serde_json::{json, Value};
use yoke_sdk::interface::{self, Attachment, Options};

struct Args {
    address: String,
    unit: String,
    parts: Option<Vec<String>>,
    log_mib: Option<u32>,
    page: usize,
    report: Option<String>,
    core: Option<String>,
    out: String,
}

fn args() -> Result<Args, String> {
    let (mut instance, mut channel, mut unit, mut out) = (None, None, None, None);
    let mut a = Args { address: String::new(), unit: String::new(), parts: None, log_mib: None, page: 512 * 1024, report: None, core: None, out: String::new() };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or(format!("{flag} takes a value"));
        match flag.as_str() {
            "--instance" => instance = Some(value()?),
            "--channel" => channel = Some(value()?),
            "--unit" => unit = Some(value()?),
            "--parts" => a.parts = Some(value()?.split(',').map(String::from).collect()),
            "--log-mib" => a.log_mib = Some(value()?.parse().map_err(|_| "--log-mib takes a number")?),
            "--page" => a.page = value()?.parse().map_err(|_| "--page takes a number")?,
            "--report" => a.report = Some(value()?),
            "--core" => a.core = Some(value()?),
            "--out" => out = Some(value()?),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let (Some(i), Some(c), Some(u), Some(o)) = (instance, channel, unit, out) else {
        return Err("--instance, --channel, --unit and --out are needed".into());
    };
    let path = interface::application(&i, &c, |k| std::env::var(k).ok()).map_err(|e| e.to_string())?;
    a.address = path.to_string_lossy().into_owned();
    a.unit = u;
    a.out = o;
    Ok(a)
}

async fn status(at: &Attachment, unit: &str) -> Result<Value, String> {
    let b = at.ask(unit, "diagnostics.status", b"").await.map_err(|e| e.to_string())?;
    serde_json::from_slice(&b).map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("fetch: {e}");
            std::process::exit(2);
        }
    };
    if let Err(e) = run(a).await {
        eprintln!("fetch: {e}");
        std::process::exit(1);
    }
}

async fn run(a: Args) -> Result<(), String> {
    let at = Attachment::attach(&a.address, Options::new()).await.map_err(|e| e.to_string())?;
    let (question, id) = if let Some(c) = &a.core {
        ("diagnostics.core.read", c.clone())
    } else if let Some(r) = &a.report {
        ("diagnostics.read", r.clone())
    } else {
        let mut payload = json!({});
        if let Some(p) = &a.parts {
            payload["parts"] = json!(p);
        }
        if let Some(m) = a.log_mib {
            payload["log_mib"] = json!(m);
        }
        let started = Instant::now();
        let ack = at.command(&a.unit, "diagnostics.create", payload.to_string().as_bytes()).await.map_err(|e| e.to_string())?;
        println!("create: {}", ack.line);
        let id = ack.line.split(' ').next().unwrap_or("").to_string();
        loop {
            let s = status(&at, &a.unit).await?;
            if s["making"].is_null() {
                if s["last"]["id"] != id.as_str() || s["last"]["state"] != "made" {
                    return Err(format!("the report was not made: {}", s["last"]));
                }
                println!("made {id}: {} bytes in {:.2} s", s["last"]["bytes"], started.elapsed().as_secs_f64());
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        ("diagnostics.read", id)
    };
    let started = Instant::now();
    let mut all: Vec<u8> = vec![];
    let mut pages = 0;
    loop {
        let q = json!({ "id": id, "offset": all.len(), "length": a.page });
        let b = at.ask(&a.unit, question, q.to_string().as_bytes()).await.map_err(|e| e.to_string())?;
        pages += 1;
        let n = b.len();
        all.extend(b);
        if n < a.page {
            break;
        }
    }
    let secs = started.elapsed().as_secs_f64();
    std::fs::write(&a.out, &all).map_err(|e| e.to_string())?;
    println!(
        "read {} bytes in {pages} pages of {} KiB: {:.3} s, {:.1} MiB/s, {:.2} ms a page",
        all.len(),
        a.page / 1024,
        secs,
        all.len() as f64 / secs / 1048576.0,
        secs * 1000.0 / pages as f64
    );
    Ok(())
}
