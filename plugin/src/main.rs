//! diagnostics: a report of the host, made on asking, and the programs that crashed, as a Yoke Plugin unit.
//!
//!   diagnostics --state <dir>        the unit, keeping its reports in that directory
//!               [--keep N]           how many reports are kept, 3 unless said, 1 to 20
//!               [--max-mib N]        their megabytes all together, 64 unless said, 8 to 4096
//!               [--config <path>]... a file or a directory of /etc a report takes beside its own list
//!   diagnostics --manifest           prints the Manifest
//!
//! With no --state it keeps no report, and reads the crashes.

use std::path::PathBuf;
use std::sync::Arc;

use diagnostics::crashes::follow;
use diagnostics::host::Host;
use diagnostics::plugin::{declaration, handle, DiagnosticsPlugin, Options};
use diagnostics::store::Store;
use yoke_sdk::plugin::{start, Event};

struct Args {
    state: Option<PathBuf>,
    keep: usize,
    max_mib: u64,
    config: Vec<String>,
}

fn args() -> Result<Option<Args>, String> {
    let mut it = std::env::args().skip(1);
    let mut a = Args { state: None, keep: 3, max_mib: 64, config: vec![] };
    while let Some(flag) = it.next() {
        let mut value = || it.next().filter(|v| !v.is_empty()).ok_or(format!("{flag} takes a value"));
        match flag.as_str() {
            "--manifest" => return Ok(None),
            "--state" => a.state = Some(PathBuf::from(value()?)),
            "--keep" => a.keep = value()?.parse().ok().filter(|n| (1..=20).contains(n)).ok_or("--keep runs from 1 to 20")?,
            "--max-mib" => a.max_mib = value()?.parse().ok().filter(|n| (8..=4096).contains(n)).ok_or("--max-mib runs from 8 to 4096")?,
            "--config" => {
                let p = value()?;
                if !p.starts_with("/etc/") {
                    return Err(format!("--config names a path under /etc, and {p} is not one"));
                }
                a.config.push(p);
            }
            _ => return Err(format!("{flag} is not an argument it takes")),
        }
    }
    Ok(Some(a))
}

#[tokio::main]
async fn main() {
    let a = match args() {
        Ok(Some(a)) => a,
        Ok(None) => {
            print!("{}", declaration().manifest());
            return;
        }
        Err(e) => {
            eprintln!("diagnostics: {e}");
            std::process::exit(2);
        }
    };
    let unit = match start(&declaration()).await {
        Ok(unit) => Arc::new(unit),
        Err(err) => {
            eprintln!("diagnostics: {err}");
            std::process::exit(1);
        }
    };
    let store = a.state.map(|dir| Store { dir, keep: a.keep, max_bytes: a.max_mib << 20 });
    let p = DiagnosticsPlugin::new(Options { host: Host::system(), store, config: a.config });
    // A grade is the author's statement, and the Session repeats it as the unit's heartbeat: one is reported now.
    let (grade, line) = p.health();
    if let Err(err) = unit.health(grade, &line).await {
        eprintln!("diagnostics: {err}");
    }
    let mut crashes = follow(p.host().clone(), p.source().clone());
    {
        let p = p.clone();
        tokio::spawn(async move { p.count_crashes().await });
    }

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("diagnostics listens for SIGTERM");
    loop {
        tokio::select! {
            event = unit.next() => match event {
                None => return p.ending(),
                Some(Event::Ended(why)) => {
                    eprintln!("diagnostics: the Session ended: {why:?}");
                    return p.ending();
                }
                Some(Event::Activated(act)) => p.activated(unit.as_ref(), &act.stream).await,
                Some(Event::Stopped { stream }) => p.stopped(&stream),
                Some(event) => {
                    let (unit, p) = (unit.clone(), p.clone());
                    tokio::spawn(async move {
                        if let Err(err) = handle(&unit, &event, &p).await {
                            eprintln!("diagnostics: {err}");
                        }
                    });
                }
            },
            Some(c) = crashes.recv() => p.crashed(unit.as_ref(), c).await,
            _ = p.changed.notified() => p.publish(unit.as_ref()).await,
            _ = term.recv() => {
                p.ending();
                let _ = unit.close().await;
                while let Some(event) = unit.next().await {
                    if matches!(event, Event::Ended(_)) {
                        break;
                    }
                }
                return;
            }
        }
    }
}
