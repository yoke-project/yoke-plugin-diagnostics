//! A report of a real host: run by `ci/host.sh` in containers made for it, as root and as an account with nothing,
//! on Debian and on Alpine, where there is no journal and no systemd. Ignored elsewhere: it reads the host it runs on.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use diagnostics::crashes::{self, Source};
use diagnostics::host::Host;
use diagnostics::report::{make, Request, PARTS};
use serde_json::Value;

async fn report() -> Value {
    let host = Host::system();
    let (source, _) = crashes::source(&host);
    let dir = tempfile::tempdir().unwrap();
    let r = Request {
        id: "test".into(),
        parts: PARTS.iter().map(|(p, _)| p.to_string()).collect(),
        since_hours: 24,
        log_bytes: 1 << 20,
        yoke: Some(serde_json::json!({ "units": [], "token": "abc" })),
        config: vec!["/etc/shadow".into(), "/etc/app".into()],
        at: diagnostics::plugin::now_ms(),
        host_name: "test".into(),
    };
    let index = make(&host, &r, &source, &dir.path().join("r.tar.gz"), 64 << 20, Arc::new(AtomicBool::new(false)), |_| {}).await.unwrap();
    for p in index["parts"].as_array().unwrap() {
        println!("{:<9} {:<8} {}", p["id"].as_str().unwrap(), p["state"].as_str().unwrap(), p["reason"].as_str().unwrap_or(""));
        for f in p["files"].as_array().unwrap().iter().filter(|f| f["state"] != "ok") {
            println!("          {} {} {}", f["file"].as_str().unwrap(), f["state"].as_str().unwrap(), f["reason"].as_str().unwrap_or(""));
        }
    }
    println!("crashes: {:?}", source);
    if let Source::None { said } = &source {
        assert!(!said.is_empty());
    }
    index
}

fn file(index: &Value, name: &str) -> Value {
    index["parts"].as_array().unwrap().iter().flat_map(|p| p["files"].as_array().unwrap().clone()).find(|f| f["file"] == name).unwrap_or(Value::Null)
}

#[tokio::test]
#[ignore]
async fn as_root() {
    let index = report().await;
    assert_eq!(file(&index, "config/etc_shadow")["state"], "not_taken");
    assert_eq!(file(&index, "system/os-release")["state"], "ok");
    assert_eq!(file(&index, "config/etc_app/app.conf")["masked"]["password"], 1);
    assert_eq!(file(&index, "network/NetworkManager/home.nmconnection")["masked"]["psk"], 1);
    assert_eq!(file(&index, "yoke/console.json")["masked"]["token"], 1);
    let logs = index["parts"].as_array().unwrap().iter().find(|p| p["id"] == "logs").unwrap().clone();
    assert_eq!(logs["state"], "ok", "{logs}");
}

#[tokio::test]
#[ignore]
async fn as_nobody() {
    let index = report().await;
    assert_eq!(file(&index, "config/etc_shadow")["state"], "not_taken");
    assert_eq!(file(&index, "network/NetworkManager")["state"], "refused");
    assert_eq!(file(&index, "system/os-release")["state"], "ok");
}
