//! The Plugin on a host of its own: a root with the files a host has, and programs that answer as the host's would.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use diagnostics::crashes::MESSAGE_ID;
use diagnostics::elf;
use diagnostics::host::Host;
use diagnostics::plugin::*;
use diagnostics::store::Store;
use serde_json::{json, Value};
use yoke_sdk::plugin::{Command, Outcome, Question};

type Said = Result<(), yoke_sdk::base::Error>;

#[derive(Default)]
struct Core(Mutex<Vec<String>>);

impl Core {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
    fn say(&self, s: String) -> Said {
        self.0.lock().unwrap().push(s);
        Ok(())
    }
}

impl Acts for Core {
    async fn answer(&self, _q: &Question, payload: Vec<u8>) -> Said {
        self.say(format!("answer {}", String::from_utf8_lossy(&payload)))
    }
    async fn fail(&self, _q: &Question, code: &str, message: &str) -> Said {
        self.say(format!("fail {code}: {message}"))
    }
    async fn ack(&self, _c: &Command, outcome: Outcome, line: &str) -> Said {
        self.say(format!("ack {outcome:?} {line}"))
    }
    async fn report(&self, occurrence: &str, severity: u8, _line: &str, detail: Value) -> Said {
        self.say(format!("report {occurrence} {severity} {detail}"))
    }
    async fn emit(&self, stream: &str, payload: Vec<u8>) -> Said {
        self.say(format!("emit {stream} {}", String::from_utf8_lossy(&payload)))
    }
}

struct Box_ {
    _dir: tempfile::TempDir,
    root: PathBuf,
    bin: PathBuf,
    state: PathBuf,
}

fn put(root: &Path, path: &str, text: &str) {
    let p = root.join(path.trim_start_matches('/'));
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn program(bin: &Path, name: &str, script: &str) {
    let p = bin.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A host with systemd-coredump, two crashes, one core kept, and a Wi-Fi profile with its secret.
fn a_host(pattern: &str) -> Box_ {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let bin = dir.path().join("bin");
    let state = dir.path().join("state");
    std::fs::create_dir_all(&bin).unwrap();
    put(&root, "/etc/os-release", "NAME=Test\nID=test\n");
    put(&root, "/etc/hostname", "board\n");
    put(&root, "/proc/sys/kernel/hostname", "board\n");
    put(&root, "/proc/sys/kernel/core_pattern", &format!("{pattern}\n"));
    put(&root, "/proc/version", "Linux version 6.6\n");
    put(&root, "/etc/passwd", "root:x:0:0::/root:/bin/sh\nann:x:1000:1000::/home/ann:/bin/sh\n");
    put(&root, "/etc/shadow", "root:$6$secret:1::::::\n");
    put(&root, "/etc/NetworkManager/system-connections/home.nmconnection", "[wifi]\nssid=home\n[wifi-security]\nkey-mgmt=wpa-psk\npsk=hunter22\n");
    put(&root, "/etc/fstab", "/dev/root / ext4 ro 0 1\n");
    put(&root, "/etc/app/app.conf", "url=https://ann:pw@example.org\nname=x\n");
    let core = root.join("var/lib/systemd/coredump/core.sleep.1000.zst");
    std::fs::create_dir_all(core.parent().unwrap()).unwrap();
    std::fs::write(&core, vec![7u8; 1_300_000]).unwrap();
    program(&bin, "uname", "echo Linux board 6.6");
    program(&bin, "ip", "echo \"ip $*\"");
    program(&bin, "nft", "echo 'nft: permission denied' >&2; exit 1");
    program(&bin, "sleepy", "sleep 30");
    let entry = |pid: u32, ts: u64, file: Option<&str>| {
        let mut e = json!({
            "COREDUMP_PID": pid.to_string(), "COREDUMP_UID": "1000", "COREDUMP_SIGNAL": "11", "COREDUMP_SIGNAL_NAME": "SIGSEGV",
            "COREDUMP_EXE": "/usr/bin/sleep", "COREDUMP_COMM": "sleep", "COREDUMP_CMDLINE": "sleep 300",
            "COREDUMP_UNIT": "user@1000.service", "COREDUMP_TIMESTAMP": ts.to_string(),
            "MESSAGE": format!("Process {pid} (sleep) of user 1000 dumped core.\n\nStack trace of thread {pid}:\n#0  0x1 clock_nanosleep (libc.so.6 + 0xe4a6b)"),
        });
        if let Some(f) = file {
            e["COREDUMP_FILENAME"] = json!(f);
        }
        e.to_string()
    };
    let one = entry(100, 1_000_000_000, Some("/var/lib/systemd/coredump/core.sleep.1000.zst"));
    let two = entry(200, 2_000_000_000, None);
    program(
        &bin,
        "journalctl",
        &format!(
            "case \"$*\" in\n  *MESSAGE_ID={MESSAGE_ID}*COREDUMP_PID=100*) printf '%s\\n' '{one}' ;;\n  *MESSAGE_ID={MESSAGE_ID}*COREDUMP_PID=200*) printf '%s\\n' '{two}' ;;\n  *MESSAGE_ID={MESSAGE_ID}*) printf '%s\\n' '{two}'; printf '%s\\n' '{one}' ;;\n  *-u*|*_SYSTEMD*) echo core log ;;\n  *) i=0; while [ $i -lt 3000 ]; do echo \"line $i password=p$i\"; i=$((i+1)); done ;;\nesac"
        ),
    );
    Box_ { _dir: dir, root, bin, state }
}

fn plugin(b: &Box_, keep: usize, with_state: bool) -> Arc<DiagnosticsPlugin> {
    let host = Host { root: b.root.clone(), bins: vec![b.bin.clone()], run: Duration::from_secs(2) };
    let store = with_state.then(|| Store { dir: b.state.clone(), keep, max_bytes: 64 << 20 });
    DiagnosticsPlugin::new(Options { host, store, config: vec!["/etc/app".into(), "/etc/shadow".into()] })
}

async fn ask(p: &DiagnosticsPlugin, kind: &str, payload: Value) -> Result<Value, Error> {
    p.answer(kind, payload.to_string().as_bytes()).await.map(|b| serde_json::from_slice(&b).unwrap())
}

async fn made(p: &Arc<DiagnosticsPlugin>, core: &Arc<Core>, payload: Value) -> String {
    let said = p.act(core, CREATE, payload.to_string().as_bytes()).await.unwrap();
    let id = said.split(' ').next().unwrap().to_string();
    for _ in 0..400 {
        if !p.making() {
            return id;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the report was not made")
}

/// The archive, read page by page as a client would.
async fn download(p: &DiagnosticsPlugin, kind: &str, id: &str, page: Option<usize>) -> Vec<u8> {
    let mut all = vec![];
    loop {
        let mut q = json!({ "id": id, "offset": all.len() });
        if let Some(n) = page {
            q["length"] = json!(n);
        }
        let b = p.answer(kind, q.to_string().as_bytes()).await.unwrap();
        let n = b.len();
        all.extend(b);
        if n < page.unwrap_or(PAGE) {
            return all;
        }
    }
}

fn entries(archive: &[u8]) -> Vec<(String, String)> {
    let gz = flate2::read::GzDecoder::new(archive);
    let mut t = tar::Archive::new(gz);
    t.entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let name = e.path().unwrap().display().to_string();
            let mut s = String::new();
            e.read_to_string(&mut s).unwrap_or_default();
            (name, s)
        })
        .collect()
}

#[tokio::test]
async fn a_report_is_made_masked_and_read_in_pages() {
    let b = a_host("|/usr/lib/systemd/systemd-coredump %P %u");
    let p = plugin(&b, 3, true);
    let core = Arc::new(Core::default());
    let id = made(&p, &core, json!({ "parts": ["system", "logs", "network", "config", "crashes", "yoke"], "log_mib": 1, "yoke": { "units": [{ "id": "x", "token": "t0k" }] } })).await;
    assert!(id.starts_with("board-"), "{id}");

    let reports = ask(&p, REPORTS, json!({})).await.unwrap();
    assert_eq!(reports["reports"][0]["id"], id);
    let bytes = reports["reports"][0]["bytes"].as_u64().unwrap();
    let archive = download(&p, READ, &id, Some(1000)).await;
    assert_eq!(archive.len() as u64, bytes);
    let files = entries(&archive);
    let get = |n: &str| files.iter().find(|(f, _)| f == &format!("{id}/{n}")).map(|(_, s)| s.clone());

    let index: Value = serde_json::from_str(&get("index.json").unwrap()).unwrap();
    assert!(get("README.txt").unwrap().contains("A diagnostic report of board"));
    let part = |n: &str| index["parts"].as_array().unwrap().iter().find(|p| p["id"] == n).unwrap().clone();
    let file = |n: &str| {
        index["parts"].as_array().unwrap().iter().flat_map(|p| p["files"].as_array().unwrap().clone()).find(|f| f["file"] == n).unwrap_or_else(|| panic!("{n} in {index}"))
    };

    // Masked, and counted.
    let profile = get("network/NetworkManager/home.nmconnection").unwrap();
    assert!(profile.contains("psk=********") && profile.contains("ssid=home"), "{profile}");
    assert_eq!(file("network/NetworkManager/home.nmconnection")["masked"]["psk"], 1);
    assert!(get("config/etc_app/app.conf").unwrap().contains("https://ann:********@example.org"));
    assert!(get("yoke/console.json").unwrap().contains("\"token\": \"********\""));
    // Never read.
    assert_eq!(file("config/etc_shadow")["state"], "not_taken");
    assert!(!files.iter().any(|(_, s)| s.contains("$6$secret")));
    assert_eq!(index["not_taken"][0]["from"], "/etc/shadow");
    // What the host does not have, and what it refuses, said.
    assert_eq!(file("network/nft.txt")["state"], "refused");
    assert_eq!(file("network/ss.txt")["state"], "missing");
    assert_eq!(part("network")["state"], "partial");
    assert_eq!(file("system/os-release")["state"], "ok");
    // The log is its last megabyte at most, starting at a line, its secrets masked.
    let log = get("logs/journal.txt").unwrap();
    assert!(log.len() <= 1 << 20 && log.starts_with("line ") && log.contains("password=********") && !log.contains("password=p2"));
    // The crashes, their stack, and never a core.
    assert!(get("crashes/100-1000000000.txt").unwrap().contains("clock_nanosleep"));
    assert!(!files.iter().any(|(f, _)| f.contains("core.sleep")));
    assert!(index["masked"].as_u64().unwrap() >= 3);

    // A page beyond the end is refused; the end itself is empty.
    let end = p.answer(READ, json!({ "id": id, "offset": bytes }).to_string().as_bytes()).await.unwrap();
    assert!(end.is_empty());
    assert_eq!(p.answer(READ, json!({ "id": id, "offset": bytes + 1 }).to_string().as_bytes()).await.unwrap_err().code, "invalid");
    assert_eq!(p.answer(READ, json!({ "id": id, "offset": 0, "length": PAGE + 1 }).to_string().as_bytes()).await.unwrap_err().code, "invalid");
    assert_eq!(p.answer(READ, json!({ "id": "../x", "offset": 0 }).to_string().as_bytes()).await.unwrap_err().code, "invalid");

    let status = ask(&p, STATUS, json!({})).await.unwrap();
    assert_eq!(status["last"]["state"], "made");
    assert_eq!(status["kept"]["count"], 1);
    p.act(&core, DELETE, json!({ "id": id }).to_string().as_bytes()).await.unwrap();
    assert_eq!(ask(&p, REPORTS, json!({})).await.unwrap()["reports"], json!([]));
}

#[tokio::test]
async fn the_oldest_report_makes_room() {
    let b = a_host("core");
    let p = plugin(&b, 1, true);
    let core = Arc::new(Core::default());
    let first = made(&p, &core, json!({ "parts": ["system"] })).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let said = p.act(&core, CREATE, json!({ "parts": ["system"] }).to_string().as_bytes()).await.unwrap();
    assert!(said.contains(&format!("{first} removed")), "{said}");
    while p.making() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let r = ask(&p, REPORTS, json!({})).await.unwrap();
    assert_eq!(r["reports"].as_array().unwrap().len(), 1);
    assert_ne!(r["reports"][0]["id"], first);
}

#[tokio::test]
async fn a_report_is_cancelled_and_one_is_made_at_a_time() {
    let b = a_host("core");
    // A host whose every program waits.
    for name in ["uname", "date", "timedatectl"] {
        program(&b.bin, name, "sleep 30");
    }
    let p = plugin(&b, 3, true);
    let core = Arc::new(Core::default());
    let said = p.act(&core, CREATE, json!({ "parts": ["system"] }).to_string().as_bytes()).await.unwrap();
    let id = said.split(' ').next().unwrap();
    assert_eq!(p.act(&core, CREATE, b"{}").await.unwrap_err().code, "busy");
    assert_eq!(p.answer(READ, json!({ "id": id, "offset": 0 }).to_string().as_bytes()).await.unwrap_err().code, "busy");
    p.act(&core, CANCEL, json!({ "id": id }).to_string().as_bytes()).await.unwrap();
    for _ in 0..400 {
        if !p.making() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let s = ask(&p, STATUS, json!({})).await.unwrap();
    assert_eq!(s["last"]["state"], "cancelled");
    assert_eq!(s["kept"]["count"], 0);
    assert_eq!(std::fs::read_dir(&b.state).unwrap().count(), 0, "nothing is left half written");
}

#[tokio::test]
async fn what_is_asked_wrongly_is_refused() {
    let b = a_host("core");
    let p = plugin(&b, 3, true);
    let core = Arc::new(Core::default());
    for (payload, code) in [
        (json!({ "parts": ["nope"] }), "invalid"),
        (json!({ "parts": [] }), "invalid"),
        (json!({ "since_hours": 0 }), "invalid"),
        (json!({ "log_mib": 65 }), "invalid"),
        (json!({ "colour": "red" }), "invalid"),
        (json!({ "yoke": "x".repeat(600 * 1024) }), "invalid"),
    ] {
        assert_eq!(p.act(&core, CREATE, payload.to_string().as_bytes()).await.unwrap_err().code, code, "{payload}");
    }
    assert_eq!(p.act(&core, CANCEL, br#"{"id":"x"}"#).await.unwrap_err().code, "not_found");
    assert_eq!(p.act(&core, DELETE, br#"{"id":"x"}"#).await.unwrap_err().code, "not_found");
    assert_eq!(ask(&p, STATUS, json!({ "x": 1 })).await.unwrap_err().code, "invalid");

    let none = plugin(&b, 3, false);
    assert_eq!(none.act(&core, CREATE, b"{}").await.unwrap_err().code, "unsupported");
    assert_eq!(ask(&none, STATUS, json!({})).await.unwrap()["refuses"]["code"], "unsupported");
}

#[tokio::test]
async fn the_crashes_of_systemd_coredump() {
    let b = a_host("|/usr/lib/systemd/systemd-coredump %P %u");
    let p = plugin(&b, 3, true);
    let core = Arc::new(Core::default());
    p.count_crashes().await;
    let s = ask(&p, STATUS, json!({})).await.unwrap();
    assert_eq!(s["crashes"]["source"], "systemd-coredump");
    assert_eq!(s["crashes"]["count"], 2);

    let list = ask(&p, CRASHES, json!({ "limit": 1 })).await.unwrap();
    assert_eq!(list["crashes"][0]["id"], "200-2000000000");
    assert_eq!(list["crashes"][0]["user"], "ann");
    assert_eq!(list["crashes"][0]["core"]["kept"], false);
    assert_eq!(list["more"], true);
    let rest = ask(&p, CRASHES, json!({ "before": "200-2000000000" })).await.unwrap();
    assert_eq!(rest["crashes"][0]["id"], "100-1000000000");
    assert_eq!(rest["crashes"][0]["core"]["bytes"], 1_300_000);
    assert_eq!(rest["more"], false);

    let one = ask(&p, CRASH, json!({ "id": "100-1000000000" })).await.unwrap();
    assert!(one["crash"]["stack"].as_str().unwrap().starts_with("Stack trace of thread 100"));
    assert_eq!(one["crash"]["fields"]["COREDUMP_SIGNAL_NAME"], "SIGSEGV");
    assert_eq!(ask(&p, CRASH, json!({ "id": "9-9" })).await.unwrap_err().code, "not_found");

    let got = download(&p, CORE_READ, "100-1000000000", None).await;
    assert_eq!(got.len(), 1_300_000);
    assert_eq!(p.answer(CORE_READ, br#"{"id":"200-2000000000","offset":0}"#).await.unwrap_err().code, "not_found");

    let wrong = json!({ "id": "100-1000000000", "confirm": "bash" });
    assert_eq!(p.act(&core, CRASH_DELETE, wrong.to_string().as_bytes()).await.unwrap_err().code, "invalid");
    let right = json!({ "id": "100-1000000000", "confirm": "sleep" });
    p.act(&core, CRASH_DELETE, right.to_string().as_bytes()).await.unwrap();
    assert!(!b.root.join("var/lib/systemd/coredump/core.sleep.1000.zst").exists());

    p.crashed(core.as_ref(), list["crashes"][0].clone()).await;
    let said = core.take();
    assert!(said.iter().any(|l| l.starts_with("report diagnostics.crashed 50") && l.contains("\"signal_name\":\"SIGSEGV\"")), "{said:?}");
}

#[tokio::test]
async fn the_cores_of_a_directory() {
    let b = a_host("/var/crash/core.%e.%p");
    std::fs::create_dir_all(b.root.join("var/crash")).unwrap();
    std::fs::write(b.root.join("var/crash/core.app.77"), elf::sample(6, 77, 1000, "app", "app --run")).unwrap();
    std::fs::write(b.root.join("var/crash/other"), b"x").unwrap();
    let p = plugin(&b, 3, true);
    let list = ask(&p, CRASHES, json!({})).await.unwrap();
    assert_eq!(list["source"], "core_pattern");
    let c = &list["crashes"][0];
    assert_eq!((c["id"].as_str(), c["pid"].as_u64(), c["signal_name"].as_str(), c["user"].as_str()), (Some("core.app.77"), Some(77), Some("SIGABRT"), Some("ann")));
    assert_eq!(list["crashes"].as_array().unwrap().len(), 1);
    let one = ask(&p, CRASH, json!({ "id": "core.app.77" })).await.unwrap();
    assert_eq!(one["crash"]["stack"], Value::Null);

    // A core written while the Plugin watches.
    let mut rx = diagnostics::crashes::follow(p.host().clone(), p.source().clone());
    tokio::time::sleep(Duration::from_millis(100)).await;
    std::fs::write(b.root.join("var/crash/core.app.78"), elf::sample(11, 78, 0, "app", "app")).unwrap();
    let c = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
    assert_eq!(c["pid"], 78);
}

#[tokio::test]
async fn where_there_is_nothing_to_list_it_is_said() {
    for (pattern, said) in [("core", "working directory"), ("|/usr/share/apport/apport %p", "apport")] {
        let b = a_host(pattern);
        let p = plugin(&b, 3, true);
        let s = ask(&p, STATUS, json!({})).await.unwrap();
        assert_eq!(s["crashes"]["source"], Value::Null);
        assert!(s["crashes"]["said"].as_str().unwrap().contains(said), "{s}");
        assert_eq!(ask(&p, CRASHES, json!({})).await.unwrap()["crashes"], json!([]));
    }
}

#[tokio::test]
async fn the_status_flows_where_it_is_started() {
    let b = a_host("core");
    let p = plugin(&b, 3, true);
    let core = Arc::new(Core::default());
    p.publish(core.as_ref()).await;
    assert!(core.take().is_empty());
    p.activated(core.as_ref(), STATUS).await;
    let said = core.take();
    assert!(said[0].starts_with("emit diagnostics.status {"), "{said:?}");
    p.stopped(STATUS);
    p.publish(core.as_ref()).await;
    assert!(core.take().is_empty());
}

#[test]
fn the_manifest_is_the_one_kept() {
    let kept = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/com.yoke.diagnostics.yaml")).unwrap();
    assert_eq!(declaration().manifest(), kept);
}

#[tokio::test]
async fn its_health_says_whether_a_report_can_be_made() {
    let b = a_host("|/usr/lib/systemd/systemd-coredump %P");
    assert_eq!(plugin(&b, 3, true).health().0, 0);
    let (grade, line) = plugin(&b, 3, false).health();
    assert_eq!(grade, 50);
    assert!(line.contains("no --state"), "{line}");
}
