//! A report: what the host says of itself, read part by part into a `tar.gz` with its index.
//!
//! - **Ten parts**, each a list of things to take: a file, a directory's files, or the output of one of the host's
//!   programs. What the host does not have is said, and what cannot be read is said with why; neither stops the
//!   rest.
//! - **Every text taken is masked** ([`crate::mask`]), and some files are never read. The index counts, file by
//!   file, what was masked under which key.
//! - **The archive is written as it is read**, `<id>/` and in it `index.json`, `README.txt` and a directory for
//!   each part. What would pass the room left is not taken, and said.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};

use crate::crashes::{self, Source};
use crate::host::{Host, Keep, Unread};
use crate::mask::{mask, never_read};

pub const SCHEMA: u32 = 1;
/// What one file or one output may hold, at most, unless it is a log.
const ONE: usize = 4 << 20;
/// What a directory of configuration gives, at most.
const FILES_IN_A_DIRECTORY: usize = 200;
/// The crashes whose information goes in a report.
const CRASHES: usize = 20;
/// What the client may give of Yoke.
pub const YOKE: usize = 512 * 1024;

/// The parts, in their order, with a line saying what each holds.
pub const PARTS: [(&str, &str); 10] = [
    ("system", "the operating system, the kernel, the uptime, the time, the packages installed"),
    ("yoke", "what the console gives of Yoke and its units, and the Core's own log where it runs as a service"),
    ("services", "the host's services, the failed ones with their status"),
    ("logs", "the log since a time, or its last megabytes: the journal, or the kernel's ring and /var/log"),
    ("kernel", "the kernel's messages, its modules and interrupts"),
    ("network", "interfaces, addresses, routes, DNS, sockets listening, the firewall's rules, NetworkManager's profiles"),
    ("storage", "block devices, partitions, mounts, free space, software RAID"),
    ("hardware", "processor, memory, pressure, temperatures and fans, USB and PCI devices, the board"),
    ("config", "files of /etc: a list of the project's, and those the application names"),
    ("crashes", "the programs that crashed, each with its information and its stack; never a core"),
];

pub fn part_known(id: &str) -> bool {
    PARTS.iter().any(|(p, _)| *p == id)
}

/// The files of /etc a report takes in `config`, beside those the application names.
pub const CONFIG: [&str; 22] = [
    "/etc/fstab",
    "/etc/hostname",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/resolv.conf",
    "/etc/os-release",
    "/etc/machine-info",
    "/etc/locale.conf",
    "/etc/vconsole.conf",
    "/etc/systemd/system.conf",
    "/etc/systemd/journald.conf",
    "/etc/systemd/logind.conf",
    "/etc/systemd/timesyncd.conf",
    "/etc/systemd/resolved.conf",
    "/etc/systemd/coredump.conf",
    "/etc/systemd/network",
    "/etc/sysctl.conf",
    "/etc/sysctl.d",
    "/etc/modprobe.d",
    "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d",
    "/etc/yoke",
];

#[derive(Debug, Clone)]
pub struct Request {
    pub id: String,
    pub parts: Vec<String>,
    /// How far back the log goes, in hours.
    pub since_hours: u32,
    /// The log's bytes, at most.
    pub log_bytes: usize,
    /// What the client gives of Yoke, as it gave it.
    pub yoke: Option<Value>,
    /// Files and directories the application names for `config`.
    pub config: Vec<String>,
    /// When it was asked, in milliseconds.
    pub at: u64,
    pub host_name: String,
}

/// Where a thing comes from.
#[derive(Debug, Clone)]
enum How {
    File(String, Keep),
    /// A directory's regular files, one level, or more where `deep`.
    Dir(String, bool),
    Run(String, Vec<String>, Keep),
    Text(Vec<u8>),
    /// The first program found among several, the first that answers.
    First(Vec<(String, Vec<String>)>),
}

#[derive(Debug, Clone)]
struct Item {
    /// The file's name in its part's directory.
    name: String,
    how: How,
    /// Masked unless it is ours: an index, a list of crashes made here.
    mask: bool,
}

fn file(name: &str, path: &str) -> Item {
    Item { name: name.into(), how: How::File(path.into(), Keep::Head(ONE)), mask: true }
}

fn run(name: &str, program: &str, args: &[&str]) -> Item {
    Item { name: name.into(), how: How::Run(program.into(), args.iter().map(|a| a.to_string()).collect(), Keep::Head(ONE)), mask: true }
}

/// What the progress says, as the report is made.
#[derive(Debug, Clone, Default)]
pub struct Progress {
    pub part: String,
    pub done: usize,
    pub total: usize,
    pub bytes: u64,
}

/// What a part became.
#[derive(Debug, Clone, Default)]
struct PartIndex {
    files: Vec<Value>,
}

impl PartIndex {
    fn state(&self) -> (&'static str, Option<String>) {
        let taken = self.files.iter().filter(|f| f["state"] == "ok").count();
        let refused = self.files.iter().filter(|f| f["state"] == "refused").count();
        let wrong = self.files.iter().filter(|f| matches!(f["state"].as_str(), Some("failed" | "refused" | "no_room" | "cancelled"))).count();
        if taken == 0 {
            if refused > 0 {
                return ("refused", Some("the unit's account may not read what it holds".into()));
            }
            let why = self.files.iter().find_map(|f| f["reason"].as_str().map(String::from));
            return ("missing", why.or(Some("nothing of it is on this host".into())));
        }
        if wrong > 0 {
            return ("partial", Some(format!("{wrong} of {} could not be taken", self.files.len())));
        }
        ("ok", None)
    }
}

/// The parts' lists of things to take, for this host.
async fn items(host: &Host, part: &str, r: &Request, source: &Source) -> Vec<Item> {
    let since = format!("--since=@{}", (r.at / 1000).saturating_sub(r.since_hours as u64 * 3600));
    match part {
        "system" => {
            let mut v = vec![
                if host.exists("/etc/os-release") { file("os-release", "/etc/os-release") } else { file("os-release", "/usr/lib/os-release") },
                run("uname.txt", "uname", &["-a"]),
                file("version", "/proc/version"),
                file("uptime", "/proc/uptime"),
                file("loadavg", "/proc/loadavg"),
                file("cmdline", "/proc/cmdline"),
                file("hostname", "/proc/sys/kernel/hostname"),
                run("date.txt", "date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"]),
                run("timedatectl.txt", "timedatectl", &[]),
            ];
            let localtime = std::fs::read_link(host.path("/etc/localtime")).map(|p| p.display().to_string()).unwrap_or_default();
            v.push(Item { name: "localtime.txt".into(), how: How::Text(format!("{localtime}\n").into_bytes()), mask: false });
            v.push(Item {
                name: "packages.txt".into(),
                how: How::First(vec![
                    ("dpkg-query".into(), vec!["-W".into(), "-f=${Package} ${Version} ${Architecture}\\n".into()]),
                    ("rpm".into(), vec!["-qa".into()]),
                    ("opkg".into(), vec!["list-installed".into()]),
                    ("apk".into(), vec!["info".into(), "-v".into()]),
                    ("pacman".into(), vec!["-Q".into()]),
                ]),
                mask: false,
            });
            v
        }
        "yoke" => {
            let mut v = vec![];
            if let Some(y) = &r.yoke {
                v.push(Item { name: "console.json".into(), how: How::Text(serde_json::to_vec_pretty(y).unwrap_or_default()), mask: true });
            } else {
                v.push(Item { name: "console.json".into(), how: How::Text(vec![]), mask: false });
            }
            // The Core that runs this unit: its command line, and its service's log.
            let ppid = std::os::unix::process::parent_id();
            v.push(file("core-cmdline.txt", &format!("/proc/{ppid}/cmdline")));
            if let Ok((cg, _)) = host.read("/proc/self/cgroup", Keep::Head(8192)) {
                let cg = String::from_utf8_lossy(&cg).into_owned();
                let path = cg.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("").to_string();
                let service = path.split('/').filter(|s| s.ends_with(".service")).last().map(String::from);
                let user = path.contains("/user@");
                if let Some(s) = service {
                    let field = if user && !s.starts_with("user@") { "_SYSTEMD_USER_UNIT" } else { "_SYSTEMD_UNIT" };
                    v.push(Item {
                        name: "core-log.txt".into(),
                        how: How::Run(
                            "journalctl".into(),
                            vec!["--no-pager".into(), "-o".into(), "short-iso-precise".into(), since.clone(), format!("{field}={s}")],
                            Keep::Tail(ONE),
                        ),
                        mask: true,
                    });
                }
            }
            v
        }
        "services" => {
            let mut v = vec![
                run("units.txt", "systemctl", &["list-units", "--all", "--no-pager", "--no-legend"]),
                run("unit-files.txt", "systemctl", &["list-unit-files", "--no-pager", "--no-legend"]),
                run("failed.txt", "systemctl", &["--failed", "--no-pager", "--no-legend"]),
                run("timers.txt", "systemctl", &["list-timers", "--all", "--no-pager"]),
            ];
            if let Ok(out) = host.run("systemctl", &["--failed", "--no-pager", "--no-legend", "--plain"], Keep::Head(256 * 1024)).await {
                for unit in String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| l.split_whitespace().next()).take(50) {
                    let unit = unit.trim_start_matches('●').trim();
                    if unit.is_empty() || unit.contains('/') {
                        continue;
                    }
                    v.push(run(&format!("failed/{unit}.txt"), "systemctl", &["status", "--no-pager", "-l", "-n", "100", unit]));
                }
            } else if !host.exists("/run/systemd/system") {
                v.push(Item { name: "openrc.txt".into(), how: How::Run("rc-status".into(), vec!["-a".into()], Keep::Head(ONE)), mask: true });
            }
            v
        }
        "logs" => {
            if host.program("journalctl").is_some() {
                vec![
                    Item {
                        name: "journal.txt".into(),
                        how: How::Run("journalctl".into(), vec!["--no-pager".into(), "-o".into(), "short-iso-precise".into(), since.clone()], Keep::Tail(r.log_bytes)),
                        mask: true,
                    },
                    run("boots.txt", "journalctl", &["--list-boots", "--no-pager"]),
                    run("disk-usage.txt", "journalctl", &["--disk-usage"]),
                ]
            } else {
                // The kernel's ring is the kernel part's; here the files of /var/log, newest first, within the bytes.
                let mut files: Vec<(std::time::SystemTime, PathBuf)> = host
                    .list("/var/log")
                    .into_iter()
                    .chain(host.list("/var/log").into_iter().filter(|p| p.is_dir()).flat_map(|d| std::fs::read_dir(d).into_iter().flatten().filter_map(|e| e.ok().map(|e| e.path()))))
                    .filter(|p| p.is_file())
                    .filter(|p| {
                        let n = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        !(n.ends_with(".gz") || n.ends_with(".xz") || n.ends_with(".zst") || n.ends_with(".bz2") || n == "wtmp" || n == "btmp" || n == "lastlog" || n.ends_with(".journal"))
                    })
                    .filter_map(|p| Some((std::fs::metadata(&p).ok()?.modified().ok()?, p)))
                    .collect();
                files.sort_by(|a, b| b.0.cmp(&a.0));
                let mut left = r.log_bytes;
                let mut v = vec![];
                for (_, p) in files {
                    if left == 0 {
                        break;
                    }
                    let len = std::fs::metadata(&p).map(|m| m.len() as usize).unwrap_or(0);
                    let take = len.min(left).max(1);
                    left = left.saturating_sub(take);
                    let host_path = host.host_path(&p);
                    let name = host_path.trim_start_matches("/var/log/").replace('/', "_");
                    v.push(Item { name, how: How::File(host_path, Keep::Tail(take)), mask: true });
                }
                if v.is_empty() {
                    v.push(Item { name: "none.txt".into(), how: How::File("/var/log/messages".into(), Keep::Tail(r.log_bytes)), mask: true });
                }
                v
            }
        }
        "kernel" => vec![
            Item { name: "dmesg.txt".into(), how: How::Run("dmesg".into(), vec![], Keep::Tail(ONE)), mask: true },
            file("modules", "/proc/modules"),
            file("interrupts", "/proc/interrupts"),
            file("cmdline", "/proc/cmdline"),
            file("tainted", "/proc/sys/kernel/tainted"),
            file("core_pattern", "/proc/sys/kernel/core_pattern"),
        ],
        "network" => vec![
            run("ip-addr.txt", "ip", &["-d", "addr"]),
            run("ip-link.txt", "ip", &["-s", "link"]),
            run("ip-route.txt", "ip", &["route"]),
            run("ip-route6.txt", "ip", &["-6", "route"]),
            run("ip-rule.txt", "ip", &["rule"]),
            run("ip-neigh.txt", "ip", &["neigh"]),
            file("resolv.conf", "/etc/resolv.conf"),
            run("resolvectl.txt", "resolvectl", &["status", "--no-pager"]),
            file("hosts", "/etc/hosts"),
            run("ss.txt", "ss", &["-tulpn"]),
            run("nft.txt", "nft", &["list", "ruleset"]),
            run("iptables-save.txt", "iptables-save", &[]),
            run("ip6tables-save.txt", "ip6tables-save", &[]),
            run("nmcli-general.txt", "nmcli", &["general"]),
            run("nmcli-device.txt", "nmcli", &["device"]),
            run("nmcli-connection.txt", "nmcli", &["connection", "show"]),
            Item { name: "NetworkManager".into(), how: How::Dir("/etc/NetworkManager/system-connections".into(), false), mask: true },
            Item { name: "systemd-network".into(), how: How::Dir("/etc/systemd/network".into(), false), mask: true },
            Item { name: "netplan".into(), how: How::Dir("/etc/netplan".into(), false), mask: true },
            file("interfaces", "/etc/network/interfaces"),
            run("connmanctl.txt", "connmanctl", &["services"]),
        ],
        "storage" => vec![
            // BusyBox's lsblk takes no option.
            Item { name: "lsblk.txt".into(), how: How::First(vec![("lsblk".into(), vec!["-O".into()]), ("lsblk".into(), vec![])]), mask: false },
            file("partitions", "/proc/partitions"),
            file("mountinfo", "/proc/self/mountinfo"),
            run("df.txt", "df", &["-k"]),
            file("mdstat", "/proc/mdstat"),
            file("diskstats", "/proc/diskstats"),
            file("swaps", "/proc/swaps"),
            Item { name: "health.txt".into(), how: How::Text(block_health(host)), mask: false },
        ],
        "hardware" => vec![
            file("cpuinfo", "/proc/cpuinfo"),
            file("meminfo", "/proc/meminfo"),
            Item { name: "pressure.txt".into(), how: How::Text(concat_files(host, "/proc/pressure")), mask: false },
            Item { name: "sensors.txt".into(), how: How::Text(sensors(host)), mask: false },
            run("lsusb.txt", "lsusb", &[]),
            run("lspci.txt", "lspci", &["-nn"]),
            file("model", "/proc/device-tree/model"),
            Item { name: "dmi.txt".into(), how: How::Text(dmi(host)), mask: false },
        ],
        "config" => {
            let mut v = vec![];
            for p in CONFIG.iter().map(|s| s.to_string()).chain(r.config.iter().cloned()) {
                let name = p.trim_start_matches('/').replace('/', "_");
                if host.path(&p).is_dir() {
                    v.push(Item { name, how: How::Dir(p, true), mask: true });
                } else {
                    v.push(Item { name, how: How::File(p, Keep::Head(ONE)), mask: true });
                }
            }
            v
        }
        "crashes" => {
            let mut v = vec![];
            match crashes::list(host, source).await {
                Ok(list) => {
                    v.push(Item { name: "crashes.json".into(), how: How::Text(serde_json::to_vec_pretty(&list).unwrap_or_default()), mask: true });
                    for c in list.iter().take(CRASHES) {
                        let id = c["id"].as_str().unwrap_or("").to_string();
                        if let Ok(Some(one)) = crashes::one(host, source, &id).await {
                            let mut t = String::new();
                            for (k, val) in one["fields"].as_object().into_iter().flatten() {
                                t.push_str(&format!("{k}={}\n", val.as_str().unwrap_or("")));
                            }
                            if let Some(s) = one["stack"].as_str() {
                                t.push_str("\n");
                                t.push_str(s);
                                t.push('\n');
                            }
                            if t.is_empty() {
                                t = serde_json::to_string_pretty(&one).unwrap_or_default();
                            }
                            v.push(Item { name: format!("{id}.txt"), how: How::Text(t.into_bytes()), mask: true });
                        }
                    }
                }
                Err(u) => v.push(Item { name: "crashes.json".into(), how: How::Text(format!("{}\n", u.reason).into_bytes()), mask: false }),
            }
            if let Source::None { said } = source {
                v.push(Item { name: "where.txt".into(), how: How::Text(format!("{said}\n").into_bytes()), mask: false });
            }
            v
        }
        _ => vec![],
    }
}

fn read_trim(host: &Host, p: &Path) -> Option<String> {
    host.read_at(p, Keep::Head(4096)).ok().map(|(b, _)| String::from_utf8_lossy(&b).trim().to_string())
}

fn concat_files(host: &Host, dir: &str) -> Vec<u8> {
    let mut t = String::new();
    for p in host.list(dir) {
        if let Some(s) = read_trim(host, &p) {
            t.push_str(&format!("== {}\n{s}\n", host.host_path(&p)));
        }
    }
    t.into_bytes()
}

/// Every hwmon reading and thermal zone, one line each.
fn sensors(host: &Host) -> Vec<u8> {
    let mut t = String::new();
    for hw in host.list("/sys/class/hwmon") {
        let name = read_trim(host, &hw.join("name")).unwrap_or_default();
        t.push_str(&format!("== {} {name}\n", hw.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&hw).into_iter().flatten().filter_map(|e| e.ok().map(|e| e.path())).collect();
        entries.sort();
        for e in entries {
            let n = e.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if ["_input", "_label", "_crit", "_max", "_alarm"].iter().any(|s| n.ends_with(s)) {
                if let Some(v) = read_trim(host, &e) {
                    t.push_str(&format!("{n} {v}\n"));
                }
            }
        }
    }
    for z in host.list("/sys/class/thermal").into_iter().filter(|p| p.to_string_lossy().contains("thermal_zone")) {
        let kind = read_trim(host, &z.join("type")).unwrap_or_default();
        let temp = read_trim(host, &z.join("temp")).unwrap_or_default();
        t.push_str(&format!("{} {kind} {temp}\n", z.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
    }
    t.into_bytes()
}

fn dmi(host: &Host) -> Vec<u8> {
    let mut t = String::new();
    for k in ["sys_vendor", "product_name", "product_version", "board_vendor", "board_name", "bios_vendor", "bios_version", "bios_date"] {
        if let Some(v) = read_trim(host, &host.path(&format!("/sys/class/dmi/id/{k}"))) {
            t.push_str(&format!("{k}={v}\n"));
        }
    }
    t.into_bytes()
}

/// What the kernel tells of each block device's health: its state, an eMMC's wear and life.
fn block_health(host: &Host) -> Vec<u8> {
    let mut t = String::new();
    for b in host.list("/sys/block") {
        let name = b.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if name.starts_with("loop") || name.starts_with("ram") {
            continue;
        }
        let mut line = name.clone();
        for (k, f) in [("size", "size"), ("ro", "ro"), ("state", "device/state"), ("life", "device/life_time"), ("eol", "device/pre_eol_info"), ("model", "device/model")] {
            if let Some(v) = read_trim(host, &b.join(f)) {
                line.push_str(&format!(" {k}={}", v.replace(' ', "_")));
            }
        }
        t.push_str(&line);
        t.push('\n');
    }
    t.into_bytes()
}

/// What one thing became: its bytes, or why there are none.
struct Taken {
    bytes: Vec<u8>,
    from: String,
    cut: bool,
    exit: Option<i32>,
}

async fn take(host: &Host, how: &How) -> Result<Taken, Unread> {
    match how {
        How::File(path, keep) => {
            if let Some(why) = never_read(path) {
                return Err(Unread { state: "not_taken", reason: why.into() });
            }
            let (bytes, cut) = host.read(path, *keep)?;
            Ok(Taken { bytes, from: path.clone(), cut, exit: None })
        }
        How::Run(program, args, keep) => {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = host.run(program, &a, *keep).await?;
            let from = std::iter::once(program.as_str()).chain(a.iter().copied()).collect::<Vec<_>>().join(" ");
            if out.timed_out {
                return Err(Unread::failed(format!("{from} did not end in {} s", host.run.as_secs())));
            }
            if out.stdout.is_empty() && out.code != Some(0) {
                let said = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let lower = said.to_ascii_lowercase();
                let reason = if said.is_empty() { format!("{from} ended with {:?}", out.code) } else { said.lines().next().unwrap_or("").chars().take(300).collect() };
                return Err(if lower.contains("permission denied") || lower.contains("operation not permitted") || lower.contains("must be root") {
                    Unread::refused(reason)
                } else {
                    Unread::failed(reason)
                });
            }
            let mut bytes = out.stdout;
            if !out.stderr.is_empty() {
                bytes.extend_from_slice(b"\n--- what it said on its standard error ---\n");
                bytes.extend_from_slice(&out.stderr);
            }
            Ok(Taken { bytes, from, cut: out.cut, exit: out.code })
        }
        How::Text(b) => Ok(Taken { bytes: b.clone(), from: "made by the Plugin".into(), cut: false, exit: None }),
        How::First(list) => {
            let mut last = None;
            for (program, args) in list {
                if host.program(program).is_none() {
                    continue;
                }
                match Box::pin(take(host, &How::Run(program.clone(), args.clone(), Keep::Head(ONE)))).await {
                    Ok(t) => return Ok(t),
                    Err(u) => last = Some(u),
                }
            }
            Err(last.unwrap_or_else(|| Unread::missing(format!("none of {} is on this host", list.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>().join(", ")))))
        }
        How::Dir(..) => unreachable!("a directory is taken file by file"),
    }
}

/// A directory's files, for `How::Dir`.
fn dir_files(host: &Host, dir: &str, deep: bool) -> Vec<PathBuf> {
    let mut out = vec![];
    let mut stack = vec![host.path(dir)];
    while let Some(d) = stack.pop() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&d).into_iter().flatten().filter_map(|e| e.ok().map(|e| e.path())).collect();
        entries.sort();
        for e in entries {
            let Ok(m) = std::fs::symlink_metadata(&e) else { continue };
            if m.is_dir() && deep {
                stack.push(e);
            } else if m.is_file() {
                out.push(e);
            }
            if out.len() >= FILES_IN_A_DIRECTORY {
                return out;
            }
        }
    }
    out
}

/// The archive, written as the report is read.
pub struct Writer {
    tar: tar::Builder<flate2::write::GzEncoder<std::fs::File>>,
    top: String,
    at: u64,
}

impl Writer {
    fn new(path: &Path, top: &str, at: u64) -> std::io::Result<Self> {
        let f = std::fs::File::create(path)?;
        let gz = flate2::write::GzEncoder::new(f, flate2::Compression::new(6));
        Ok(Writer { tar: tar::Builder::new(gz), top: top.into(), at })
    }

    fn add(&mut self, name: &str, bytes: &[u8]) -> std::io::Result<()> {
        let mut h = tar::Header::new_gnu();
        h.set_size(bytes.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(self.at / 1000);
        h.set_entry_type(tar::EntryType::Regular);
        self.tar.append_data(&mut h, format!("{}/{name}", self.top), bytes)
    }

    /// What is on the disk so far.
    fn written(&mut self) -> u64 {
        let gz = self.tar.get_mut();
        let _ = gz.flush();
        gz.get_ref().metadata().map(|m| m.len()).unwrap_or(0)
    }

    fn finish(self) -> std::io::Result<()> {
        let gz = self.tar.into_inner()?;
        let f = gz.finish()?;
        f.sync_all()
    }
}

/// Ends once `cancel` is set: what is being taken is dropped, and a program running is killed with it.
async fn cancelled(cancel: &AtomicBool) {
    while !cancel.load(Ordering::SeqCst) {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Makes a report into `path`, saying its progress, stopping when `cancel` is set, and taking nothing that would pass
/// `room` bytes. Answers the index.
pub async fn make(
    host: &Host,
    r: &Request,
    source: &Source,
    path: &Path,
    room: u64,
    cancel: Arc<AtomicBool>,
    mut progress: impl FnMut(&Progress),
) -> std::io::Result<Value> {
    let mut w = Writer::new(path, &r.id, r.at)?;
    let mut parts_index: Vec<(String, PartIndex)> = vec![];
    let mut lists = vec![];
    for (part, _) in PARTS.iter().filter(|(p, _)| r.parts.iter().any(|q| q == p)) {
        lists.push((part.to_string(), items(host, part, r, source).await));
    }
    let total: usize = lists.iter().map(|(_, l)| l.len()).sum();
    let mut done = 0;
    let mut written = 0u64;
    let mut not_taken = vec![];
    let mut room_gone = false;
    for (part, list) in lists {
        let mut pi = PartIndex::default();
        for item in list {
            done += 1;
            progress(&Progress { part: part.clone(), done, total, bytes: written });
            let mut things: Vec<(String, How)> = vec![];
            if let How::Dir(dir, deep) = &item.how {
                let files = dir_files(host, dir, *deep);
                if files.is_empty() {
                    let why = if host.path(dir).exists() { Unread::refused("the unit's account may not list it") } else { Unread::missing("not on this host") };
                    let why = if host.path(dir).exists() && std::fs::read_dir(host.path(dir)).is_ok() { Unread::missing("empty") } else { why };
                    pi.files.push(json!({ "file": format!("{part}/{}", item.name), "from": dir, "state": why.state, "reason": why.reason }));
                }
                for f in files {
                    let hp = host.host_path(&f);
                    let rel = hp.trim_start_matches(dir.as_str()).trim_start_matches('/').to_string();
                    things.push((format!("{}/{rel}", item.name), How::File(hp, Keep::Head(ONE))));
                }
            } else {
                things.push((item.name.clone(), item.how.clone()));
            }
            for (name, how) in things {
                let archived = format!("{part}/{name}");
                if cancel.load(Ordering::SeqCst) {
                    pi.files.push(json!({ "file": archived, "state": "cancelled" }));
                    continue;
                }
                if room_gone {
                    pi.files.push(json!({ "file": archived, "state": "no_room", "reason": "the reports' room was full" }));
                    continue;
                }
                let taken = tokio::select! {
                    t = take(host, &how) => Some(t),
                    _ = cancelled(&cancel) => None,
                };
                let Some(taken) = taken else {
                    pi.files.push(json!({ "file": archived, "state": "cancelled" }));
                    continue;
                };
                match taken {
                    Ok(t) => {
                        if matches!(how, How::Text(ref b) if b.is_empty()) {
                            pi.files.push(json!({ "file": archived, "from": t.from, "state": "missing", "reason": "the console gave nothing" }));
                            continue;
                        }
                        let (bytes, masked) = if item.mask { mask(&t.bytes) } else { (t.bytes, BTreeMap::new()) };
                        // What is added is at most its own length once compressed, and a little of the tar's.
                        if written + bytes.len() as u64 + 1024 > room {
                            room_gone = true;
                            pi.files.push(json!({ "file": archived, "from": t.from, "state": "no_room", "reason": "the reports' room was full" }));
                            continue;
                        }
                        w.add(&archived, &bytes)?;
                        written = w.written();
                        let mut entry = json!({ "file": archived, "from": t.from, "state": "ok", "bytes": bytes.len() });
                        if t.cut {
                            entry["cut"] = json!(true);
                        }
                        if let Some(c) = t.exit.filter(|c| *c != 0) {
                            entry["exit"] = json!(c);
                        }
                        if !masked.is_empty() {
                            entry["masked"] = json!(masked);
                        }
                        pi.files.push(entry);
                    }
                    Err(u) if u.state == "not_taken" => {
                        let from = match &how {
                            How::File(p, _) => p.clone(),
                            _ => String::new(),
                        };
                        not_taken.push(json!({ "from": from, "why": u.reason }));
                        pi.files.push(json!({ "file": archived, "from": from, "state": "not_taken", "reason": u.reason }));
                    }
                    Err(u) => {
                        let from = match &how {
                            How::File(p, _) => p.clone(),
                            How::Run(p, a, _) => std::iter::once(p.clone()).chain(a.iter().cloned()).collect::<Vec<_>>().join(" "),
                            _ => String::new(),
                        };
                        pi.files.push(json!({ "file": archived, "from": from, "state": u.state, "reason": u.reason }));
                    }
                }
            }
        }
        parts_index.push((part, pi));
    }
    let cancelled = cancel.load(Ordering::SeqCst);
    let parts: Vec<Value> = parts_index
        .iter()
        .map(|(id, pi)| {
            let (state, reason) = pi.state();
            let title = PARTS.iter().find(|(p, _)| p == id).map(|(_, t)| *t).unwrap_or("");
            let bytes: u64 = pi.files.iter().filter_map(|f| f["bytes"].as_u64()).sum();
            json!({ "id": id, "holds": title, "state": state, "reason": reason, "bytes": bytes, "files": pi.files })
        })
        .collect();
    let masked_total: u64 = parts
        .iter()
        .flat_map(|p| p["files"].as_array().cloned().unwrap_or_default())
        .filter_map(|f| f["masked"].as_object().map(|m| m.values().filter_map(Value::as_u64).sum::<u64>()))
        .sum();
    let index = json!({
        "schema": SCHEMA,
        "id": r.id,
        "host": r.host_name,
        "made": r.at,
        "by": format!("com.yoke.diagnostics {}", env!("CARGO_PKG_VERSION")),
        "asked": { "parts": r.parts, "since_hours": r.since_hours, "log_bytes": r.log_bytes },
        "cancelled": cancelled,
        "masked": masked_total,
        "parts": parts,
        "not_taken": not_taken,
        "crashes": source.name(),
    });
    w.add("index.json", &serde_json::to_vec_pretty(&index).unwrap_or_default())?;
    w.add("README.txt", readme(&index).as_bytes())?;
    w.finish()?;
    progress(&Progress { part: String::new(), done: total, total, bytes: std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) });
    Ok(index)
}

/// The index for a person.
pub fn readme(index: &Value) -> String {
    let mut t = format!(
        "A diagnostic report of {}, made {} by {}.\n\n\
         Each directory is a part. index.json says, file by file, where each came from, what could not be taken and\n\
         why, and how many values were masked under which key.\n\n\
         Passwords, keys, tokens and Wi-Fi secrets were left out or masked where they were found: {} values masked,\n\
         {} files not read. Masking keeps what it was told to look for. Look through the files before sending\n\
         them on if anything here may be secret in a way nobody foresaw.\n\n",
        index["host"].as_str().unwrap_or("?"),
        iso(index["made"].as_u64().unwrap_or(0)),
        index["by"].as_str().unwrap_or("?"),
        index["masked"],
        index["not_taken"].as_array().map(|a| a.len()).unwrap_or(0),
    );
    if index["cancelled"] == true {
        t.push_str("It was cancelled before it was whole.\n\n");
    }
    for p in index["parts"].as_array().into_iter().flatten() {
        t.push_str(&format!("{:<10} {:<8} {}\n", p["id"].as_str().unwrap_or(""), p["state"].as_str().unwrap_or(""), p["holds"].as_str().unwrap_or("")));
        if let Some(r) = p["reason"].as_str() {
            t.push_str(&format!("{:<19} {r}\n", ""));
        }
    }
    t
}

/// A time in milliseconds, as UTC.
pub fn iso(ms: u64) -> String {
    let s = ms / 1000;
    let (days, rest) = (s / 86400, s % 86400);
    let (y, m, d) = civil(days as i64);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60)
}

/// A report's name: the host and when, in UTC.
pub fn name_for(host: &str, ms: u64) -> String {
    let s = ms / 1000;
    let (y, m, d) = civil((s / 86400) as i64);
    let rest = s % 86400;
    let host: String = host.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' }).take(40).collect();
    format!("{}-{y:04}{m:02}{d:02}-{:02}{:02}{:02}", if host.is_empty() { "host".into() } else { host }, rest / 3600, rest % 3600 / 60, rest % 60)
}

fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(1_797_547_356_000), "2026-12-17T22:42:36Z");
        assert_eq!(name_for("my box", 1_797_547_356_000), "my-box-20261217-224236");
    }
}
