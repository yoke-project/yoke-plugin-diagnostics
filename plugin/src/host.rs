//! The host, as the report reads it: files under a root, and the host's own programs, found where a host keeps
//! them since a unit is given no `PATH`.
//!
//! Both are bounded: a file or an output past what is asked is cut, from its start or keeping its end, and a
//! program that does not end in time is killed. Tests give a root and a directory of programs of their own.

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;

/// Where a host keeps its programs.
pub const BINS: [&str; 6] = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];
/// How long a program may take.
pub const RUN: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
pub struct Host {
    /// What `/` is: `/` on a host, a directory in a test.
    pub root: PathBuf,
    pub bins: Vec<PathBuf>,
    pub run: Duration,
}

/// Why something could not be read: `missing` where the host has no such thing, `refused` where the account may
/// not, `failed` otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unread {
    pub state: &'static str,
    pub reason: String,
}

impl Unread {
    pub fn missing(reason: impl Into<String>) -> Self {
        Unread { state: "missing", reason: reason.into() }
    }
    pub fn refused(reason: impl Into<String>) -> Self {
        Unread { state: "refused", reason: reason.into() }
    }
    pub fn failed(reason: impl Into<String>) -> Self {
        Unread { state: "failed", reason: reason.into() }
    }
    fn io(e: &std::io::Error) -> Self {
        match e.kind() {
            ErrorKind::NotFound => Unread::missing("not on this host"),
            ErrorKind::PermissionDenied => Unread::refused("the unit's account may not read it"),
            _ => Unread::failed(e.to_string()),
        }
    }
}

/// What a program said.
#[derive(Debug, Clone)]
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// `None` where it was killed, at the time or by a signal.
    pub code: Option<i32>,
    pub cut: bool,
    pub timed_out: bool,
}

/// How much of something to keep: its start, or its end.
#[derive(Debug, Clone, Copy)]
pub enum Keep {
    Head(usize),
    Tail(usize),
}

/// Bytes gathered under a bound: the first ones, or the last.
struct Gather {
    keep: Keep,
    bytes: Vec<u8>,
    cut: bool,
}

impl Gather {
    fn new(keep: Keep) -> Self {
        Gather { keep, bytes: vec![], cut: false }
    }
    /// False once nothing more will be kept.
    fn push(&mut self, chunk: &[u8]) -> bool {
        match self.keep {
            Keep::Head(n) => {
                let room = n.saturating_sub(self.bytes.len());
                self.bytes.extend_from_slice(&chunk[..chunk.len().min(room)]);
                if chunk.len() > room {
                    self.cut = true;
                    return false;
                }
                true
            }
            Keep::Tail(n) => {
                self.bytes.extend_from_slice(chunk);
                if self.bytes.len() > 2 * n.max(1) {
                    let over = self.bytes.len() - n;
                    self.bytes.drain(..over);
                    self.cut = true;
                }
                true
            }
        }
    }
    fn done(mut self) -> (Vec<u8>, bool) {
        if let Keep::Tail(n) = self.keep {
            if self.bytes.len() > n {
                let over = self.bytes.len() - n;
                self.bytes.drain(..over);
                // A cut log starts at a line.
                if let Some(nl) = self.bytes.iter().position(|b| *b == b'\n') {
                    self.bytes.drain(..=nl);
                }
                self.cut = true;
            }
        }
        (self.bytes, self.cut)
    }
}

impl Host {
    pub fn system() -> Self {
        Host { root: PathBuf::from("/"), bins: BINS.iter().map(PathBuf::from).collect(), run: RUN }
    }

    /// A host's absolute path, under the root.
    pub fn path(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    pub fn exists(&self, path: &str) -> bool {
        self.path(path).exists()
    }

    /// A program by its name, where the host keeps it.
    pub fn program(&self, name: &str) -> Option<PathBuf> {
        self.bins.iter().map(|b| b.join(name)).find(|p| {
            std::fs::metadata(p).map(|m| m.is_file() && std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0).unwrap_or(false)
        })
    }

    pub fn read(&self, path: &str, keep: Keep) -> Result<(Vec<u8>, bool), Unread> {
        self.read_at(&self.path(path), keep)
    }

    pub fn read_at(&self, path: &Path, keep: Keep) -> Result<(Vec<u8>, bool), Unread> {
        let meta = std::fs::metadata(path).map_err(|e| Unread::io(&e))?;
        if meta.is_dir() {
            return Err(Unread::failed("a directory"));
        }
        let mut f = std::fs::File::open(path).map_err(|e| Unread::io(&e))?;
        if let Keep::Tail(n) = keep {
            // A regular file is read from where its end begins; one of /proc or /sys says its length is 0.
            let len = meta.len();
            if meta.is_file() && len > n as u64 {
                use std::io::Seek;
                f.seek(std::io::SeekFrom::Start(len - n as u64)).map_err(|e| Unread::io(&e))?;
                let mut g = Gather::new(Keep::Head(n));
                let mut buf = vec![0; 64 * 1024];
                loop {
                    let r = f.read(&mut buf).map_err(|e| Unread::io(&e))?;
                    if r == 0 || !g.push(&buf[..r]) {
                        break;
                    }
                }
                let (mut bytes, _) = g.done();
                if let Some(nl) = bytes.iter().position(|b| *b == b'\n') {
                    bytes.drain(..=nl);
                }
                return Ok((bytes, true));
            }
        }
        let mut g = Gather::new(keep);
        let mut buf = vec![0; 64 * 1024];
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(r) => {
                    if !g.push(&buf[..r]) {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(Unread::io(&e)),
            }
        }
        Ok(g.done())
    }

    /// The entries of a directory, sorted; none where it cannot be read.
    pub fn list(&self, dir: &str) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> =
            std::fs::read_dir(self.path(dir)).map(|r| r.filter_map(|e| e.ok().map(|e| e.path())).collect()).unwrap_or_default();
        v.sort();
        v
    }

    /// A host's path for one under the root.
    pub fn host_path(&self, p: &Path) -> String {
        match p.strip_prefix(&self.root) {
            Ok(rest) => format!("/{}", rest.display()),
            Err(_) => p.display().to_string(),
        }
    }

    /// Runs a program of the host's, with no input, in the C locale, killed past `self.run`.
    pub async fn run(&self, name: &str, args: &[&str], keep: Keep) -> Result<Output, Unread> {
        let Some(program) = self.program(name) else { return Err(Unread::missing(format!("{name} is not on this host"))) };
        let path = std::env::join_paths(&self.bins).unwrap_or_default();
        let mut child = tokio::process::Command::new(&program)
            .args(args)
            .env_clear()
            .env("PATH", path)
            .env("LC_ALL", "C")
            .env("SYSTEMD_PAGER", "")
            .env("SYSTEMD_COLORS", "0")
            .env("COLUMNS", "200")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| Unread::failed(format!("{name}: {e}")))?;
        let mut out = child.stdout.take().expect("piped");
        let mut err = child.stderr.take().expect("piped");
        let read_out = async {
            let mut g = Gather::new(keep);
            let mut buf = vec![0; 64 * 1024];
            loop {
                match out.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(r) => {
                        if !g.push(&buf[..r]) {
                            break;
                        }
                    }
                }
            }
            g
        };
        let read_err = async {
            let mut g = Gather::new(Keep::Head(16 * 1024));
            let mut buf = vec![0; 8 * 1024];
            loop {
                match err.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(r) => {
                        g.push(&buf[..r]);
                    }
                }
            }
            g
        };
        let both = async { tokio::join!(read_out, read_err) };
        let (gathered, timed_out) = match tokio::time::timeout(self.run, both).await {
            Ok(g) => (Some(g), false),
            Err(_) => (None, true),
        };
        let Some((o, e)) = gathered else {
            let _ = child.kill().await;
            return Ok(Output { stdout: vec![], stderr: vec![], code: None, cut: false, timed_out });
        };
        let (stdout, cut) = o.done();
        let (stderr, _) = e.done();
        // Stopped reading at the bound: what is left is not wanted.
        if cut && matches!(keep, Keep::Head(_)) {
            let _ = child.start_kill();
        }
        let code = match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
            Ok(Ok(s)) => s.code(),
            _ => {
                let _ = child.kill().await;
                None
            }
        };
        Ok(Output { stdout, stderr, code, cut, timed_out })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tail_starts_at_a_line() {
        let mut g = Gather::new(Keep::Tail(10));
        for _ in 0..10 {
            g.push(b"abcdef\n");
        }
        let (b, cut) = g.done();
        assert!(cut);
        assert_eq!(b, b"abcdef\n");
    }

    #[test]
    fn a_head_stops_at_its_bound() {
        let mut g = Gather::new(Keep::Head(4));
        assert!(!g.push(b"abcdef"));
        assert_eq!(g.done(), (b"abcd".to_vec(), true));
    }
}
