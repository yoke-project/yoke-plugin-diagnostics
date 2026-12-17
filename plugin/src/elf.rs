//! What a core says of itself, for a host with no `systemd-coredump`: the program's name and arguments, its PID,
//! its user and the signal, read from the core's notes.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const PT_NOTE: u32 = 4;
const NT_PRSTATUS: u32 = 1;
const NT_PRPSINFO: u32 = 3;
const ET_CORE: u16 = 4;
/// What is read of the notes, at most.
const NOTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Core {
    pub signal: Option<u32>,
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub comm: Option<String>,
    pub args: Option<String>,
}

struct Bytes<'a> {
    b: &'a [u8],
    le: bool,
}

impl Bytes<'_> {
    fn u16(&self, at: usize) -> Option<u16> {
        let s: [u8; 2] = self.b.get(at..at + 2)?.try_into().ok()?;
        Some(if self.le { u16::from_le_bytes(s) } else { u16::from_be_bytes(s) })
    }
    fn u32(&self, at: usize) -> Option<u32> {
        let s: [u8; 4] = self.b.get(at..at + 4)?.try_into().ok()?;
        Some(if self.le { u32::from_le_bytes(s) } else { u32::from_be_bytes(s) })
    }
    fn u64(&self, at: usize) -> Option<u64> {
        let s: [u8; 8] = self.b.get(at..at + 8)?.try_into().ok()?;
        Some(if self.le { u64::from_le_bytes(s) } else { u64::from_be_bytes(s) })
    }
}

fn text(b: &[u8]) -> Option<String> {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    let s = String::from_utf8_lossy(&b[..end]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Reads a core's notes; `None` where it is not an ELF core.
pub fn read(path: &Path) -> Option<Core> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut head = [0u8; 64];
    f.read_exact(&mut head).ok()?;
    if &head[..4] != b"\x7fELF" {
        return None;
    }
    let wide = match head[4] {
        1 => false,
        2 => true,
        _ => return None,
    };
    let le = match head[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    let h = Bytes { b: &head, le };
    if h.u16(16)? != ET_CORE {
        return None;
    }
    let (phoff, phentsize, phnum) =
        if wide { (h.u64(32)?, h.u16(54)? as u64, h.u16(56)? as u64) } else { (h.u32(28)? as u64, h.u16(42)? as u64, h.u16(44)? as u64) };
    let mut phs = vec![0u8; (phentsize * phnum.min(4096)) as usize];
    f.seek(SeekFrom::Start(phoff)).ok()?;
    f.read_exact(&mut phs).ok()?;
    let p = Bytes { b: &phs, le };
    let mut core = Core::default();
    for i in 0..phnum.min(4096) {
        let at = (i * phentsize) as usize;
        if p.u32(at)? != PT_NOTE {
            continue;
        }
        let (offset, size) = if wide { (p.u64(at + 8)?, p.u64(at + 32)?) } else { (p.u32(at + 4)? as u64, p.u32(at + 16)? as u64) };
        let mut notes = vec![0u8; size.min(NOTES) as usize];
        f.seek(SeekFrom::Start(offset)).ok()?;
        f.read_exact(&mut notes).ok()?;
        notes_into(&notes, le, wide, &mut core);
    }
    Some(core)
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn notes_into(notes: &[u8], le: bool, wide: bool, core: &mut Core) {
    let n = Bytes { b: notes, le };
    let mut at = 0;
    while at + 12 <= notes.len() {
        let (Some(namesz), Some(descsz), Some(kind)) = (n.u32(at), n.u32(at + 4), n.u32(at + 8)) else { return };
        let name_at = at + 12;
        let desc_at = name_at + align4(namesz as usize);
        let next = desc_at + align4(descsz as usize);
        if next > notes.len() {
            return;
        }
        let name = &notes[name_at..name_at + namesz as usize];
        let desc = Bytes { b: &notes[desc_at..desc_at + descsz as usize], le };
        if name.starts_with(b"CORE") {
            match kind {
                // The first thread's status: the signal, then its PID.
                NT_PRSTATUS if core.signal.is_none() => {
                    core.signal = desc.u16(12).map(u32::from).filter(|s| *s != 0).or(desc.u32(0));
                    core.pid = desc.u32(if wide { 32 } else { 24 });
                }
                NT_PRPSINFO => {
                    let (uid, fname) = if wide { (desc.u32(16), 40) } else { (desc.u16(8).map(u32::from), 28) };
                    core.uid = uid;
                    if core.pid.is_none() {
                        core.pid = desc.u32(if wide { 24 } else { 12 });
                    }
                    core.comm = desc.b.get(fname..fname + 16).and_then(text);
                    core.args = desc.b.get(fname + 16..fname + 96).and_then(text);
                }
                _ => {}
            }
        }
        at = next;
    }
}

/// A core of 64 bits, little-endian, for tests: its PRSTATUS and PRPSINFO notes and nothing else.
pub fn sample(signal: u16, pid: u32, uid: u32, comm: &str, args: &str) -> Vec<u8> {
    let mut status = vec![0u8; 336];
    status[0..4].copy_from_slice(&(signal as u32).to_le_bytes());
    status[12..14].copy_from_slice(&signal.to_le_bytes());
    status[32..36].copy_from_slice(&pid.to_le_bytes());
    let mut info = vec![0u8; 136];
    info[16..20].copy_from_slice(&uid.to_le_bytes());
    info[24..28].copy_from_slice(&pid.to_le_bytes());
    info[40..40 + comm.len().min(15)].copy_from_slice(&comm.as_bytes()[..comm.len().min(15)]);
    info[56..56 + args.len().min(79)].copy_from_slice(&args.as_bytes()[..args.len().min(79)]);
    let mut notes = vec![];
    for (kind, desc) in [(NT_PRSTATUS, &status), (NT_PRPSINFO, &info)] {
        notes.extend_from_slice(&5u32.to_le_bytes());
        notes.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        notes.extend_from_slice(&kind.to_le_bytes());
        notes.extend_from_slice(b"CORE\0\0\0\0");
        notes.extend_from_slice(desc);
    }
    let mut f = vec![0u8; 64];
    f[..4].copy_from_slice(b"\x7fELF");
    f[4] = 2;
    f[5] = 1;
    f[6] = 1;
    f[16..18].copy_from_slice(&ET_CORE.to_le_bytes());
    f[32..40].copy_from_slice(&64u64.to_le_bytes());
    f[54..56].copy_from_slice(&56u16.to_le_bytes());
    f[56..58].copy_from_slice(&1u16.to_le_bytes());
    let mut ph = vec![0u8; 56];
    ph[0..4].copy_from_slice(&PT_NOTE.to_le_bytes());
    ph[8..16].copy_from_slice(&120u64.to_le_bytes());
    ph[32..40].copy_from_slice(&(notes.len() as u64).to_le_bytes());
    f.extend_from_slice(&ph);
    f.extend_from_slice(&notes);
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_core_says_who_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("core.1");
        std::fs::write(&p, sample(11, 4242, 1000, "sleep", "sleep 300")).unwrap();
        let c = read(&p).unwrap();
        assert_eq!(c, Core { signal: Some(11), pid: Some(4242), uid: Some(1000), comm: Some("sleep".into()), args: Some("sleep 300".into()) });
        std::fs::write(&p, b"not a core").unwrap();
        assert_eq!(read(&p), None);
    }
}
