//! The reports kept: in the unit's storage, each `<id>.tar.gz` beside its index `<id>.json`, the newest kept and the
//! oldest removed first. A report being made is `<id>.tar.gz.part` until it is whole.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct Store {
    pub dir: PathBuf,
    /// How many are kept, at most.
    pub keep: usize,
    /// Their bytes, at most, all together.
    pub max_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct Kept {
    pub id: String,
    pub bytes: u64,
    pub made: u64,
    pub index: Value,
}

/// Whether a report's name is one this Plugin gives: so that nothing outside the directory is ever named.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 80 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && !id.starts_with('-')
}

impl Store {
    pub fn archive(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.tar.gz"))
    }
    pub fn part(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.tar.gz.part"))
    }
    fn index(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Removes what a report left half made, as the unit starts.
    pub fn clean(&self) {
        for e in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            if e.file_name().to_string_lossy().ends_with(".part") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    /// The reports kept, newest first.
    pub fn list(&self) -> Vec<Kept> {
        let mut v: Vec<Kept> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let id = name.strip_suffix(".tar.gz")?.to_string();
                if !valid_id(&id) {
                    return None;
                }
                let bytes = e.metadata().ok()?.len();
                let index: Value = std::fs::read(self.index(&id)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(json!({}));
                let made = index["made"].as_u64().unwrap_or_else(|| {
                    e.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as u64).unwrap_or(0)
                });
                Some(Kept { id, bytes, made, index })
            })
            .collect();
        v.sort_by_key(|k| std::cmp::Reverse((k.made, k.id.clone())));
        v
    }

    pub fn used(&self) -> u64 {
        self.list().iter().map(|k| k.bytes).sum()
    }

    pub fn save_index(&self, id: &str, index: &Value) -> std::io::Result<()> {
        std::fs::write(self.index(id), serde_json::to_vec_pretty(index).unwrap_or_default())
    }

    pub fn delete(&self, id: &str) -> std::io::Result<()> {
        std::fs::remove_file(self.archive(id))?;
        let _ = std::fs::remove_file(self.index(id));
        Ok(())
    }

    /// Makes room for one more: the oldest removed while there are as many as are kept. Answers the ids removed.
    pub fn make_room(&self) -> Vec<String> {
        let mut gone = vec![];
        let list = self.list();
        if list.len() >= self.keep {
            for k in list.iter().skip(self.keep.saturating_sub(1)) {
                if self.delete(&k.id).is_ok() {
                    gone.push(k.id.clone());
                }
            }
        }
        gone
    }

    /// Reads bytes of a file from `offset`, `len` at most.
    pub fn read_at(path: &Path, offset: u64, len: usize) -> std::io::Result<Option<Vec<u8>>> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(path)?;
        let size = f.metadata()?.len();
        if offset > size {
            return Ok(None);
        }
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = Vec::with_capacity(len.min((size - offset) as usize));
        f.take(len as u64).read_to_end(&mut buf)?;
        Ok(Some(buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_go_first() {
        let d = tempfile::tempdir().unwrap();
        let s = Store { dir: d.path().into(), keep: 2, max_bytes: 1 << 20 };
        for (i, id) in ["a-1", "a-2", "a-3"].iter().enumerate() {
            std::fs::write(s.archive(id), vec![0; 10]).unwrap();
            s.save_index(id, &json!({ "made": i })).unwrap();
        }
        assert_eq!(s.make_room(), vec!["a-2".to_string(), "a-1".to_string()]);
        assert_eq!(s.list().iter().map(|k| k.id.as_str()).collect::<Vec<_>>(), ["a-3"]);
        assert!(!valid_id("../x") && !valid_id("") && valid_id("host-20261217-101010"));
    }
}
