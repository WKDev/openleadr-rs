// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Write-ahead journal for engine inputs.
//!
//! Each input is appended (and fsynced) before it is applied and before any
//! side effect runs. Replay applies the same inputs in order. A torn last line
//! (crash in the middle of a write) is truncated on open. A snapshot can
//! replace the prefix to bound the journal size.

use crate::engine::{EngineState, Input};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// Monotonic record number, starting at 1.
    pub n: u64,
    /// Wall clock when the input was accepted.
    pub wall: DateTime<Utc>,
    pub input: Input,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Last record number folded into `state`.
    pub n: u64,
    pub state: EngineState,
}

/// What a journal hands back on startup.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Recovered {
    pub snapshot: Option<Snapshot>,
    pub records: Vec<Record>,
}

pub trait Journal: Send + 'static {
    fn append(&mut self, record: &Record) -> io::Result<()>;
    fn recover(&mut self) -> io::Result<Recovered>;
    /// Replaces everything up to `snapshot.n` with the snapshot.
    fn checkpoint(&mut self, snapshot: &Snapshot) -> io::Result<()>;
}

/// In-memory journal (tests, ephemeral deployments). Clones share storage.
#[derive(Debug, Clone, Default)]
pub struct MemJournal {
    inner: Arc<Mutex<Recovered>>,
}

impl MemJournal {
    pub fn records(&self) -> Vec<Record> {
        self.inner.lock().unwrap().records.clone()
    }
}

impl Journal for MemJournal {
    fn append(&mut self, record: &Record) -> io::Result<()> {
        self.inner.lock().unwrap().records.push(record.clone());
        Ok(())
    }

    fn recover(&mut self) -> io::Result<Recovered> {
        Ok(self.inner.lock().unwrap().clone())
    }

    fn checkpoint(&mut self, snapshot: &Snapshot) -> io::Result<()> {
        let mut g = self.inner.lock().unwrap();
        g.records.retain(|r| r.n > snapshot.n);
        g.snapshot = Some(snapshot.clone());
        Ok(())
    }
}

/// JSON-lines journal with fsync per record plus an atomic snapshot file.
#[derive(Debug)]
pub struct FileJournal {
    dir: PathBuf,
    file: File,
}

impl FileJournal {
    const LOG: &'static str = "journal.jsonl";
    const SNAP: &'static str = "snapshot.json";

    pub fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(dir.join(Self::LOG))?;
        Ok(Self { dir, file })
    }

    fn read_log(&mut self) -> io::Result<Vec<Record>> {
        let path = self.dir.join(Self::LOG);
        let bytes = fs::read(&path)?;
        let mut records = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            let rest = &bytes[offset..];
            let (line, terminated) = match rest.iter().position(|b| *b == b'\n') {
                Some(i) => (&rest[..i], true),
                None => (rest, false),
            };
            match serde_json::from_slice::<Record>(line) {
                Ok(r) => {
                    records.push(r);
                    offset += line.len();
                    if terminated {
                        offset += 1;
                    } else {
                        // Complete record without its newline: terminate it.
                        let mut f = OpenOptions::new().append(true).open(&path)?;
                        f.write_all(b"\n")?;
                        f.sync_all()?;
                    }
                }
                Err(_) if line.is_empty() && terminated => offset += 1,
                Err(_) if !terminated => {
                    // Torn last line from a crash in the middle of a write: drop it.
                    let f = OpenOptions::new().write(true).open(&path)?;
                    f.set_len(offset as u64)?;
                    f.sync_all()?;
                    break;
                }
                Err(e) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("journal corrupted at byte {offset}: {e}"),
                    ));
                }
            }
        }
        self.file.seek(SeekFrom::End(0))?;
        Ok(records)
    }
}

impl Journal for FileJournal {
    fn append(&mut self, record: &Record) -> io::Result<()> {
        let mut line = serde_json::to_vec(record).map_err(io::Error::other)?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.sync_data()
    }

    fn recover(&mut self) -> io::Result<Recovered> {
        let snapshot = match fs::read(self.dir.join(Self::SNAP)) {
            Ok(bytes) => {
                Some(serde_json::from_slice::<Snapshot>(&bytes).map_err(io::Error::other)?)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let floor = snapshot.as_ref().map(|s| s.n).unwrap_or(0);
        let records = self
            .read_log()?
            .into_iter()
            .filter(|r| r.n > floor)
            .collect();
        Ok(Recovered { snapshot, records })
    }

    fn checkpoint(&mut self, snapshot: &Snapshot) -> io::Result<()> {
        let tmp = self.dir.join("snapshot.json.tmp");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&serde_json::to_vec(snapshot).map_err(io::Error::other)?)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, self.dir.join(Self::SNAP))?;
        // Keep only records after the snapshot (a crash before this point is
        // harmless: recover() skips records <= snapshot.n).
        let keep: Vec<Record> = self
            .read_log()?
            .into_iter()
            .filter(|r| r.n > snapshot.n)
            .collect();
        let log_tmp = self.dir.join("journal.jsonl.tmp");
        {
            let mut f = File::create(&log_tmp)?;
            for r in &keep {
                let mut line = serde_json::to_vec(r).map_err(io::Error::other)?;
                line.push(b'\n');
                f.write_all(&line)?;
            }
            f.sync_all()?;
        }
        fs::rename(&log_tmp, self.dir.join(Self::LOG))?;
        self.file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(self.dir.join(Self::LOG))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Input;

    fn rec(n: u64) -> Record {
        Record {
            n,
            wall: "2026-12-02T00:00:00Z".parse().unwrap(),
            input: Input::FlexReport {
                ven: format!("v{n}"),
            },
        }
    }

    #[test]
    fn file_journal_truncates_torn_tail() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut j = FileJournal::open(dir.path()).unwrap();
            j.append(&rec(1)).unwrap();
            j.append(&rec(2)).unwrap();
        }
        // Simulate a crash mid-write.
        let mut f = OpenOptions::new()
            .append(true)
            .open(dir.path().join("journal.jsonl"))
            .unwrap();
        f.write_all(b"{\"n\":3,\"wall\":\"2026-12").unwrap();
        drop(f);
        let mut j = FileJournal::open(dir.path()).unwrap();
        let r = j.recover().unwrap();
        assert_eq!(r.records, vec![rec(1), rec(2)]);
        j.append(&rec(3)).unwrap();
        let r = FileJournal::open(dir.path()).unwrap().recover().unwrap();
        assert_eq!(r.records, vec![rec(1), rec(2), rec(3)]);
    }

    #[test]
    fn checkpoint_drops_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = FileJournal::open(dir.path()).unwrap();
        for n in 1..=5 {
            j.append(&rec(n)).unwrap();
        }
        j.checkpoint(&Snapshot {
            n: 3,
            state: EngineState::default(),
        })
        .unwrap();
        j.append(&rec(6)).unwrap();
        let r = FileJournal::open(dir.path()).unwrap().recover().unwrap();
        assert_eq!(r.snapshot.unwrap().n, 3);
        assert_eq!(r.records, vec![rec(4), rec(5), rec(6)]);
    }
}
