// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! PostgreSQL journal: same semantics as the file journal, and the §14.4
//! kill -9 replay test against a real database.
//!
//! Needs `CEMS_TEST_PG_URL` (for example a throwaway `postgres:16` container).
//! Without it every test here returns early and says so on stderr.
#![cfg(feature = "postgres")]

mod support;

use cems_oadr31c::{
    engine::{EngineState, Input, VtnEngine},
    journal::{FileJournal, Journal, MemJournal, Record, Snapshot},
    journal_pg::{PgJournal, PgJournalConfig},
    profile::ProgramRules,
    runtime::{ManualWall, RuntimeConfig, VtnRuntime},
};
use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    sync::Arc,
};
use support::workload;

fn pg_url() -> Option<String> {
    match std::env::var("CEMS_TEST_PG_URL") {
        Ok(u) if !u.is_empty() => Some(u),
        _ => {
            eprintln!("CEMS_TEST_PG_URL not set: Postgres journal test skipped");
            None
        }
    }
}

fn stream() -> String {
    format!("test-{}", uuid::Uuid::new_v4())
}

/// Opens a stream, waiting for a just-closed owner to release its lock
/// (closing happens on the journal thread after the handle is dropped).
fn open(url: &str, stream: &str) -> PgJournal {
    for _ in 0..100 {
        match PgJournal::open(PgJournalConfig::new(url, stream)) {
            Ok(j) => return j,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                std::thread::sleep(std::time::Duration::from_millis(100))
            }
            Err(e) => panic!("{e}"),
        }
    }
    panic!("journal stream {stream} stays locked")
}

fn rec(n: u64) -> Record {
    Record {
        n,
        wall: "2026-12-02T00:00:00.123456789Z".parse().unwrap(),
        input: Input::FlexReport {
            ven: format!("v{n}"),
        },
    }
}

/// The same operations give the same `Recovered` on file and Postgres.
#[test]
fn parity_with_file_journal() {
    let Some(url) = pg_url() else { return };
    let s = stream();
    let dir = tempfile::tempdir().unwrap();
    let mut f = FileJournal::open(dir.path()).unwrap();
    let mut p = open(&url, &s);
    for n in 1..=5 {
        f.append(&rec(n)).unwrap();
        p.append(&rec(n)).unwrap();
    }
    let snap = Snapshot {
        n: 3,
        state: EngineState::default(),
    };
    f.checkpoint(&snap).unwrap();
    p.checkpoint(&snap).unwrap();
    f.append(&rec(6)).unwrap();
    p.append(&rec(6)).unwrap();
    drop(p);
    let from_file = FileJournal::open(dir.path()).unwrap().recover().unwrap();
    let from_pg = open(&url, &s).recover().unwrap();
    assert_eq!(from_pg, from_file);
    assert_eq!(from_pg.snapshot.unwrap().n, 3);
    assert_eq!(from_pg.records, vec![rec(4), rec(5), rec(6)]);
}

/// A stream has one writer at a time.
#[test]
fn second_writer_is_refused() {
    let Some(url) = pg_url() else { return };
    let s = stream();
    let first = open(&url, &s);
    let err = PgJournal::open(PgJournalConfig::new(&url, &s)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    drop(first);
    // Released when the owner goes away.
    let mut again = None;
    for _ in 0..50 {
        if let Ok(j) = PgJournal::open(PgJournalConfig::new(&url, &s)) {
            again = Some(j);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(again.is_some(), "lock not released after close");
}

/// Re-appending a committed record (answer lost) is idempotent; a different
/// input under the same number is refused and poisons the journal (with
/// `fail_stop` the process would exit here).
#[test]
fn duplicate_append_is_idempotent() {
    let Some(url) = pg_url() else { return };
    let s = stream();
    let mut cfg = PgJournalConfig::new(&url, &s);
    cfg.fail_stop = false;
    let mut j = PgJournal::open(cfg).unwrap();
    j.append(&rec(1)).unwrap();
    j.append(&rec(1)).unwrap();
    let mut other = rec(1);
    other.input = Input::FlexReport { ven: "x".into() };
    assert_eq!(
        j.append(&other).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    assert!(
        j.append(&rec(2)).is_err(),
        "a poisoned journal takes no more records"
    );
    drop(j);
    // A restart replays what was really committed.
    assert_eq!(open(&url, &s).recover().unwrap().records, vec![rec(1)]);
}

/// A hole in the record numbers is reported, never silently skipped.
#[test]
fn gap_is_detected() {
    let Some(url) = pg_url() else { return };
    let s = stream();
    let mut j = open(&url, &s);
    j.append(&rec(1)).unwrap();
    j.append(&rec(3)).unwrap();
    let err = j.recover().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

// ---- kill -9 replay (same checks as tests/crash_replay.rs) ------------------

async fn uninterrupted() -> EngineState {
    let wall = Arc::new(ManualWall::new(workload::base_wall()));
    let (rt, _fx) =
        VtnRuntime::start(MemJournal::default(), wall, RuntimeConfig::default()).unwrap();
    for i in 0..workload::STEPS {
        workload::step(&rt, i).await;
    }
    rt.snapshot().await.unwrap()
}

fn replay(url: &str, s: &str) -> EngineState {
    let rec = open(url, s).recover().unwrap();
    let mut e = match rec.snapshot {
        Some(s) => VtnEngine::from_state(s.state, ProgramRules::default(), Default::default()),
        None => VtnEngine::new(ProgramRules::default(), Default::default()),
    };
    for r in &rec.records {
        e.apply(&r.input, r.wall, None);
    }
    e.state
}

async fn kill_at(url: &str, after_lines: usize) {
    let s = stream();
    let mut child = Command::new(env!("CARGO_BIN_EXE_cems-journal-crash-helper"))
        .arg(url)
        .arg(&s)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut lines = BufReader::new(stdout).lines();
    let mut seen = 0;
    while seen < after_lines {
        match lines.next() {
            Some(Ok(_)) => seen += 1,
            _ => break,
        }
    }
    child.kill().unwrap();
    let _ = child.wait();

    // The killed session's advisory lock goes when the server notices the
    // closed socket; `open` waits for that.
    // 1. Recovery is a deterministic replay of what was committed.
    let replayed = replay(url, &s);
    let wall = Arc::new(ManualWall::new(workload::base_wall()));
    let (rt, _fx) = VtnRuntime::start(open(url, &s), wall, RuntimeConfig::default()).unwrap();
    let recovered = rt.snapshot().await.unwrap();
    assert_eq!(recovered, replayed);

    // 2. Finishing the idempotent workload converges on the uninterrupted state.
    for i in 0..workload::STEPS {
        workload::step(&rt, i).await;
    }
    let finished = rt.snapshot().await.unwrap();
    let reference = uninterrupted().await;
    assert_eq!(finished.commands, reference.commands);
    assert_eq!(finished.by_event, reference.by_event);
    assert_eq!(finished.vens, reference.vens);
    assert_eq!(finished.next_cursor, reference.next_cursor);
    assert_eq!(finished.stream, reference.stream);
    assert!(rt.pending_intents().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn kill9_pg_points() {
    let Some(url) = pg_url() else { return };
    for at in [0, 3, 150, 390] {
        kill_at(&url, at).await;
    }
}
