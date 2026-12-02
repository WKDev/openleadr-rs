// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! §14.4 replay-safe persistence: kill -9 the process in the middle of the
//! workload (including mid-transition, between intent and commit), restart
//! from the journal, and check that the state equals a deterministic replay
//! and that finishing the workload ends in the same state as an
//! uninterrupted run.

mod support;

use cems_oadr31c::{
    engine::{EngineState, VtnEngine},
    journal::{FileJournal, Journal, MemJournal},
    profile::ProgramRules,
    runtime::{ManualWall, RuntimeConfig, VtnRuntime},
};
use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    sync::Arc,
};
use support::workload;

async fn uninterrupted() -> EngineState {
    let wall = Arc::new(ManualWall::new(workload::base_wall()));
    let (rt, _fx) =
        VtnRuntime::start(MemJournal::default(), wall, RuntimeConfig::default()).unwrap();
    for i in 0..workload::STEPS {
        workload::step(&rt, i).await;
    }
    rt.snapshot().await.unwrap()
}

fn replay(dir: &std::path::Path) -> EngineState {
    let mut j = FileJournal::open(dir).unwrap();
    let rec = j.recover().unwrap();
    let mut e = match rec.snapshot {
        Some(s) => VtnEngine::from_state(s.state, ProgramRules::default(), Default::default()),
        None => VtnEngine::new(ProgramRules::default(), Default::default()),
    };
    let mut last = None;
    for r in &rec.records {
        if let Some(prev) = last {
            assert_eq!(r.n, prev + 1, "journal records must be contiguous");
        }
        last = Some(r.n);
        e.apply(&r.input, r.wall, None);
    }
    e.state
}

async fn kill_at(after_lines: usize) {
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_cems-journal-crash-helper"))
        .arg(dir.path())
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
    // SIGKILL on unix, TerminateProcess on Windows: no destructors, no flush.
    child.kill().unwrap();
    let _ = child.wait();

    // 1. Recovery is a deterministic replay of what reached the disk.
    let replayed = replay(dir.path());
    let wall = Arc::new(ManualWall::new(workload::base_wall()));
    let (rt, _fx) = VtnRuntime::start(
        FileJournal::open(dir.path()).unwrap(),
        wall,
        RuntimeConfig::default(),
    )
    .unwrap();
    let recovered = rt.snapshot().await.unwrap();
    assert_eq!(recovered, replayed);

    // 2. Finishing the (idempotent) workload converges on the uninterrupted state.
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

#[tokio::test]
async fn kill9_early() {
    kill_at(3).await;
}

#[tokio::test]
async fn kill9_middle() {
    kill_at(150).await;
}

#[tokio::test]
async fn kill9_late() {
    kill_at(390).await;
}

#[tokio::test]
async fn kill9_immediately() {
    kill_at(0).await;
}
