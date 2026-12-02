// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! §14.4 determinism tests for the VTN runtime: fixed-clock timers with
//! `tokio::time::pause/advance`, wall-clock steps of +-2 s, bounded queue
//! saturation and deadline lateness p99 under load.

mod support;

use cems_oadr31c::{
    engine::{Effect, Input, StreamItem},
    journal::MemJournal,
    runtime::{ManualWall, RuntimeConfig, RuntimeError, VtnRuntime},
    wire_state::{TerminalCause, WireState},
};
use std::{sync::Arc, time::Duration};
use support::workload;

fn cmd_state(state: &cems_oadr31c::engine::EngineState, cid: &str) -> WireState {
    state
        .commands
        .get(cid)
        .map(|r| r.state.clone())
        .unwrap_or(WireState::Purged { last_seq: u32::MAX })
}

async fn issue(rt: &VtnRuntime, i: usize) -> String {
    let env = workload::envelope(i);
    let cid = env.command_id.clone();
    rt.reserve(env).await.unwrap();
    rt.commit_issue(cid.clone(), workload::event_id(i))
        .await
        .unwrap();
    cid
}

async fn deadline_with_wall_step(step_secs: i64) {
    let wall = Arc::new(ManualWall::new(workload::base_wall()));
    let (rt, mut effects) = VtnRuntime::start(
        MemJournal::default(),
        wall.clone(),
        RuntimeConfig::default(),
    )
    .unwrap();
    let cid = issue(&rt, 0).await;
    // Deadline = start (+5 s) + 60 s = 65 s after the issue wall time.
    wall.shift(chrono::Duration::seconds(step_secs)); // NTP step after issue
    tokio::time::advance(Duration::from_millis(64_999)).await;
    let s = rt.snapshot().await.unwrap();
    assert!(
        !cmd_state(&s, &cid).is_terminal(),
        "fired early with wall step {step_secs}"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    let s = rt.snapshot().await.unwrap();
    match cmd_state(&s, &cid) {
        WireState::Terminal {
            cause: TerminalCause::DeadlineElapsed,
            ..
        } => {}
        other => panic!("expected DeadlineElapsed, got {other:?}"),
    }
    // Retention: 72 h after termination the event is purged and deleted.
    tokio::time::advance(Duration::from_secs(72 * 3600) - Duration::from_millis(1)).await;
    assert!(rt.snapshot().await.unwrap().commands.contains_key(&cid));
    tokio::time::advance(Duration::from_millis(1)).await;
    let s = rt.snapshot().await.unwrap();
    assert!(!s.commands.contains_key(&cid));
    assert_eq!(
        effects.recv().await,
        Some(Effect::DeleteEvent {
            event_id: workload::event_id(0)
        })
    );
    assert!(matches!(
        s.stream.back().unwrap().1,
        StreamItem::Purged { .. }
    ));
}

#[tokio::test(start_paused = true)]
async fn deadline_fires_on_monotonic_clock() {
    deadline_with_wall_step(0).await;
}

#[tokio::test(start_paused = true)]
async fn deadline_unchanged_by_wall_clock_plus_2s() {
    deadline_with_wall_step(2).await;
}

#[tokio::test(start_paused = true)]
async fn deadline_unchanged_by_wall_clock_minus_2s() {
    deadline_with_wall_step(-2).await;
}

#[tokio::test(start_paused = true)]
async fn ven_liveness_lost_after_30s_without_flex() {
    let wall = Arc::new(ManualWall::new(workload::base_wall()));
    let (rt, _fx) =
        VtnRuntime::start(MemJournal::default(), wall, RuntimeConfig::default()).unwrap();
    rt.submit(Input::FlexReport {
        ven: "ven-a".into(),
    })
    .await
    .unwrap();
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(rt.snapshot().await.unwrap().vens["ven-a"].alive);
    tokio::time::advance(Duration::from_secs(1)).await;
    let s = rt.snapshot().await.unwrap();
    assert!(!s.vens["ven-a"].alive);
    assert!(matches!(
        &s.stream.back().unwrap().1,
        StreamItem::VenLiveness { alive: false, .. }
    ));
}

#[tokio::test(start_paused = true)]
async fn restart_rebuilds_timers_from_absolute_deadline() {
    let journal = MemJournal::default();
    let wall = Arc::new(ManualWall::new(workload::base_wall()));
    let cid;
    {
        let (rt, _fx) =
            VtnRuntime::start(journal.clone(), wall.clone(), RuntimeConfig::default()).unwrap();
        cid = issue(&rt, 0).await;
    }
    // Process restarts 20 s later (wall moved, monotonic epoch is new).
    wall.shift(chrono::Duration::seconds(20));
    let (rt, _fx) = VtnRuntime::start(journal, wall.clone(), RuntimeConfig::default()).unwrap();
    tokio::time::advance(Duration::from_millis(44_999)).await;
    assert!(!cmd_state(&rt.snapshot().await.unwrap(), &cid).is_terminal());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(cmd_state(&rt.snapshot().await.unwrap(), &cid).is_terminal());
}

#[tokio::test(flavor = "current_thread")]
async fn bounded_queue_rejects_when_full() {
    let wall = Arc::new(ManualWall::new(workload::base_wall()));
    let config = RuntimeConfig {
        queue_capacity: 8,
        ..RuntimeConfig::default()
    };
    let (rt, _fx) = VtnRuntime::start(MemJournal::default(), wall, config).unwrap();
    // The actor cannot run until we yield, so the queue saturates.
    let mut accepted = Vec::new();
    let mut rejected = 0;
    for i in 0..1000 {
        match rt.try_submit_nowait(Input::FlexReport {
            ven: format!("v{i}"),
        }) {
            Ok(rx) => accepted.push(rx),
            Err(RuntimeError::Overloaded) => rejected += 1,
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(accepted.len(), 8);
    assert_eq!(rejected, 992);
    for rx in accepted {
        rx.await.unwrap().unwrap();
    }
    // Drained: accepts again.
    assert!(
        rt.try_submit_nowait(Input::FlexReport {
            ven: "again".into()
        })
        .is_ok()
    );
}
