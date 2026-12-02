// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! §14.4: deadline processing lateness p99 <= 100 ms while the runtime is
//! loaded with concurrent inputs. Kept in its own test binary so other tests
//! do not share the process.

mod support;

use cems_oadr31c::{
    command::{EventClass, classify},
    engine::Input,
    journal::MemJournal,
    profile::ProgramRules,
    runtime::{ManualWall, RuntimeConfig, VtnRuntime},
};
use serde_json::json;
use std::{sync::Arc, time::Duration};

/// Deadline lateness under load: p99 <= 100 ms (§14.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deadline_lateness_p99_under_load() {
    let base = chrono::Utc::now();
    let wall = Arc::new(ManualWall::new(base));
    let config = RuntimeConfig {
        queue_capacity: 4096,
        ..RuntimeConfig::default()
    };
    let (rt, _fx) = VtnRuntime::start(MemJournal::default(), wall, config).unwrap();
    let n = 600;
    for i in 0..n {
        let ms = 1000 + (i * 2000 / n);
        let ev = json!({
            "programID": "prg-1", "eventName": format!("load:{i}"),
            "targets": [format!("x-cems:evse:e{}", i % 50)],
            "intervalPeriod": {"start": base.to_rfc3339(), "duration": format!("PT{}.{:03}S", ms / 1000, ms % 1000)},
            "intervals": [{"id": 0, "payloads": [
                {"type": "X_CEMS_COMMAND_ID", "values": [format!("00000000-0000-4000-9000-{i:012}")]},
                {"type": "X_CEMS_TRANSACTION_ID", "values": ["tx"]},
                {"type": "X_CEMS_SETPOINT_KW", "values": [-3.0]},
                {"type": "X_CEMS_FALLBACK", "values": ["STOP"]}
            ]}]
        });
        let EventClass::Command(env) = classify(&ev, &ProgramRules::default(), base).unwrap()
        else {
            panic!()
        };
        let cid = env.command_id.clone();
        rt.reserve(*env).await.unwrap();
        rt.commit_issue(cid, format!("evt-load-{i}")).await.unwrap();
    }
    // Background load: flex reports from many tasks while deadlines fire.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut tasks = Vec::new();
    for t in 0..8 {
        let rt = rt.clone();
        let stop = stop.clone();
        tasks.push(tokio::spawn(async move {
            let mut k = 0u64;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = rt
                    .submit(Input::FlexReport {
                        ven: format!("ven-{t}-{}", k % 100),
                    })
                    .await;
                k += 1;
                if k.is_multiple_of(64) {
                    tokio::task::yield_now().await;
                }
            }
        }));
    }
    tokio::time::sleep(Duration::from_millis(3500)).await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for t in tasks {
        t.await.unwrap();
    }
    let stats = rt.timer_stats().await.unwrap();
    eprintln!(
        "deadline lateness: fired={} p50={:?} p99={:?} max={:?}",
        stats.fired,
        stats.percentile(0.5).unwrap(),
        stats.percentile(0.99).unwrap(),
        stats.percentile(1.0).unwrap()
    );
    assert!(stats.fired >= n as u64, "fired {}", stats.fired);
    let p99 = stats.percentile(0.99).unwrap();
    assert!(p99 <= Duration::from_millis(100), "p99 lateness {p99:?}");
}
