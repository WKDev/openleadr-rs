// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Test helper for the kill -9 replay test: runs the deterministic workload
//! against a file-journaled runtime and prints the step number after each
//! step. The test kills this process at an arbitrary point.

#[path = "../../tests/support/workload.rs"]
mod workload;

use cems_oadr31c::{
    journal::FileJournal,
    runtime::{ManualWall, RuntimeConfig, VtnRuntime},
};
use std::{io::Write, sync::Arc};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let dir = std::env::args().nth(1).expect("journal dir");
    let journal = FileJournal::open(&dir).expect("open journal");
    let wall = Arc::new(ManualWall::new(workload::base_wall()));
    let config = RuntimeConfig {
        checkpoint_every: 97,
        ..RuntimeConfig::default()
    };
    let (rt, _effects) = VtnRuntime::start(journal, wall, config).expect("start");
    let mut out = std::io::stdout();
    for i in 0..workload::STEPS {
        workload::step(&rt, i).await;
        writeln!(out, "{i}").unwrap();
        out.flush().unwrap();
    }
    writeln!(out, "done").unwrap();
}
