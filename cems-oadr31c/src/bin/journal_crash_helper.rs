// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Test helper for the kill -9 replay test: runs the deterministic workload
//! against a journaled runtime and prints the step number after each step.
//! The test kills this process at an arbitrary point.
//!
//! Usage: `cems-journal-crash-helper <dir>` (file journal) or
//! `cems-journal-crash-helper <postgres://url> <stream>` (feature `postgres`).

#[path = "../../tests/support/workload.rs"]
mod workload;

use cems_oadr31c::{
    journal::{FileJournal, Journal},
    runtime::{ManualWall, RuntimeConfig, VtnRuntime},
};
use std::{io::Write, sync::Arc};

async fn run<J: Journal>(journal: J) {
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

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let target = std::env::args()
        .nth(1)
        .expect("journal dir or postgres URL");
    if target.starts_with("postgres://") || target.starts_with("postgresql://") {
        #[cfg(feature = "postgres")]
        {
            use cems_oadr31c::journal_pg::{PgJournal, PgJournalConfig};
            let stream = std::env::args().nth(2).expect("journal stream");
            run(PgJournal::open(PgJournalConfig::new(target, stream)).expect("open journal")).await;
            return;
        }
        #[cfg(not(feature = "postgres"))]
        panic!("built without the postgres feature");
    }
    run(FileJournal::open(&target).expect("open journal")).await;
}
