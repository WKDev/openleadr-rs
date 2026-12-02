// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
// Deterministic VTN workload shared by the crash helper binary and the
// kill -9 replay test. Every step is idempotent against the runtime, so a
// recovered runtime can rerun the workload from the start and must end in
// the same state as an uninterrupted run.

#![allow(dead_code)]

use cems_oadr31c::{
    command::{CommandEnvelope, EventClass, classify},
    engine::{Input, IssueDecision},
    profile::ProgramRules,
    receipt::{Receipt, ReceiptState},
    runtime::VtnRuntime,
};
use chrono::{DateTime, Utc};
use serde_json::json;

pub const STEPS: usize = 400;

pub fn base_wall() -> DateTime<Utc> {
    "2026-12-02T05:03:00Z".parse().unwrap()
}

pub fn command_id(i: usize) -> String {
    format!("00000000-0000-4000-8000-{i:012}")
}

pub fn envelope(i: usize) -> CommandEnvelope {
    let ev = json!({
        "programID": "prg-1",
        "eventName": format!("instr:{i}"),
        "priority": 10,
        "targets": [format!("x-cems:evse:evse-{}", i % 7)],
        "intervalPeriod": {"start": "2026-12-02T05:03:05Z", "duration": "PT60S"},
        "intervals": [{"id": 0, "payloads": [
            {"type": "X_CEMS_COMMAND_ID", "values": [command_id(i)]},
            {"type": "X_CEMS_TRANSACTION_ID", "values": [format!("tx-{i}")]},
            {"type": "X_CEMS_SETPOINT_KW", "values": [-(i as f64 % 20.0) - 1.0]},
            {"type": "X_CEMS_FALLBACK", "values": ["STOP"]}
        ]}]
    });
    match classify(&ev, &ProgramRules::default(), base_wall()).unwrap() {
        EventClass::Command(c) => *c,
        other => panic!("{other:?}"),
    }
}

pub fn event_id(i: usize) -> String {
    format!("evt-{i}")
}

/// Runs step `i` against the runtime. Idempotent.
pub async fn step(rt: &VtnRuntime, i: usize) {
    let env = envelope(i);
    let cid = env.command_id.clone();
    match rt.reserve(env).await.unwrap() {
        IssueDecision::New | IssueDecision::InFlight => {
            // "Storage" assigns a deterministic event id.
            rt.commit_issue(cid.clone(), event_id(i)).await.unwrap();
        }
        IssueDecision::Duplicate { .. } => {}
    }
    rt.submit(Input::Notified {
        event_id: event_id(i),
    })
    .await
    .unwrap();
    let mut r1 = Receipt::new(
        format!("evse-{}", i % 7),
        cid.clone(),
        1,
        ReceiptState::Accepted,
    );
    r1.applied_kw = Some(-1.0);
    rt.receipts(event_id(i), vec![r1]).await.unwrap();
    if i.is_multiple_of(3) {
        let mut r2 = Receipt::new(
            format!("evse-{}", i % 7),
            cid.clone(),
            2,
            ReceiptState::Cancelled,
        );
        r2.reason_code = Some(cems_oadr31c::receipt::ReasonCode::VppLinkLost);
        rt.receipts(event_id(i), vec![r2]).await.unwrap();
    }
    if i.is_multiple_of(5) {
        rt.submit(Input::FlexReport {
            ven: format!("ven-{}", i % 2),
        })
        .await
        .unwrap();
    }
}
