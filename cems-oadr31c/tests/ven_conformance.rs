// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Library-level VEN conformance (spec §10.1, §10.3, §10.4): the fail-safe
//! state machine that a CSMS embeds. IDs refer to the spec's test table.

use cems_oadr31c::{
    receipt::{ReasonCode, ReceiptState},
    target::EvseMode,
    ven::{EvseLive, EvseSpec, LinkState, VenAction, VenConfig, VenInput, VenSafety},
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::time::Duration;

const CID: &str = "1b0e6a52-0f7e-4b0e-9a5d-6f1f3b8c2e11";
const CID2: &str = "2b0e6a52-0f7e-4b0e-9a5d-6f1f3b8c2e12";
const CAP1: &str = "5f3c2a10-8d1e-4f5b-b2a9-0c7e4d9a1b22";
const CAP2: &str = "6f3c2a10-8d1e-4f5b-b2a9-0c7e4d9a1b23";

fn t0() -> DateTime<Utc> {
    "2026-12-02T05:03:05Z".parse().unwrap()
}

fn at(secs: f64) -> (DateTime<Utc>, Duration) {
    let d = Duration::from_secs_f64(secs);
    (t0() + chrono::Duration::from_std(d).unwrap(), d)
}

fn setpoint(cid: &str, evse: &str, tx: &str, kw: f64, extra: Vec<Value>) -> Value {
    let mut payloads = vec![
        json!({"type": "X_CEMS_COMMAND_ID", "values": [cid]}),
        json!({"type": "X_CEMS_TRANSACTION_ID", "values": [tx]}),
        json!({"type": "X_CEMS_SETPOINT_KW", "values": [kw]}),
        json!({"type": "X_CEMS_FALLBACK", "values": ["STOP"]}),
    ];
    payloads.extend(extra);
    json!({
        "programID": "prg-1", "eventName": "instr:1", "priority": 10,
        "targets": [format!("x-cems:evse:{evse}")],
        "intervalPeriod": {"start": "2026-12-02T05:03:05Z", "duration": "PT60S"},
        "intervals": [{"id": 0, "payloads": payloads}]
    })
}

fn cap(cid: &str, station: &str, import: f64, extra: Vec<Value>) -> Value {
    let mut payloads = vec![
        json!({"type": "X_CEMS_COMMAND_ID", "values": [cid]}),
        json!({"type": "X_CEMS_IMPORT_CAP_KW", "values": [import]}),
        json!({"type": "X_CEMS_CAP_SCOPE", "values": ["EV_TOTAL"]}),
        json!({"type": "X_CEMS_FALLBACK", "values": ["STOP"]}),
        json!({"type": "X_CEMS_CAP_ON_LINK_LOSS", "values": ["HOLD_UNTIL_DEADLINE"]}),
    ];
    payloads.extend(extra);
    json!({
        "programID": "prg-1", "eventName": "dso:1", "priority": 5,
        "targets": [format!("x-cems:station:{station}")],
        "intervalPeriod": {"start": "2026-12-02T05:03:05Z", "duration": "PT30M"},
        "intervals": [{"id": 0, "payloads": payloads}]
    })
}

fn live(tx: &str, charge: f64, discharge: f64) -> EvseLive {
    EvseLive {
        transaction_id: Some(tx.into()),
        controllable: true,
        v2g_consent: true,
        charge_available_kw: charge,
        discharge_available_kw: discharge,
        ..EvseLive::default()
    }
}

/// Station S with a V2G EVSE `v1`, a V2G EVSE `v2` and a charge-only `c1`.
/// Liveness is long so that tests about other timers are not cut by it.
fn ven() -> VenSafety {
    ven_with(VenConfig {
        liveness_timeout: Duration::from_secs(7200),
        ..VenConfig::default()
    })
}

/// Same station with the spec default 30 s liveness timeout.
fn ven_default() -> VenSafety {
    ven_with(VenConfig::default())
}

fn ven_with(cfg: VenConfig) -> VenSafety {
    let spec = |n: &str, mode| EvseSpec {
        name: n.into(),
        station: "S".into(),
        mode,
        min_active_kw: 1.4,
    };
    let mut v = VenSafety::new(
        cfg,
        vec![
            spec("v1", EvseMode::V2g),
            spec("v2", EvseMode::V2g),
            spec("c1", EvseMode::ChargeOnly),
        ],
    );
    let (w, t) = at(0.0);
    v.handle(
        VenInput::Heartbeat {
            seq: 1,
            at: w,
            epoch: String::new(),
        },
        w,
        t,
    );
    v.handle(
        VenInput::Live {
            evse: "v1".into(),
            live: live("tx-1", 20.0, 19.4),
        },
        w,
        t,
    );
    v.handle(
        VenInput::Live {
            evse: "v2".into(),
            live: live("tx-2", 22.0, 22.0),
        },
        w,
        t,
    );
    v.handle(
        VenInput::Live {
            evse: "c1".into(),
            live: live("tx-3", 11.0, 0.0),
        },
        w,
        t,
    );
    v
}

fn receipts(actions: &[VenAction]) -> Vec<cems_oadr31c::receipt::Receipt> {
    actions
        .iter()
        .filter_map(|a| match a {
            VenAction::Receipt { receipt, .. } => Some(receipt.clone()),
            _ => None,
        })
        .collect()
}

fn send(v: &mut VenSafety, event_id: &str, body: Value, secs: f64) -> Vec<VenAction> {
    let (w, t) = at(secs);
    v.handle(
        VenInput::Event {
            event_id: event_id.into(),
            body,
        },
        w,
        t,
    )
}

fn rejected(actions: &[VenAction]) -> Option<ReasonCode> {
    receipts(actions)
        .iter()
        .find(|r| r.state == ReceiptState::Rejected)
        .and_then(|r| r.reason_code)
}

#[test]
fn ven08_first_receipt_is_immediate_and_ven09_clamp() {
    let mut v = ven();
    // Spec 9.3: request 20.0 discharge vs 19.4 available, excess 0.6 <= max(0.5, 0.97).
    let a = send(&mut v, "e1", setpoint(CID, "v1", "tx-1", 20.0, vec![]), 0.1);
    let r = receipts(&a);
    assert_eq!(r[0].state, ReceiptState::Clamped);
    assert_eq!(r[0].applied_kw, Some(19.4));
    assert_eq!(r[0].requested_kw, Some(20.0));
    assert_eq!(r[0].seq, 1);
    assert!(a.contains(&VenAction::SetProfile {
        evse: "v1".into(),
        kw: 19.4
    }));
}

#[test]
fn ven10_ven11_ven12_ven21_rejections() {
    let mut v = ven();
    assert_eq!(
        rejected(&send(
            &mut v,
            "e1",
            setpoint(CID, "v1", "tx-1", -25.0, vec![]),
            0.1
        )),
        Some(ReasonCode::ChargeLimit)
    );
    let mut v = ven();
    assert_eq!(
        rejected(&send(
            &mut v,
            "e1",
            setpoint(CID, "c1", "tx-3", 5.0, vec![]),
            0.1
        )),
        Some(ReasonCode::DischargeLimit)
    );
    let mut v = ven();
    assert_eq!(
        rejected(&send(
            &mut v,
            "e1",
            setpoint(CID, "v1", "tx-OLD", -5.0, vec![]),
            0.1
        )),
        Some(ReasonCode::SessionMismatch)
    );
    let mut v = ven();
    let (w, t) = at(0.0);
    v.handle(
        VenInput::Live {
            evse: "v2".into(),
            live: EvseLive {
                v2g_budget_kw: Some(5.0),
                ..live("tx-2", 22.0, 22.0)
            },
        },
        w,
        t,
    );
    assert_eq!(
        rejected(&send(
            &mut v,
            "e1",
            setpoint(CID, "v2", "tx-2", 10.0, vec![]),
            0.1
        )),
        Some(ReasonCode::V2gEnergyBudget)
    );
    let mut v = ven();
    assert_eq!(
        rejected(&send(
            &mut v,
            "e1",
            setpoint(CID, "v2", "tx-2", -1.0, vec![]),
            0.1
        )),
        Some(ReasonCode::BelowMinActive)
    );
    let mut v = ven();
    assert_eq!(
        rejected(&send(
            &mut v,
            "e1",
            setpoint(CID, "nope", "tx", -5.0, vec![]),
            0.1
        )),
        Some(ReasonCode::UnknownResource)
    );
    // CLAMP_POLICY=REJECT turns a clamp into a rejection.
    let mut v = ven();
    let reject = vec![json!({"type": "X_CEMS_CLAMP_POLICY", "values": ["REJECT"]})];
    assert_eq!(
        rejected(&send(
            &mut v,
            "e1",
            setpoint(CID, "v1", "tx-1", 20.0, reject),
            0.1
        )),
        Some(ReasonCode::DischargeLimit)
    );
}

#[test]
fn ven07_no_consent() {
    let mut v = ven();
    let (w, t) = at(0.0);
    v.handle(
        VenInput::Live {
            evse: "v1".into(),
            live: EvseLive {
                controllable: false,
                ..live("tx-1", 20.0, 19.4)
            },
        },
        w,
        t,
    );
    assert_eq!(
        rejected(&send(
            &mut v,
            "e1",
            setpoint(CID, "v1", "tx-1", -5.0, vec![]),
            0.1
        )),
        Some(ReasonCode::NoConsent)
    );
}

#[test]
fn ven13_ven14_idempotency() {
    let mut v = ven();
    let first = receipts(&send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -10.0, vec![]),
        0.1,
    ));
    let again = send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -10.0, vec![]),
        0.2,
    );
    assert_eq!(receipts(&again), first, "same receipt, executed once");
    assert!(
        !again
            .iter()
            .any(|a| matches!(a, VenAction::SetProfile { .. }))
    );
    assert_eq!(
        rejected(&send(
            &mut v,
            "e2",
            setpoint(CID, "v2", "tx-2", -11.0, vec![]),
            0.3
        )),
        Some(ReasonCode::IdConflict)
    );
}

#[test]
fn ven15_deadline_stop_then_expired_with_fallback_ack() {
    let mut v = ven();
    send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -10.0, vec![]),
        0.0,
    );
    let (w, t) = at(59.999);
    assert!(
        v.on_timers(w, t)
            .iter()
            .all(|a| !matches!(a, VenAction::StopProfile { .. }))
    );
    let (w, t) = at(60.0);
    let a = v.on_timers(w, t);
    assert!(a.contains(&VenAction::StopProfile { evse: "v2".into() }));
    let (w, t) = at(60.3);
    let a = v.handle(
        VenInput::OcppAck {
            resource: "v2".into(),
            accepted: true,
        },
        w,
        t,
    );
    let r = receipts(&a);
    assert_eq!(r[0].state, ReceiptState::Expired);
    assert!(r[0].fallback_ack_at.is_some());
}

#[test]
fn ven16_stop_retried_every_second_and_blocks_new_commands() {
    let mut v = ven();
    send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -10.0, vec![]),
        0.0,
    );
    let (w, t) = at(60.0);
    v.on_timers(w, t);
    for k in 1..=3 {
        let (w, t) = at(60.0 + k as f64);
        assert!(
            v.on_timers(w, t)
                .contains(&VenAction::StopProfile { evse: "v2".into() })
        );
    }
    assert!(v.is_stop_pending("v2"));
    let mut later = setpoint(CID2, "v2", "tx-2", -5.0, vec![]);
    later["intervalPeriod"]["start"] = json!("2026-12-02T05:04:08Z");
    assert_eq!(
        rejected(&send(&mut v, "e2", later, 63.5)),
        Some(ReasonCode::StopPending)
    );
}

#[test]
fn ven17_supersedes() {
    let mut v = ven();
    send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -10.0, vec![]),
        0.0,
    );
    let sup = vec![json!({"type": "X_CEMS_SUPERSEDES", "values": ["e1"]})];
    let a = send(&mut v, "e2", setpoint(CID2, "v2", "tx-2", -12.0, sup), 1.0);
    let r = receipts(&a);
    assert_eq!(r[0].state, ReceiptState::Superseded);
    assert_eq!(r[0].superseded_by.as_deref(), Some("e2"));
    assert_eq!(r[1].state, ReceiptState::Accepted);
    assert_eq!(v.active_command_count(), 1);
}

#[test]
fn ven18_delete_stops_immediately() {
    let mut v = ven();
    send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -10.0, vec![]),
        0.0,
    );
    let (w, t) = at(5.0);
    let a = v.handle(
        VenInput::EventDeleted {
            event_id: "e1".into(),
        },
        w,
        t,
    );
    assert!(a.contains(&VenAction::StopProfile { evse: "v2".into() }));
    let r = receipts(&a);
    assert_eq!(
        (r[0].state, r[0].reason_code),
        (ReceiptState::Cancelled, Some(ReasonCode::VtnCancelled))
    );
}

#[test]
fn ven19_v301_05_heartbeat_loss_stops_everything() {
    let mut v = ven_default();
    send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -10.0, vec![]),
        0.0,
    );
    // Heartbeat at 0 s -> liveness deadline at 30 s.
    let (w, t) = at(29.9);
    assert!(
        !v.on_timers(w, t)
            .iter()
            .any(|a| matches!(a, VenAction::StopProfile { .. }))
    );
    let (w, t) = at(30.0);
    let a = v.on_timers(w, t);
    assert_eq!(v.link(), LinkState::Lost);
    assert!(a.contains(&VenAction::StopProfile { evse: "v2".into() }));
    let r = receipts(&a);
    assert_eq!(r[0].reason_code, Some(ReasonCode::VppLinkLost));
    assert_eq!(
        rejected(&send(
            &mut v,
            "e2",
            setpoint(CID2, "v1", "tx-1", -5.0, vec![]),
            31.0
        )),
        Some(ReasonCode::VppLinkLost)
    );
    assert_eq!(v.flex_offer("v1"), Some((0.0, 0.0)));
    // Recovery with a fresh heartbeat.
    let (w, t) = at(40.0);
    v.handle(
        VenInput::Heartbeat {
            seq: 2,
            at: w,
            epoch: String::new(),
        },
        w,
        t,
    );
    assert_eq!(v.link(), LinkState::Up);
}

#[test]
fn ven20_future_heartbeat_ignored() {
    let mut v = VenSafety::new(VenConfig::default(), vec![]);
    let (w, t) = at(0.0);
    v.handle(
        VenInput::Heartbeat {
            seq: 1,
            at: w + chrono::Duration::seconds(6),
            epoch: String::new(),
        },
        w,
        t,
    );
    assert_eq!(v.link(), LinkState::NeverSeen);
    v.handle(
        VenInput::Heartbeat {
            seq: 1,
            at: w - chrono::Duration::seconds(31),
            epoch: String::new(),
        },
        w,
        t,
    );
    assert_eq!(v.link(), LinkState::NeverSeen);
    v.handle(
        VenInput::Heartbeat {
            seq: 1,
            at: w + chrono::Duration::seconds(5),
            epoch: String::new(),
        },
        w,
        t,
    );
    assert_eq!(v.link(), LinkState::Up);
}

/// A producer restart begins a new heartbeat epoch with a low seq. The VEN
/// accepts it when the heartbeat time is newer, and keeps rejecting a replay
/// of the old epoch.
#[test]
fn ven21_heartbeat_epoch_restart() {
    let mut v = VenSafety::new(VenConfig::default(), vec![]);
    let hb = |epoch: &str, seq: i64, at| VenInput::Heartbeat {
        seq,
        at,
        epoch: epoch.to_string(),
    };
    let (w, t) = at(0.0);
    v.handle(hb("a", 500, w), w, t);
    assert_eq!(v.link(), LinkState::Up);
    // Same epoch, lower seq: ignored, liveness not refreshed.
    let (w2, t2) = at(20.0);
    v.handle(hb("a", 3, w2), w2, t2);
    let (w3, t3) = at(31.0);
    v.on_timers(w3, t3);
    assert_eq!(v.link(), LinkState::Lost);
    // New epoch restarting at 1 with a newer time: accepted.
    v.handle(hb("b", 1, w3), w3, t3);
    assert_eq!(v.link(), LinkState::Up);
    // Old epoch replayed with an older time: ignored.
    let (w4, t4) = at(50.0);
    v.handle(hb("a", 501, w3 - chrono::Duration::seconds(1)), w4, t4);
    let (w5, t5) = at(62.0);
    v.on_timers(w5, t5);
    assert_eq!(v.link(), LinkState::Lost);
}

#[test]
fn ven22_ack_overdue() {
    let mut v = ven();
    send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -10.0, vec![]),
        0.0,
    );
    // min(60/2, 10) = 10 s
    let (w, t) = at(10.0);
    let r = receipts(&v.on_timers(w, t));
    assert_eq!(r[0].ocpp_ack_overdue, Some(true));
    assert_eq!(r[0].seq, 2);
}

#[test]
fn ocpp_ack_adds_ack_receipt() {
    let mut v = ven();
    send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -10.0, vec![]),
        0.0,
    );
    let (w, t) = at(0.546);
    let r = receipts(&v.handle(
        VenInput::OcppAck {
            resource: "v2".into(),
            accepted: true,
        },
        w,
        t,
    ));
    assert_eq!(r[0].seq, 2);
    assert_eq!(r[0].ocpp_ack_latency_ms, Some(546));
}

#[test]
fn ven24_restart_stop_pending_then_restart_stop_receipt() {
    let mut v = ven();
    send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -10.0, vec![]),
        0.0,
    );
    send(&mut v, "c1", cap(CAP1, "S", 40.0, vec![]), 0.0);
    let persisted = v.persist();
    let (w, _) = at(10.0);
    let spec = |n: &str, mode| EvseSpec {
        name: n.into(),
        station: "S".into(),
        mode,
        min_active_kw: 1.4,
    };
    let (mut v2, a) = VenSafety::restart(
        VenConfig::default(),
        vec![spec("v2", EvseMode::V2g)],
        persisted,
        w,
        Duration::ZERO,
    );
    assert!(a.contains(&VenAction::StopProfile { evse: "v2".into() }));
    // CAP-V09: cap restored.
    assert!(a.iter().any(|x| matches!(x, VenAction::ApplyCap { station, cap } if station == "S" && cap.import_kw == Some(40.0))));
    let r = receipts(&v2.handle(
        VenInput::OcppAck {
            resource: "v2".into(),
            accepted: true,
        },
        w,
        Duration::from_millis(200),
    ));
    assert_eq!(
        (r[0].state, r[0].reason_code),
        (ReceiptState::Cancelled, Some(ReasonCode::RestartStop))
    );
    assert!(r[0].seq > 1, "receipt seq continues after restart");
}

#[test]
fn ven26_v301_07_bare_dispatch_setpoint_is_never_executed() {
    let mut v = ven();
    let bare = json!({"programID": "p", "targets": ["x-cems:evse:v1"],
        "intervalPeriod": {"start": "2026-12-02T05:03:05Z", "duration": "PT60S"},
        "intervals": [{"id": 0, "payloads": [{"type": "DISPATCH_SETPOINT", "values": [-10.0]}]}]});
    assert!(send(&mut v, "e1", bare, 0.0).is_empty());
    assert_eq!(v.active_command_count(), 0);
}

#[test]
fn cap_v01_v03_v04_cap_beats_setpoints_without_tolerance() {
    let mut v = ven();
    // v1 and c1 draw naturally.
    let (w, t) = at(0.0);
    v.handle(
        VenInput::Live {
            evse: "v1".into(),
            live: EvseLive {
                power_kw: -18.0,
                ..live("tx-1", 20.0, 19.4)
            },
        },
        w,
        t,
    );
    v.handle(
        VenInput::Live {
            evse: "c1".into(),
            live: EvseLive {
                power_kw: -11.0,
                ..live("tx-3", 11.0, 0.0)
            },
        },
        w,
        t,
    );
    let a = send(
        &mut v,
        "cap",
        cap(
            CAP1,
            "S",
            40.0,
            vec![json!({"type": "X_CEMS_EXPORT_CAP_KW", "values": [0.0]})],
        ),
        0.0,
    );
    assert_eq!(receipts(&a)[0].state, ReceiptState::Accepted); // CAP-V01
    // CAP-V03: -22 would make -51, cap 40 -> clamp to -11 with STATION_CAP, no 5 % tolerance.
    let r = receipts(&send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -22.0, vec![]),
        1.0,
    ));
    assert_eq!(r[0].state, ReceiptState::Clamped);
    assert_eq!(r[0].applied_kw, Some(-11.0));
    assert_eq!(r[0].reason_detail.as_deref(), Some("STATION_CAP"));
    // CAP-V04: export cap 0 -> no discharge headroom.
    let mut v = ven();
    send(
        &mut v,
        "cap",
        cap(
            CAP1,
            "S",
            40.0,
            vec![json!({"type": "X_CEMS_EXPORT_CAP_KW", "values": [0.0]})],
        ),
        0.0,
    );
    assert_eq!(
        rejected(&send(
            &mut v,
            "e1",
            setpoint(CID, "v2", "tx-2", 5.0, vec![]),
            1.0
        )),
        Some(ReasonCode::StationCap)
    );
}

#[test]
fn cap_v05_min_of_two_caps_and_new_cap_reclamps_active_setpoint() {
    let mut v = ven();
    send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -20.0, vec![]),
        0.0,
    );
    send(&mut v, "cap1", cap(CAP1, "S", 40.0, vec![]), 1.0);
    let a = send(&mut v, "cap2", cap(CAP2, "S", 15.0, vec![]), 2.0);
    assert_eq!(v.effective_cap("S").import_kw, Some(15.0));
    assert!(a.contains(&VenAction::SetProfile {
        evse: "v2".into(),
        kw: -15.0
    }));
    let clamp = receipts(&a)
        .into_iter()
        .find(|r| r.command_id == CID)
        .unwrap();
    assert_eq!(
        (clamp.state, clamp.applied_kw),
        (ReceiptState::Clamped, Some(-15.0))
    );
}

#[test]
fn cap_v06_link_loss_holds_cap_and_v07_expiry_releases() {
    let mut v = ven_default();
    send(&mut v, "cap", cap(CAP1, "S", 40.0, vec![]), 0.0);
    send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -10.0, vec![]),
        0.0,
    );
    let (w, t) = at(30.0);
    let a = v.on_timers(w, t);
    assert!(a.contains(&VenAction::StopProfile { evse: "v2".into() }));
    assert!(!a.iter().any(|x| matches!(x, VenAction::ReleaseCap { .. })));
    assert_eq!(v.active_cap_count(), 1);
    // Cap deadline: 30 min.
    let (w, t) = at(1800.0);
    let a = v.on_timers(w, t);
    assert!(a.contains(&VenAction::ReleaseCap {
        station: "S".into()
    }));
    assert!(
        receipts(&a)
            .iter()
            .any(|r| r.state == ReceiptState::Expired && r.command_id == CAP1)
    );
}

#[test]
fn cap_v08_clamped_cap_receipt() {
    let mut v = ven();
    send(&mut v, "cap", cap(CAP1, "S", 40.0, vec![]), 0.0);
    let r = receipts(&v.cap_clamped("cap", Some(41.4), Some(0.0), "MIN_CURRENT"));
    assert_eq!(r[0].state, ReceiptState::Clamped);
    assert_eq!(r[0].applied_import_cap_kw, Some(41.4));
}

#[test]
fn cap_v10_flex_offer_reflects_headroom() {
    let mut v = ven();
    let (w, t) = at(0.0);
    v.handle(
        VenInput::Live {
            evse: "v1".into(),
            live: EvseLive {
                power_kw: -18.0,
                ..live("tx-1", 20.0, 19.4)
            },
        },
        w,
        t,
    );
    v.handle(
        VenInput::Live {
            evse: "c1".into(),
            live: EvseLive {
                power_kw: -11.0,
                ..live("tx-3", 11.0, 0.0)
            },
        },
        w,
        t,
    );
    send(&mut v, "cap", cap(CAP1, "S", 40.0, vec![]), 0.0);
    // Others draw 29 kW -> 11 kW charge headroom for v2.
    assert_eq!(v.flex_offer("v2"), Some((11.0, 22.0)));
    assert_eq!(
        v.flex_offer("c1").unwrap().1,
        0.0,
        "VEN-03 charge-only never offers discharge"
    );
}

#[test]
fn delete_cap_releases() {
    let mut v = ven();
    send(&mut v, "cap", cap(CAP1, "S", 40.0, vec![]), 0.0);
    let (w, t) = at(5.0);
    let a = v.handle(
        VenInput::EventDeleted {
            event_id: "cap".into(),
        },
        w,
        t,
    );
    assert!(a.contains(&VenAction::ReleaseCap {
        station: "S".into()
    }));
    assert_eq!(receipts(&a)[0].reason_code, Some(ReasonCode::VtnCancelled));
}

#[test]
fn session_end_cancels_command() {
    let mut v = ven();
    send(
        &mut v,
        "e1",
        setpoint(CID, "v2", "tx-2", -10.0, vec![]),
        0.0,
    );
    let (w, t) = at(5.0);
    let a = v.handle(
        VenInput::Live {
            evse: "v2".into(),
            live: EvseLive {
                transaction_id: None,
                ..live("x", 0.0, 0.0)
            },
        },
        w,
        t,
    );
    assert_eq!(receipts(&a)[0].reason_code, Some(ReasonCode::SessionEnded));
}
