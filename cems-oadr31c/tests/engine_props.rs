// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Property tests for the VTN engine and the VEN fail-safe machine under
//! arbitrary orders of receipts, notifications, deletions and deadlines.

mod support;

use cems_oadr31c::{
    engine::{EngineLimits, Input, VtnEngine},
    profile::ProgramRules,
    receipt::{ReasonCode, Receipt, ReceiptState},
    target::EvseMode,
    ven::{EvseLive, EvseSpec, VenAction, VenConfig, VenInput, VenSafety},
    wire_state::WireState,
};
use proptest::prelude::*;
use std::{collections::BTreeMap, time::Duration};
use support::workload;

#[derive(Debug, Clone)]
enum Op {
    Issue(usize),
    Notify(usize),
    Receipt(usize, u32, u8),
    Delete(usize),
    Advance(u64),
}

fn arb_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0usize..6).prop_map(Op::Issue),
        (0usize..6).prop_map(Op::Notify),
        (0usize..6, 1u32..6, 0u8..6).prop_map(|(i, s, st)| Op::Receipt(i, s, st)),
        (0usize..6).prop_map(Op::Delete),
        (1u64..40_000).prop_map(Op::Advance),
    ]
}

fn state_of(code: u8) -> ReceiptState {
    [
        ReceiptState::Accepted,
        ReceiptState::Clamped,
        ReceiptState::Rejected,
        ReceiptState::Expired,
        ReceiptState::Superseded,
        ReceiptState::Cancelled,
    ][code as usize]
}

/// Drives the engine like the runtime does: timers first, journal every input.
type Journal = Vec<(chrono::DateTime<chrono::Utc>, Input)>;
type Trace = Vec<(String, WireState)>;

fn run(ops: &[Op]) -> (VtnEngine, Journal, Trace) {
    let mut e = VtnEngine::new(ProgramRules::default(), EngineLimits::default());
    let mut journal = Vec::new();
    let mut trace = Vec::new();
    let mut tick = Duration::ZERO;
    let base = workload::base_wall();
    let commit = |e: &mut VtnEngine,
                  input: Input,
                  tick: Duration,
                  journal: &mut Vec<_>,
                  trace: &mut Vec<_>| {
        let wall = base + chrono::Duration::from_std(tick).unwrap();
        journal.push((wall, input.clone()));
        e.apply(&input, wall, Some(tick));
        for (cid, r) in &e.state.commands {
            trace.push((cid.clone(), r.state.clone()));
        }
    };
    for op in ops {
        match op {
            Op::Advance(ms) => {
                tick += Duration::from_millis(*ms);
                for (_, input) in e.due(tick) {
                    commit(&mut e, input, tick, &mut journal, &mut trace);
                }
            }
            Op::Issue(i) => {
                let env = workload::envelope(*i);
                if e.check_issue(&env) == Ok(cems_oadr31c::engine::IssueDecision::New)
                    && tick < Duration::from_secs(60)
                {
                    let cid = env.command_id.clone();
                    commit(
                        &mut e,
                        Input::CommandIntent { envelope: env },
                        tick,
                        &mut journal,
                        &mut trace,
                    );
                    commit(
                        &mut e,
                        Input::CommandIssued {
                            command_id: cid,
                            event_id: workload::event_id(*i),
                        },
                        tick,
                        &mut journal,
                        &mut trace,
                    );
                }
            }
            Op::Notify(i) => commit(
                &mut e,
                Input::Notified {
                    event_id: workload::event_id(*i),
                },
                tick,
                &mut journal,
                &mut trace,
            ),
            Op::Receipt(i, seq, st) => {
                let mut r = Receipt::new("evse", workload::command_id(*i), *seq, state_of(*st));
                r.reason_code = Some(ReasonCode::Internal);
                r.superseded_by = Some("x".into());
                commit(
                    &mut e,
                    Input::Receipts {
                        event_id: workload::event_id(*i),
                        receipts: vec![r],
                    },
                    tick,
                    &mut journal,
                    &mut trace,
                );
            }
            Op::Delete(i) => commit(
                &mut e,
                Input::EventDeleted {
                    event_id: workload::event_id(*i),
                },
                tick,
                &mut journal,
                &mut trace,
            ),
        }
    }
    (e, journal, trace)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Replaying the journal (no ticks) gives exactly the live state.
    #[test]
    fn replay_equals_live(ops in proptest::collection::vec(arb_op(), 0..60)) {
        let (live, journal, _) = run(&ops);
        let mut replayed = VtnEngine::new(ProgramRules::default(), EngineLimits::default());
        for (wall, input) in &journal {
            replayed.apply(input, *wall, None);
        }
        prop_assert_eq!(&replayed.state, &live.state);
    }

    /// Per command: rank and seq never go backwards; terminal never reopens.
    #[test]
    fn no_regression_per_command(ops in proptest::collection::vec(arb_op(), 0..60)) {
        let (_, _, trace) = run(&ops);
        let mut last: BTreeMap<String, WireState> = BTreeMap::new();
        for (cid, s) in trace {
            if let Some(prev) = last.get(&cid) {
                prop_assert!(s.rank() >= prev.rank(), "{prev:?} -> {s:?}");
                prop_assert!(s.last_seq() >= prev.last_seq());
                if prev.is_terminal() { prop_assert!(s.is_terminal()); }
            }
            last.insert(cid, s);
        }
    }

    /// VTN-05: a receipt whose sequence does not exceed the last applied one,
    /// and any receipt after a terminal state, leaves the command untouched,
    /// whatever the arrival order.
    #[test]
    fn vtn_05_stale_and_post_terminal_receipts_change_nothing(
        rs in proptest::collection::vec((0u32..8, 0u8..6), 0..40),
    ) {
        let mut e = VtnEngine::new(ProgramRules::default(), EngineLimits::default());
        let wall = workload::base_wall();
        let env = workload::envelope(0);
        let cid = env.command_id.clone();
        e.apply(&Input::CommandIntent { envelope: env }, wall, Some(Duration::ZERO));
        e.apply(
            &Input::CommandIssued { command_id: cid.clone(), event_id: workload::event_id(0) },
            wall,
            Some(Duration::ZERO),
        );
        e.apply(&Input::Notified { event_id: workload::event_id(0) }, wall, Some(Duration::ZERO));
        for (seq, st) in rs {
            let before = e.state.commands[&cid].clone();
            let mut r = Receipt::new("evse-0", cid.clone(), seq, state_of(st));
            r.reason_code = Some(ReasonCode::Internal);
            r.superseded_by = Some("x".into());
            e.apply(
                &Input::Receipts { event_id: workload::event_id(0), receipts: vec![r] },
                wall,
                Some(Duration::ZERO),
            );
            let after = &e.state.commands[&cid];
            if before.state.is_terminal() || seq <= before.state.last_seq() {
                prop_assert_eq!(&after.state, &before.state);
                prop_assert_eq!(&after.last_receipt, &before.last_receipt);
            } else {
                prop_assert!(after.state.rank() >= before.state.rank());
            }
        }
    }

    /// Every live command is terminal once its deadline passed.
    #[test]
    fn deadlines_always_end_commands(ops in proptest::collection::vec(arb_op(), 0..60)) {
        let mut ops = ops;
        ops.push(Op::Advance(70_000));
        ops.push(Op::Advance(70_000));
        let (e, _, _) = run(&ops);
        for r in e.state.commands.values() {
            prop_assert!(r.state.is_terminal(), "{:?}", r.state);
        }
    }
}

// ---- VEN machine -----------------------------------------------------------------

#[derive(Debug, Clone)]
enum VOp {
    Setpoint(usize, i8),
    Delete(usize),
    Ack(bool),
    Heartbeat,
    Advance(u64),
}

fn arb_vop() -> impl Strategy<Value = VOp> {
    prop_oneof![
        (0usize..4, -20i8..20).prop_map(|(i, kw)| VOp::Setpoint(i, kw)),
        (0usize..4).prop_map(VOp::Delete),
        any::<bool>().prop_map(VOp::Ack),
        Just(VOp::Heartbeat),
        (1u64..20_000).prop_map(VOp::Advance),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// VEN invariants: receipt seq strictly increases per command, nothing is
    /// installed while the link is down, every command ends in a terminal
    /// receipt or a pending STOP once its deadline passed.
    #[test]
    fn ven_invariants(ops in proptest::collection::vec(arb_vop(), 0..80)) {
        let spec = EvseSpec { name: "e".into(), station: "S".into(), mode: EvseMode::V2g, min_active_kw: 0.0 };
        let mut v = VenSafety::new(VenConfig::default(), vec![spec]);
        let base = workload::base_wall();
        let mut tick = Duration::ZERO;
        let mut hb = 0;
        let mut seqs: BTreeMap<String, u32> = BTreeMap::new();
        let live = EvseLive { transaction_id: Some("tx".into()), controllable: true, v2g_consent: true,
            charge_available_kw: 22.0, discharge_available_kw: 22.0, ..EvseLive::default() };
        v.handle(VenInput::Live { evse: "e".into(), live }, base, tick);
        for op in ops {
            let wall = base + chrono::Duration::from_std(tick).unwrap();
            let link_up = v.link() == cems_oadr31c::ven::LinkState::Up;
            let actions = match op {
                VOp::Advance(ms) => { tick += Duration::from_millis(ms); let w = base + chrono::Duration::from_std(tick).unwrap(); v.on_timers(w, tick) }
                VOp::Heartbeat => { hb += 1; v.handle(VenInput::Heartbeat { seq: hb, at: wall, epoch: String::new() }, wall, tick) }
                VOp::Ack(ok) => v.handle(VenInput::OcppAck { resource: "e".into(), accepted: ok }, wall, tick),
                VOp::Delete(i) => v.handle(VenInput::EventDeleted { event_id: format!("e{i}") }, wall, tick),
                VOp::Setpoint(i, kw) => {
                    let mut body = serde_json::json!({
                        "programID": "p", "eventName": "n", "targets": ["x-cems:evse:e"],
                        "intervalPeriod": {"start": wall.to_rfc3339(), "duration": "PT20S"},
                        "intervals": [{"id": 0, "payloads": [
                            {"type": "X_CEMS_COMMAND_ID", "values": [workload::command_id(i)]},
                            {"type": "X_CEMS_TRANSACTION_ID", "values": ["tx"]},
                            {"type": "X_CEMS_SETPOINT_KW", "values": [kw as f64]},
                            {"type": "X_CEMS_FALLBACK", "values": ["STOP"]}]}]});
                    body["priority"] = serde_json::json!(i as i64);
                    v.handle(VenInput::Event { event_id: format!("e{i}"), body }, wall, tick)
                }
            };
            for a in &actions {
                match a {
                    VenAction::Receipt { receipt, .. } => {
                        let prev = seqs.insert(receipt.command_id.clone(), receipt.seq).unwrap_or(0);
                        // A duplicate replays the very same receipt (VEN-13).
                        prop_assert!(receipt.seq >= prev);
                    }
                    VenAction::SetProfile { kw, .. } if *kw != 0.0 => prop_assert!(link_up, "installed while link down"),
                    _ => {}
                }
            }
        }
        // Drain: past every deadline nothing is active.
        tick += Duration::from_secs(120);
        let w = base + chrono::Duration::from_std(tick).unwrap();
        v.on_timers(w, tick);
        prop_assert_eq!(v.active_command_count(), 0);
    }
}
