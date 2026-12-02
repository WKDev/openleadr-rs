// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! VEN-side fail-safe state machine (spec §6.3-§6.7, §6A.4, §8.1, §13.6).
//!
//! Base-version independent: a 3.0.1 or 3.1.0 transport feeds the same inputs.
//! Pure and deterministic like the VTN engine: `wall` for wire timestamps and
//! one-time deadline conversion, `tick` (monotonic) for every timer. The
//! caller persists [`VenSafety::persist`] before executing the returned
//! actions (write-ahead).

use crate::{
    cap::{self, CapFit, EffectiveCap},
    command::{
        ClampPolicy, CommandEnvelope, CommandKind, EventClass, ReleaseTo, SetpointCommand,
        StationCapCommand, classify,
    },
    profile::ProgramRules,
    receipt::{ReasonCode, Receipt, ReceiptState},
    target::EvseMode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

pub type Tick = Duration;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct VenConfig {
    pub liveness_timeout: Duration,
    pub heartbeat_future_tolerance: Duration,
    pub heartbeat_max_age: Duration,
    pub stop_retry: Duration,
    pub ack_overdue_max: Duration,
    pub rules: ProgramRules,
}

impl Default for VenConfig {
    fn default() -> Self {
        Self {
            liveness_timeout: Duration::from_secs(30),
            heartbeat_future_tolerance: Duration::from_secs(5),
            heartbeat_max_age: Duration::from_secs(30),
            stop_retry: Duration::from_secs(1),
            ack_overdue_max: Duration::from_secs(10),
            rules: ProgramRules::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvseSpec {
    pub name: String,
    pub station: String,
    pub mode: EvseMode,
    pub min_active_kw: f64,
}

/// Live session view the CSMS keeps for one EVSE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvseLive {
    pub connected: bool,
    pub faulted: bool,
    pub transaction_id: Option<String>,
    pub controllable: bool,
    pub v2g_consent: bool,
    pub charge_available_kw: f64,
    pub discharge_available_kw: f64,
    /// Measured power, GEN_POSITIVE.
    pub power_kw: f64,
    /// Max discharge allowed by the SoC/departure energy budget until the deadline.
    pub v2g_budget_kw: Option<f64>,
}

impl Default for EvseLive {
    fn default() -> Self {
        Self {
            connected: true,
            faulted: false,
            transaction_id: None,
            controllable: false,
            v2g_consent: false,
            charge_available_kw: 0.0,
            discharge_available_kw: 0.0,
            power_kw: 0.0,
            v2g_budget_kw: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum VenInput {
    /// Heartbeat event created/updated (3.1 UPDATE or 3.0.1 PUT notification, or poll).
    Heartbeat {
        seq: i64,
        at: DateTime<Utc>,
        /// `X_CEMS_HEARTBEAT_EPOCH` ("" when absent).
        epoch: String,
    },
    /// Event created (3.1 CREATE / 3.0.1 POST, or first seen by polling). 3.1 shape.
    Event {
        event_id: String,
        body: Value,
    },
    EventDeleted {
        event_id: String,
    },
    /// OCPP acknowledgement of the latest profile on an EVSE.
    OcppAck {
        resource: String,
        accepted: bool,
    },
    Live {
        evse: String,
        live: EvseLive,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum VenAction {
    SetProfile {
        evse: String,
        kw: f64,
    },
    /// Fallback STOP (0 kW). Repeated every `stop_retry` until acknowledged.
    StopProfile {
        evse: String,
    },
    Release {
        evse: String,
        to: ReleaseTo,
    },
    ApplyCap {
        station: String,
        cap: EffectiveCap,
    },
    ReleaseCap {
        station: String,
    },
    Receipt {
        event_id: String,
        receipt: Receipt,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkState {
    NeverSeen,
    Up,
    Lost,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum AfterStop {
    Expired,
    Cancelled(ReasonCode),
    Quiet,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct StopPending {
    command_id: String,
    event_id: String,
    after: AfterStop,
    release_to: ReleaseTo,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ActiveCommand {
    event_id: String,
    envelope: CommandEnvelope,
    sp: SetpointCommand,
    applied_kw: f64,
    state: ReceiptState,
    acked: bool,
    issued_wall: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ActiveCap {
    event_id: String,
    envelope: CommandEnvelope,
    cap: StationCapCommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Timer {
    Liveness,
    Deadline,
    CapDeadline,
    AckOverdue,
    StopRetry,
}

/// Persisted VEN state (restored after a restart).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VenPersist {
    commands: BTreeMap<String, ActiveCommand>,
    caps: BTreeMap<String, ActiveCap>,
    seen: BTreeMap<String, (String, String)>,
    seq: BTreeMap<String, u32>,
    last_receipt: BTreeMap<String, Receipt>,
}

#[derive(Debug, Clone)]
pub struct VenSafety {
    cfg: VenConfig,
    evses: BTreeMap<String, (EvseSpec, EvseLive)>,
    p: VenPersist,
    by_evse: BTreeMap<String, String>,
    stop_pending: BTreeMap<String, StopPending>,
    link: LinkState,
    /// Last accepted heartbeat: (epoch, seq, at).
    last_hb: Option<(String, i64, DateTime<Utc>)>,
    timers: BTreeSet<(Tick, Timer, String)>,
}

fn after(tick: Tick, wall: DateTime<Utc>, at: DateTime<Utc>) -> Tick {
    tick + (at - wall).to_std().unwrap_or(Duration::ZERO)
}

fn command_id_of(body: &Value) -> Option<String> {
    body.get("intervals")?
        .as_array()?
        .iter()
        .find_map(|i| crate::dictionary::find_str(i.get("payloads")?, "X_CEMS_COMMAND_ID"))
        .map(str::to_string)
}

impl VenSafety {
    pub fn new(cfg: VenConfig, evses: Vec<EvseSpec>) -> Self {
        Self {
            cfg,
            evses: evses
                .into_iter()
                .map(|s| (s.name.clone(), (s, EvseLive::default())))
                .collect(),
            p: VenPersist::default(),
            by_evse: BTreeMap::new(),
            stop_pending: BTreeMap::new(),
            link: LinkState::NeverSeen,
            last_hb: None,
            timers: BTreeSet::new(),
        }
    }

    pub fn link(&self) -> LinkState {
        self.link
    }

    pub fn persist(&self) -> VenPersist {
        self.p.clone()
    }

    pub fn active_command_count(&self) -> usize {
        self.p.commands.len()
    }

    pub fn active_cap_count(&self) -> usize {
        self.p.caps.len()
    }

    pub fn is_stop_pending(&self, evse: &str) -> bool {
        self.stop_pending.contains_key(evse)
    }

    pub fn next_timer(&self) -> Option<Tick> {
        self.timers.first().map(|(t, _, _)| *t)
    }

    fn set_timer(&mut self, at: Tick, t: Timer, key: &str) {
        self.timers.retain(|(_, tt, k)| !(*tt == t && k == key));
        self.timers.insert((at, t, key.to_string()));
    }

    fn clear_timer(&mut self, t: Timer, key: &str) {
        self.timers.retain(|(_, tt, k)| !(*tt == t && k == key));
    }

    fn next_seq(&mut self, command_id: &str) -> u32 {
        let s = self.p.seq.entry(command_id.to_string()).or_insert(0);
        *s += 1;
        *s
    }

    fn receipt(
        &mut self,
        out: &mut Vec<VenAction>,
        event_id: &str,
        resource: &str,
        command_id: &str,
        state: ReceiptState,
        f: impl FnOnce(&mut Receipt),
    ) {
        let seq = self.next_seq(command_id);
        let mut r = Receipt::new(resource, command_id, seq, state);
        f(&mut r);
        self.p
            .last_receipt
            .insert(command_id.to_string(), r.clone());
        out.push(VenAction::Receipt {
            event_id: event_id.to_string(),
            receipt: r,
        });
    }

    fn reject(
        &mut self,
        out: &mut Vec<VenAction>,
        event_id: &str,
        resource: &str,
        command_id: &str,
        code: ReasonCode,
        detail: Option<&str>,
    ) {
        self.receipt(
            out,
            event_id,
            resource,
            command_id,
            ReceiptState::Rejected,
            |r| {
                r.reason_code = Some(code);
                r.reason_detail = detail.map(|d| d.chars().take(128).collect());
            },
        );
    }

    /// Station cap currently in force (minimum per direction).
    pub fn effective_cap(&self, station: &str) -> EffectiveCap {
        cap::effective(
            self.p
                .caps
                .values()
                .filter(|c| c.cap.station == station)
                .map(|c| (c.cap.import_cap_kw, c.cap.export_cap_kw)),
        )
    }

    /// Sum of every other EVSE of the station: commanded EVSEs at their applied
    /// value, the rest at measured power.
    fn others_kw(&self, station: &str, except: &str) -> f64 {
        self.evses
            .iter()
            .filter(|(n, (s, _))| s.station == station && n.as_str() != except)
            .map(|(n, (_, live))| {
                self.by_evse
                    .get(n)
                    .and_then(|c| self.p.commands.get(c))
                    .map(|c| c.applied_kw)
                    .unwrap_or(live.power_kw)
            })
            .sum()
    }

    /// Flexibility offer `(charge, discharge)` for one EVSE reflecting cap headroom (§6A.2, CAP-V10).
    pub fn flex_offer(&self, evse: &str) -> Option<(f64, f64)> {
        let (spec, live) = self.evses.get(evse)?;
        if self.link != LinkState::Up {
            return Some((0.0, 0.0));
        }
        let cap = self.effective_cap(&spec.station);
        let (ch, dis) = cap::headroom(self.others_kw(&spec.station, evse), cap);
        let charge = ch.map_or(live.charge_available_kw, |h| {
            live.charge_available_kw.min(h)
        });
        let mut discharge = dis.map_or(live.discharge_available_kw, |h| {
            live.discharge_available_kw.min(h)
        });
        if spec.mode == EvseMode::ChargeOnly {
            discharge = 0.0;
        }
        Some((charge, discharge))
    }

    pub fn handle(&mut self, input: VenInput, wall: DateTime<Utc>, tick: Tick) -> Vec<VenAction> {
        let mut out = Vec::new();
        match input {
            VenInput::Heartbeat { seq, at, epoch } => {
                self.on_heartbeat(&epoch, seq, at, wall, tick)
            }
            VenInput::Event { event_id, body } => {
                self.on_event(&mut out, event_id, &body, wall, tick)
            }
            VenInput::EventDeleted { event_id } => self.on_deleted(&mut out, &event_id, wall, tick),
            VenInput::OcppAck { resource, accepted } => {
                self.on_ack(&mut out, &resource, accepted, wall)
            }
            VenInput::Live { evse, live } => {
                let mut ended = false;
                if let Some(e) = self.evses.get_mut(&evse) {
                    ended =
                        e.1.transaction_id.is_some() && e.1.transaction_id != live.transaction_id;
                    e.1 = live;
                }
                if ended && let Some(cmd) = self.by_evse.get(&evse).cloned() {
                    self.end_command(
                        &mut out,
                        &cmd,
                        AfterStop::Cancelled(ReasonCode::SessionEnded),
                        wall,
                        tick,
                        true,
                    );
                }
            }
        }
        out
    }

    fn on_heartbeat(
        &mut self,
        epoch: &str,
        seq: i64,
        at: DateTime<Utc>,
        wall: DateTime<Utc>,
        tick: Tick,
    ) {
        let future =
            chrono::Duration::from_std(self.cfg.heartbeat_future_tolerance).unwrap_or_default();
        let max_age = chrono::Duration::from_std(self.cfg.heartbeat_max_age).unwrap_or_default();
        if at > wall + future || wall - at > max_age {
            return; // VEN-20: invalid heartbeat time, liveness not refreshed.
        }
        // The heartbeat time must move forward. Within one epoch the seq must
        // also increase; a new epoch (the producer restarted and its counter
        // began again) needs only the newer time, so an old epoch cannot be
        // replayed and a persisted high seq cannot lock liveness out.
        if let Some((last_epoch, last_seq, last_at)) = &self.last_hb {
            let fresh = at > *last_at && (last_epoch != epoch || seq > *last_seq);
            if !fresh {
                return; // regressing or replayed heartbeat ignored
            }
        }
        self.last_hb = Some((epoch.to_string(), seq, at));
        self.link = LinkState::Up;
        self.set_timer(tick + self.cfg.liveness_timeout, Timer::Liveness, "");
    }

    fn on_event(
        &mut self,
        out: &mut Vec<VenAction>,
        event_id: String,
        body: &Value,
        wall: DateTime<Utc>,
        tick: Tick,
    ) {
        let env = match classify(body, &self.cfg.rules, wall) {
            Ok(EventClass::Command(env)) => *env,
            Ok(EventClass::Heartbeat {
                seq: Some(seq),
                at: Some(at),
                epoch,
            }) => {
                self.on_heartbeat(&epoch, seq, at, wall, tick);
                return;
            }
            // §13.1-5: never execute control without the C3 envelope.
            Ok(
                EventClass::BareControl
                | EventClass::Plain
                | EventClass::FlexRequest
                | EventClass::Heartbeat { .. },
            ) => return,
            Err(e) => {
                if let Some(cid) = command_id_of(body) {
                    let resource = body
                        .get("targets")
                        .and_then(|t| t.get(0))
                        .and_then(Value::as_str)
                        .map(|t| crate::target::CemsTarget::parse(t).value_301())
                        .unwrap_or_default();
                    self.reject(out, &event_id, &resource, &cid, e.reason, Some(&e.detail));
                }
                return;
            }
        };
        let resource = env.kind.target().value_301();
        // VEN-13 / VEN-14: idempotency by command id.
        if let Some((fp, first_event)) = self.p.seen.get(&env.command_id).cloned() {
            if fp == env.fingerprint() {
                if let Some(r) = self.p.last_receipt.get(&env.command_id).cloned() {
                    out.push(VenAction::Receipt {
                        event_id: first_event,
                        receipt: r,
                    });
                }
            } else {
                self.reject(
                    out,
                    &event_id,
                    &resource,
                    &env.command_id,
                    ReasonCode::IdConflict,
                    None,
                );
            }
            return;
        }
        self.p.seen.insert(
            env.command_id.clone(),
            (env.fingerprint(), event_id.clone()),
        );
        match env.kind.clone() {
            CommandKind::Setpoint(sp) => self.on_setpoint(out, event_id, env, sp, wall, tick),
            CommandKind::StationCap(c) => self.on_cap(out, event_id, env, c, wall, tick),
        }
    }

    /// §6.3 acceptance: returns the value to install and an optional detail.
    fn judge(
        &self,
        env: &CommandEnvelope,
        sp: &SetpointCommand,
    ) -> Result<(f64, Option<&'static str>), ReasonCode> {
        use ReasonCode as R;
        let (spec, live) = self.evses.get(&sp.evse).ok_or(R::UnknownResource)?;
        if self.link != LinkState::Up {
            return Err(R::VppLinkLost);
        }
        if self.stop_pending.contains_key(&sp.evse) {
            return Err(R::StopPending);
        }
        if live.faulted {
            return Err(R::ChargerFaulted);
        }
        if !live.connected {
            return Err(R::Disconnected);
        }
        let Some(tx) = &live.transaction_id else {
            return Err(R::NoSession);
        };
        if *tx != sp.transaction_id {
            return Err(R::SessionMismatch);
        }
        if !live.controllable {
            return Err(R::NoConsent);
        }
        if let Some(active) = self
            .by_evse
            .get(&sp.evse)
            .and_then(|c| self.p.commands.get(c))
        {
            let replaces = env.supersedes.as_deref() == Some(active.event_id.as_str());
            let higher =
                env.priority.unwrap_or(i64::MAX) < active.envelope.priority.unwrap_or(i64::MAX);
            if !replaces && !higher {
                return Err(if sp.setpoint_kw > 0.0 || active.sp.setpoint_kw > 0.0 {
                    R::V2gCommandInProgress
                } else {
                    R::Priority
                });
            }
        }
        let kw = sp.setpoint_kw;
        let mut applied = kw;
        let mut detail = None;
        if kw > 0.0 {
            if spec.mode == EvseMode::ChargeOnly {
                return Err(R::DischargeLimit);
            }
            if !live.v2g_consent {
                return Err(R::NoConsent);
            }
            let excess = kw - live.discharge_available_kw;
            if excess > 0.0 {
                let tol = (0.05 * live.discharge_available_kw).max(0.5);
                if excess > tol || sp.clamp_policy == ClampPolicy::Reject {
                    return Err(R::DischargeLimit);
                }
                applied = live.discharge_available_kw;
            }
        } else if kw < 0.0 {
            let excess = -kw - live.charge_available_kw;
            if excess > 0.0 {
                let tol = (0.05 * live.charge_available_kw).max(0.5);
                if excess > tol || sp.clamp_policy == ClampPolicy::Reject {
                    return Err(R::ChargeLimit);
                }
                applied = -live.charge_available_kw;
            }
        }
        if applied != 0.0 && applied.abs() < spec.min_active_kw {
            return Err(R::BelowMinActive);
        }
        if applied > 0.0 && live.v2g_budget_kw.is_some_and(|b| applied > b) {
            return Err(R::V2gEnergyBudget);
        }
        // Station cap always wins, without the 5 % tolerance (§6A.5).
        match cap::fit_setpoint(
            applied,
            self.others_kw(&spec.station, &sp.evse),
            self.effective_cap(&spec.station),
        ) {
            CapFit::Fits => {}
            CapFit::Clamped { applied_kw } => {
                applied = applied_kw;
                detail = Some("STATION_CAP");
            }
            CapFit::NoHeadroom => return Err(R::StationCap),
        }
        Ok((applied, detail))
    }

    fn on_setpoint(
        &mut self,
        out: &mut Vec<VenAction>,
        event_id: String,
        env: CommandEnvelope,
        sp: SetpointCommand,
        wall: DateTime<Utc>,
        tick: Tick,
    ) {
        let (applied, detail) = match self.judge(&env, &sp) {
            Err(code) => return self.reject(out, &event_id, &sp.evse, &env.command_id, code, None),
            Ok(v) => v,
        };
        if let Some(old_cmd) = self.by_evse.remove(&sp.evse)
            && let Some(old) = self.p.commands.remove(&old_cmd)
        {
            self.clear_timer(Timer::Deadline, &old_cmd);
            self.clear_timer(Timer::AckOverdue, &old_cmd);
            let by = event_id.clone();
            self.receipt(
                out,
                &old.event_id,
                &sp.evse,
                &old_cmd,
                ReceiptState::Superseded,
                |r| r.superseded_by = Some(by),
            );
        }
        let state = if applied != sp.setpoint_kw {
            ReceiptState::Clamped
        } else {
            ReceiptState::Accepted
        };
        out.push(VenAction::SetProfile {
            evse: sp.evse.clone(),
            kw: applied,
        });
        let requested = sp.setpoint_kw;
        self.receipt(out, &event_id, &sp.evse, &env.command_id, state, |r| {
            r.accepted_at = Some(wall);
            r.applied_kw = Some(applied);
            if state == ReceiptState::Clamped {
                r.requested_kw = Some(requested);
                r.reason_detail = detail.map(str::to_string);
            }
        });
        let overdue = (env.duration() / 2).min(self.cfg.ack_overdue_max);
        self.set_timer(
            after(tick, wall, env.deadline),
            Timer::Deadline,
            &env.command_id,
        );
        self.set_timer(tick + overdue, Timer::AckOverdue, &env.command_id);
        self.by_evse.insert(sp.evse.clone(), env.command_id.clone());
        self.p.commands.insert(
            env.command_id.clone(),
            ActiveCommand {
                event_id,
                envelope: env,
                sp,
                applied_kw: applied,
                state,
                acked: false,
                issued_wall: wall,
            },
        );
    }

    fn on_cap(
        &mut self,
        out: &mut Vec<VenAction>,
        event_id: String,
        env: CommandEnvelope,
        c: StationCapCommand,
        wall: DateTime<Utc>,
        tick: Tick,
    ) {
        if !self.evses.values().any(|(s, _)| s.station == c.station) {
            return self.reject(
                out,
                &event_id,
                &c.station,
                &env.command_id,
                ReasonCode::UnknownResource,
                None,
            );
        }
        if let Some(old_event) = &env.supersedes
            && let Some(old_cmd) = self
                .p
                .caps
                .iter()
                .find(|(_, a)| &a.event_id == old_event)
                .map(|(k, _)| k.clone())
            && let Some(old) = self.p.caps.remove(&old_cmd)
        {
            self.clear_timer(Timer::CapDeadline, &old_cmd);
            let by = event_id.clone();
            self.receipt(
                out,
                &old.event_id,
                &c.station,
                &old_cmd,
                ReceiptState::Superseded,
                |r| r.superseded_by = Some(by),
            );
        }
        self.set_timer(
            after(tick, wall, env.deadline),
            Timer::CapDeadline,
            &env.command_id,
        );
        let station = c.station.clone();
        let cid = env.command_id.clone();
        self.p.caps.insert(
            cid.clone(),
            ActiveCap {
                event_id: event_id.clone(),
                envelope: env,
                cap: c,
            },
        );
        let eff = self.effective_cap(&station);
        out.push(VenAction::ApplyCap {
            station: station.clone(),
            cap: eff,
        });
        self.receipt(
            out,
            &event_id,
            &station,
            &cid,
            ReceiptState::Accepted,
            |r| r.accepted_at = Some(wall),
        );
        self.reclamp_station(out, &station);
    }

    /// Reports that the CSMS can only hold a looser cap than requested (CAP-V08):
    /// CLAMPED with the achievable values.
    pub fn cap_clamped(
        &mut self,
        cap_event_id: &str,
        applied_import_kw: Option<f64>,
        applied_export_kw: Option<f64>,
        detail: &str,
    ) -> Vec<VenAction> {
        let mut out = Vec::new();
        if let Some((cid, station)) = self
            .p
            .caps
            .iter()
            .find(|(_, c)| c.event_id == cap_event_id)
            .map(|(k, c)| (k.clone(), c.cap.station.clone()))
        {
            self.receipt(
                &mut out,
                cap_event_id,
                &station,
                &cid,
                ReceiptState::Clamped,
                |r| {
                    r.applied_import_cap_kw = applied_import_kw;
                    r.applied_export_cap_kw = applied_export_kw;
                    r.reason_detail = Some(detail.to_string());
                },
            );
        }
        out
    }

    /// Re-fits active EVSE commands of a station under a tighter cap (CLAMPED STATION_CAP).
    fn reclamp_station(&mut self, out: &mut Vec<VenAction>, station: &str) {
        let cap = self.effective_cap(station);
        let cmds: Vec<String> = self
            .p
            .commands
            .iter()
            .filter(|(_, c)| {
                self.evses
                    .get(&c.sp.evse)
                    .is_some_and(|(s, _)| s.station == station)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for cid in cmds {
            let (evse, applied) = {
                let c = &self.p.commands[&cid];
                (c.sp.evse.clone(), c.applied_kw)
            };
            let new_kw = match cap::fit_setpoint(applied, self.others_kw(station, &evse), cap) {
                CapFit::Fits => continue,
                CapFit::Clamped { applied_kw } => applied_kw,
                CapFit::NoHeadroom => 0.0,
            };
            let (event_id, requested) = {
                let c = self.p.commands.get_mut(&cid).expect("present");
                c.applied_kw = new_kw;
                c.state = ReceiptState::Clamped;
                (c.event_id.clone(), c.sp.setpoint_kw)
            };
            out.push(VenAction::SetProfile {
                evse: evse.clone(),
                kw: new_kw,
            });
            self.receipt(out, &event_id, &evse, &cid, ReceiptState::Clamped, |r| {
                r.requested_kw = Some(requested);
                r.applied_kw = Some(new_kw);
                r.reason_detail = Some("STATION_CAP".into());
            });
        }
    }

    /// Ends an EVSE command with a fallback STOP.
    fn end_command(
        &mut self,
        out: &mut Vec<VenAction>,
        command_id: &str,
        after_stop: AfterStop,
        wall: DateTime<Utc>,
        tick: Tick,
        immediate_receipt: bool,
    ) {
        let Some(c) = self.p.commands.remove(command_id) else {
            return;
        };
        self.by_evse.remove(&c.sp.evse);
        self.clear_timer(Timer::Deadline, command_id);
        self.clear_timer(Timer::AckOverdue, command_id);
        out.push(VenAction::StopProfile {
            evse: c.sp.evse.clone(),
        });
        self.set_timer(tick + self.cfg.stop_retry, Timer::StopRetry, &c.sp.evse);
        let mut deferred = after_stop.clone();
        if immediate_receipt && let AfterStop::Cancelled(code) = after_stop {
            self.receipt(
                out,
                &c.event_id,
                &c.sp.evse,
                command_id,
                ReceiptState::Cancelled,
                |r| {
                    r.reason_code = Some(code);
                    r.ended_at = Some(wall);
                },
            );
            deferred = AfterStop::Quiet;
        }
        self.stop_pending.insert(
            c.sp.evse.clone(),
            StopPending {
                command_id: command_id.to_string(),
                event_id: c.event_id,
                after: deferred,
                release_to: c.sp.release_to,
            },
        );
    }

    fn on_deleted(
        &mut self,
        out: &mut Vec<VenAction>,
        event_id: &str,
        wall: DateTime<Utc>,
        tick: Tick,
    ) {
        if let Some(cid) = self
            .p
            .commands
            .iter()
            .find(|(_, c)| c.event_id == event_id)
            .map(|(k, _)| k.clone())
        {
            self.end_command(
                out,
                &cid,
                AfterStop::Cancelled(ReasonCode::VtnCancelled),
                wall,
                tick,
                true,
            );
        }
        if let Some(cid) = self
            .p
            .caps
            .iter()
            .find(|(_, c)| c.event_id == event_id)
            .map(|(k, _)| k.clone())
        {
            self.end_cap(out, &cid, ReceiptState::Cancelled, wall);
        }
    }

    fn end_cap(
        &mut self,
        out: &mut Vec<VenAction>,
        command_id: &str,
        state: ReceiptState,
        wall: DateTime<Utc>,
    ) {
        let Some(c) = self.p.caps.remove(command_id) else {
            return;
        };
        self.clear_timer(Timer::CapDeadline, command_id);
        let station = c.cap.station.clone();
        let eff = self.effective_cap(&station);
        out.push(if eff.is_unbounded() {
            VenAction::ReleaseCap {
                station: station.clone(),
            }
        } else {
            VenAction::ApplyCap {
                station: station.clone(),
                cap: eff,
            }
        });
        self.receipt(out, &c.event_id, &station, command_id, state, |r| {
            r.ended_at = Some(wall);
            if state == ReceiptState::Cancelled {
                r.reason_code = Some(ReasonCode::VtnCancelled);
            }
        });
    }

    fn on_ack(
        &mut self,
        out: &mut Vec<VenAction>,
        resource: &str,
        accepted: bool,
        wall: DateTime<Utc>,
    ) {
        if let Some(stop) = self.stop_pending.get(resource).cloned() {
            if !accepted {
                return; // keep retrying the STOP (VEN-16)
            }
            self.stop_pending.remove(resource);
            self.clear_timer(Timer::StopRetry, resource);
            match stop.after {
                AfterStop::Expired => {
                    self.receipt(
                        out,
                        &stop.event_id,
                        resource,
                        &stop.command_id,
                        ReceiptState::Expired,
                        |r| {
                            r.ended_at = Some(wall);
                            r.fallback_ack_at = Some(wall);
                        },
                    );
                    out.push(VenAction::Release {
                        evse: resource.to_string(),
                        to: stop.release_to,
                    });
                }
                AfterStop::Cancelled(code) => {
                    self.receipt(
                        out,
                        &stop.event_id,
                        resource,
                        &stop.command_id,
                        ReceiptState::Cancelled,
                        |r| {
                            r.reason_code = Some(code);
                            r.ended_at = Some(wall);
                            r.fallback_ack_at = Some(wall);
                        },
                    );
                }
                AfterStop::Quiet => {}
            }
            return;
        }
        let Some(cid) = self.by_evse.get(resource).cloned() else {
            return;
        };
        let Some(c) = self.p.commands.get_mut(&cid) else {
            return;
        };
        if c.acked {
            return;
        }
        if !accepted {
            let event_id = c.event_id.clone();
            self.p.commands.remove(&cid);
            self.by_evse.remove(resource);
            self.clear_timer(Timer::Deadline, &cid);
            self.clear_timer(Timer::AckOverdue, &cid);
            return self.reject(
                out,
                &event_id,
                resource,
                &cid,
                ReasonCode::OcppRejected,
                None,
            );
        }
        c.acked = true;
        let (event_id, state, applied, issued) =
            (c.event_id.clone(), c.state, c.applied_kw, c.issued_wall);
        self.clear_timer(Timer::AckOverdue, &cid);
        self.receipt(out, &event_id, resource, &cid, state, |r| {
            r.applied_kw = Some(applied);
            r.ocpp_ack_at = Some(wall);
            r.ocpp_ack_latency_ms = Some((wall - issued).num_milliseconds().max(0));
        });
    }

    /// Fires every timer due at `tick`.
    pub fn on_timers(&mut self, wall: DateTime<Utc>, tick: Tick) -> Vec<VenAction> {
        let mut out = Vec::new();
        while let Some((at, t, key)) = self.timers.first().cloned() {
            if at > tick {
                break;
            }
            self.timers.remove(&(at, t, key.clone()));
            match t {
                Timer::Liveness => {
                    // VEN-19: link lost -> every VPP command STOPs; caps are held (CAP-V06).
                    self.link = LinkState::Lost;
                    let cmds: Vec<String> = self.p.commands.keys().cloned().collect();
                    for cid in cmds {
                        self.end_command(
                            &mut out,
                            &cid,
                            AfterStop::Cancelled(ReasonCode::VppLinkLost),
                            wall,
                            tick,
                            true,
                        );
                    }
                }
                Timer::Deadline => {
                    self.end_command(&mut out, &key, AfterStop::Expired, wall, tick, false)
                }
                Timer::CapDeadline => self.end_cap(&mut out, &key, ReceiptState::Expired, wall),
                Timer::AckOverdue => {
                    if let Some(c) = self.p.commands.get(&key).filter(|c| !c.acked).cloned() {
                        self.receipt(&mut out, &c.event_id, &c.sp.evse, &key, c.state, |r| {
                            r.applied_kw = Some(c.applied_kw);
                            r.ocpp_ack_overdue = Some(true);
                        });
                    }
                }
                Timer::StopRetry => {
                    if self.stop_pending.contains_key(&key) {
                        out.push(VenAction::StopProfile { evse: key.clone() });
                        self.set_timer(tick + self.cfg.stop_retry, Timer::StopRetry, &key);
                    }
                }
            }
        }
        out
    }

    /// Restart (VEN-24, CAP-V09): active commands are stopped and reported
    /// CANCELLED `RESTART_STOP` after the STOP ack; caps are restored.
    pub fn restart(
        cfg: VenConfig,
        evses: Vec<EvseSpec>,
        persisted: VenPersist,
        wall: DateTime<Utc>,
        tick: Tick,
    ) -> (Self, Vec<VenAction>) {
        let mut s = Self::new(cfg, evses);
        let mut out = Vec::new();
        let commands = persisted.commands.clone();
        let caps = persisted.caps.clone();
        s.p = VenPersist {
            commands: BTreeMap::new(),
            caps: BTreeMap::new(),
            ..persisted
        };
        for (cid, c) in commands {
            s.by_evse.insert(c.sp.evse.clone(), cid.clone());
            s.p.commands.insert(cid.clone(), c);
            s.end_command(
                &mut out,
                &cid,
                AfterStop::Cancelled(ReasonCode::RestartStop),
                wall,
                tick,
                false,
            );
        }
        for (cid, c) in caps {
            let station = c.cap.station.clone();
            let deadline = c.envelope.deadline;
            s.p.caps.insert(cid.clone(), c);
            if deadline <= wall {
                s.end_cap(&mut out, &cid, ReceiptState::Expired, wall);
            } else {
                s.set_timer(after(tick, wall, deadline), Timer::CapDeadline, &cid);
                let eff = s.effective_cap(&station);
                out.push(VenAction::ApplyCap { station, cap: eff });
            }
        }
        (s, out)
    }
}
