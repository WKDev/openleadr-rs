// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! VTN-side OpenADR3.1C engine: command/cap wire state, idempotency,
//! SUPERSEDES, VEN liveness, 72 h retention and a cursor stream for the BL.
//!
//! The engine is pure and deterministic. Time enters only as arguments:
//! `wall` (UTC, used for wire timestamps and to convert absolute deadlines
//! once) and `tick` (monotonic offset that drives every timer). Every state
//! change is an [`Input`] that the runtime journals *before* applying it
//! (write-ahead), so replaying the journal rebuilds the same state, cursors
//! and timers.

use crate::{
    cap::{self, EffectiveCap},
    command::{CommandEnvelope, CommandKind},
    profile::ProgramRules,
    receipt::Receipt,
    wire_state::{TerminalCause, WireInput, WireState},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Duration,
};

/// Monotonic time since the runtime epoch.
pub type Tick = Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineLimits {
    /// Live (non-purged) command and cap records, including in-flight intents.
    pub max_commands: usize,
    /// Stream items kept for cursor resume.
    pub stream_capacity: usize,
    /// Tracked VENs.
    pub max_vens: usize,
}

impl Default for EngineLimits {
    fn default() -> Self {
        Self {
            max_commands: 200_000,
            stream_capacity: 65_536,
            max_vens: 10_000,
        }
    }
}

/// Journaled state changes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Input {
    ProgramRules {
        program_id: String,
        rules: ProgramRules,
    },
    /// Write-ahead intent, recorded before the event is created in storage.
    CommandIntent {
        envelope: CommandEnvelope,
    },
    /// The event exists in storage under `event_id`.
    CommandIssued {
        command_id: String,
        event_id: String,
    },
    /// Storage creation failed or was never confirmed.
    IntentAborted {
        command_id: String,
    },
    Notified {
        event_id: String,
    },
    Receipts {
        event_id: String,
        receipts: Vec<Receipt>,
    },
    EventDeleted {
        event_id: String,
    },
    DeadlineElapsed {
        command_id: String,
    },
    RetentionElapsed {
        command_id: String,
    },
    FlexReport {
        ven: String,
    },
    LivenessLost {
        ven: String,
    },
    HeartbeatUpdated {
        event_id: String,
        seq: i64,
        /// Producer epoch; `seq` increases within one epoch. Absent in
        /// journals written before epochs existed (= empty epoch).
        #[serde(default, skip_serializing_if = "String::is_empty")]
        epoch: String,
    },
    /// Base version a subscription was written in, so that notifications keep
    /// its native shape after a restart (the 3.1 store does not keep it).
    /// `None` = 3.1.0 / deleted.
    SubscriptionVersion {
        subscription_id: String,
        base_version: Option<String>,
    },
}

/// Items streamed to the BL (gRPC `Subscribe`), at-least-once with a cursor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum StreamItem {
    CommandState {
        command_id: String,
        event_id: Option<String>,
        instruction_ref: String,
        state: WireState,
        receipt: Option<Receipt>,
    },
    VenLiveness {
        ven: String,
        alive: bool,
    },
    Purged {
        command_id: String,
        event_id: Option<String>,
    },
}

/// Side effects the runtime executes after the input is journaled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Remove the event object (and its reports) from VTN storage after retention.
    DeleteEvent { event_id: String },
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Applied {
    pub stream: Vec<(u64, StreamItem)>,
    pub effects: Vec<Effect>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueDecision {
    /// Not seen before: journal a `CommandIntent`, create the event, then `CommandIssued`.
    New,
    /// Same id and same body already stored: answer with the existing event.
    Duplicate { event_id: String },
    /// Same id and same body, creation still in flight.
    InFlight,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EngineError {
    #[error("command id {command_id} already used with a different body")]
    IdConflict {
        command_id: String,
        event_id: Option<String>,
    },
    #[error("too many live commands")]
    Overloaded,
    #[error("X_CEMS_SUPERSEDES refers to unknown event {0}")]
    UnknownSupersedes(String),
    #[error("X_CEMS_SUPERSEDES must replace a command of the same kind and target")]
    SupersedesMismatch,
    #[error("heartbeat seq {got} does not increase (last {last})")]
    HeartbeatRegress { last: i64, got: i64 },
    #[error("stream cursor {requested} is older than the oldest retained {oldest}")]
    CursorTooOld { requested: u64, oldest: u64 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandRecord {
    pub envelope: CommandEnvelope,
    pub fingerprint: String,
    pub event_id: Option<String>,
    pub state: WireState,
    pub terminal_at: Option<DateTime<Utc>>,
    pub last_receipt: Option<Receipt>,
}

impl CommandRecord {
    fn in_flight(&self) -> bool {
        self.event_id.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VenLive {
    pub last_flex_wall: DateTime<Utc>,
    pub alive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TimerKind {
    Deadline,
    Retention,
    Liveness,
}

/// Serializable engine state. Timers are derived and rebuilt after replay.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EngineState {
    pub program_rules: BTreeMap<String, ProgramRules>,
    pub commands: BTreeMap<String, CommandRecord>,
    pub by_event: BTreeMap<String, String>,
    pub heartbeats: BTreeMap<String, i64>,
    /// Heartbeat event id -> epoch of the seq in `heartbeats` (absent = "").
    #[serde(default)]
    pub heartbeat_epochs: BTreeMap<String, String>,
    /// Subscription id -> base version it was written in, when not 3.1.0.
    #[serde(default)]
    pub subscription_versions: BTreeMap<String, String>,
    pub vens: BTreeMap<String, VenLive>,
    pub stream: VecDeque<(u64, StreamItem)>,
    pub next_cursor: u64,
}

#[derive(Debug, Clone)]
pub struct VtnEngine {
    pub state: EngineState,
    pub limits: EngineLimits,
    pub default_rules: ProgramRules,
    timers: BTreeSet<(Tick, TimerKind, String)>,
    timer_index: BTreeMap<(TimerKind, String), Tick>,
}

fn after(tick: Tick, wall: DateTime<Utc>, at: DateTime<Utc>) -> Tick {
    // Absolute instant -> monotonic tick, computed once at scheduling time.
    tick + (at - wall).to_std().unwrap_or(Duration::ZERO)
}

impl VtnEngine {
    pub fn new(default_rules: ProgramRules, limits: EngineLimits) -> Self {
        Self {
            state: EngineState::default(),
            limits,
            default_rules,
            timers: BTreeSet::new(),
            timer_index: BTreeMap::new(),
        }
    }

    pub fn from_state(
        state: EngineState,
        default_rules: ProgramRules,
        limits: EngineLimits,
    ) -> Self {
        Self {
            state,
            ..Self::new(default_rules, limits)
        }
    }

    pub fn rules_for(&self, program_id: &str) -> ProgramRules {
        self.state
            .program_rules
            .get(program_id)
            .copied()
            .unwrap_or(self.default_rules)
    }

    // ---- queries (not journaled) -------------------------------------------------

    /// Idempotency and SUPERSEDES checks before anything is written.
    pub fn check_issue(&self, envelope: &CommandEnvelope) -> Result<IssueDecision, EngineError> {
        if let Some(existing) = self.state.commands.get(&envelope.command_id) {
            if existing.fingerprint != envelope.fingerprint() {
                return Err(EngineError::IdConflict {
                    command_id: envelope.command_id.clone(),
                    event_id: existing.event_id.clone(),
                });
            }
            return Ok(match &existing.event_id {
                Some(event_id) => IssueDecision::Duplicate {
                    event_id: event_id.clone(),
                },
                None => IssueDecision::InFlight,
            });
        }
        if self.state.commands.len() >= self.limits.max_commands {
            return Err(EngineError::Overloaded);
        }
        if let Some(old_event) = &envelope.supersedes {
            let old = self
                .state
                .by_event
                .get(old_event)
                .and_then(|c| self.state.commands.get(c))
                .ok_or_else(|| EngineError::UnknownSupersedes(old_event.clone()))?;
            let same = match (&old.envelope.kind, &envelope.kind) {
                (CommandKind::Setpoint(a), CommandKind::Setpoint(b)) => a.evse == b.evse,
                (CommandKind::StationCap(a), CommandKind::StationCap(b)) => a.station == b.station,
                (CommandKind::Setpoint(_), CommandKind::StationCap(_))
                | (CommandKind::StationCap(_), CommandKind::Setpoint(_)) => false,
            };
            if !same {
                return Err(EngineError::SupersedesMismatch);
            }
        }
        Ok(IssueDecision::New)
    }

    /// `seq` must increase within one epoch; a new epoch restarts it.
    pub fn check_heartbeat(
        &self,
        event_id: &str,
        epoch: &str,
        seq: i64,
    ) -> Result<(), EngineError> {
        let same_epoch = self
            .state
            .heartbeat_epochs
            .get(event_id)
            .map_or("", String::as_str)
            == epoch;
        match self.state.heartbeats.get(event_id) {
            Some(&last) if same_epoch && seq <= last => {
                Err(EngineError::HeartbeatRegress { last, got: seq })
            }
            _ => Ok(()),
        }
    }

    pub fn command_for_event(&self, event_id: &str) -> Option<&CommandRecord> {
        self.state
            .by_event
            .get(event_id)
            .and_then(|c| self.state.commands.get(c))
    }

    /// Intents never confirmed (crash between intent and storage write).
    pub fn pending_intents(&self) -> Vec<CommandEnvelope> {
        self.state
            .commands
            .values()
            .filter(|r| r.in_flight())
            .map(|r| r.envelope.clone())
            .collect()
    }

    /// Effective cap for a station over its live cap commands (§6A.2).
    pub fn effective_cap(&self, station: &str) -> EffectiveCap {
        cap::effective(
            self.state
                .commands
                .values()
                .filter(|r| !r.state.is_terminal())
                .filter_map(|r| match &r.envelope.kind {
                    CommandKind::StationCap(c) if c.station == station => {
                        Some((c.import_cap_kw, c.export_cap_kw))
                    }
                    CommandKind::StationCap(_) | CommandKind::Setpoint(_) => None,
                }),
        )
    }

    pub fn read_stream(&self, from: u64) -> Result<Vec<(u64, StreamItem)>, EngineError> {
        let oldest = self
            .state
            .stream
            .front()
            .map(|(c, _)| *c)
            .unwrap_or(self.state.next_cursor);
        if from < oldest && from < self.state.next_cursor {
            return Err(EngineError::CursorTooOld {
                requested: from,
                oldest,
            });
        }
        Ok(self
            .state
            .stream
            .iter()
            .filter(|(c, _)| *c >= from)
            .cloned()
            .collect())
    }

    pub fn next_timer(&self) -> Option<Tick> {
        self.timers.first().map(|(t, _, _)| *t)
    }

    /// Inputs for timers due at `now`. The caller journals and applies them.
    pub fn due(&self, now: Tick) -> Vec<(Tick, Input)> {
        self.timers
            .iter()
            .take_while(|(t, _, _)| *t <= now)
            .map(|(t, kind, key)| {
                let input = match kind {
                    TimerKind::Deadline => Input::DeadlineElapsed {
                        command_id: key.clone(),
                    },
                    TimerKind::Retention => Input::RetentionElapsed {
                        command_id: key.clone(),
                    },
                    TimerKind::Liveness => Input::LivenessLost { ven: key.clone() },
                };
                (*t, input)
            })
            .collect()
    }

    // ---- timers -------------------------------------------------------------------

    fn schedule(&mut self, kind: TimerKind, key: &str, at: Tick) {
        self.cancel(kind, key);
        self.timers.insert((at, kind, key.to_string()));
        self.timer_index.insert((kind, key.to_string()), at);
    }

    fn cancel(&mut self, kind: TimerKind, key: &str) {
        if let Some(at) = self.timer_index.remove(&(kind, key.to_string())) {
            self.timers.remove(&(at, kind, key.to_string()));
        }
    }

    /// Recomputes every timer from state (after replay or a snapshot load).
    pub fn rebuild_timers(&mut self, tick: Tick, wall: DateTime<Utc>) {
        self.timers.clear();
        self.timer_index.clear();
        let mut plan = Vec::new();
        for (id, r) in &self.state.commands {
            let rules = self.rules_for(&r.envelope.program_id);
            match (&r.state, r.terminal_at) {
                (WireState::Purged { .. }, _) => {}
                (s, Some(t)) if s.is_terminal() => plan.push((
                    TimerKind::Retention,
                    id.clone(),
                    after(
                        tick,
                        wall,
                        t + chrono::Duration::from_std(rules.retention).unwrap_or_default(),
                    ),
                )),
                (_, _) => plan.push((
                    TimerKind::Deadline,
                    id.clone(),
                    after(tick, wall, r.envelope.deadline),
                )),
            }
        }
        for (ven, live) in &self.state.vens {
            if live.alive {
                let timeout = chrono::Duration::from_std(self.default_rules.liveness_timeout)
                    .unwrap_or_default();
                plan.push((
                    TimerKind::Liveness,
                    ven.clone(),
                    after(tick, wall, live.last_flex_wall + timeout),
                ));
            }
        }
        for (k, key, at) in plan {
            self.schedule(k, &key, at);
        }
    }

    pub fn timer_count(&self) -> usize {
        self.timers.len()
    }

    // ---- transitions --------------------------------------------------------------

    fn emit(&mut self, out: &mut Applied, item: StreamItem) {
        let cursor = self.state.next_cursor;
        self.state.next_cursor += 1;
        self.state.stream.push_back((cursor, item.clone()));
        while self.state.stream.len() > self.limits.stream_capacity {
            self.state.stream.pop_front();
        }
        out.stream.push((cursor, item));
    }

    fn emit_command(&mut self, out: &mut Applied, command_id: &str, receipt: Option<Receipt>) {
        if let Some(r) = self.state.commands.get(command_id) {
            let item = StreamItem::CommandState {
                command_id: command_id.to_string(),
                event_id: r.event_id.clone(),
                instruction_ref: r.envelope.event_name.clone(),
                state: r.state.clone(),
                receipt,
            };
            self.emit(out, item);
        }
    }

    /// Applies one wire input to a command; returns true if the state changed.
    fn step_command(
        &mut self,
        command_id: &str,
        input: &WireInput,
        wall: DateTime<Utc>,
        tick: Option<Tick>,
    ) -> bool {
        let Some(rec) = self.state.commands.get_mut(command_id) else {
            return false;
        };
        let Ok(next) = rec.state.step(input) else {
            return false;
        };
        let became_terminal = !rec.state.is_terminal() && next.is_terminal();
        rec.state = next;
        if became_terminal {
            rec.terminal_at = Some(wall);
            let program = rec.envelope.program_id.clone();
            let retention = self.rules_for(&program).retention;
            self.cancel(TimerKind::Deadline, command_id);
            if let Some(t) = tick {
                self.schedule(TimerKind::Retention, command_id, t + retention);
            }
        }
        true
    }

    /// Applies a journaled input. `tick == None` during replay (no timer
    /// scheduling; call [`Self::rebuild_timers`] afterwards).
    pub fn apply(&mut self, input: &Input, wall: DateTime<Utc>, tick: Option<Tick>) -> Applied {
        let mut out = Applied::default();
        match input {
            Input::ProgramRules { program_id, rules } => {
                self.state.program_rules.insert(program_id.clone(), *rules);
            }
            Input::CommandIntent { envelope } => {
                if !self.state.commands.contains_key(&envelope.command_id) {
                    self.state.commands.insert(
                        envelope.command_id.clone(),
                        CommandRecord {
                            envelope: envelope.clone(),
                            fingerprint: envelope.fingerprint(),
                            event_id: None,
                            state: WireState::Issued,
                            terminal_at: None,
                            last_receipt: None,
                        },
                    );
                }
            }
            Input::CommandIssued {
                command_id,
                event_id,
            } => {
                let Some(rec) = self.state.commands.get_mut(command_id) else {
                    return out;
                };
                if rec.event_id.is_some() {
                    return out;
                }
                rec.event_id = Some(event_id.clone());
                let deadline = rec.envelope.deadline;
                let supersedes = rec.envelope.supersedes.clone();
                self.state
                    .by_event
                    .insert(event_id.clone(), command_id.clone());
                if let Some(t) = tick {
                    self.schedule(TimerKind::Deadline, command_id, after(t, wall, deadline));
                }
                self.emit_command(&mut out, command_id, None);
                if let Some(old_event) = supersedes
                    && let Some(old_cmd) = self.state.by_event.get(&old_event).cloned()
                    && self.step_command(
                        &old_cmd,
                        &WireInput::SupersededBy(event_id.clone()),
                        wall,
                        tick,
                    )
                {
                    self.emit_command(&mut out, &old_cmd, None);
                }
            }
            Input::IntentAborted { command_id } => {
                if self
                    .state
                    .commands
                    .get(command_id)
                    .is_some_and(CommandRecord::in_flight)
                {
                    self.state.commands.remove(command_id);
                }
            }
            Input::Notified { event_id } => {
                if let Some(cmd) = self.state.by_event.get(event_id).cloned()
                    && self.step_command(&cmd, &WireInput::Notified, wall, tick)
                {
                    self.emit_command(&mut out, &cmd, None);
                }
            }
            Input::Receipts { event_id, receipts } => {
                let Some(cmd) = self.state.by_event.get(event_id).cloned() else {
                    return out;
                };
                // A receipt counts only for the command's own EVSE or station.
                let target = self
                    .state
                    .commands
                    .get(&cmd)
                    .map(|c| match &c.envelope.kind {
                        CommandKind::Setpoint(s) => s.evse.clone(),
                        CommandKind::StationCap(c) => c.station.clone(),
                    });
                for r in receipts
                    .iter()
                    .filter(|r| r.command_id == cmd && Some(&r.resource_name) == target.as_ref())
                {
                    let wi = WireInput::Receipt {
                        seq: r.seq,
                        state: r.state,
                        applied_kw: r.applied_kw,
                        reason: r.reason_code,
                    };
                    if self.step_command(&cmd, &wi, wall, tick) {
                        if let Some(rec) = self.state.commands.get_mut(&cmd) {
                            rec.last_receipt = Some(r.clone());
                        }
                        self.emit_command(&mut out, &cmd, Some(r.clone()));
                    }
                }
            }
            Input::EventDeleted { event_id } => {
                self.state.heartbeats.remove(event_id);
                self.state.heartbeat_epochs.remove(event_id);
                if let Some(cmd) = self.state.by_event.get(event_id).cloned()
                    && self.step_command(&cmd, &WireInput::Deleted, wall, tick)
                {
                    self.emit_command(&mut out, &cmd, None);
                }
            }
            Input::DeadlineElapsed { command_id } => {
                self.cancel(TimerKind::Deadline, command_id);
                if self.step_command(command_id, &WireInput::DeadlineElapsed, wall, tick) {
                    self.emit_command(&mut out, command_id, None);
                }
            }
            Input::RetentionElapsed { command_id } => {
                self.cancel(TimerKind::Retention, command_id);
                if self.step_command(command_id, &WireInput::RetentionElapsed, wall, tick)
                    && let Some(rec) = self.state.commands.remove(command_id)
                {
                    if let Some(e) = &rec.event_id {
                        self.state.by_event.remove(e);
                        out.effects.push(Effect::DeleteEvent {
                            event_id: e.clone(),
                        });
                    }
                    self.emit(
                        &mut out,
                        StreamItem::Purged {
                            command_id: command_id.clone(),
                            event_id: rec.event_id,
                        },
                    );
                }
            }
            Input::FlexReport { ven } => {
                let known = self.state.vens.contains_key(ven);
                if !known && self.state.vens.len() >= self.limits.max_vens {
                    return out;
                }
                let was_alive = self.state.vens.get(ven).is_some_and(|v| v.alive);
                self.state.vens.insert(
                    ven.clone(),
                    VenLive {
                        last_flex_wall: wall,
                        alive: true,
                    },
                );
                if let Some(t) = tick {
                    let timeout = self.default_rules.liveness_timeout;
                    self.schedule(TimerKind::Liveness, ven, t + timeout);
                }
                if !was_alive {
                    self.emit(
                        &mut out,
                        StreamItem::VenLiveness {
                            ven: ven.clone(),
                            alive: true,
                        },
                    );
                }
            }
            Input::LivenessLost { ven } => {
                self.cancel(TimerKind::Liveness, ven);
                if let Some(v) = self.state.vens.get_mut(ven)
                    && v.alive
                {
                    v.alive = false;
                    self.emit(
                        &mut out,
                        StreamItem::VenLiveness {
                            ven: ven.clone(),
                            alive: false,
                        },
                    );
                }
            }
            Input::SubscriptionVersion {
                subscription_id,
                base_version,
            } => match base_version {
                Some(v) => {
                    self.state
                        .subscription_versions
                        .insert(subscription_id.clone(), v.clone());
                }
                None => {
                    self.state.subscription_versions.remove(subscription_id);
                }
            },
            Input::HeartbeatUpdated {
                event_id,
                seq,
                epoch,
            } => {
                let prev = self
                    .state
                    .heartbeat_epochs
                    .get(event_id)
                    .map_or("", String::as_str);
                if prev != epoch {
                    // New producer epoch: the sequence starts again.
                    self.state.heartbeats.insert(event_id.clone(), *seq);
                    if epoch.is_empty() {
                        self.state.heartbeat_epochs.remove(event_id);
                    } else {
                        self.state
                            .heartbeat_epochs
                            .insert(event_id.clone(), epoch.clone());
                    }
                } else {
                    let e = self
                        .state
                        .heartbeats
                        .entry(event_id.clone())
                        .or_insert(*seq);
                    *e = (*e).max(*seq);
                }
            }
        }
        out
    }

    /// Terminal cause of a command, if any (for audit).
    pub fn terminal_cause(&self, command_id: &str) -> Option<&TerminalCause> {
        match &self.state.commands.get(command_id)?.state {
            WireState::Terminal { cause, .. } => Some(cause),
            WireState::Issued
            | WireState::Notified { .. }
            | WireState::Active { .. }
            | WireState::Purged { .. } => None,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        command::{EventClass, classify, tests as ct},
        receipt::ReceiptState,
    };

    pub fn envelope(event: &serde_json::Value) -> CommandEnvelope {
        match classify(event, &ProgramRules::default(), ct::now()).unwrap() {
            EventClass::Command(c) => *c,
            other => panic!("{other:?}"),
        }
    }

    pub fn wall0() -> DateTime<Utc> {
        ct::now()
    }

    fn issue(e: &mut VtnEngine, env: &CommandEnvelope, event_id: &str, tick: Tick) {
        assert_eq!(e.check_issue(env), Ok(IssueDecision::New));
        e.apply(
            &Input::CommandIntent {
                envelope: env.clone(),
            },
            wall0(),
            Some(tick),
        );
        e.apply(
            &Input::CommandIssued {
                command_id: env.command_id.clone(),
                event_id: event_id.into(),
            },
            wall0(),
            Some(tick),
        );
    }

    #[test]
    fn idempotent_issue_and_id_conflict() {
        let mut e = VtnEngine::new(ProgramRules::default(), EngineLimits::default());
        let env = envelope(&ct::setpoint_event(ct::CID, 20.0));
        e.apply(
            &Input::CommandIntent {
                envelope: env.clone(),
            },
            wall0(),
            Some(Tick::ZERO),
        );
        assert_eq!(e.check_issue(&env), Ok(IssueDecision::InFlight));
        e.apply(
            &Input::CommandIssued {
                command_id: ct::CID.into(),
                event_id: "evt-1".into(),
            },
            wall0(),
            Some(Tick::ZERO),
        );
        assert_eq!(
            e.check_issue(&env),
            Ok(IssueDecision::Duplicate {
                event_id: "evt-1".into()
            })
        );
        let other = envelope(&ct::setpoint_event(ct::CID, 21.0));
        assert!(matches!(
            e.check_issue(&other),
            Err(EngineError::IdConflict { .. })
        ));
    }

    #[test]
    fn deadline_then_retention_purges_after_72h() {
        let mut e = VtnEngine::new(ProgramRules::default(), EngineLimits::default());
        let env = envelope(&ct::setpoint_event(ct::CID, 20.0));
        issue(&mut e, &env, "evt-1", Tick::ZERO);
        // Deadline is start(+5s) + 60s after wall0.
        assert_eq!(e.next_timer(), Some(Duration::from_secs(65)));
        let due = e.due(Duration::from_secs(65));
        assert_eq!(due.len(), 1);
        let wall_at = wall0() + chrono::Duration::seconds(65);
        e.apply(&due[0].1, wall_at, Some(Duration::from_secs(65)));
        assert_eq!(
            e.terminal_cause(ct::CID),
            Some(&TerminalCause::DeadlineElapsed)
        );
        // A late EXPIRED receipt is still accepted by storage but changes nothing.
        let mut r = Receipt::new("evse-12-1", ct::CID, 1, ReceiptState::Expired);
        r.ended_at = Some(wall_at);
        let applied = e.apply(
            &Input::Receipts {
                event_id: "evt-1".into(),
                receipts: vec![r],
            },
            wall_at,
            Some(Duration::from_secs(66)),
        );
        assert!(applied.stream.is_empty());
        let retention_at = Duration::from_secs(65 + 72 * 3600);
        assert_eq!(e.next_timer(), Some(retention_at));
        assert!(e.due(retention_at - Duration::from_millis(1)).is_empty());
        let due = e.due(retention_at);
        let out = e.apply(&due[0].1, wall_at, Some(retention_at));
        assert_eq!(
            out.effects,
            vec![Effect::DeleteEvent {
                event_id: "evt-1".into()
            }]
        );
        assert!(e.state.commands.is_empty());
        assert!(e.state.by_event.is_empty());
    }

    #[test]
    fn supersedes_terminates_old_and_checks_target() {
        let mut e = VtnEngine::new(ProgramRules::default(), EngineLimits::default());
        let a = envelope(&ct::setpoint_event(ct::CID, 20.0));
        issue(&mut e, &a, "evt-1", Tick::ZERO);
        let mut ev = ct::setpoint_event(ct::CID2, 10.0);
        ev["intervals"][0]["payloads"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"type": "X_CEMS_SUPERSEDES", "values": ["evt-1"]}));
        let b = envelope(&ev);
        issue(&mut e, &b, "evt-2", Tick::from_secs(1));
        assert_eq!(
            e.terminal_cause(ct::CID),
            Some(&TerminalCause::SupersededBy("evt-2".into()))
        );

        let mut bad = ct::cap_event("0f2c2a10-8d1e-4f5b-b2a9-0c7e4d9a1b22", 5.0);
        bad["intervals"][0]["payloads"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"type": "X_CEMS_SUPERSEDES", "values": ["evt-2"]}));
        assert_eq!(
            e.check_issue(&envelope(&bad)),
            Err(EngineError::SupersedesMismatch)
        );
        let mut unknown = ct::setpoint_event("0f2c2a10-8d1e-4f5b-b2a9-0c7e4d9a1b23", 1.0);
        unknown["intervals"][0]["payloads"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"type": "X_CEMS_SUPERSEDES", "values": ["nope"]}));
        assert!(matches!(
            e.check_issue(&envelope(&unknown)),
            Err(EngineError::UnknownSupersedes(_))
        ));
    }

    #[test]
    fn effective_cap_uses_minimum_of_live_caps() {
        let mut e = VtnEngine::new(ProgramRules::default(), EngineLimits::default());
        issue(
            &mut e,
            &envelope(&ct::cap_event(ct::CID, 40.0)),
            "c1",
            Tick::ZERO,
        );
        issue(
            &mut e,
            &envelope(&ct::cap_event(ct::CID2, 30.0)),
            "c2",
            Tick::ZERO,
        );
        let cap = e.effective_cap("station-C");
        assert_eq!(cap.import_kw, Some(30.0));
        assert_eq!(cap.export_kw, Some(0.0));
        e.apply(
            &Input::EventDeleted {
                event_id: "c2".into(),
            },
            wall0(),
            Some(Tick::ZERO),
        );
        assert_eq!(e.effective_cap("station-C").import_kw, Some(40.0));
    }

    #[test]
    fn liveness_and_heartbeat_seq() {
        let mut e = VtnEngine::new(ProgramRules::default(), EngineLimits::default());
        let out = e.apply(
            &Input::FlexReport {
                ven: "ven-a".into(),
            },
            wall0(),
            Some(Tick::ZERO),
        );
        assert_eq!(out.stream.len(), 1);
        assert_eq!(e.next_timer(), Some(Duration::from_secs(30)));
        // A report at 20 s pushes the timer to 50 s.
        e.apply(
            &Input::FlexReport {
                ven: "ven-a".into(),
            },
            wall0(),
            Some(Duration::from_secs(20)),
        );
        assert!(e.due(Duration::from_secs(49)).is_empty());
        let due = e.due(Duration::from_secs(50));
        let out = e.apply(&due[0].1, wall0(), Some(Duration::from_secs(50)));
        assert!(matches!(
            out.stream[0].1,
            StreamItem::VenLiveness { alive: false, .. }
        ));

        e.apply(
            &Input::HeartbeatUpdated {
                event_id: "hb".into(),
                seq: 5,
                epoch: String::new(),
            },
            wall0(),
            None,
        );
        assert!(e.check_heartbeat("hb", "", 5).is_err());
        assert!(e.check_heartbeat("hb", "", 6).is_ok());
        // A new producer epoch restarts the sequence.
        assert!(e.check_heartbeat("hb", "e2", 1).is_ok());
        e.apply(
            &Input::HeartbeatUpdated {
                event_id: "hb".into(),
                seq: 1,
                epoch: "e2".into(),
            },
            wall0(),
            None,
        );
        assert!(e.check_heartbeat("hb", "e2", 1).is_err());
        assert!(e.check_heartbeat("hb", "e2", 2).is_ok());
        // Old journals (no epoch field) still deserialize.
        let old: Input =
            serde_json::from_str(r#"{"kind":"heartbeat_updated","event_id":"hb","seq":3}"#)
                .unwrap();
        assert!(matches!(old, Input::HeartbeatUpdated { ref epoch, .. } if epoch.is_empty()));
    }

    #[test]
    fn overload_and_cursor_too_old() {
        let limits = EngineLimits {
            max_commands: 1,
            stream_capacity: 2,
            max_vens: 10,
        };
        let mut e = VtnEngine::new(ProgramRules::default(), limits);
        issue(
            &mut e,
            &envelope(&ct::setpoint_event(ct::CID, 1.0)),
            "e1",
            Tick::ZERO,
        );
        assert_eq!(
            e.check_issue(&envelope(&ct::setpoint_event(ct::CID2, 1.0))),
            Err(EngineError::Overloaded)
        );
        for v in ["a", "b", "c"] {
            e.apply(&Input::FlexReport { ven: v.into() }, wall0(), None);
        }
        assert_eq!(e.state.stream.len(), 2);
        assert!(matches!(
            e.read_stream(0),
            Err(EngineError::CursorTooOld { .. })
        ));
        assert_eq!(e.read_stream(2).unwrap().len(), 2);
        assert_eq!(e.read_stream(4).unwrap().len(), 0);
    }
}
