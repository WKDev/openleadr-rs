// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Command envelope (C3 setpoint, C6 station cap) parsing and validation
//! over an OpenADR 3.1 event body (spec §6.1, §6.2, §6A.3, §8.5).

use crate::{
    dictionary::{self, DictError},
    profile::ProgramRules,
    receipt::ReasonCode,
    target::CemsTarget,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

pub const HEARTBEAT_EVENT_NAME: &str = "x-cems-heartbeat";
pub const FLEX_REQUEST_EVENT_NAME: &str = "x-cems-flex-request";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseTo {
    NormalCharging,
    HoldZero,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClampPolicy {
    ClampToOffer,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetpointCommand {
    pub evse: String,
    pub transaction_id: String,
    /// GEN_POSITIVE: discharge +, charge -; 0 = stop.
    pub setpoint_kw: f64,
    pub release_to: ReleaseTo,
    pub clamp_policy: ClampPolicy,
    pub control_contract: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StationCapCommand {
    pub station: String,
    /// Magnitudes (>= 0). At least one is present.
    pub import_cap_kw: Option<f64>,
    pub export_cap_kw: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CommandKind {
    Setpoint(SetpointCommand),
    StationCap(StationCapCommand),
}

impl CommandKind {
    pub fn target(&self) -> CemsTarget {
        match self {
            Self::Setpoint(s) => CemsTarget::Evse(s.evse.clone()),
            Self::StationCap(c) => CemsTarget::Station(c.station.clone()),
        }
    }
}

/// A validated command envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandEnvelope {
    pub command_id: String,
    pub program_id: String,
    /// `instruction_ref`.
    pub event_name: String,
    pub priority: Option<i64>,
    pub start: DateTime<Utc>,
    pub duration_ms: u64,
    /// Absolute deadline = start + duration, computed once (§6.1).
    pub deadline: DateTime<Utc>,
    pub supersedes: Option<String>,
    pub kind: CommandKind,
}

impl CommandEnvelope {
    /// Canonical identity used for `ID_CONFLICT` (§8.5): target, transaction,
    /// setpoint/caps, deadline, eventName and control contract.
    pub fn fingerprint(&self) -> String {
        let kind = match &self.kind {
            CommandKind::Setpoint(s) => format!(
                "SP|{}|{}|{}|{}|{:?}|{:?}",
                s.evse,
                s.transaction_id,
                s.setpoint_kw.to_bits(),
                s.control_contract.as_deref().unwrap_or(""),
                s.release_to,
                s.clamp_policy
            ),
            CommandKind::StationCap(c) => format!(
                "CAP|{}|{:?}|{:?}",
                c.station,
                c.import_cap_kw.map(f64::to_bits),
                c.export_cap_kw.map(f64::to_bits)
            ),
        };
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.command_id,
            self.program_id,
            self.event_name,
            self.deadline.timestamp_millis(),
            self.supersedes.as_deref().unwrap_or(""),
            kind
        )
    }

    pub fn duration(&self) -> Duration {
        Duration::from_millis(self.duration_ms)
    }
}

/// What kind of event body this is.
#[derive(Debug, Clone, PartialEq)]
pub enum EventClass {
    Command(Box<CommandEnvelope>),
    Heartbeat {
        seq: Option<i64>,
        at: Option<DateTime<Utc>>,
        /// Producer epoch (`X_CEMS_HEARTBEAT_EPOCH`); absent = empty epoch.
        /// `seq` increases within one epoch only.
        epoch: String,
    },
    FlexRequest,
    /// Carries a base setpoint/cap payload but no C3 envelope. A profile VEN
    /// must not execute it (§13.1-5).
    BareControl,
    Plain,
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{reason:?}: {detail}")]
pub struct EnvelopeError {
    pub reason: ReasonCode,
    pub detail: String,
}

impl EnvelopeError {
    fn new(reason: ReasonCode, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

impl From<DictError> for EnvelopeError {
    fn from(e: DictError) -> Self {
        let reason = match &e {
            DictError::WrongType { ty, .. } | DictError::OutOfRange { ty, .. }
                if ty.ends_with("_KW") =>
            {
                ReasonCode::InvalidPower
            }
            _ => ReasonCode::ContractVersion,
        };
        Self::new(reason, e.to_string())
    }
}

const NOW_SENTINEL_YEAR: i32 = 1;

fn single_interval_payloads(event: &Value) -> Result<&Value, EnvelopeError> {
    let intervals = event
        .get("intervals")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            EnvelopeError::new(ReasonCode::ContractVersion, "command event needs intervals")
        })?;
    if intervals.len() != 1 {
        return Err(EnvelopeError::new(
            ReasonCode::ContractVersion,
            "command event needs exactly one interval",
        ));
    }
    if intervals[0]
        .get("intervalPeriod")
        .is_some_and(|v| !v.is_null())
    {
        return Err(EnvelopeError::new(
            ReasonCode::ContractVersion,
            "command interval must not carry its own intervalPeriod",
        ));
    }
    intervals[0]
        .get("payloads")
        .ok_or_else(|| EnvelopeError::new(ReasonCode::ContractVersion, "interval without payloads"))
}

fn any_payload<'a>(event: &'a Value, ty: &str) -> Option<&'a [Value]> {
    event
        .get("intervals")?
        .as_array()?
        .iter()
        .find_map(|i| dictionary::find(i.get("payloads")?, ty))
}

/// Classifies an event body (3.1 shape) and validates command envelopes.
///
/// `now` is the wall clock used once to reject already-expired deadlines.
pub fn classify(
    event: &Value,
    rules: &ProgramRules,
    now: DateTime<Utc>,
) -> Result<EventClass, EnvelopeError> {
    // All private entries must match the dictionary wherever they appear.
    for interval in event
        .get("intervals")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(p) = interval.get("payloads") {
            dictionary::check_values_map_list(p)?;
        }
    }

    let event_name = event
        .get("eventName")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if any_payload(event, "X_CEMS_COMMAND_ID").is_some() {
        return parse_command(event, rules, now).map(|c| EventClass::Command(Box::new(c)));
    }
    if event_name == HEARTBEAT_EVENT_NAME || any_payload(event, "X_CEMS_HEARTBEAT_SEQ").is_some() {
        let seq = any_payload(event, "X_CEMS_HEARTBEAT_SEQ").and_then(|v| v.first()?.as_i64());
        let at = any_payload(event, "X_CEMS_HEARTBEAT_AT")
            .and_then(|v| v.first()?.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|t| t.with_timezone(&Utc));
        let epoch = any_payload(event, "X_CEMS_HEARTBEAT_EPOCH")
            .and_then(|v| v.first()?.as_str())
            .unwrap_or_default()
            .to_string();
        return Ok(EventClass::Heartbeat { seq, at, epoch });
    }
    if event_name == FLEX_REQUEST_EVENT_NAME || any_payload(event, "X_CEMS_FLEX_REQUEST").is_some()
    {
        return Ok(EventClass::FlexRequest);
    }
    let control = [
        "X_CEMS_SETPOINT_KW",
        "X_CEMS_IMPORT_CAP_KW",
        "X_CEMS_EXPORT_CAP_KW",
        "DISPATCH_SETPOINT",
        "IMPORT_CAPACITY_LIMIT",
        "EXPORT_CAPACITY_LIMIT",
    ];
    if control.iter().any(|t| any_payload(event, t).is_some()) {
        return Ok(EventClass::BareControl);
    }
    Ok(EventClass::Plain)
}

fn parse_command(
    event: &Value,
    rules: &ProgramRules,
    now: DateTime<Utc>,
) -> Result<CommandEnvelope, EnvelopeError> {
    use ReasonCode as R;
    let payloads = single_interval_payloads(event)?;
    let s = |ty| dictionary::find_str(payloads, ty);
    let f = |ty| dictionary::find_f64(payloads, ty);

    let command_id = s("X_CEMS_COMMAND_ID")
        .ok_or_else(|| {
            EnvelopeError::new(
                R::ContractVersion,
                "X_CEMS_COMMAND_ID must be in the single interval",
            )
        })?
        .to_string();
    let program_id = event
        .get("programID")
        .and_then(Value::as_str)
        .ok_or_else(|| EnvelopeError::new(R::ContractVersion, "programID required"))?
        .to_string();
    let event_name = event
        .get("eventName")
        .and_then(Value::as_str)
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            EnvelopeError::new(R::ContractVersion, "eventName (instruction_ref) required")
        })?
        .to_string();
    if s("X_CEMS_FALLBACK") != Some("STOP") {
        return Err(EnvelopeError::new(
            R::ContractVersion,
            "X_CEMS_FALLBACK=STOP required",
        ));
    }

    let targets: Vec<&str> = event
        .get("targets")
        .and_then(Value::as_array)
        .map(|t| t.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if targets.len() != 1 {
        return Err(EnvelopeError::new(
            R::UnknownResource,
            "command event needs exactly one target",
        ));
    }
    let target = CemsTarget::parse(targets[0]);

    let period = event
        .get("intervalPeriod")
        .ok_or_else(|| EnvelopeError::new(R::DeadlineRequired, "intervalPeriod required"))?;
    let start = period
        .get("start")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&Utc))
        .ok_or_else(|| {
            EnvelopeError::new(
                R::DeadlineRequired,
                "absolute intervalPeriod.start required",
            )
        })?;
    if chrono::Datelike::year(&start) == NOW_SENTINEL_YEAR {
        return Err(EnvelopeError::new(
            R::DeadlineRequired,
            "0001-01-01 'now' start is not allowed for commands",
        ));
    }
    let duration = period
        .get("duration")
        .and_then(Value::as_str)
        .and_then(|d| crate::duration::parse(d).ok())
        .ok_or_else(|| {
            EnvelopeError::new(R::DeadlineRequired, "intervalPeriod.duration required")
        })?;

    let has_setpoint = f("X_CEMS_SETPOINT_KW").is_some();
    let import = f("X_CEMS_IMPORT_CAP_KW");
    let export = f("X_CEMS_EXPORT_CAP_KW");
    let is_cap = import.is_some() || export.is_some();
    if has_setpoint == is_cap {
        return Err(EnvelopeError::new(
            R::ContractVersion,
            "command must carry either X_CEMS_SETPOINT_KW or a station cap",
        ));
    }

    let max = if is_cap {
        rules.max_cap_ttl
    } else {
        rules.max_ttl
    };
    if duration < Duration::from_secs(1) || duration > max {
        return Err(EnvelopeError::new(
            R::ExpiredOrInvalidTtl,
            format!("duration must be PT1S..{}", crate::duration::format(max)),
        ));
    }
    let deadline = start
        + chrono::Duration::from_std(duration)
            .map_err(|_| EnvelopeError::new(R::ExpiredOrInvalidTtl, "duration overflow"))?;
    if deadline <= now {
        return Err(EnvelopeError::new(
            R::ExpiredOrInvalidTtl,
            "deadline already passed",
        ));
    }

    let kind = if has_setpoint {
        let CemsTarget::Evse(evse) = target else {
            return Err(EnvelopeError::new(
                R::UnknownResource,
                "setpoint target must be x-cems:evse:{name}",
            ));
        };
        let setpoint_kw = f("X_CEMS_SETPOINT_KW")
            .filter(|v| v.is_finite())
            .ok_or_else(|| EnvelopeError::new(R::InvalidPower, "setpoint is not a number"))?;
        let transaction_id = s("X_CEMS_TRANSACTION_ID")
            .ok_or_else(|| {
                EnvelopeError::new(R::SessionMismatch, "X_CEMS_TRANSACTION_ID required")
            })?
            .to_string();
        CommandKind::Setpoint(SetpointCommand {
            evse,
            transaction_id,
            setpoint_kw,
            release_to: match s("X_CEMS_RELEASE_TO") {
                Some("HOLD_ZERO") => ReleaseTo::HoldZero,
                _ => ReleaseTo::NormalCharging,
            },
            clamp_policy: match s("X_CEMS_CLAMP_POLICY") {
                Some("REJECT") => ClampPolicy::Reject,
                _ => ClampPolicy::ClampToOffer,
            },
            control_contract: s("X_CEMS_CONTROL_CONTRACT").map(str::to_string),
        })
    } else {
        let CemsTarget::Station(station) = target else {
            return Err(EnvelopeError::new(
                R::UnknownResource,
                "cap target must be x-cems:station:{name}",
            ));
        };
        if s("X_CEMS_CAP_SCOPE") != Some("EV_TOTAL") {
            return Err(EnvelopeError::new(
                R::CapScopeUnsupported,
                "X_CEMS_CAP_SCOPE=EV_TOTAL required",
            ));
        }
        if s("X_CEMS_CAP_ON_LINK_LOSS") != Some("HOLD_UNTIL_DEADLINE") {
            return Err(EnvelopeError::new(
                R::ContractVersion,
                "X_CEMS_CAP_ON_LINK_LOSS=HOLD_UNTIL_DEADLINE required",
            ));
        }
        CommandKind::StationCap(StationCapCommand {
            station,
            import_cap_kw: import,
            export_cap_kw: export,
        })
    };

    Ok(CommandEnvelope {
        command_id,
        program_id,
        event_name,
        priority: event.get("priority").and_then(Value::as_i64),
        start,
        duration_ms: duration.as_millis() as u64,
        deadline,
        supersedes: s("X_CEMS_SUPERSEDES").map(str::to_string),
        kind,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub fn now() -> DateTime<Utc> {
        "2026-12-02T05:03:00Z".parse().unwrap()
    }

    pub fn setpoint_event(command_id: &str, kw: f64) -> Value {
        json!({
          "programID": "prg-1",
          "eventName": "instr:ep-17",
          "priority": 10,
          "targets": ["x-cems:evse:evse-12-1"],
          "intervalPeriod": {"start": "2026-12-02T05:03:05Z", "duration": "PT60S"},
          "intervals": [{"id": 0, "payloads": [
            {"type": "X_CEMS_COMMAND_ID", "values": [command_id]},
            {"type": "X_CEMS_TRANSACTION_ID", "values": ["tx-30412"]},
            {"type": "X_CEMS_SETPOINT_KW", "values": [kw]},
            {"type": "X_CEMS_FALLBACK", "values": ["STOP"]},
            {"type": "X_CEMS_RELEASE_TO", "values": ["NORMAL_CHARGING"]},
            {"type": "X_CEMS_CLAMP_POLICY", "values": ["CLAMP_TO_OFFER"]},
            {"type": "DISPATCH_SETPOINT", "values": [kw]}
          ]}]
        })
    }

    pub fn cap_event(command_id: &str, import: f64) -> Value {
        json!({
          "programID": "prg-1",
          "eventName": "dso:dl-0412",
          "priority": 5,
          "targets": ["x-cems:station:station-C"],
          "intervalPeriod": {"start": "2026-12-02T05:03:05Z", "duration": "PT30M"},
          "intervals": [{"id": 0, "payloads": [
            {"type": "X_CEMS_COMMAND_ID", "values": [command_id]},
            {"type": "X_CEMS_IMPORT_CAP_KW", "values": [import]},
            {"type": "X_CEMS_EXPORT_CAP_KW", "values": [0.0]},
            {"type": "X_CEMS_CAP_SCOPE", "values": ["EV_TOTAL"]},
            {"type": "X_CEMS_FALLBACK", "values": ["STOP"]},
            {"type": "X_CEMS_CAP_ON_LINK_LOSS", "values": ["HOLD_UNTIL_DEADLINE"]},
            {"type": "IMPORT_CAPACITY_LIMIT", "values": [import]}
          ]}]
        })
    }

    pub const CID: &str = "1b0e6a52-0f7e-4b0e-9a5d-6f1f3b8c2e11";
    pub const CID2: &str = "5f3c2a10-8d1e-4f5b-b2a9-0c7e4d9a1b22";

    fn reason(ev: &Value) -> ReasonCode {
        classify(ev, &ProgramRules::default(), now())
            .unwrap_err()
            .reason
    }

    #[test]
    fn spec_setpoint_example_is_a_command() {
        let EventClass::Command(c) =
            classify(&setpoint_event(CID, 20.0), &ProgramRules::default(), now()).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            c.deadline,
            "2026-12-02T05:04:05Z".parse::<DateTime<Utc>>().unwrap()
        );
        assert!(
            matches!(c.kind, CommandKind::Setpoint(ref s) if s.setpoint_kw == 20.0 && s.evse == "evse-12-1")
        );
    }

    #[test]
    fn spec_cap_example_is_a_command() {
        let EventClass::Command(c) =
            classify(&cap_event(CID2, 40.0), &ProgramRules::default(), now()).unwrap()
        else {
            panic!()
        };
        assert!(matches!(c.kind, CommandKind::StationCap(ref s) if s.import_cap_kw == Some(40.0)));
    }

    #[test]
    fn vtn03_envelope_rules() {
        let mut e = setpoint_event(CID, 1.0);
        e["targets"] = json!(["x-cems:evse:a", "x-cems:evse:b"]);
        assert_eq!(reason(&e), ReasonCode::UnknownResource);

        let mut e = setpoint_event(CID, 1.0);
        e["targets"] = json!(["x-cems:station:s"]);
        assert_eq!(reason(&e), ReasonCode::UnknownResource);

        let mut e = setpoint_event(CID, 1.0);
        e["intervalPeriod"]["duration"] = json!("PT121S");
        assert_eq!(reason(&e), ReasonCode::ExpiredOrInvalidTtl);

        let mut e = setpoint_event(CID, 1.0);
        e["intervalPeriod"]["start"] = json!("0001-01-01T00:00:00Z");
        assert_eq!(reason(&e), ReasonCode::DeadlineRequired);

        let mut e = setpoint_event(CID, 1.0);
        e["intervalPeriod"]["start"] = json!("2026-12-02T05:00:00Z");
        assert_eq!(reason(&e), ReasonCode::ExpiredOrInvalidTtl);

        let mut e = setpoint_event(CID, 1.0);
        e["intervals"][0]["payloads"][3] = json!({"type": "X_CEMS_FALLBACK", "values": ["STOP"]});
        e["intervals"][0]["payloads"]
            .as_array_mut()
            .unwrap()
            .remove(3);
        assert_eq!(reason(&e), ReasonCode::ContractVersion);

        let mut e = setpoint_event(CID, 1.0);
        e["intervals"][0]["payloads"][2] = json!({"type": "X_CEMS_SETPOINT_KW", "values": ["x"]});
        assert_eq!(reason(&e), ReasonCode::InvalidPower);

        let mut e = setpoint_event(CID, 1.0);
        e["intervals"][0]["payloads"]
            .as_array_mut()
            .unwrap()
            .remove(1);
        assert_eq!(reason(&e), ReasonCode::SessionMismatch);
    }

    #[test]
    fn cap_t01_rules() {
        let mut e = cap_event(CID2, 40.0);
        e["intervalPeriod"]["duration"] = json!("PT2H");
        assert_eq!(reason(&e), ReasonCode::ExpiredOrInvalidTtl);
        let mut e = cap_event(CID2, 40.0);
        e["intervals"][0]["payloads"][3] = json!({"type": "X_CEMS_CAP_SCOPE", "values": ["PCC"]});
        // PCC is not in the dictionary enum: a dictionary error.
        assert!(classify(&e, &ProgramRules::default(), now()).is_err());
        let mut e = cap_event(CID2, 40.0);
        e["intervals"][0]["payloads"]
            .as_array_mut()
            .unwrap()
            .remove(3);
        assert_eq!(reason(&e), ReasonCode::CapScopeUnsupported);
        let mut e = cap_event(CID2, 40.0);
        e["targets"] = json!(["x-cems:evse:e"]);
        assert_eq!(reason(&e), ReasonCode::UnknownResource);
    }

    #[test]
    fn fingerprint_detects_body_change() {
        let r = ProgramRules::default();
        let EventClass::Command(a) = classify(&setpoint_event(CID, 20.0), &r, now()).unwrap()
        else {
            panic!()
        };
        let EventClass::Command(b) = classify(&setpoint_event(CID, 20.0), &r, now()).unwrap()
        else {
            panic!()
        };
        let EventClass::Command(c) = classify(&setpoint_event(CID, 21.0), &r, now()).unwrap()
        else {
            panic!()
        };
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_ne!(a.fingerprint(), c.fingerprint());
    }

    #[test]
    fn other_classes() {
        let r = ProgramRules::default();
        let hb = json!({"programID": "p", "eventName": "x-cems-heartbeat", "intervals": [{"id": 0, "payloads": [
            {"type": "X_CEMS_HEARTBEAT_AT", "values": ["2026-12-02T05:02:58Z"]},
            {"type": "X_CEMS_HEARTBEAT_SEQ", "values": [7]}]}]});
        assert!(matches!(
            classify(&hb, &r, now()).unwrap(),
            EventClass::Heartbeat {
                seq: Some(7),
                at: Some(_),
                ..
            }
        ));
        let mut with_epoch = hb.clone();
        with_epoch["intervals"][0]["payloads"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "X_CEMS_HEARTBEAT_EPOCH", "values": ["e2"]}));
        match classify(&with_epoch, &r, now()).unwrap() {
            EventClass::Heartbeat { epoch, .. } => assert_eq!(epoch, "e2"),
            other => panic!("{other:?}"),
        }
        let bare = json!({"programID": "p", "intervals": [{"id": 0, "payloads": [{"type": "DISPATCH_SETPOINT", "values": [5.0]}]}]});
        assert_eq!(classify(&bare, &r, now()).unwrap(), EventClass::BareControl);
        let price = json!({"programID": "p", "intervals": [{"id": 0, "payloads": [{"type": "PRICE", "values": [0.2]}]}]});
        assert_eq!(classify(&price, &r, now()).unwrap(), EventClass::Plain);
        let flex = json!({"programID": "p", "eventName": "x-cems-flex-request", "intervals": []});
        assert_eq!(classify(&flex, &r, now()).unwrap(), EventClass::FlexRequest);
    }
}
