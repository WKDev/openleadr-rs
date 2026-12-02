// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! C3/C6 receipts (spec §6.4, §6.5, §6A.5).

use crate::dictionary::{self, DictError, entry};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReceiptState {
    Accepted,
    Clamped,
    Rejected,
    Expired,
    Superseded,
    Cancelled,
}

impl ReceiptState {
    pub fn is_terminal(self) -> bool {
        match self {
            Self::Accepted | Self::Clamped => false,
            Self::Rejected | Self::Expired | Self::Superseded | Self::Cancelled => true,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "ACCEPTED",
            Self::Clamped => "CLAMPED",
            Self::Rejected => "REJECTED",
            Self::Expired => "EXPIRED",
            Self::Superseded => "SUPERSEDED",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "ACCEPTED" => Self::Accepted,
            "CLAMPED" => Self::Clamped,
            "REJECTED" => Self::Rejected,
            "EXPIRED" => Self::Expired,
            "SUPERSEDED" => Self::Superseded,
            "CANCELLED" => Self::Cancelled,
            _ => return None,
        })
    }
}

macro_rules! reason_codes {
    ($($v:ident => $s:literal),* $(,)?) => {
        /// `X_CEMS_REASON_CODE` (spec §6.5 and the cancellation codes of §6.4).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum ReasonCode { $(#[serde(rename = $s)] $v),* }
        impl ReasonCode {
            pub const ALL: &'static [ReasonCode] = &[$(ReasonCode::$v),*];
            pub fn as_str(self) -> &'static str { match self { $(Self::$v => $s),* } }
            pub fn parse(s: &str) -> Option<Self> { match s { $($s => Some(Self::$v),)* _ => None } }
        }
    };
}

reason_codes! {
    UnknownResource => "UNKNOWN_RESOURCE",
    SessionMismatch => "SESSION_MISMATCH",
    NoSession => "NO_SESSION",
    Disconnected => "DISCONNECTED",
    ChargerFaulted => "CHARGER_FAULTED",
    NoConsent => "NO_CONSENT",
    CardSuspended => "CARD_SUSPENDED",
    VppLinkStopped => "VPP_LINK_STOPPED",
    VppLinkLost => "VPP_LINK_LOST",
    StopPending => "STOP_PENDING",
    V2gCommandInProgress => "V2G_COMMAND_IN_PROGRESS",
    StationCap => "STATION_CAP",
    CapScopeUnsupported => "CAP_SCOPE_UNSUPPORTED",
    ChargeLimit => "CHARGE_LIMIT",
    DischargeLimit => "DISCHARGE_LIMIT",
    BelowMinActive => "BELOW_MIN_ACTIVE",
    V2gEnergyBudget => "V2G_ENERGY_BUDGET",
    InvalidPower => "INVALID_POWER",
    ExpiredOrInvalidTtl => "EXPIRED_OR_INVALID_TTL",
    DeadlineRequired => "DEADLINE_REQUIRED",
    ContractVersion => "CONTRACT_VERSION",
    Priority => "PRIORITY",
    IdConflict => "ID_CONFLICT",
    OcppRejected => "OCPP_REJECTED",
    OcppTimeout => "OCPP_TIMEOUT",
    Internal => "INTERNAL",
    VtnCancelled => "VTN_CANCELLED",
    SessionEnded => "SESSION_ENDED",
    RestartStop => "RESTART_STOP",
}

/// Splits a legacy `CODE:DETAIL` reason into code and detail (§6.5).
pub fn split_reason(s: &str) -> (Option<ReasonCode>, Option<String>) {
    match s.split_once(':') {
        Some((c, d)) => (ReasonCode::parse(c), (!d.is_empty()).then(|| d.to_string())),
        None => (ReasonCode::parse(s), None),
    }
}

/// One receipt for one command, as carried by one report resource.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub resource_name: String,
    pub command_id: String,
    pub seq: u32,
    pub state: ReceiptState,
    pub requested_kw: Option<f64>,
    pub applied_kw: Option<f64>,
    pub applied_import_cap_kw: Option<f64>,
    pub applied_export_cap_kw: Option<f64>,
    pub reason_code: Option<ReasonCode>,
    pub reason_detail: Option<String>,
    pub accepted_at: Option<DateTime<Utc>>,
    pub ocpp_ack_at: Option<DateTime<Utc>>,
    pub ocpp_ack_latency_ms: Option<i64>,
    pub ocpp_ack_overdue: Option<bool>,
    pub ended_at: Option<DateTime<Utc>>,
    pub fallback_ack_at: Option<DateTime<Utc>>,
    pub superseded_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ReceiptError {
    #[error(transparent)]
    Dictionary(#[from] DictError),
    #[error("receipt for {resource} lacks {missing}")]
    Missing {
        resource: String,
        missing: &'static str,
    },
    #[error("receipt state {0} requires {1}")]
    StateRequires(&'static str, &'static str),
}

impl Receipt {
    pub fn new(
        resource_name: impl Into<String>,
        command_id: impl Into<String>,
        seq: u32,
        state: ReceiptState,
    ) -> Self {
        Self {
            resource_name: resource_name.into(),
            command_id: command_id.into(),
            seq,
            state,
            requested_kw: None,
            applied_kw: None,
            applied_import_cap_kw: None,
            applied_export_cap_kw: None,
            reason_code: None,
            reason_detail: None,
            accepted_at: None,
            ocpp_ack_at: None,
            ocpp_ack_latency_ms: None,
            ocpp_ack_overdue: None,
            ended_at: None,
            fallback_ack_at: None,
            superseded_by: None,
        }
    }

    /// Report-interval payloads for this receipt (plus base `SETPOINT` when applied).
    pub fn to_payloads(&self) -> Value {
        let ts = |t: &DateTime<Utc>| t.to_rfc3339_opts(SecondsFormat::Millis, true);
        let mut p = vec![
            entry("X_CEMS_COMMAND_ID", self.command_id.clone()),
            entry("X_CEMS_RECEIPT_SEQ", self.seq),
            entry("X_CEMS_RECEIPT_STATE", self.state.as_str()),
        ];
        let mut opt = |ty: &str, v: Option<Value>| {
            if let Some(v) = v {
                p.push(entry(ty, v));
            }
        };
        opt("X_CEMS_REQUESTED_KW", self.requested_kw.map(Value::from));
        opt("X_CEMS_APPLIED_KW", self.applied_kw.map(Value::from));
        opt(
            "X_CEMS_APPLIED_IMPORT_CAP_KW",
            self.applied_import_cap_kw.map(Value::from),
        );
        opt(
            "X_CEMS_APPLIED_EXPORT_CAP_KW",
            self.applied_export_cap_kw.map(Value::from),
        );
        opt(
            "X_CEMS_REASON_CODE",
            self.reason_code.map(|c| c.as_str().into()),
        );
        opt(
            "X_CEMS_REASON_DETAIL",
            self.reason_detail.clone().map(Value::from),
        );
        opt(
            "X_CEMS_ACCEPTED_AT",
            self.accepted_at.as_ref().map(|t| ts(t).into()),
        );
        opt(
            "X_CEMS_OCPP_ACK_AT",
            self.ocpp_ack_at.as_ref().map(|t| ts(t).into()),
        );
        opt(
            "X_CEMS_OCPP_ACK_LATENCY_MS",
            self.ocpp_ack_latency_ms.map(Value::from),
        );
        opt(
            "X_CEMS_OCPP_ACK_OVERDUE",
            self.ocpp_ack_overdue.map(Value::from),
        );
        opt(
            "X_CEMS_ENDED_AT",
            self.ended_at.as_ref().map(|t| ts(t).into()),
        );
        opt(
            "X_CEMS_FALLBACK_ACK_AT",
            self.fallback_ack_at.as_ref().map(|t| ts(t).into()),
        );
        opt(
            "X_CEMS_SUPERSEDED_BY",
            self.superseded_by.clone().map(Value::from),
        );
        opt("SETPOINT", self.applied_kw.map(Value::from));
        Value::Array(p)
    }

    /// Parses one interval payload list. Returns `Ok(None)` when it carries no receipt.
    pub fn from_payloads(
        resource_name: &str,
        payloads: &Value,
    ) -> Result<Option<Self>, ReceiptError> {
        dictionary::check_values_map_list(payloads)?;
        let Some(state) =
            dictionary::find_str(payloads, "X_CEMS_RECEIPT_STATE").and_then(ReceiptState::parse)
        else {
            return Ok(None);
        };
        let missing = |m| ReceiptError::Missing {
            resource: resource_name.to_string(),
            missing: m,
        };
        let command_id = dictionary::find_str(payloads, "X_CEMS_COMMAND_ID")
            .ok_or_else(|| missing("X_CEMS_COMMAND_ID"))?;
        let seq = dictionary::find_i64(payloads, "X_CEMS_RECEIPT_SEQ")
            .ok_or_else(|| missing("X_CEMS_RECEIPT_SEQ"))?;
        let ts = |ty| {
            dictionary::find_str(payloads, ty)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|t| t.with_timezone(&Utc))
        };
        let r = Self {
            resource_name: resource_name.to_string(),
            command_id: command_id.to_string(),
            seq: u32::try_from(seq).map_err(|_| missing("X_CEMS_RECEIPT_SEQ"))?,
            state,
            requested_kw: dictionary::find_f64(payloads, "X_CEMS_REQUESTED_KW"),
            applied_kw: dictionary::find_f64(payloads, "X_CEMS_APPLIED_KW"),
            applied_import_cap_kw: dictionary::find_f64(payloads, "X_CEMS_APPLIED_IMPORT_CAP_KW"),
            applied_export_cap_kw: dictionary::find_f64(payloads, "X_CEMS_APPLIED_EXPORT_CAP_KW"),
            reason_code: dictionary::find_str(payloads, "X_CEMS_REASON_CODE")
                .and_then(ReasonCode::parse),
            reason_detail: dictionary::find_str(payloads, "X_CEMS_REASON_DETAIL")
                .map(str::to_string),
            accepted_at: ts("X_CEMS_ACCEPTED_AT"),
            ocpp_ack_at: ts("X_CEMS_OCPP_ACK_AT"),
            ocpp_ack_latency_ms: dictionary::find_i64(payloads, "X_CEMS_OCPP_ACK_LATENCY_MS"),
            ocpp_ack_overdue: dictionary::find_bool(payloads, "X_CEMS_OCPP_ACK_OVERDUE"),
            ended_at: ts("X_CEMS_ENDED_AT"),
            fallback_ack_at: ts("X_CEMS_FALLBACK_ACK_AT"),
            superseded_by: dictionary::find_str(payloads, "X_CEMS_SUPERSEDED_BY")
                .map(str::to_string),
        };
        if r.state == ReceiptState::Rejected && r.reason_code.is_none() {
            return Err(ReceiptError::StateRequires(
                "REJECTED",
                "X_CEMS_REASON_CODE",
            ));
        }
        if r.state == ReceiptState::Cancelled && r.reason_code.is_none() {
            return Err(ReceiptError::StateRequires(
                "CANCELLED",
                "X_CEMS_REASON_CODE",
            ));
        }
        if r.state == ReceiptState::Superseded && r.superseded_by.is_none() {
            return Err(ReceiptError::StateRequires(
                "SUPERSEDED",
                "X_CEMS_SUPERSEDED_BY",
            ));
        }
        Ok(Some(r))
    }
}

/// All receipts in a report body (3.1 or 3.0.1 shape; `resources[].intervals[].payloads`).
pub fn receipts_from_report(report: &Value) -> Result<Vec<Receipt>, ReceiptError> {
    let mut out = Vec::new();
    for res in report
        .get("resources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = res
            .get("resourceName")
            .and_then(Value::as_str)
            .unwrap_or_default();
        for interval in res
            .get("intervals")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(payloads) = interval.get("payloads")
                && let Some(r) = Receipt::from_payloads(name, payloads)?
            {
                out.push(r);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn spec_clamped_receipt_parses() {
        let report = json!({
          "eventID": "evt-7d41", "clientName": "ven-a", "reportName": "receipt-x-2",
          "resources": [{"resourceName": "evse-12-1", "intervals": [{"id": 0, "payloads": [
              {"type": "X_CEMS_COMMAND_ID", "values": ["1b0e6a52-0f7e-4b0e-9a5d-6f1f3b8c2e11"]},
              {"type": "X_CEMS_RECEIPT_SEQ", "values": [2]},
              {"type": "X_CEMS_RECEIPT_STATE", "values": ["CLAMPED"]},
              {"type": "X_CEMS_REQUESTED_KW", "values": [20.0]},
              {"type": "X_CEMS_APPLIED_KW", "values": [19.4]},
              {"type": "X_CEMS_ACCEPTED_AT", "values": ["2026-12-02T05:03:05.412Z"]},
              {"type": "X_CEMS_OCPP_ACK_AT", "values": ["2026-12-02T05:03:05.958Z"]},
              {"type": "X_CEMS_OCPP_ACK_LATENCY_MS", "values": [546]},
              {"type": "SETPOINT", "values": [19.4]}
          ]}]}]
        });
        let r = receipts_from_report(&report).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].state, ReceiptState::Clamped);
        assert_eq!(r[0].applied_kw, Some(19.4));
        assert_eq!(r[0].seq, 2);
        // Round trip through payloads.
        let back = Receipt::from_payloads("evse-12-1", &r[0].to_payloads())
            .unwrap()
            .unwrap();
        assert_eq!(back, r[0]);
    }

    #[test]
    fn rejected_requires_reason_and_split_reason() {
        let mut r = Receipt::new(
            "e",
            "1b0e6a52-0f7e-4b0e-9a5d-6f1f3b8c2e11",
            1,
            ReceiptState::Rejected,
        );
        assert!(Receipt::from_payloads("e", &r.to_payloads()).is_err());
        let (code, detail) = split_reason("CHARGE_LIMIT:NO_CONSENT");
        r.reason_code = code;
        r.reason_detail = detail;
        let back = Receipt::from_payloads("e", &r.to_payloads())
            .unwrap()
            .unwrap();
        assert_eq!(back.reason_code, Some(ReasonCode::ChargeLimit));
        assert_eq!(back.reason_detail.as_deref(), Some("NO_CONSENT"));
    }

    #[test]
    fn reason_codes_match_dictionary_enum() {
        let def = crate::dictionary::lookup("X_CEMS_REASON_CODE").unwrap();
        let crate::dictionary::ValueKind::Enum(allowed) = def.kind else {
            panic!()
        };
        assert_eq!(allowed.len(), ReasonCode::ALL.len());
        for c in ReasonCode::ALL {
            assert!(allowed.contains(&c.as_str()));
        }
    }
}
