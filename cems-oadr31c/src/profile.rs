// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Profile and base-version negotiation (spec §8.3, §13.1) and program rules.

use crate::dictionary::{self, DICTIONARY_VERSION, Extension};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;

pub const PROFILE_V1: &str = "openadr31c-v1";
pub const BASE_SPEC_31_URL: &str = "https://raw.githubusercontent.com/grid-coordination/openadr3-specification/main/3.1.0/openadr3.yaml";
pub const BASE_SPEC_301_URL: &str = "https://raw.githubusercontent.com/grid-coordination/openadr3-specification/main/3.0.1/openadr3.yaml";

/// OpenADR base version. Ordered so that `max` picks the newest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum BaseVersion {
    #[serde(rename = "3.0.1")]
    V301,
    #[serde(rename = "3.1.0")]
    V310,
}

impl BaseVersion {
    pub const ALL: [BaseVersion; 2] = [Self::V310, Self::V301];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::V301 => "3.0.1",
            Self::V310 => "3.1.0",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "3.0.1" => Some(Self::V301),
            "3.1.0" => Some(Self::V310),
            _ => None,
        }
    }

    pub fn base_path(self) -> &'static str {
        match self {
            Self::V301 => "/openadr3/3.0.1",
            Self::V310 => "/openadr3/3.1.0",
        }
    }

    pub fn openapi(self) -> &'static str {
        match self {
            Self::V301 => BASE_SPEC_301_URL,
            Self::V310 => BASE_SPEC_31_URL,
        }
    }
}

/// Highest base version both sides support (§13.1-3).
pub fn negotiate_base(ours: &[BaseVersion], theirs: &[BaseVersion]) -> Option<BaseVersion> {
    ours.iter().filter(|v| theirs.contains(v)).max().copied()
}

/// Highest common `openadr31c-vN`. `None` means the peer is a non-safe peer:
/// no setpoint or cap events may be sent to it (§8.3, §13.1-5).
pub fn negotiate_profile<'a>(ours: &[&'a str], theirs: &[String]) -> Option<&'a str> {
    let version = |p: &str| {
        p.strip_prefix("openadr31c-v")
            .and_then(|n| n.parse::<u32>().ok())
    };
    ours.iter()
        .filter(|p| theirs.iter().any(|t| t == *p))
        .max_by_key(|p| version(p))
        .copied()
}

/// What a VEN declared in its `attributes`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerDeclaration {
    pub profiles: Vec<String>,
    pub base_versions: Vec<BaseVersion>,
}

impl PeerDeclaration {
    pub fn from_attributes(attributes: &Value) -> Self {
        let strings = |ty| {
            dictionary::find(attributes, ty)
                .unwrap_or_default()
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        };
        Self {
            profiles: strings("X_CEMS_PROFILE"),
            base_versions: strings("X_CEMS_BASE_VERSIONS")
                .iter()
                .filter_map(|s| BaseVersion::parse(s))
                .collect(),
        }
    }

    /// True when setpoint and cap events may be sent (C3/C6 safety envelope understood).
    pub fn is_safe_peer(&self) -> bool {
        negotiate_profile(&[PROFILE_V1], &self.profiles).is_some()
    }
}

/// Numeric program rules carried in program `attributes` (§8.3), with spec defaults.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ProgramRules {
    pub max_ttl: Duration,
    pub max_cap_ttl: Duration,
    pub cap_ramp: Duration,
    pub freshness: Duration,
    pub liveness_timeout: Duration,
    pub retention: Duration,
    pub tolerance_kw: f64,
    pub tolerance_pct: f64,
}

impl Default for ProgramRules {
    fn default() -> Self {
        Self {
            max_ttl: Duration::from_secs(120),
            max_cap_ttl: Duration::from_secs(3600),
            cap_ramp: Duration::from_secs(10),
            freshness: Duration::from_secs(30),
            liveness_timeout: Duration::from_secs(30),
            retention: Duration::from_secs(72 * 3600),
            tolerance_kw: 2.0,
            tolerance_pct: 2.0,
        }
    }
}

impl ProgramRules {
    /// Reads rules from program attributes; missing or invalid entries keep the default.
    pub fn from_attributes(attributes: &Value) -> Self {
        let mut r = Self::default();
        let dur = |ty, slot: &mut Duration| {
            if let Some(d) =
                dictionary::find_str(attributes, ty).and_then(|s| crate::duration::parse(s).ok())
            {
                *slot = d;
            }
        };
        dur("X_CEMS_MAX_TTL", &mut r.max_ttl);
        dur("X_CEMS_MAX_CAP_TTL", &mut r.max_cap_ttl);
        dur("X_CEMS_CAP_RAMP", &mut r.cap_ramp);
        dur("X_CEMS_FRESHNESS", &mut r.freshness);
        dur("X_CEMS_LIVENESS_TIMEOUT", &mut r.liveness_timeout);
        if let Some(v) = dictionary::find_f64(attributes, "X_CEMS_TOLERANCE_KW") {
            r.tolerance_kw = v;
        }
        if let Some(v) = dictionary::find_f64(attributes, "X_CEMS_TOLERANCE_PCT") {
            r.tolerance_pct = v;
        }
        r
    }

    /// Program attributes a BL publishes (VTN-01).
    pub fn to_attributes(&self) -> Value {
        use crate::duration::format;
        json!([
            {"type": "X_CEMS_PROFILE", "values": [PROFILE_V1]},
            {"type": "X_CEMS_EXTENSIONS", "values": Extension::ALL.iter().map(|e| e.as_str()).collect::<Vec<_>>()},
            {"type": "X_CEMS_MAX_TTL", "values": [format(self.max_ttl)]},
            {"type": "X_CEMS_MAX_CAP_TTL", "values": [format(self.max_cap_ttl)]},
            {"type": "X_CEMS_CAP_RAMP", "values": [format(self.cap_ramp)]},
            {"type": "X_CEMS_FRESHNESS", "values": [format(self.freshness)]},
            {"type": "X_CEMS_LIVENESS_TIMEOUT", "values": [format(self.liveness_timeout)]},
            {"type": "X_CEMS_TOLERANCE_KW", "values": [self.tolerance_kw]},
            {"type": "X_CEMS_TOLERANCE_PCT", "values": [self.tolerance_pct]},
        ])
    }

    /// VTN-01: the program declares the profile, the extensions and the numeric rules.
    pub fn program_declares_profile(attributes: &Value) -> bool {
        let has = |ty| dictionary::find(attributes, ty).is_some_and(|v| !v.is_empty());
        dictionary::find(attributes, "X_CEMS_PROFILE")
            .is_some_and(|v| v.iter().any(|p| p.as_str() == Some(PROFILE_V1)))
            && has("X_CEMS_EXTENSIONS")
            && has("X_CEMS_MAX_TTL")
            && has("X_CEMS_FRESHNESS")
            && has("X_CEMS_LIVENESS_TIMEOUT")
            && has("X_CEMS_TOLERANCE_KW")
            && has("X_CEMS_TOLERANCE_PCT")
    }
}

/// Body of `GET /x-cems/v1/profile` (OpenAPI `CemsProfile`).
pub fn profile_document(supported: &[BaseVersion], program: Option<(&str, &Value)>) -> Value {
    let d = ProgramRules::default();
    use crate::duration::format;
    let mut doc = json!({
        "profiles": [PROFILE_V1],
        "extensions": Extension::ALL.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
        "baseVersions": supported.iter().map(|v| json!({
            "version": v.as_str(), "basePath": v.base_path(), "openapi": v.openapi()
        })).collect::<Vec<_>>(),
        "baseSpecification": {"name": "OpenADR", "version": "3.1.0", "openapi": BASE_SPEC_31_URL},
        "dictionaryVersion": DICTIONARY_VERSION,
        "notifiers": ["WEBHOOK"],
        "defaults": {
            "maxTtl": format(d.max_ttl),
            "maxCapTtl": format(d.max_cap_ttl),
            "capRamp": format(d.cap_ramp),
            "retention": "PT72H",
            "freshness": format(d.freshness),
            "livenessTimeout": format(d.liveness_timeout),
            "toleranceKw": d.tolerance_kw,
            "tolerancePct": d.tolerance_pct,
        }
    });
    if let Some((program_id, attributes)) = program {
        let attrs: Vec<Value> = attributes
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|e| {
                        e.get("type")
                            .and_then(Value::as_str)
                            .is_some_and(|t| t.starts_with(dictionary::TYPE_PREFIX))
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        doc["program"] = json!({"programID": program_id, "attributes": attrs});
    }
    doc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_negotiation_picks_highest_common() {
        use BaseVersion::*;
        assert_eq!(negotiate_base(&[V310, V301], &[V301]), Some(V301));
        assert_eq!(negotiate_base(&[V310, V301], &[V301, V310]), Some(V310));
        assert_eq!(negotiate_base(&[V310], &[V301]), None);
    }

    #[test]
    fn profile_negotiation_and_safe_peer() {
        assert_eq!(
            negotiate_profile(&[PROFILE_V1], &["openadr31c-v1".into()]),
            Some(PROFILE_V1)
        );
        assert_eq!(
            negotiate_profile(&[PROFILE_V1], &["openadr31c-v2".into()]),
            None
        );
        let decl = PeerDeclaration::from_attributes(&json!([
            {"type": "X_CEMS_PROFILE", "values": ["openadr31c-v1"]},
            {"type": "X_CEMS_BASE_VERSIONS", "values": ["3.0.1"]}
        ]));
        assert!(decl.is_safe_peer());
        assert_eq!(decl.base_versions, vec![BaseVersion::V301]);
        // VTN-02 / T301-05: a VEN without a profile is not safe.
        assert!(!PeerDeclaration::from_attributes(&json!([])).is_safe_peer());
    }

    #[test]
    fn rules_round_trip_and_vtn01() {
        let r = ProgramRules {
            max_ttl: Duration::from_secs(60),
            tolerance_kw: 3.0,
            ..ProgramRules::default()
        };
        let attrs = r.to_attributes();
        crate::dictionary::check_values_map_list(&attrs).unwrap();
        assert!(ProgramRules::program_declares_profile(&attrs));
        let back = ProgramRules::from_attributes(&attrs);
        assert_eq!(back.max_ttl, Duration::from_secs(60));
        assert_eq!(back.tolerance_kw, 3.0);
        assert!(!ProgramRules::program_declares_profile(&json!([])));
    }

    #[test]
    fn profile_document_shape() {
        let doc = profile_document(
            &BaseVersion::ALL,
            Some(("p1", &ProgramRules::default().to_attributes())),
        );
        assert_eq!(doc["profiles"][0], "openadr31c-v1");
        assert_eq!(doc["baseVersions"][0]["basePath"], "/openadr3/3.1.0");
        assert_eq!(doc["baseVersions"][1]["version"], "3.0.1");
        assert_eq!(doc["notifiers"], json!(["WEBHOOK"]));
        assert_eq!(doc["program"]["programID"], "p1");
        assert!(ProgramRules::program_declares_profile(
            &doc["program"]["attributes"]
        ));
    }
}
