// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! `x-cems:` target strings (spec §4.3) and their 3.0.1 `valuesMap` form (§13.3).

use std::fmt;

pub const PREFIX: &str = "x-cems:";

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum EvseMode {
    ChargeOnly,
    V2g,
}

impl EvseMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChargeOnly => "CHARGE_ONLY",
            Self::V2g => "V2G",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "CHARGE_ONLY" => Some(Self::ChargeOnly),
            "V2G" => Some(Self::V2g),
            _ => None,
        }
    }
}

/// A target string. Anything that is not a recognised `x-cems:` form is `Other`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CemsTarget {
    Evse(String),
    Station(String),
    Mode(EvseMode),
    Ven(String),
    Other(String),
}

impl CemsTarget {
    pub fn parse(s: &str) -> Self {
        let Some(rest) = s.strip_prefix(PREFIX) else {
            return Self::Other(s.to_string());
        };
        let (kind, name) = match rest.split_once(':') {
            Some((k, n)) if !n.is_empty() => (k, n),
            _ => return Self::Other(s.to_string()),
        };
        match kind {
            "evse" => Self::Evse(name.to_string()),
            "station" => Self::Station(name.to_string()),
            "ven" => Self::Ven(name.to_string()),
            "mode" => EvseMode::parse(name)
                .map(Self::Mode)
                .unwrap_or_else(|| Self::Other(s.to_string())),
            _ => Self::Other(s.to_string()),
        }
    }

    /// 3.0.1 `valuesMap` type for this target (§13.3).
    pub fn type_301(&self) -> &'static str {
        match self {
            Self::Evse(_) => "X_CEMS_EVSE",
            Self::Station(_) => "X_CEMS_STATION",
            Self::Mode(_) => "X_CEMS_MODE",
            Self::Ven(_) => "X_CEMS_VEN",
            Self::Other(_) => "X_CEMS_TARGET",
        }
    }

    /// 3.0.1 `valuesMap` value for this target.
    pub fn value_301(&self) -> String {
        match self {
            Self::Evse(n) | Self::Station(n) | Self::Ven(n) => n.clone(),
            Self::Mode(m) => m.as_str().to_string(),
            Self::Other(s) => s.clone(),
        }
    }

    /// Builds the 3.1 target from a 3.0.1 `valuesMap` type and one value.
    /// Base 3.0.1 types are handled by the caller (they need resource lookups).
    pub fn from_301(ty: &str, value: &str) -> Option<Self> {
        Some(match ty {
            "X_CEMS_EVSE" => Self::Evse(value.to_string()),
            "X_CEMS_STATION" => Self::Station(value.to_string()),
            "X_CEMS_VEN" => Self::Ven(value.to_string()),
            "X_CEMS_MODE" => Self::Mode(EvseMode::parse(value)?),
            "X_CEMS_TARGET" => Self::parse(value),
            _ => return None,
        })
    }
}

impl fmt::Display for CemsTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Evse(n) => write!(f, "{PREFIX}evse:{n}"),
            Self::Station(n) => write!(f, "{PREFIX}station:{n}"),
            Self::Mode(m) => write!(f, "{PREFIX}mode:{}", m.as_str()),
            Self::Ven(n) => write!(f, "{PREFIX}ven:{n}"),
            Self::Other(s) => f.write_str(s),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_spec_forms() {
        assert_eq!(
            CemsTarget::parse("x-cems:evse:sim-evse-12-1"),
            CemsTarget::Evse("sim-evse-12-1".into())
        );
        assert_eq!(
            CemsTarget::parse("x-cems:station:station-C"),
            CemsTarget::Station("station-C".into())
        );
        assert_eq!(
            CemsTarget::parse("x-cems:mode:V2G"),
            CemsTarget::Mode(EvseMode::V2g)
        );
        assert_eq!(
            CemsTarget::parse("x-cems:ven:ven-1"),
            CemsTarget::Ven("ven-1".into())
        );
        assert_eq!(
            CemsTarget::parse("x-cems:mode:FAST"),
            CemsTarget::Other("x-cems:mode:FAST".into())
        );
        assert_eq!(
            CemsTarget::parse("group-1"),
            CemsTarget::Other("group-1".into())
        );
        assert_eq!(
            CemsTarget::parse("x-cems:evse:"),
            CemsTarget::Other("x-cems:evse:".into())
        );
    }

    proptest! {
        #[test]
        fn display_parse_round_trip(s in "[ -~]{0,40}") {
            let t = CemsTarget::parse(&s);
            prop_assert_eq!(t.to_string(), s.clone());
            prop_assert_eq!(CemsTarget::parse(&t.to_string()), t.clone());
            // 3.0.1 mapping is lossless too.
            prop_assert_eq!(CemsTarget::from_301(t.type_301(), &t.value_301()), Some(t));
        }
    }
}
