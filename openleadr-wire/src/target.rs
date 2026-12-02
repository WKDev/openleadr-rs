//! Types to filter resources

use serde::{Deserialize, Deserializer, Serialize, de::Unexpected};
use std::{fmt::Display, str::FromStr};

/// User generated target string.
///
/// OpenADR 3.1 types a target as a plain string. Besides the identifier
/// characters `[a-zA-Z0-9_-]` this accepts `:` and `.` so that namespaced
/// targets such as `x-cems:ven:ven-1` round-trip; length stays 1..=128.
#[derive(Clone, Debug, PartialEq, Serialize, Hash, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type), sqlx(transparent))]
pub struct Target(String);

#[derive(thiserror::Error, Debug)]
pub enum TargetError {
    #[error("target length {0} outside of allowed range 1..=128")]
    InvalidLength(usize),
    #[error("target contains characters besides [a-zA-Z0-9_.:-]: {0}")]
    InvalidCharacter(String),
    #[error("this target name is not allowed: {0}")]
    ForbiddenName(String),
}

impl Target {
    fn validate(s: &str) -> Result<(), TargetError> {
        let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.');
        if !(1..=128).contains(&s.len()) {
            Err(TargetError::InvalidLength(s.len()))
        } else if !s.bytes().all(ok) {
            Err(TargetError::InvalidCharacter(s.to_string()))
        } else if s.eq_ignore_ascii_case("null") {
            Err(TargetError::ForbiddenName(s.to_string()))
        } else {
            Ok(())
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Target {
    type Err = TargetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::validate(s).map(|()| Target(s.to_string()))
    }
}

impl<'de> Deserialize<'de> for Target {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s: String = Deserialize::deserialize(deserializer)?;
        match Self::validate(&s) {
            Ok(()) => Ok(Target(s)),
            Err(e) => Err(serde::de::Error::invalid_value(
                Unexpected::Str(&s),
                &e.to_string().as_str(),
            )),
        }
    }
}

impl Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::Target;
    use std::str::FromStr;

    #[test]
    fn namespaced_targets_are_accepted() {
        for ok in ["group-1", "x-cems:ven:ven-1", "x-cems:station:station.A"] {
            assert_eq!(Target::from_str(ok).unwrap().as_str(), ok);
            let t: Target = serde_json::from_str(&format!("\"{ok}\"")).unwrap();
            assert_eq!(t.as_str(), ok);
        }
        for bad in ["", "a b", "a,b", "a/b", "null", &"x".repeat(129)] {
            assert!(Target::from_str(bad).is_err(), "{bad:?}");
        }
    }
}
