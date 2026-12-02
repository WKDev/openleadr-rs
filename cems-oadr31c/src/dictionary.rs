// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! `X_CEMS_*` payload dictionary (spec appendix C, OpenAPI `CemsValuesMap`).
//!
//! Receivers must treat a known `X_CEMS_*` entry whose value shape differs from
//! the dictionary as an error, and must ignore unknown `X_CEMS_*` entries
//! (spec §2.2-5). Base OpenADR types are left to the base schema.

use serde_json::Value;

pub use crate::dictionary_gen::{DICTIONARY_VERSION, PAYLOADS};

/// Prefix of every private payload/attribute type.
pub const TYPE_PREFIX: &str = "X_CEMS_";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Extension {
    C1,
    C2,
    C3,
    C4,
    C5,
    C6,
}

impl Extension {
    pub const ALL: [Extension; 6] = [Self::C1, Self::C2, Self::C3, Self::C4, Self::C5, Self::C6];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::C1 => "C1",
            Self::C2 => "C2",
            Self::C3 => "C3",
            Self::C4 => "C4",
            Self::C5 => "C5",
            Self::C6 => "C6",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ValueKind {
    Enum(&'static [&'static str]),
    Text { max_len: usize },
    Number { min: Option<f64>, max: Option<f64> },
    Integer { min: Option<i64> },
    Boolean,
    Uuid,
    DateTime,
    Duration,
    ProfileId,
    ConstTrue,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PayloadDef {
    pub name: &'static str,
    pub extension: Extension,
    /// `attribute`, `event`, `report` or `event+report`.
    pub usage: &'static str,
    pub kind: ValueKind,
    /// More than one element allowed (`X_CEMS_PROFILE`, `X_CEMS_BASE_VERSIONS`, `X_CEMS_EXTENSIONS`).
    pub multi: bool,
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum DictError {
    #[error("{ty}: values must not be empty")]
    Empty { ty: String },
    #[error("{ty}: exactly one value expected")]
    TooMany { ty: String },
    #[error("{ty}: value #{index} is not a scalar (objects and null are not allowed)")]
    NotScalar { ty: String, index: usize },
    #[error("{ty}: value #{index} has the wrong type, expected {expected}")]
    WrongType {
        ty: String,
        index: usize,
        expected: &'static str,
    },
    #[error("{ty}: value #{index} is out of range")]
    OutOfRange { ty: String, index: usize },
    #[error("{ty}: value #{index} is not one of the allowed values")]
    NotInEnum { ty: String, index: usize },
    #[error("valuesMap entry is malformed: {0}")]
    Malformed(String),
}

/// Outcome of checking one `valuesMap` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    /// Known `X_CEMS_*` type with a valid value.
    Known,
    /// `X_CEMS_*` type not in this dictionary version: ignored (forward compatible).
    UnknownPrivate,
    /// Not a private type; left to the base schema.
    Base,
}

pub fn lookup(name: &str) -> Option<&'static PayloadDef> {
    PAYLOADS.iter().find(|p| p.name == name)
}

/// Checks one `{type, values}` entry against the dictionary.
pub fn check_values_map(ty: &str, values: &[Value]) -> Result<Checked, DictError> {
    if !ty.starts_with(TYPE_PREFIX) {
        return Ok(Checked::Base);
    }
    let Some(def) = lookup(ty) else {
        return Ok(Checked::UnknownPrivate);
    };
    if values.is_empty() {
        return Err(DictError::Empty { ty: ty.into() });
    }
    if !def.multi && values.len() > 1 {
        return Err(DictError::TooMany { ty: ty.into() });
    }
    for (index, v) in values.iter().enumerate() {
        check_scalar(def, ty, index, v)?;
    }
    Ok(Checked::Known)
}

fn check_scalar(def: &PayloadDef, ty: &str, index: usize, v: &Value) -> Result<(), DictError> {
    let wrong = |expected| DictError::WrongType {
        ty: ty.into(),
        index,
        expected,
    };
    if v.is_object() || v.is_null() || v.is_array() {
        return Err(DictError::NotScalar {
            ty: ty.into(),
            index,
        });
    }
    match def.kind {
        ValueKind::Enum(allowed) => {
            let s = v.as_str().ok_or_else(|| wrong("string"))?;
            if !allowed.contains(&s) {
                return Err(DictError::NotInEnum {
                    ty: ty.into(),
                    index,
                });
            }
        }
        ValueKind::Text { max_len } => {
            let s = v.as_str().ok_or_else(|| wrong("string"))?;
            if s.is_empty() || s.chars().count() > max_len {
                return Err(DictError::OutOfRange {
                    ty: ty.into(),
                    index,
                });
            }
        }
        ValueKind::Number { min, max } => {
            let n = v.as_f64().ok_or_else(|| wrong("number"))?;
            if !n.is_finite() || min.is_some_and(|m| n < m) || max.is_some_and(|m| n > m) {
                return Err(DictError::OutOfRange {
                    ty: ty.into(),
                    index,
                });
            }
        }
        ValueKind::Integer { min } => {
            let n = v.as_i64().ok_or_else(|| wrong("integer"))?;
            if min.is_some_and(|m| n < m) {
                return Err(DictError::OutOfRange {
                    ty: ty.into(),
                    index,
                });
            }
        }
        ValueKind::Boolean => {
            v.as_bool().ok_or_else(|| wrong("boolean"))?;
        }
        ValueKind::ConstTrue => {
            if v.as_bool() != Some(true) {
                return Err(wrong("true"));
            }
        }
        ValueKind::Uuid => {
            let s = v.as_str().ok_or_else(|| wrong("uuid string"))?;
            uuid::Uuid::parse_str(s).map_err(|_| wrong("uuid string"))?;
        }
        ValueKind::DateTime => {
            let s = v.as_str().ok_or_else(|| wrong("RFC 3339 date-time"))?;
            chrono::DateTime::parse_from_rfc3339(s).map_err(|_| wrong("RFC 3339 date-time"))?;
        }
        ValueKind::Duration => {
            let s = v.as_str().ok_or_else(|| wrong("ISO 8601 duration"))?;
            crate::duration::parse(s).map_err(|_| wrong("ISO 8601 duration"))?;
        }
        ValueKind::ProfileId => {
            let s = v.as_str().ok_or_else(|| wrong("profile id"))?;
            let ok = s
                .strip_prefix("openadr31c-v")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
            if !ok {
                return Err(wrong("profile id openadr31c-vN"));
            }
        }
    }
    Ok(())
}

/// Checks a JSON array of `valuesMap` objects (payloads, attributes).
/// Also enforces the scalar-only rule for private entries.
pub fn check_values_map_list(list: &Value) -> Result<(), DictError> {
    let Some(items) = list.as_array() else {
        return if list.is_null() {
            Ok(())
        } else {
            Err(DictError::Malformed("expected an array".into()))
        };
    };
    for item in items {
        let ty = item
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| DictError::Malformed("missing type".into()))?;
        let values = item
            .get("values")
            .and_then(Value::as_array)
            .ok_or_else(|| DictError::Malformed(format!("{ty}: missing values")))?;
        check_values_map(ty, values)?;
    }
    Ok(())
}

/// Finds the values of `ty` in a `valuesMap` array.
pub fn find<'a>(list: &'a Value, ty: &str) -> Option<&'a [Value]> {
    list.as_array()?
        .iter()
        .find(|e| e.get("type").and_then(Value::as_str) == Some(ty))
        .and_then(|e| e.get("values"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
}

pub fn find_str<'a>(list: &'a Value, ty: &str) -> Option<&'a str> {
    find(list, ty)?.first()?.as_str()
}

pub fn find_f64(list: &Value, ty: &str) -> Option<f64> {
    find(list, ty)?.first()?.as_f64()
}

pub fn find_i64(list: &Value, ty: &str) -> Option<i64> {
    find(list, ty)?.first()?.as_i64()
}

pub fn find_bool(list: &Value, ty: &str) -> Option<bool> {
    find(list, ty)?.first()?.as_bool()
}

pub fn entry(ty: &str, value: impl Into<Value>) -> Value {
    serde_json::json!({ "type": ty, "values": [value.into()] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dictionary_has_68_unique_entries() {
        assert_eq!(PAYLOADS.len(), 68);
        let mut names: Vec<_> = PAYLOADS.iter().map(|p| p.name).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 68);
        assert!(names.iter().all(|n| n.starts_with(TYPE_PREFIX)));
    }

    #[test]
    fn known_entry_shapes() {
        assert_eq!(
            check_values_map("X_CEMS_SETPOINT_KW", &[json!(-3.5)]),
            Ok(Checked::Known)
        );
        assert!(check_values_map("X_CEMS_SETPOINT_KW", &[json!("3")]).is_err());
        assert!(check_values_map("X_CEMS_SETPOINT_KW", &[json!(1), json!(2)]).is_err());
        assert!(check_values_map("X_CEMS_IMPORT_CAP_KW", &[json!(-1.0)]).is_err());
        assert!(check_values_map("X_CEMS_FALLBACK", &[json!("HOLD")]).is_err());
        assert!(check_values_map("X_CEMS_COMMAND_ID", &[json!("not-a-uuid")]).is_err());
        assert!(check_values_map("X_CEMS_RECEIPT_SEQ", &[json!(0)]).is_err());
        assert!(check_values_map("X_CEMS_CUSTOMER_LOAD_KW", &[json!(1.0)]).is_err());
        assert!(check_values_map("X_CEMS_FLEX_REQUEST", &[json!(false)]).is_err());
        assert!(
            check_values_map(
                "X_CEMS_PROFILE",
                &[json!("openadr31c-v1"), json!("openadr31c-v2")]
            )
            .is_ok()
        );
        assert!(check_values_map("X_CEMS_PROFILE", &[json!("openadr31c-vx")]).is_err());
        assert!(check_values_map("X_CEMS_MAX_TTL", &[json!("PT120S")]).is_ok());
        assert!(check_values_map("X_CEMS_SETPOINT_KW", &[json!({"x": 1})]).is_err());
        assert!(check_values_map("X_CEMS_SETPOINT_KW", &[]).is_err());
    }

    #[test]
    fn unknown_private_is_ignored_and_base_is_skipped() {
        assert_eq!(
            check_values_map("X_CEMS_FUTURE_THING", &[json!({"a": 1})]),
            Ok(Checked::UnknownPrivate)
        );
        assert_eq!(check_values_map("PRICE", &[json!(0.2)]), Ok(Checked::Base));
    }
}
