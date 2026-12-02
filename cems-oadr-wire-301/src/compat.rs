// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! OpenADR 3.0.1 <-> 3.1.0 representation mapping (OpenADR3.1C spec §13).
//!
//! The VTN keeps one 3.1 object store and serves it in both shapes. These
//! functions work on JSON values so they can sit in front of any 3.1 VTN.
//! Things that need storage lookups (report `programID`, resource kind for a
//! base `RESOURCE_NAME` target, the VEN's `clientID`) are passed in by the
//! caller.

use cems_oadr31c::target::CemsTarget;
use serde_json::{Map, Value, json};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MapError {
    #[error("{0}")]
    Invalid(String),
    #[error("3.0.1 report programID {given} does not match the event's program {expected}")]
    ProgramMismatch { given: String, expected: String },
}

fn invalid(s: impl Into<String>) -> MapError {
    MapError::Invalid(s.into())
}

/// Which client role sent a request (decides 3.1 request discriminators).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Ven,
    Bl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Program,
    Event,
    Report,
    Subscription,
    Ven,
    Resource,
}

impl ObjectKind {
    pub fn from_object_type(s: &str) -> Option<Self> {
        Some(match s {
            "PROGRAM" => Self::Program,
            "EVENT" => Self::Event,
            "REPORT" => Self::Report,
            "SUBSCRIPTION" => Self::Subscription,
            "VEN" => Self::Ven,
            "RESOURCE" => Self::Resource,
            _ => return None,
        })
    }
}

/// Resource kind hint used to map a base 3.0.1 `RESOURCE_NAME` target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKindHint {
    Station,
    Evse,
}

// ---- targets (§13.3) -------------------------------------------------------------

/// 3.0.1 `valuesMap` targets -> 3.1 target strings.
pub fn targets_to_31(
    v: &Value,
    resource_kind: &dyn Fn(&str) -> Option<ResourceKindHint>,
) -> Result<Vec<String>, MapError> {
    let Some(entries) = v.as_array() else {
        return if v.is_null() {
            Ok(vec![])
        } else {
            Err(invalid("targets must be an array of valuesMap"))
        };
    };
    let mut out = Vec::new();
    for e in entries {
        let ty = e
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("target without type"))?;
        let values = e
            .get("values")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("target without values"))?;
        for value in values {
            let s = match value {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            let t = match ty {
                "RESOURCE_NAME" => match resource_kind(&s) {
                    Some(ResourceKindHint::Station) => CemsTarget::Station(s),
                    Some(ResourceKindHint::Evse) => CemsTarget::Evse(s),
                    None => CemsTarget::Other(s),
                },
                "VEN_NAME" => CemsTarget::Ven(s),
                _ => CemsTarget::from_301(ty, &s).unwrap_or(CemsTarget::Other(s)),
            };
            out.push(t.to_string());
        }
    }
    Ok(out)
}

/// 3.1 target strings -> 3.0.1 `valuesMap` list (one entry per type, values in order).
pub fn targets_to_301(v: &Value) -> Value {
    let mut groups: Vec<(&'static str, Vec<Value>)> = Vec::new();
    for s in v.as_array().into_iter().flatten().filter_map(Value::as_str) {
        let t = CemsTarget::parse(s);
        let ty = t.type_301();
        match groups.iter_mut().find(|(g, _)| *g == ty) {
            Some((_, vals)) => vals.push(Value::String(t.value_301())),
            None => groups.push((ty, vec![Value::String(t.value_301())])),
        }
    }
    Value::Array(
        groups
            .into_iter()
            .map(|(ty, values)| json!({"type": ty, "values": values}))
            .collect(),
    )
}

/// 3.0.1 `targetType` + `targetValues` query -> 3.1 `targets` values.
pub fn target_query_to_31(
    target_type: &str,
    target_values: &[String],
    resource_kind: &dyn Fn(&str) -> Option<ResourceKindHint>,
) -> Vec<String> {
    let entry = json!([{"type": target_type, "values": target_values}]);
    targets_to_31(&entry, resource_kind).unwrap_or_default()
}

// ---- operations (§13.2) ----------------------------------------------------------

pub fn operation_to_31(op: &str) -> Option<&'static str> {
    Some(match op {
        "GET" => "READ",
        "POST" => "CREATE",
        "PUT" => "UPDATE",
        "DELETE" => "DELETE",
        _ => return None,
    })
}

pub fn operation_to_301(op: &str) -> Option<&'static str> {
    Some(match op {
        "READ" => "GET",
        "CREATE" => "POST",
        "UPDATE" => "PUT",
        "DELETE" => "DELETE",
        _ => return None,
    })
}

// ---- program fields that 3.1 moved into attributes ----------------------------

/// 3.0.1 top-level program field <-> 3.1 base attribute type (§13.4).
const PROGRAM_FIELDS: &[(&str, &str)] = &[
    ("programLongName", "PROGRAM_LONG_NAME"),
    ("retailerName", "RETAILER_NAME"),
    ("retailerLongName", "RETAILER_LONG_NAME"),
    ("programType", "PROGRAM_TYPE"),
    ("country", "COUNTRY"),
    ("principalSubdivision", "PRINCIPAL_SUBDIVISION"),
    ("timeZoneOffset", "TIME_ZONE_OFFSET"),
    ("bindingEvents", "BINDING_EVENTS"),
    ("localPrice", "LOCAL_PRICE"),
];

fn obj(v: Value) -> Result<Map<String, Value>, MapError> {
    match v {
        Value::Object(m) => Ok(m),
        _ => Err(invalid("expected a JSON object")),
    }
}

/// Context for request mapping.
pub struct RequestCtx<'a> {
    pub role: Role,
    /// For BL resource/ven writes: the clientID the 3.1 request needs.
    pub client_id: Option<String>,
    /// `venID` from a 3.0.1 `/vens/{venID}/resources` path.
    pub path_ven_id: Option<String>,
    pub resource_kind: &'a (dyn Fn(&str) -> Option<ResourceKindHint> + Sync),
}

/// Result of mapping one 3.0.1 request body.
#[derive(Debug, Clone, PartialEq)]
pub struct Mapped31 {
    pub body: Value,
    /// 3.0.1 report `programID` to compare with the event's program.
    pub report_program_id: Option<String>,
    /// Resources embedded in a 3.0.1 ven body, to be created separately (3.0.1 shape).
    pub embedded_resources: Vec<Value>,
}

/// 3.0.1 request body -> 3.1 request body.
pub fn request_to_31(
    kind: ObjectKind,
    body: Value,
    ctx: &RequestCtx<'_>,
) -> Result<Mapped31, MapError> {
    let mut m = obj(body)?;
    let mut out = Mapped31 {
        body: Value::Null,
        report_program_id: None,
        embedded_resources: vec![],
    };
    let map_targets = |m: &mut Map<String, Value>| -> Result<(), MapError> {
        if let Some(t) = m.remove("targets") {
            m.insert(
                "targets".into(),
                json!(targets_to_31(&t, ctx.resource_kind)?),
            );
        }
        Ok(())
    };
    match kind {
        ObjectKind::Program => {
            let mut attrs: Vec<Value> = m
                .remove("attributes")
                .and_then(|a| a.as_array().cloned())
                .unwrap_or_default();
            for (field, ty) in PROGRAM_FIELDS {
                if let Some(v) = m.remove(*field)
                    && !v.is_null()
                {
                    attrs.push(json!({"type": ty, "values": [v]}));
                }
            }
            if !attrs.is_empty() {
                m.insert("attributes".into(), Value::Array(attrs));
            }
            map_targets(&mut m)?;
            m.insert("objectType".into(), json!("PROGRAM"));
        }
        ObjectKind::Event => {
            map_targets(&mut m)?;
            m.insert("objectType".into(), json!("EVENT"));
        }
        ObjectKind::Report => {
            out.report_program_id = m
                .remove("programID")
                .and_then(|v| v.as_str().map(str::to_string));
            if out.report_program_id.is_none() {
                return Err(invalid("3.0.1 report requires programID"));
            }
            m.insert("objectType".into(), json!("REPORT"));
        }
        ObjectKind::Subscription => {
            if m.get("programID").and_then(Value::as_str).is_none() {
                return Err(invalid("3.0.1 subscription requires programID"));
            }
            if let Some(Value::Array(ops)) = m.get_mut("objectOperations") {
                for op in ops.iter_mut() {
                    if let Some(Value::Array(list)) = op.get_mut("operations") {
                        for o in list.iter_mut() {
                            let mapped = o
                                .as_str()
                                .and_then(operation_to_31)
                                .ok_or_else(|| invalid(format!("unknown 3.0.1 operation {o}")))?;
                            *o = json!(mapped);
                        }
                    }
                    if let Some(o) = op.as_object_mut() {
                        o.entry("mechanism").or_insert(json!("WEBHOOK"));
                    }
                }
            }
            m.remove("targets");
            m.insert("objectType".into(), json!("SUBSCRIPTION"));
        }
        ObjectKind::Ven => {
            if let Some(Value::Array(res)) = m.remove("resources") {
                out.embedded_resources = res;
            }
            match ctx.role {
                Role::Ven => {
                    m.remove("targets");
                    m.insert("objectType".into(), json!("VEN_VEN_REQUEST"));
                }
                Role::Bl => {
                    map_targets(&mut m)?;
                    m.entry("targets").or_insert(json!([]));
                    let cid = ctx
                        .client_id
                        .clone()
                        .ok_or_else(|| invalid("BL ven write needs the VEN clientID"))?;
                    m.insert("clientID".into(), json!(cid));
                    m.insert("objectType".into(), json!("BL_VEN_REQUEST"));
                }
            }
        }
        ObjectKind::Resource => {
            if let Some(v) = &ctx.path_ven_id {
                match m.get("venID").and_then(Value::as_str) {
                    Some(given) if given != v => {
                        return Err(invalid("venID in body differs from the path"));
                    }
                    _ => {
                        m.insert("venID".into(), json!(v));
                    }
                }
            }
            match ctx.role {
                Role::Ven => {
                    m.remove("targets");
                    m.insert("objectType".into(), json!("VEN_RESOURCE_REQUEST"));
                }
                Role::Bl => {
                    map_targets(&mut m)?;
                    m.entry("targets").or_insert(json!([]));
                    let cid = ctx
                        .client_id
                        .clone()
                        .ok_or_else(|| invalid("BL resource write needs the VEN clientID"))?;
                    m.insert("clientID".into(), json!(cid));
                    m.insert("objectType".into(), json!("BL_RESOURCE_REQUEST"));
                }
            }
        }
    }
    out.body = Value::Object(m);
    Ok(out)
}

/// Checks a 3.0.1 report's `programID` against the event's program (§13.2: 400 on mismatch).
pub fn check_report_program(given: &str, event_program: &str) -> Result<(), MapError> {
    if given == event_program {
        Ok(())
    } else {
        Err(MapError::ProgramMismatch {
            given: given.into(),
            expected: event_program.into(),
        })
    }
}

/// Context for response mapping.
#[derive(Debug, Clone, Default)]
pub struct ResponseCtx {
    /// Absolute URL of `/x-cems/v1/profile` (programs get `programDescriptions` pointing there).
    pub profile_url: Option<String>,
    /// The event's programID for report responses (3.0.1 requires it).
    pub report_program_id: Option<String>,
}

const NOW_SENTINEL: &str = "0001-01-01";

/// 3.1 response object -> 3.0.1 response object.
pub fn response_to_301(
    kind: ObjectKind,
    body: Value,
    ctx: &ResponseCtx,
) -> Result<Value, MapError> {
    let mut m = obj(body)?;
    match kind {
        ObjectKind::Program => {
            let attrs: Vec<Value> = m
                .remove("attributes")
                .and_then(|a| a.as_array().cloned())
                .unwrap_or_default();
            let mut has_private = false;
            for a in &attrs {
                let ty = a.get("type").and_then(Value::as_str).unwrap_or_default();
                if let Some((field, _)) = PROGRAM_FIELDS.iter().find(|(_, t)| *t == ty) {
                    if let Some(v) = a.get("values").and_then(|v| v.get(0)) {
                        m.insert((*field).into(), v.clone());
                    }
                } else if ty.starts_with(cems_oadr31c::dictionary::TYPE_PREFIX) {
                    has_private = true;
                }
            }
            if has_private
                && let (Some(url), Some(id)) = (
                    &ctx.profile_url,
                    m.get("id").and_then(Value::as_str).map(str::to_string),
                )
            {
                let mut descs = m
                    .remove("programDescriptions")
                    .and_then(|d| d.as_array().cloned())
                    .unwrap_or_default();
                descs.push(json!({"URL": format!("{url}?programID={id}")}));
                m.insert("programDescriptions".into(), Value::Array(descs));
            }
            let t = m.remove("targets").unwrap_or(json!([]));
            put_targets(&mut m, &t);
            m.insert("objectType".into(), json!("PROGRAM"));
        }
        ObjectKind::Event => {
            let t = m.remove("targets").unwrap_or(json!([]));
            put_targets(&mut m, &t);
            m.remove("duration");
            m.entry("intervals").or_insert(json!([]));
            let created = m.get("createdDateTime").cloned();
            fix_now_start(&mut m, created.as_ref());
            if let Some(Value::Array(intervals)) = m.get_mut("intervals") {
                for i in intervals.iter_mut() {
                    if let Some(io) = i.as_object_mut() {
                        fix_now_start(io, created.as_ref());
                    }
                }
            }
            m.insert("objectType".into(), json!("EVENT"));
        }
        ObjectKind::Report => {
            m.remove("clientID");
            let pid = ctx
                .report_program_id
                .clone()
                .ok_or_else(|| invalid("3.0.1 report response needs programID"))?;
            m.insert("programID".into(), json!(pid));
            if let Some(Value::Array(descs)) = m.get_mut("payloadDescriptors") {
                for d in descs.iter_mut() {
                    if let Some(o) = d.as_object_mut() {
                        o.remove("reportIntervals");
                    }
                }
            }
            m.insert("objectType".into(), json!("REPORT"));
        }
        ObjectKind::Subscription => {
            m.remove("clientID");
            if let Some(Value::Array(ops)) = m.get_mut("objectOperations") {
                for op in ops.iter_mut() {
                    if let Some(o) = op.as_object_mut() {
                        o.remove("mechanism");
                        if let Some(Value::Array(list)) = o.get_mut("operations") {
                            for x in list.iter_mut() {
                                if let Some(mapped) = x.as_str().and_then(operation_to_301) {
                                    *x = json!(mapped);
                                }
                            }
                        }
                    }
                }
            }
            m.insert("objectType".into(), json!("SUBSCRIPTION"));
        }
        ObjectKind::Ven => {
            m.remove("clientID");
            let t = m.remove("targets").unwrap_or(json!([]));
            put_targets(&mut m, &t);
            m.insert("resources".into(), json!([]));
            m.insert("objectType".into(), json!("VEN"));
        }
        ObjectKind::Resource => {
            m.remove("clientID");
            let t = m.remove("targets").unwrap_or(json!([]));
            put_targets(&mut m, &t);
            m.insert("objectType".into(), json!("RESOURCE"));
        }
    }
    Ok(Value::Object(m))
}

fn put_targets(m: &mut Map<String, Value>, t: &Value) {
    let mapped = targets_to_301(t);
    if mapped.as_array().is_some_and(|a| !a.is_empty()) {
        m.insert("targets".into(), mapped);
    }
}

/// 3.0.1 has no "now" sentinel and requires `start`: long-lived events show
/// their creation time instead (§13.2).
fn fix_now_start(m: &mut Map<String, Value>, created: Option<&Value>) {
    let Some(Value::Object(p)) = m.get_mut("intervalPeriod") else {
        return;
    };
    let is_now = p
        .get("start")
        .and_then(Value::as_str)
        .is_none_or(|s| s.starts_with(NOW_SENTINEL));
    if is_now && let Some(c) = created {
        p.insert("start".into(), c.clone());
    }
}

/// 3.1 notification -> 3.0.1 notification (operation names and object shape).
pub fn notification_to_301(n: Value, ctx: &ResponseCtx) -> Result<Value, MapError> {
    let mut m = obj(n)?;
    let op = m
        .get("operation")
        .and_then(Value::as_str)
        .and_then(operation_to_301)
        .ok_or_else(|| invalid("unknown operation"))?;
    m.insert("operation".into(), json!(op));
    let kind = m
        .get("objectType")
        .and_then(Value::as_str)
        .and_then(ObjectKind::from_object_type)
        .ok_or_else(|| invalid("unknown objectType"))?;
    if let Some(object) = m.remove("object") {
        m.insert("object".into(), response_to_301(kind, object, ctx)?);
    }
    if let Some(t) = m.remove("targets") {
        put_targets(&mut m, &t);
    }
    Ok(Value::Object(m))
}

/// Scope names: 3.1 token scopes as a 3.0.1 peer expects them (§8.2, T301-04).
pub fn scopes_to_301(scope: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for s in scope.split_whitespace() {
        let mapped = match s {
            "read_targets" | "read_ven_objects" | "read_all" => "read_all",
            "write_reports_ven" | "write_reports_bl" => "write_reports",
            "write_subscriptions_ven" | "write_subscriptions_bl" => "write_subscriptions",
            "write_vens_ven" | "write_vens_bl" => "write_vens",
            other => other,
        };
        if !out.contains(&mapped) {
            out.push(mapped);
        }
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn no_kind(_: &str) -> Option<ResourceKindHint> {
        None
    }

    #[test]
    fn spec_13_3_target_table() {
        let t = json!([
            "x-cems:evse:e1",
            "x-cems:station:s1",
            "x-cems:mode:V2G",
            "x-cems:ven:v1",
            "group-7",
            "x-cems:evse:e2"
        ]);
        let m = targets_to_301(&t);
        assert_eq!(
            m,
            json!([
                {"type": "X_CEMS_EVSE", "values": ["e1", "e2"]},
                {"type": "X_CEMS_STATION", "values": ["s1"]},
                {"type": "X_CEMS_MODE", "values": ["V2G"]},
                {"type": "X_CEMS_VEN", "values": ["v1"]},
                {"type": "X_CEMS_TARGET", "values": ["group-7"]}
            ])
        );
        let back = targets_to_31(&m, &no_kind).unwrap();
        let mut a: Vec<String> = back.clone();
        let mut b: Vec<String> = t
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        a.sort();
        b.sort();
        assert_eq!(a, b);
    }

    #[test]
    fn base_301_target_types() {
        let kind = |n: &str| {
            if n.starts_with("station") {
                Some(ResourceKindHint::Station)
            } else {
                Some(ResourceKindHint::Evse)
            }
        };
        let t = json!([{"type": "RESOURCE_NAME", "values": ["station-C", "evse-1"]}, {"type": "VEN_NAME", "values": ["ven-a"]}, {"type": "GROUP", "values": ["g"]}]);
        assert_eq!(
            targets_to_31(&t, &kind).unwrap(),
            vec![
                "x-cems:station:station-C",
                "x-cems:evse:evse-1",
                "x-cems:ven:ven-a",
                "g"
            ]
        );
    }

    #[test]
    fn v301_04_operations() {
        for (a, b) in [
            ("GET", "READ"),
            ("POST", "CREATE"),
            ("PUT", "UPDATE"),
            ("DELETE", "DELETE"),
        ] {
            assert_eq!(operation_to_31(a), Some(b));
            assert_eq!(operation_to_301(b), Some(a));
        }
        assert_eq!(operation_to_31("READ"), None);
    }

    #[test]
    fn t301_04_scope_names() {
        assert_eq!(
            scopes_to_301(
                "read_targets read_ven_objects write_reports_ven write_subscriptions write_vens"
            ),
            "read_all write_reports write_subscriptions write_vens"
        );
    }

    proptest! {
        #[test]
        fn targets_round_trip(names in proptest::collection::vec("[a-z0-9-]{1,12}", 0..6), kinds in proptest::collection::vec(0u8..5, 0..6)) {
            let t: Vec<String> = names.iter().zip(kinds.iter()).map(|(n, k)| match k {
                0 => format!("x-cems:evse:{n}"), 1 => format!("x-cems:station:{n}"), 2 => format!("x-cems:ven:{n}"),
                3 => "x-cems:mode:CHARGE_ONLY".to_string(), _ => n.clone() }).collect();
            let back = targets_to_31(&targets_to_301(&json!(t)), &no_kind).unwrap();
            let (mut a, mut b) = (back, t);
            a.sort(); b.sort();
            prop_assert_eq!(a, b);
        }
    }
}
