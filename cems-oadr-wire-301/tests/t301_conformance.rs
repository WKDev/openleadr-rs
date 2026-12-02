// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Library-level 3.0.1 compatibility conformance (spec §10.4 V301-*, T301-*).
//! 3.0.1 outputs are validated by deserializing them into the ported
//! OpenADR 3.0.x wire types.

use cems_oadr_wire_301::{
    Event as Event301, Program as Program301, Report as Report301, Ven as Ven301,
    compat::{self, ObjectKind, RequestCtx, ResourceKindHint, ResponseCtx, Role},
    resource::Resource as Resource301,
};
use cems_oadr31c::{
    command::{CommandKind, EventClass, classify},
    profile::{PeerDeclaration, ProgramRules},
};
use serde_json::{Value, json};

/// The ported 3.0.x types borrow strings, so parse from text like a VEN would.
fn parse301<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, serde_json::Error> {
    serde_json::from_str(&v.to_string())
}

fn no_kind(_: &str) -> Option<ResourceKindHint> {
    None
}

/// A command event as the 3.1 VTN stores and returns it.
fn event_31() -> Value {
    json!({
        "id": "evt-7d41",
        "createdDateTime": "2026-12-02T05:03:00Z",
        "modificationDateTime": "2026-12-02T05:03:00Z",
        "objectType": "EVENT",
        "programID": "prg-1",
        "eventName": "instr:ep-17",
        "priority": 10,
        "targets": ["x-cems:evse:evse-12-1"],
        "intervalPeriod": {"start": "2026-12-02T05:03:05Z", "duration": "PT60S"},
        "intervals": [{"id": 0, "payloads": [
            {"type": "X_CEMS_COMMAND_ID", "values": ["1b0e6a52-0f7e-4b0e-9a5d-6f1f3b8c2e11"]},
            {"type": "X_CEMS_TRANSACTION_ID", "values": ["tx-30412"]},
            {"type": "X_CEMS_SETPOINT_KW", "values": [20.0]},
            {"type": "X_CEMS_FALLBACK", "values": ["STOP"]}
        ]}]
    })
}

#[test]
fn t301_01_t301_02_event_validates_as_301_with_same_id() {
    let e301 =
        compat::response_to_301(ObjectKind::Event, event_31(), &ResponseCtx::default()).unwrap();
    let parsed: Event301 = parse301(e301.clone()).expect("3.0.1 event schema");
    assert_eq!(parsed.id.to_string(), "evt-7d41");
    assert_eq!(
        e301["targets"],
        json!([{"type": "X_CEMS_EVSE", "values": ["evse-12-1"]}])
    );
    // Only the target shape differs.
    let mut a = event_31();
    let mut b = e301.clone();
    a.as_object_mut().unwrap().remove("targets");
    b.as_object_mut().unwrap().remove("targets");
    assert_eq!(a, b);
}

#[test]
fn v301_02_v301_06_301_command_and_cap_map_to_same_envelope() {
    let now = "2026-12-02T05:03:00Z".parse().unwrap();
    // Spec §13.7: the same EVSE command posted on the 3.0.1 path.
    let body = json!({
        "programID": "prg-1", "eventName": "instr:ep-17", "priority": 10,
        "targets": [{"type": "X_CEMS_EVSE", "values": ["evse-12-1"]}],
        "intervalPeriod": {"start": "2026-12-02T05:03:05Z", "duration": "PT60S"},
        "intervals": [{"id": 0, "payloads": [
            {"type": "X_CEMS_COMMAND_ID", "values": ["1b0e6a52-0f7e-4b0e-9a5d-6f1f3b8c2e11"]},
            {"type": "X_CEMS_TRANSACTION_ID", "values": ["tx-30412"]},
            {"type": "X_CEMS_SETPOINT_KW", "values": [20.0]},
            {"type": "X_CEMS_FALLBACK", "values": ["STOP"]}
        ]}]
    });
    let ctx = RequestCtx {
        role: Role::Bl,
        client_id: None,
        path_ven_id: None,
        resource_kind: &no_kind,
    };
    let m = compat::request_to_31(ObjectKind::Event, body, &ctx).unwrap();
    let EventClass::Command(via301) = classify(&m.body, &ProgramRules::default(), now).unwrap()
    else {
        panic!()
    };
    let EventClass::Command(via31) = classify(&event_31(), &ProgramRules::default(), now).unwrap()
    else {
        panic!()
    };
    assert_eq!(via301.fingerprint(), via31.fingerprint());

    let cap = json!({
        "programID": "prg-1", "eventName": "dso:1",
        "targets": [{"type": "X_CEMS_STATION", "values": ["station-C"]}],
        "intervalPeriod": {"start": "2026-12-02T05:03:05Z", "duration": "PT30M"},
        "intervals": [{"id": 0, "payloads": [
            {"type": "X_CEMS_COMMAND_ID", "values": ["5f3c2a10-8d1e-4f5b-b2a9-0c7e4d9a1b22"]},
            {"type": "X_CEMS_IMPORT_CAP_KW", "values": [40.0]},
            {"type": "X_CEMS_CAP_SCOPE", "values": ["EV_TOTAL"]},
            {"type": "X_CEMS_FALLBACK", "values": ["STOP"]},
            {"type": "X_CEMS_CAP_ON_LINK_LOSS", "values": ["HOLD_UNTIL_DEADLINE"]}
        ]}]
    });
    let m = compat::request_to_31(ObjectKind::Event, cap, &ctx).unwrap();
    let EventClass::Command(c) = classify(&m.body, &ProgramRules::default(), now).unwrap() else {
        panic!()
    };
    assert!(matches!(c.kind, CommandKind::StationCap(ref s) if s.station == "station-C"));
}

#[test]
fn v301_03_report_programid_required_checked_and_restored() {
    let body = json!({
        "programID": "prg-1", "eventID": "evt-7d41", "clientName": "ven-a",
        "resources": [{"resourceName": "evse-12-1", "intervals": [{"id": 0, "payloads": [
            {"type": "X_CEMS_COMMAND_ID", "values": ["1b0e6a52-0f7e-4b0e-9a5d-6f1f3b8c2e11"]},
            {"type": "X_CEMS_RECEIPT_SEQ", "values": [1]},
            {"type": "X_CEMS_RECEIPT_STATE", "values": ["ACCEPTED"]},
            {"type": "X_CEMS_APPLIED_KW", "values": [20.0]}
        ]}]}]
    });
    let ctx = RequestCtx {
        role: Role::Ven,
        client_id: None,
        path_ven_id: None,
        resource_kind: &no_kind,
    };
    let m = compat::request_to_31(ObjectKind::Report, body.clone(), &ctx).unwrap();
    assert_eq!(m.report_program_id.as_deref(), Some("prg-1"));
    assert!(m.body.get("programID").is_none());
    assert!(compat::check_report_program("prg-1", "prg-1").is_ok());
    assert!(compat::check_report_program("prg-X", "prg-1").is_err());
    let mut missing = body.clone();
    missing.as_object_mut().unwrap().remove("programID");
    assert!(compat::request_to_31(ObjectKind::Report, missing, &ctx).is_err());

    // 3.1 stored report -> 3.0.1 response with programID, validated by the 3.0.1 types.
    let mut stored = m.body.clone();
    stored["id"] = json!("rep-1");
    stored["createdDateTime"] = json!("2026-12-02T05:03:06Z");
    stored["modificationDateTime"] = json!("2026-12-02T05:03:06Z");
    stored["clientID"] = json!("client-a");
    let out = compat::response_to_301(
        ObjectKind::Report,
        stored,
        &ResponseCtx {
            report_program_id: Some("prg-1".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let parsed: Report301 = parse301(out.clone()).expect("3.0.1 report schema");
    assert_eq!(parsed.content.program_id.to_string(), "prg-1");
    assert!(out.get("clientID").is_none());
}

#[test]
fn v301_01_ven_registration_and_embedded_resources() {
    let body = json!({
        "venName": "ven-a",
        "attributes": [
            {"type": "X_CEMS_PROFILE", "values": ["openadr31c-v1"]},
            {"type": "X_CEMS_BASE_VERSIONS", "values": ["3.0.1"]}
        ],
        "resources": [{"resourceName": "station-C", "attributes": [{"type": "X_CEMS_RESOURCE_KIND", "values": ["STATION"]}]}]
    });
    let ctx = RequestCtx {
        role: Role::Ven,
        client_id: None,
        path_ven_id: None,
        resource_kind: &no_kind,
    };
    let m = compat::request_to_31(ObjectKind::Ven, body, &ctx).unwrap();
    assert_eq!(m.body["objectType"], "VEN_VEN_REQUEST");
    assert_eq!(m.embedded_resources.len(), 1);
    let decl = PeerDeclaration::from_attributes(&m.body["attributes"]);
    assert!(decl.is_safe_peer());

    // 3.1 stored VEN -> 3.0.1 response (resources empty, served on their own path).
    let stored = json!({
        "id": "ven-1", "createdDateTime": "2026-12-02T05:00:00Z", "modificationDateTime": "2026-12-02T05:00:00Z",
        "clientID": "client-a", "venName": "ven-a", "targets": ["x-cems:ven:ven-a"], "attributes": m.body["attributes"].clone()
    });
    let out = compat::response_to_301(ObjectKind::Ven, stored, &ResponseCtx::default()).unwrap();
    let _: Ven301 = parse301(out.clone()).expect("3.0.1 ven schema");
    assert_eq!(out["resources"], json!([]));

    // Resource via /vens/{venID}/resources
    let rctx = RequestCtx {
        role: Role::Ven,
        client_id: None,
        path_ven_id: Some("ven-1".into()),
        resource_kind: &no_kind,
    };
    let r = compat::request_to_31(
        ObjectKind::Resource,
        json!({"resourceName": "evse-1", "attributes": []}),
        &rctx,
    )
    .unwrap();
    assert_eq!(r.body["venID"], "ven-1");
    assert_eq!(r.body["objectType"], "VEN_RESOURCE_REQUEST");
    let bad = compat::request_to_31(
        ObjectKind::Resource,
        json!({"resourceName": "evse-1", "venID": "other"}),
        &rctx,
    );
    assert!(bad.is_err());
    let stored_res = json!({"id": "res-1", "createdDateTime": "2026-12-02T05:00:00Z", "modificationDateTime": "2026-12-02T05:00:00Z",
        "objectType": "RESOURCE", "clientID": "client-a", "resourceName": "evse-1", "venID": "ven-1", "targets": ["x-cems:evse:evse-1"]});
    let out =
        compat::response_to_301(ObjectKind::Resource, stored_res, &ResponseCtx::default()).unwrap();
    let _: Resource301 = parse301(out).expect("3.0.1 resource schema");
}

#[test]
fn t301_06_program_rules_via_profile_url() {
    let stored = json!({
        "id": "prg-1", "createdDateTime": "2026-12-02T05:00:00Z", "modificationDateTime": "2026-12-02T05:00:00Z",
        "objectType": "PROGRAM", "programName": "p1",
        "attributes": ProgramRules::default().to_attributes().as_array().unwrap().iter().cloned()
            .chain([json!({"type": "PROGRAM_TYPE", "values": ["DR"]}), json!({"type": "RETAILER_NAME", "values": ["r"]})]).collect::<Vec<_>>(),
        "targets": []
    });
    let ctx = ResponseCtx {
        profile_url: Some("https://vtn.example/x-cems/v1/profile".into()),
        ..Default::default()
    };
    let out = compat::response_to_301(ObjectKind::Program, stored, &ctx).unwrap();
    assert_eq!(
        out["programDescriptions"][0]["URL"],
        "https://vtn.example/x-cems/v1/profile?programID=prg-1"
    );
    assert_eq!(out["programType"], "DR");
    assert_eq!(out["retailerName"], "r");
    assert!(out.get("attributes").is_none());
    let _: Program301 = parse301(out).expect("3.0.1 program schema");

    // And the reverse: 3.0.1 top-level fields become 3.1 base attributes.
    let ctx = RequestCtx {
        role: Role::Bl,
        client_id: None,
        path_ven_id: None,
        resource_kind: &no_kind,
    };
    let m = compat::request_to_31(
        ObjectKind::Program,
        json!({"programName": "p1", "programType": "DR"}),
        &ctx,
    )
    .unwrap();
    assert_eq!(
        m.body["attributes"],
        json!([{"type": "PROGRAM_TYPE", "values": ["DR"]}])
    );
}

#[test]
fn t301_08_subscription_programid_and_operation_names() {
    let ctx = RequestCtx {
        role: Role::Ven,
        client_id: None,
        path_ven_id: None,
        resource_kind: &no_kind,
    };
    let body = json!({"clientName": "ven-a", "programID": "prg-1", "objectOperations": [
        {"objects": ["EVENT"], "operations": ["POST", "PUT", "DELETE"], "callbackUrl": "https://ven.example/cb", "bearerToken": "t"}]});
    let m = compat::request_to_31(ObjectKind::Subscription, body.clone(), &ctx).unwrap();
    assert_eq!(
        m.body["objectOperations"][0]["operations"],
        json!(["CREATE", "UPDATE", "DELETE"])
    );
    assert_eq!(m.body["objectOperations"][0]["mechanism"], "WEBHOOK");
    let mut no_program = body;
    no_program.as_object_mut().unwrap().remove("programID");
    assert!(compat::request_to_31(ObjectKind::Subscription, no_program, &ctx).is_err());

    let mut stored = m.body.clone();
    stored["id"] = json!("sub-1");
    stored["clientID"] = json!("client-a");
    let out =
        compat::response_to_301(ObjectKind::Subscription, stored, &ResponseCtx::default()).unwrap();
    assert_eq!(
        out["objectOperations"][0]["operations"],
        json!(["POST", "PUT", "DELETE"])
    );
    assert!(out["objectOperations"][0].get("mechanism").is_none());
}

#[test]
fn v301_04_notification_mapping() {
    let n = json!({"objectType": "EVENT", "operation": "UPDATE", "object": event_31()});
    let out = compat::notification_to_301(n, &ResponseCtx::default()).unwrap();
    assert_eq!(out["operation"], "PUT");
    assert_eq!(out["object"]["targets"][0]["type"], "X_CEMS_EVSE");
    let _: Event301 = parse301(out["object"].clone()).unwrap();
}

#[test]
fn long_lived_event_start_becomes_creation_time_for_301() {
    let mut e = event_31();
    e["intervalPeriod"] = json!({"start": "0001-01-01T00:00:00Z", "duration": "P9999Y"});
    let out = compat::response_to_301(ObjectKind::Event, e, &ResponseCtx::default()).unwrap();
    assert_eq!(out["intervalPeriod"]["start"], "2026-12-02T05:03:00Z");
    let _: Event301 = parse301(out).unwrap();
}

#[test]
fn t301_05_unprofiled_301_ven_is_not_safe() {
    let ctx = RequestCtx {
        role: Role::Ven,
        client_id: None,
        path_ven_id: None,
        resource_kind: &no_kind,
    };
    let m = compat::request_to_31(ObjectKind::Ven, json!({"venName": "plain"}), &ctx).unwrap();
    assert!(
        !PeerDeclaration::from_attributes(m.body.get("attributes").unwrap_or(&Value::Null))
            .is_safe_peer()
    );
}
