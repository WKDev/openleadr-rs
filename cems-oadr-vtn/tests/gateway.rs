// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Gateway tests against an in-process mock 3.1 VTN, mock IdP and mock VEN
//! callback endpoint (all on 127.0.0.1, ephemeral ports).

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use base64::Engine as _;
use cems_oadr_vtn::{Gateway, GatewayConfig, ServiceAuth};
use cems_oadr31c::{
    engine::{Effect, StreamItem},
    journal::MemJournal,
    runtime::{RuntimeConfig, SystemWall, VtnRuntime},
    webhook::RetryPolicy,
    wire_state::{TerminalCause, WireState},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
    time::Duration,
};

fn jwt(sub: &str, scope: &str) -> String {
    let e = |v: Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
    format!(
        "{}.{}.sig",
        e(json!({"alg": "none"})),
        e(json!({"sub": sub, "scope": scope}))
    )
}

fn bl() -> String {
    format!(
        "Bearer {}",
        jwt(
            "bl-client",
            "read_all write_programs write_events write_vens write_subscriptions"
        )
    )
}

fn ven_tok() -> String {
    format!(
        "Bearer {}",
        jwt(
            "ven-client",
            "read_targets read_ven_objects write_reports write_subscriptions write_vens"
        )
    )
}

fn ven_read_all() -> String {
    format!(
        "Bearer {}",
        jwt(
            "ven-client",
            "read_all write_reports write_subscriptions write_vens"
        )
    )
}

// ---- mock 3.1 VTN + IdP -----------------------------------------------------

#[derive(Default)]
struct Store {
    colls: BTreeMap<String, BTreeMap<String, Value>>,
    n: u64,
}

type Shared = Arc<Mutex<Store>>;

fn sub_of(h: &HeaderMap) -> Option<String> {
    let t = h
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?;
    let p = t.split('.').nth(1)?;
    let v: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(p)
            .ok()?,
    )
    .ok()?;
    v.get("sub")?.as_str().map(str::to_string)
}

async fn m_list(
    State(s): State<Shared>,
    Path(c): Path<String>,
    Query(q): Query<Vec<(String, String)>>,
) -> Json<Value> {
    let g = s.lock().unwrap();
    let get = |k: &str| q.iter().find(|(a, _)| a == k).map(|(_, b)| b.clone());
    let skip: usize = get("skip").and_then(|v| v.parse().ok()).unwrap_or(0);
    let limit: usize = get("limit").and_then(|v| v.parse().ok()).unwrap_or(50);
    let items: Vec<Value> = g
        .colls
        .get(&c)
        .map(|m| m.values().cloned().collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .filter(|o| {
            get("programID")
                .is_none_or(|p| o.get("programID").and_then(Value::as_str) == Some(p.as_str()))
        })
        .filter(|o| {
            get("venID").is_none_or(|p| o.get("venID").and_then(Value::as_str) == Some(p.as_str()))
        })
        .skip(skip)
        .take(limit)
        .collect();
    Json(Value::Array(items))
}

async fn m_create(
    State(s): State<Shared>,
    Path(c): Path<String>,
    h: HeaderMap,
    Json(mut v): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut g = s.lock().unwrap();
    g.n += 1;
    let id = format!("{}-{}", c.trim_end_matches('s'), g.n);
    let o = v.as_object_mut().unwrap();
    o.insert("id".into(), json!(id));
    o.insert("createdDateTime".into(), json!("2026-12-02T05:00:00Z"));
    o.insert("modificationDateTime".into(), json!("2026-12-02T05:00:00Z"));
    match o.get("objectType").and_then(Value::as_str) {
        Some("VEN_VEN_REQUEST") | Some("BL_VEN_REQUEST") => {
            o.remove("objectType");
        }
        Some("VEN_RESOURCE_REQUEST") | Some("BL_RESOURCE_REQUEST") => {
            o.insert("objectType".into(), json!("RESOURCE"));
        }
        _ => {}
    }
    if matches!(
        c.as_str(),
        "reports" | "subscriptions" | "vens" | "resources"
    ) && !o.contains_key("clientID")
    {
        o.insert("clientID".into(), json!(sub_of(&h)));
    }
    g.colls.entry(c).or_default().insert(id, v.clone());
    (StatusCode::CREATED, Json(v))
}

async fn m_get(
    State(s): State<Shared>,
    Path((c, id)): Path<(String, String)>,
) -> Result<Json<Value>, StatusCode> {
    s.lock()
        .unwrap()
        .colls
        .get(&c)
        .and_then(|m| m.get(&id).cloned())
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn m_put(
    State(s): State<Shared>,
    Path((c, id)): Path<(String, String)>,
    Json(mut v): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    let mut g = s.lock().unwrap();
    let m = g.colls.get_mut(&c).ok_or(StatusCode::NOT_FOUND)?;
    let old = m.get(&id).ok_or(StatusCode::NOT_FOUND)?.clone();
    let o = v.as_object_mut().unwrap();
    for k in ["id", "createdDateTime", "clientID"] {
        if let Some(x) = old.get(k) {
            o.insert(k.into(), x.clone());
        }
    }
    o.insert("modificationDateTime".into(), json!("2026-12-02T05:01:00Z"));
    m.insert(id, v.clone());
    Ok(Json(v))
}

async fn m_delete(
    State(s): State<Shared>,
    Path((c, id)): Path<(String, String)>,
) -> Result<Json<Value>, StatusCode> {
    s.lock()
        .unwrap()
        .colls
        .get_mut(&c)
        .and_then(|m| m.remove(&id))
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn m_token() -> Json<Value> {
    Json(json!({
        "access_token": jwt("gateway-svc", "read_all write_programs write_events"),
        "token_type": "Bearer", "expires_in": 300,
        "scope": "read_targets read_ven_objects write_reports_ven write_subscriptions_ven"
    }))
}

// ---- mock VEN callback ---------------------------------------------------------

#[derive(Default)]
struct Cb {
    posts: Vec<Value>,
    fail_next: usize,
    echo: bool,
}

async fn cb_get(
    State(s): State<Arc<Mutex<Cb>>>,
    Query(q): Query<HashMap<String, String>>,
) -> String {
    if s.lock().unwrap().echo {
        q.get("echo").cloned().unwrap_or_default()
    } else {
        "nope".into()
    }
}

async fn cb_post(State(s): State<Arc<Mutex<Cb>>>, Json(v): Json<Value>) -> StatusCode {
    let mut g = s.lock().unwrap();
    g.posts.push(v);
    if g.fail_next > 0 {
        g.fail_next -= 1;
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    }
}

async fn serve(router: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    format!("http://{addr}")
}

struct Env {
    gw: Gateway,
    url: String,
    store: Shared,
    cb: Arc<Mutex<Cb>>,
    cb_url: String,
    http: reqwest::Client,
}

async fn env_with(
    runtime: Option<(VtnRuntime, tokio::sync::mpsc::Receiver<Effect>)>,
    store: Option<Shared>,
) -> Env {
    let store = store.unwrap_or_default();
    let up = serve(
        Router::new()
            .route("/token", post(m_token))
            .route("/{c}", get(m_list).post(m_create))
            .route("/{c}/{id}", get(m_get).put(m_put).delete(m_delete))
            .with_state(store.clone()),
    )
    .await;
    let cb = Arc::new(Mutex::new(Cb {
        echo: true,
        ..Default::default()
    }));
    let cb_url = serve(
        Router::new()
            .route("/cb", get(cb_get).post(cb_post))
            .with_state(cb.clone()),
    )
    .await;
    let mut cfg = GatewayConfig::new(up.clone(), "https://vtn.example");
    cfg.idp_token_url = Some(format!("{up}/token"));
    cfg.service = Some(ServiceAuth {
        token_url: format!("{up}/token"),
        client_id: "gw".into(),
        client_secret: "test".into(),
    });
    cfg.allow_http_callbacks = true;
    cfg.retry = RetryPolicy {
        backoff: vec![Duration::from_millis(50), Duration::from_millis(50)],
    };
    let (rt, fx) = match runtime {
        Some(x) => x,
        None => VtnRuntime::start(
            MemJournal::default(),
            Arc::new(SystemWall),
            RuntimeConfig::default(),
        )
        .unwrap(),
    };
    let gw = Gateway::start(cfg, rt, fx).await.unwrap();
    let url = serve(gw.router()).await;
    Env {
        gw,
        url,
        store,
        cb,
        cb_url: format!("{cb_url}/cb"),
        http: reqwest::Client::new(),
    }
}

async fn env() -> Env {
    env_with(None, None).await
}

impl Env {
    async fn req(
        &self,
        method: reqwest::Method,
        path: &str,
        auth: &str,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut r = self
            .http
            .request(method, format!("{}{}", self.url, path))
            .header("authorization", auth);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let resp = r.send().await.unwrap();
        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap();
        let mut headers = HeaderMap::new();
        for (k, v) in resp.headers() {
            headers.insert(k.clone(), v.clone());
        }
        let v = resp.json().await.unwrap_or(Value::Null);
        (status, headers, v)
    }

    fn count(&self, coll: &str) -> usize {
        self.store
            .lock()
            .unwrap()
            .colls
            .get(coll)
            .map_or(0, |m| m.len())
    }

    async fn program(&self) -> String {
        let (s, _, v) = self
            .req(
                reqwest::Method::POST,
                "/openadr3/3.1.0/programs",
                &bl(),
                Some(json!({
                    "objectType": "PROGRAM", "programName": "p1",
                    "attributes": [{"type": "X_CEMS_PROFILE", "values": ["openadr31c-v1"]}]
                })),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED);
        v["id"].as_str().unwrap().to_string()
    }
}

fn iso(offset_s: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(offset_s))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn command_301(program: &str, cid: &str, evse: &str, kw: f64) -> Value {
    json!({
        "programID": program, "eventName": "instr:1", "priority": 10,
        "targets": [{"type": "X_CEMS_EVSE", "values": [evse]}],
        "intervalPeriod": {"start": iso(5), "duration": "PT60S"},
        "intervals": [{"id": 0, "payloads": [
            {"type": "X_CEMS_COMMAND_ID", "values": [cid]},
            {"type": "X_CEMS_TRANSACTION_ID", "values": ["tx-1"]},
            {"type": "X_CEMS_SETPOINT_KW", "values": [kw]},
            {"type": "X_CEMS_FALLBACK", "values": ["STOP"]}
        ]}]
    })
}

const CID: &str = "1b0e6a52-0f7e-4b0e-9a5d-6f1f3b8c2e11";

#[tokio::test]
async fn profile_and_version_negotiation() {
    let e = env().await;
    let r = e
        .http
        .get(format!("{}/x-cems/v1/profile", e.url))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let (s, _, v) = e
        .req(reqwest::Method::GET, "/x-cems/v1/profile", &ven_tok(), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    let versions: Vec<&str> = v["baseVersions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["version"].as_str().unwrap())
        .collect();
    assert_eq!(versions, vec!["3.1.0", "3.0.1"]);
    let pid = e.program().await;
    let (s, _, v) = e
        .req(
            reqwest::Method::GET,
            &format!("/x-cems/v1/profile?programID={pid}"),
            &ven_tok(),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = e
        .req(
            reqwest::Method::GET,
            "/x-cems/v1/profile?programID=nope",
            &ven_tok(),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(v["x-cems-code"], "UNKNOWN_PROGRAM");

    // Path decides; a mismatching Accept parameter is 406.
    let r = e
        .http
        .get(format!("{}/openadr3/3.0.1/programs", e.url))
        .header("authorization", bl())
        .header("accept", "application/json; x-cems-oadr=3.1.0")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 406);
    let (s, h, v) = e
        .req(
            reqwest::Method::GET,
            "/openadr3/3.0.1/programs",
            &bl(),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["x-cems-oadr-version"], "3.0.1");
    assert_eq!(
        v[0]["programDescriptions"][0]["URL"],
        format!("https://vtn.example/x-cems/v1/profile?programID={pid}")
    );
    let (_, h, _) = e
        .req(
            reqwest::Method::GET,
            "/openadr3/3.1.0/programs",
            &bl(),
            None,
        )
        .await;
    assert_eq!(h["x-cems-oadr-version"], "3.1.0");
}

#[tokio::test]
async fn v301_02_vtn_04_command_tracked_idempotent_and_immutable() {
    let e = env().await;
    let pid = e.program().await;
    let (s, _, v) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.0.1/events",
            &bl(),
            Some(command_301(&pid, CID, "evse-1", 20.0)),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    assert_eq!(
        v["targets"],
        json!([{"type": "X_CEMS_EVSE", "values": ["evse-1"]}])
    );
    // Stored once, in 3.1 form.
    let stored = e.store.lock().unwrap().colls["events"][&id].clone();
    assert_eq!(stored["targets"], json!(["x-cems:evse:evse-1"]));
    let (_, _, v31) = e
        .req(
            reqwest::Method::GET,
            &format!("/openadr3/3.1.0/events/{id}"),
            &bl(),
            None,
        )
        .await;
    assert_eq!(v31["targets"], json!(["x-cems:evse:evse-1"]));

    // VTN-04: same command id and body -> the same event, nothing new stored.
    let (s, _, v) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.0.1/events",
            &bl(),
            Some(command_301(&pid, CID, "evse-1", 20.0)),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(v["id"], json!(id));
    assert_eq!(e.count("events"), 1);
    // Same id, different body -> 409.
    let (s, _, _) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/events",
            &bl(),
            Some(command_31(&pid, CID, 25.0)),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    // Command events are immutable.
    let (s, _, _) = e
        .req(
            reqwest::Method::PUT,
            &format!("/openadr3/3.1.0/events/{id}"),
            &bl(),
            Some(command_31(&pid, CID, 20.0)),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let snap = e.gw.runtime().snapshot().await.unwrap();
    assert_eq!(snap.commands[CID].event_id.as_deref(), Some(id.as_str()));
}

fn command_31(program: &str, cid: &str, kw: f64) -> Value {
    let ctx = cems_oadr_wire_301::compat::RequestCtx {
        role: cems_oadr_wire_301::compat::Role::Bl,
        client_id: None,
        path_ven_id: None,
        resource_kind: &|_| None,
    };
    cems_oadr_wire_301::compat::request_to_31(
        cems_oadr_wire_301::compat::ObjectKind::Event,
        command_301(program, cid, "evse-1", kw),
        &ctx,
    )
    .unwrap()
    .body
}

#[tokio::test]
async fn heartbeat_seq_must_increase() {
    let e = env().await;
    let pid = e.program().await;
    let hb = |seq: i64| {
        json!({
            "objectType": "EVENT", "programID": pid, "eventName": "x-cems-heartbeat",
            "targets": ["x-cems:ven:ven-a"],
            "intervalPeriod": {"start": "0001-01-01T00:00:00Z", "duration": "P9999Y"},
            "intervals": [{"id": 0, "payloads": [
                {"type": "X_CEMS_HEARTBEAT_SEQ", "values": [seq]},
                {"type": "X_CEMS_HEARTBEAT_AT", "values": [iso(0)]}
            ]}]
        })
    };
    let (s, _, v) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/events",
            &bl(),
            Some(hb(1)),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    let (s, _, v) = e
        .req(
            reqwest::Method::PUT,
            &format!("/openadr3/3.1.0/events/{id}"),
            &bl(),
            Some(hb(2)),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, _) = e
        .req(
            reqwest::Method::PUT,
            &format!("/openadr3/3.1.0/events/{id}"),
            &bl(),
            Some(hb(2)),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    // 3.0.1 shows the long-lived event with its creation time as start.
    let (_, _, v) = e
        .req(
            reqwest::Method::GET,
            &format!("/openadr3/3.0.1/events/{id}"),
            &bl(),
            None,
        )
        .await;
    assert_eq!(v["intervalPeriod"]["start"], "2026-12-02T05:00:00Z");
}

#[tokio::test]
async fn v301_03_report_programid_and_receipts_reach_engine() {
    let e = env().await;
    let pid = e.program().await;
    let vid = own_evse(&e, "ven-client", "evse-1").await;
    assert!(!vid.is_empty());
    let (_, _, ev) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/events",
            &bl(),
            Some(command_31(&pid, CID, 20.0)),
        )
        .await;
    let eid = ev["id"].as_str().unwrap().to_string();
    let report = |program: &str| {
        json!({
            "programID": program, "eventID": eid, "clientName": "ven-a",
            "resources": [{"resourceName": "evse-1", "intervals": [{"id": 0, "payloads": [
                {"type": "X_CEMS_COMMAND_ID", "values": [CID]},
                {"type": "X_CEMS_RECEIPT_SEQ", "values": [1]},
                {"type": "X_CEMS_RECEIPT_STATE", "values": ["ACCEPTED"]},
                {"type": "X_CEMS_APPLIED_KW", "values": [20.0]}
            ]}]}]
        })
    };
    let (s, _, _) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.0.1/reports",
            &ven_tok(),
            Some(report("other")),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut no_pid = report(&pid);
    no_pid.as_object_mut().unwrap().remove("programID");
    let (s, _, _) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.0.1/reports",
            &ven_tok(),
            Some(no_pid),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, v) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.0.1/reports",
            &ven_tok(),
            Some(report(&pid)),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["programID"], json!(pid));
    assert!(v.get("clientID").is_none());
    let rid = v["id"].as_str().unwrap().to_string();
    assert!(
        e.store.lock().unwrap().colls["reports"][&rid]
            .get("programID")
            .is_none()
    );

    let stream = e.gw.runtime().read_stream(0).await.unwrap();
    assert!(stream.iter().any(|(_, i)| matches!(
        i,
        StreamItem::CommandState {
            state: WireState::Active { .. },
            ..
        }
    )));
}

#[tokio::test]
async fn bl_delete_keeps_command_for_retention_then_purges() {
    let e = env().await;
    let pid = e.program().await;
    let (_, _, ev) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/events",
            &bl(),
            Some(command_31(&pid, CID, 20.0)),
        )
        .await;
    let eid = ev["id"].as_str().unwrap().to_string();
    let (s, _, _) = e
        .req(
            reqwest::Method::DELETE,
            &format!("/openadr3/3.1.0/events/{eid}"),
            &bl(),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = e
        .req(
            reqwest::Method::GET,
            &format!("/openadr3/3.1.0/events/{eid}"),
            &bl(),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, _, list) = e
        .req(reqwest::Method::GET, "/openadr3/3.1.0/events", &bl(), None)
        .await;
    assert_eq!(list, json!([]));
    assert_eq!(e.count("events"), 1, "kept upstream during retention");
    let snap = e.gw.runtime().snapshot().await.unwrap();
    assert!(matches!(
        snap.commands[CID].state,
        WireState::Terminal {
            cause: TerminalCause::Deleted,
            ..
        }
    ));
    e.gw.execute(Effect::DeleteEvent { event_id: eid }).await;
    assert_eq!(e.count("events"), 0);
}

#[tokio::test]
async fn webhook_301_subscription_echo_privacy_and_retry() {
    let e = env().await;
    let pid = e.program().await;
    let (s, _, ven) = e
        .req(reqwest::Method::POST, "/openadr3/3.1.0/vens", &bl(), Some(json!({
            "objectType": "BL_VEN_REQUEST", "clientID": "ven-client", "venName": "ven-a", "targets": ["x-cems:ven:ven-a"]
        })))
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let vid = ven["id"].as_str().unwrap().to_string();
    // V301-01: resource through the 3.0.1 path, BL sets its target.
    let (s, _, res) = e
        .req(
            reqwest::Method::POST,
            &format!("/openadr3/3.0.1/vens/{vid}/resources"),
            &bl(),
            Some(json!({
                "resourceName": "evse-1", "targets": [{"type": "X_CEMS_EVSE", "values": ["evse-1"]}]
            })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{res}");
    assert_eq!(res["venID"], json!(vid));
    let (_, _, listed) = e
        .req(
            reqwest::Method::GET,
            &format!("/openadr3/3.0.1/vens/{vid}/resources"),
            &ven_tok(),
            None,
        )
        .await;
    assert_eq!(listed.as_array().unwrap().len(), 1);

    let sub = |url: &str| {
        json!({"clientName": "ven-a", "programID": pid, "objectOperations": [
        {"objects": ["EVENT"], "operations": ["POST", "PUT", "DELETE"], "callbackUrl": url, "bearerToken": "cb-token"}]})
    };
    e.cb.lock().unwrap().echo = false;
    let (s, _, _) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.0.1/subscriptions",
            &ven_tok(),
            Some(sub(&e.cb_url)),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "echo check must fail");
    e.cb.lock().unwrap().echo = true;
    let (s, _, v) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.0.1/subscriptions",
            &ven_tok(),
            Some(sub(&e.cb_url)),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        v["objectOperations"][0]["operations"],
        json!(["POST", "PUT", "DELETE"])
    );

    e.cb.lock().unwrap().fail_next = 1;
    // Not visible to this VEN: no delivery.
    let (s, _, _) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/events",
            &bl(),
            Some(command_31_target(&pid, "x-cems:evse:evse-9")),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _, _) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/events",
            &bl(),
            Some(command_31(&pid, CID, 20.0)),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    for _ in 0..100 {
        if e.cb.lock().unwrap().posts.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let posts = e.cb.lock().unwrap().posts.clone();
    assert_eq!(posts.len(), 2, "one failure then one retry: {posts:?}");
    assert_eq!(
        posts[0]["id"], posts[1]["id"],
        "same notification id on retry"
    );
    assert_eq!(posts[1]["operation"], "POST");
    assert_eq!(
        posts[1]["object"]["targets"],
        json!([{"type": "X_CEMS_EVSE", "values": ["evse-1"]}])
    );
    assert_eq!(e.gw.notifier().stats().delivered, 1);
}

fn command_31_target(program: &str, target: &str) -> Value {
    let mut v = command_31(program, "5f3c2a10-8d1e-4f5b-b2a9-0c7e4d9a1b22", 10.0);
    v["targets"] = json!([target]);
    v
}

#[tokio::test]
async fn t301_04_token_relay_maps_scope_names() {
    let e = env().await;
    let r = e
        .http
        .post(format!("{}/openadr3/3.0.1/auth/token", e.url))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "ven"),
            ("client_secret", "x"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["scope"], "read_all write_reports write_subscriptions");
}

// T301-03: a 3.0.1 VEN with read_all sees only its own and untargeted events.
#[tokio::test]
async fn t301_03_ven_read_all_is_narrowed() {
    let e = env().await;
    let pid = e.program().await;
    e.req(reqwest::Method::POST, "/openadr3/3.1.0/vens", &bl(), Some(json!({
        "objectType": "BL_VEN_REQUEST", "clientID": "ven-client", "venName": "ven-a", "targets": ["x-cems:evse:evse-1"]
    })))
    .await;
    e.req(
        reqwest::Method::POST,
        "/openadr3/3.1.0/events",
        &bl(),
        Some(command_31(&pid, CID, 20.0)),
    )
    .await;
    e.req(
        reqwest::Method::POST,
        "/openadr3/3.1.0/events",
        &bl(),
        Some(command_31_target(&pid, "x-cems:evse:other")),
    )
    .await;
    let (_, _, all) = e
        .req(
            reqwest::Method::GET,
            "/openadr3/3.1.0/events",
            &ven_read_all(),
            None,
        )
        .await;
    assert_eq!(all.as_array().unwrap().len(), 2);
    let (_, _, mine) = e
        .req(
            reqwest::Method::GET,
            "/openadr3/3.0.1/events",
            &ven_read_all(),
            None,
        )
        .await;
    assert_eq!(mine.as_array().unwrap().len(), 1);
    assert_eq!(mine[0]["targets"][0]["values"][0], "evse-1");
}

#[tokio::test]
async fn startup_reconciles_intent_left_by_crash() {
    let journal = MemJournal::default();
    let (rt, fx) =
        VtnRuntime::start(journal, Arc::new(SystemWall), RuntimeConfig::default()).unwrap();
    // Crash window: intent journaled, event created upstream, commit never written.
    let event = command_31("prg-x", CID, 20.0);
    let env = match cems_oadr31c::command::classify(&event, &Default::default(), chrono::Utc::now())
        .unwrap()
    {
        cems_oadr31c::command::EventClass::Command(c) => *c,
        _ => unreachable!(),
    };
    rt.reserve(env).await.unwrap();
    let store: Shared = Default::default();
    let mut stored = event.clone();
    stored["id"] = json!("event-77");
    store
        .lock()
        .unwrap()
        .colls
        .entry("events".into())
        .or_default()
        .insert("event-77".into(), stored);
    let e = env_with(Some((rt, fx)), Some(store)).await;
    assert!(e.gw.runtime().pending_intents().await.unwrap().is_empty());
    let snap = e.gw.runtime().snapshot().await.unwrap();
    assert_eq!(snap.commands[CID].event_id.as_deref(), Some("event-77"));
}

/// A 3.0.1 subscription keeps its 3.0.1 notification shape after a restart
/// (the base version is journaled; the 3.1 store does not keep it).
#[tokio::test]
async fn subscription_301_shape_survives_restart() {
    let journal = MemJournal::default();
    let (rt, fx) = VtnRuntime::start(
        journal.clone(),
        Arc::new(SystemWall),
        RuntimeConfig::default(),
    )
    .unwrap();
    let e = env_with(Some((rt, fx)), None).await;
    let pid = e.program().await;
    e.cb.lock().unwrap().echo = true;
    let (s, _, v) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.0.1/subscriptions",
            &ven_tok(),
            Some(
                json!({"clientName": "ven-a", "programID": pid, "objectOperations": [
                {"objects": ["EVENT"], "operations": ["POST", "PUT", "DELETE"],
                 "callbackUrl": e.cb_url, "bearerToken": "cb-token"}]}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let sid = v["id"].as_str().unwrap().to_string();

    // Restart: new runtime from the same journal, same upstream store.
    let (rt2, fx2) =
        VtnRuntime::start(journal, Arc::new(SystemWall), RuntimeConfig::default()).unwrap();
    let e2 = env_with(Some((rt2, fx2)), Some(e.store.clone())).await;
    let sub = e2
        .gw
        .notifier()
        .subs()
        .into_iter()
        .find(|s| s.id == sid)
        .expect("subscription restored");
    assert_eq!(sub.shape, cems_oadr_vtn::notify::Shape::V301);
}

/// A new heartbeat epoch restarts the sequence (producer restart).
#[tokio::test]
async fn heartbeat_new_epoch_restarts_seq() {
    let e = env().await;
    let pid = e.program().await;
    let hb = |epoch: &str, seq: i64| {
        json!({
            "objectType": "EVENT", "programID": pid, "eventName": "x-cems-heartbeat",
            "targets": ["x-cems:ven:ven-a"],
            "intervalPeriod": {"start": "0001-01-01T00:00:00Z", "duration": "P9999Y"},
            "intervals": [{"id": 0, "payloads": [
                {"type": "X_CEMS_HEARTBEAT_EPOCH", "values": [epoch]},
                {"type": "X_CEMS_HEARTBEAT_SEQ", "values": [seq]},
                {"type": "X_CEMS_HEARTBEAT_AT", "values": [iso(0)]}
            ]}]
        })
    };
    let (s, _, v) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/events",
            &bl(),
            Some(hb("a", 40)),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let path = format!("/openadr3/3.1.0/events/{}", v["id"].as_str().unwrap());
    let tok = bl();
    for (epoch, seq, want) in [
        ("a", 3, StatusCode::CONFLICT),
        ("b", 1, StatusCode::OK),
        ("b", 1, StatusCode::CONFLICT),
        ("b", 2, StatusCode::OK),
    ] {
        let (s, _, v) = e
            .req(reqwest::Method::PUT, &path, &tok, Some(hb(epoch, seq)))
            .await;
        assert_eq!(s, want, "{epoch}/{seq}: {v}");
    }
}

/// The in-process BL path goes through the same guards and feeds `changes`.
#[tokio::test]
async fn service_call_uses_the_command_guard() {
    let e = env().await;
    let pid = e.program().await;
    let mut changes = e.gw.changes();
    let body = command_31(&pid, CID, 20.0);
    let (s, v) =
        e.gw.service_call(http::Method::POST, "/events", Some(&body))
            .await
            .unwrap();
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    // Same command again: the existing event, not a second one.
    let (s, v) =
        e.gw.service_call(http::Method::POST, "/events", Some(&body))
            .await
            .unwrap();
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(v["id"].as_str(), Some(id.as_str()));
    // Different body under the same command id: conflict.
    let (s, _) =
        e.gw.service_call(
            http::Method::POST,
            "/events",
            Some(&command_31(&pid, CID, 25.0)),
        )
        .await
        .unwrap();
    assert_eq!(s, StatusCode::CONFLICT);
    // A query string reaches the upstream list unchanged.
    let (s, v) =
        e.gw.service_call(
            http::Method::GET,
            &format!("/events?programID={pid}&skip=0"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v.as_array().map(Vec::len), Some(1));
    let c = changes.recv().await.unwrap();
    assert_eq!(c.kind, cems_oadr_vtn::ObjectKind::Event);
    assert_eq!(c.op, "CREATE");
    assert_eq!(c.object["id"].as_str(), Some(id.as_str()));
}

#[tokio::test]
async fn hidden_command_events_do_not_shorten_list_pages() {
    let e = env().await;
    let pid = e.program().await;
    let (_, _, ev) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/events",
            &bl(),
            Some(command_31(&pid, CID, 20.0)),
        )
        .await;
    let eid = ev["id"].as_str().unwrap().to_string();
    for name in ["plain-a", "plain-b"] {
        let (s, _, _) = e
            .req(
                reqwest::Method::POST,
                "/openadr3/3.1.0/events",
                &bl(),
                Some(json!({"programID": pid, "eventName": name,
                    "intervals": [{"id": 0, "payloads": [{"type": "PRICE", "values": [1.0]}]}]})),
            )
            .await;
        assert!(s.is_success());
    }
    let (s, _, _) = e
        .req(
            reqwest::Method::DELETE,
            &format!("/openadr3/3.1.0/events/{eid}"),
            &bl(),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let mut seen = Vec::new();
    for skip in 0..3 {
        let (_, _, page) = e
            .req(
                reqwest::Method::GET,
                &format!("/openadr3/3.1.0/events?skip={skip}&limit=1"),
                &bl(),
                None,
            )
            .await;
        let page = page.as_array().unwrap().clone();
        if skip < 2 {
            assert_eq!(page.len(), 1, "page {skip} must be full: {page:?}");
            seen.push(page[0]["eventName"].as_str().unwrap().to_string());
        } else {
            assert!(page.is_empty());
        }
    }
    seen.sort();
    assert_eq!(seen, ["plain-a", "plain-b"]);
}

/// A VEN for the client owning the EVSE resource with its command target.
async fn own_evse(e: &Env, client: &str, evse: &str) -> String {
    let (s, _, ven) = e
        .req(reqwest::Method::POST, "/openadr3/3.1.0/vens", &bl(), Some(json!({
            "objectType": "BL_VEN_REQUEST", "clientID": client, "venName": format!("ven-{client}"), "targets": []
        })))
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let vid = ven["id"].as_str().unwrap().to_string();
    let (s, _, _) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/resources",
            &bl(),
            Some(json!({
                "objectType": "BL_RESOURCE_REQUEST", "venID": vid, "resourceName": evse,
                "targets": [format!("x-cems:evse:{evse}")]
            })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    vid
}

#[tokio::test]
async fn receipts_from_a_client_that_does_not_own_the_resource_are_ignored() {
    let e = env().await;
    let pid = e.program().await;
    own_evse(&e, "someone-else", "evse-1").await;
    let (_, _, ev) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/events",
            &bl(),
            Some(command_31(&pid, CID, 20.0)),
        )
        .await;
    let eid = ev["id"].as_str().unwrap().to_string();
    let (s, _, _) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/reports",
            &ven_tok(),
            Some(json!({
                "programID": pid, "eventID": eid, "clientName": "ven-a",
                "resources": [{"resourceName": "evse-1", "intervals": [{"id": 0, "payloads": [
                    {"type": "X_CEMS_COMMAND_ID", "values": [CID]},
                    {"type": "X_CEMS_RECEIPT_SEQ", "values": [1]},
                    {"type": "X_CEMS_RECEIPT_STATE", "values": ["ACCEPTED"]},
                    {"type": "X_CEMS_APPLIED_KW", "values": [20.0]}
                ]}]}]
            })),
        )
        .await;
    assert!(s.is_success());
    let snap = e.gw.runtime().snapshot().await.unwrap();
    assert!(
        snap.commands[CID].last_receipt.is_none(),
        "foreign receipt applied"
    );
}

fn ven_token_for(client: &str) -> String {
    format!(
        "Bearer {}",
        jwt(
            client,
            "read_targets read_ven_objects write_reports write_subscriptions write_vens"
        )
    )
}

fn receipt_report(pid: &str, eid: &str, evse: &str, cid: &str, seq: i64) -> Value {
    json!({
        "programID": pid, "eventID": eid, "clientName": "ven-a", "reportName": "receipt-1",
        "resources": [{"resourceName": evse, "intervals": [{"id": 0, "payloads": [
            {"type": "X_CEMS_COMMAND_ID", "values": [cid]},
            {"type": "X_CEMS_RECEIPT_SEQ", "values": [seq]},
            {"type": "X_CEMS_RECEIPT_STATE", "values": ["ACCEPTED"]},
            {"type": "X_CEMS_APPLIED_KW", "values": [20.0]}
        ]}]}]
    })
}

#[tokio::test]
async fn vtn_03_command_envelope_target_ttl_name_and_immutability() {
    let e = env().await;
    // A program whose X_CEMS_MAX_TTL is 30 s.
    let rules = cems_oadr31c::profile::ProgramRules {
        max_ttl: Duration::from_secs(30),
        ..Default::default()
    };
    let (s, _, p) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/programs",
            &bl(),
            Some(json!({
                "objectType": "PROGRAM", "programName": "short-ttl",
                "attributes": rules.to_attributes()
            })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let pid = p["id"].as_str().unwrap().to_string();

    let auth = bl();
    let post = |body: Value| {
        e.req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/events",
            &auth,
            Some(body),
        )
    };
    let tracked = |cid: &'static str| {
        let e = &e;
        async move {
            e.gw.runtime()
                .snapshot()
                .await
                .unwrap()
                .commands
                .contains_key(cid)
        }
    };

    // Two targets: stored upstream (VENs answer REJECTED), never tracked as a command.
    const C_TWO: &str = "00000000-0000-4000-8000-0000000000a1";
    let mut two = command_31(&pid, C_TWO, 10.0);
    two["intervalPeriod"]["duration"] = json!("PT30S");
    two["targets"] = json!(["x-cems:evse:evse-1", "x-cems:evse:evse-2"]);
    post(two).await;
    assert!(!tracked(C_TWO).await, "two targets must not be a command");

    // Duration above the program's X_CEMS_MAX_TTL: not tracked.
    const C_LONG: &str = "00000000-0000-4000-8000-0000000000a2";
    let mut long = command_31(&pid, C_LONG, 10.0);
    long["intervalPeriod"]["duration"] = json!("PT31S");
    post(long).await;
    assert!(
        !tracked(C_LONG).await,
        "duration > max TTL must not be a command"
    );

    // Exactly the maximum, one target: tracked; eventName is the instruction ref.
    const C_OK: &str = "00000000-0000-4000-8000-0000000000a3";
    let mut ok = command_31(&pid, C_OK, 10.0);
    ok["intervalPeriod"]["duration"] = json!("PT30S");
    ok["eventName"] = json!("instr:vtn-03");
    let (s, _, ev) = post(ok.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{ev}");
    assert!(tracked(C_OK).await);
    let eid = ev["id"].as_str().unwrap().to_string();
    let stream = e.gw.runtime().read_stream(0).await.unwrap();
    assert!(stream.iter().any(|(_, i)| matches!(
        i,
        StreamItem::CommandState { command_id, instruction_ref, .. }
            if command_id == C_OK && instruction_ref == "instr:vtn-03"
    )));

    // A PUT that changes the command body is refused and the stored event is unchanged.
    let mut changed = ok.clone();
    changed["intervals"][0]["payloads"][2]["values"] = json!([11.0]);
    let (s, _, _) = e
        .req(
            reqwest::Method::PUT,
            &format!("/openadr3/3.1.0/events/{eid}"),
            &bl(),
            Some(changed),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let stored = e.store.lock().unwrap().colls["events"][&eid].clone();
    assert_eq!(stored["intervals"], ok["intervals"]);
}

#[tokio::test]
async fn vtn_13_resent_report_is_applied_once() {
    let e = env().await;
    let pid = e.program().await;
    own_evse(&e, "ven-client", "evse-1").await;
    let (_, _, ev) = e
        .req(
            reqwest::Method::POST,
            "/openadr3/3.1.0/events",
            &bl(),
            Some(command_31(&pid, CID, 20.0)),
        )
        .await;
    let eid = ev["id"].as_str().unwrap().to_string();
    for _ in 0..3 {
        let (s, _, v) = e
            .req(
                reqwest::Method::POST,
                "/openadr3/3.1.0/reports",
                &ven_tok(),
                Some(receipt_report(&pid, &eid, "evse-1", CID, 1)),
            )
            .await;
        assert!(s.is_success(), "{v}");
    }
    let stream = e.gw.runtime().read_stream(0).await.unwrap();
    let applied = stream
        .iter()
        .filter(|(_, i)| {
            matches!(
                i,
                StreamItem::CommandState {
                    receipt: Some(_),
                    ..
                }
            )
        })
        .count();
    assert_eq!(applied, 1, "the same receipt must be applied once");
    let snap = e.gw.runtime().snapshot().await.unwrap();
    assert_eq!(snap.commands[CID].last_receipt.as_ref().unwrap().seq, 1);
}

#[tokio::test]
async fn t301_07_mixed_version_vens_get_the_same_flow_and_stay_isolated() {
    let e = env().await;
    let pid = e.program().await;
    own_evse(&e, "ven-31", "evse-1").await;
    own_evse(&e, "ven-301", "evse-2").await;
    const C1: &str = "00000000-0000-4000-8000-0000000000b1";
    const C2: &str = "00000000-0000-4000-8000-0000000000b2";
    let mut ids = Vec::new();
    for (cid, evse) in [(C1, "evse-1"), (C2, "evse-2")] {
        let mut c = command_31(&pid, cid, 10.0);
        c["targets"] = json!([format!("x-cems:evse:{evse}")]);
        let (s, _, ev) = e
            .req(
                reqwest::Method::POST,
                "/openadr3/3.1.0/events",
                &bl(),
                Some(c),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{ev}");
        ids.push(ev["id"].as_str().unwrap().to_string());
    }
    let t31 = ven_token_for("ven-31");
    let t301 = format!(
        "Bearer {}",
        jwt(
            "ven-301",
            "read_all write_reports write_subscriptions write_vens"
        )
    );

    // Each VEN is served its own command in its own base version. Target
    // narrowing on the 3.1.0 path belongs to the upstream VTN (the mock lists
    // everything), so only presence is asserted there; the 3.0.1 path is
    // narrowed by the gateway for read_all.
    let (_, _, l31) = e
        .req(reqwest::Method::GET, "/openadr3/3.1.0/events", &t31, None)
        .await;
    let mine31 = l31
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == json!(ids[0]))
        .expect("3.1 VEN sees its command");
    assert_eq!(mine31["targets"], json!(["x-cems:evse:evse-1"]));
    let (_, _, l301) = e
        .req(reqwest::Method::GET, "/openadr3/3.0.1/events", &t301, None)
        .await;
    assert_eq!(l301.as_array().unwrap().len(), 1, "{l301}");
    assert_eq!(l301[0]["id"], json!(ids[1]));
    assert_eq!(l301[0]["targets"][0]["values"][0], "evse-2");

    // Both confirm their command; the engine tracks both identically.
    for (t, path, eid, evse, cid) in [
        (&t31, "3.1.0", &ids[0], "evse-1", C1),
        (&t301, "3.0.1", &ids[1], "evse-2", C2),
    ] {
        let (s, _, v) = e
            .req(
                reqwest::Method::POST,
                &format!("/openadr3/{path}/reports"),
                t,
                Some(receipt_report(&pid, eid, evse, cid, 1)),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{path}: {v}");
    }
    let snap = e.gw.runtime().snapshot().await.unwrap();
    for cid in [C1, C2] {
        assert!(
            matches!(snap.commands[cid].state, WireState::Active { .. }),
            "{cid}: {:?}",
            snap.commands[cid].state
        );
    }

    // Neither VEN sees the other's VEN or resource objects.
    // (The 3.1.0 path is filtered by the upstream VTN, which the mock does not
    // model, so the isolation check covers the path the gateway itself narrows.)
    for (t, base, own_client) in [(&t301, "3.0.1", "ven-301")] {
        for coll in ["vens", "resources"] {
            let (s, _, v) = e
                .req(
                    reqwest::Method::GET,
                    &format!("/openadr3/{base}/{coll}"),
                    t,
                    None,
                )
                .await;
            assert_eq!(s, StatusCode::OK, "{base}/{coll}: {v}");
            let text = v.to_string();
            let other = if own_client == "ven-31" {
                "evse-2"
            } else {
                "evse-1"
            };
            let other_client = if own_client == "ven-31" {
                "ven-301"
            } else {
                "ven-31"
            };
            assert!(!text.contains(other), "{base}/{coll} leaks {other}: {text}");
            assert!(
                !text.contains(other_client),
                "{base}/{coll} leaks {other_client}: {text}"
            );
        }
    }
}
