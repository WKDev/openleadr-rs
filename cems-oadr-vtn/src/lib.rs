// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! OpenADR3.1C VTN gateway.
//!
//! Sits in front of an OpenADR 3.1.0 VTN (for example `openleadr-vtn`) and adds,
//! without modifying it:
//!
//! - version routing: `/openadr3/3.1.0/...` and `/openadr3/3.0.1/...` over one
//!   3.1 object store (spec §13), `Accept: ...; x-cems-oadr=` check (406) and
//!   the `X-CEMS-OADR-Version` response header,
//! - `GET /x-cems/v1/profile` with `baseVersions` (and `?programID=` rules),
//! - `POST /openadr3/3.0.1/auth/token` relayed to the IdP, scope names mapped,
//!   and `read_all` of 3.0.1 VEN tokens narrowed to the VEN's own objects,
//! - command tracking: command id idempotency (duplicate -> existing event,
//!   different body -> 409), command events immutable (use SUPERSEDES),
//!   heartbeat `seq` must increase, DELETE of a command event keeps it for the
//!   72 h retention (hidden from reads, receipts still accepted),
//! - receipts and flex reports fed to the [`VtnRuntime`] (deadline and
//!   liveness timers, cursor stream for the business layer),
//! - webhook notifications with echo check and fixed-backoff retry.
//!
//! Not an OpenADR Alliance certified product.

pub mod notify;

pub use cems_oadr_wire_301::compat::ObjectKind;

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Request, State},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::Engine as _;
use cems_oadr_wire_301::compat::{self, RequestCtx, ResourceKindHint, ResponseCtx, Role};
use cems_oadr31c::{
    command::{EventClass, classify},
    dictionary,
    engine::{Effect, EngineError, Input, IssueDecision},
    profile::{BaseVersion, ProgramRules, profile_document},
    receipt::receipts_from_report,
    runtime::{RuntimeError, VtnRuntime},
};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use notify::{Notifier, Shape, Sub};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::mpsc;

pub const VERSION_HEADER: &str = "x-cems-oadr-version";
const PREFIX_31: &str = "/openadr3/3.1.0";
const PREFIX_301: &str = "/openadr3/3.0.1";

/// OAuth2 client credentials the gateway uses for its own upstream calls
/// (retention deletes, start-up reconciliation, subscription load).
#[derive(Clone)]
pub struct ServiceAuth {
    pub token_url: String,
    pub client_id: String,
    pub client_secret: String,
}

impl std::fmt::Debug for ServiceAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceAuth")
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// Base URL of the 3.1 VTN (no trailing slash), e.g. `http://127.0.0.1:3000`.
    pub upstream: String,
    /// Public base URL of this gateway (used for 3.0.1 `programDescriptions`).
    pub public_base_url: String,
    /// IdP token endpoint for the 3.0.1 `/auth/token` relay.
    pub idp_token_url: Option<String>,
    pub service: Option<ServiceAuth>,
    /// Allow plain-HTTP callback URLs (tests and closed labs only).
    pub allow_http_callbacks: bool,
    pub retry: cems_oadr31c::webhook::RetryPolicy,
    pub delivery_capacity: usize,
    pub http_timeout: Duration,
    pub supported: Vec<BaseVersion>,
}

impl GatewayConfig {
    pub fn new(upstream: impl Into<String>, public_base_url: impl Into<String>) -> Self {
        Self {
            upstream: upstream.into().trim_end_matches('/').to_string(),
            public_base_url: public_base_url.into().trim_end_matches('/').to_string(),
            idp_token_url: None,
            service: None,
            allow_http_callbacks: false,
            retry: Default::default(),
            delivery_capacity: 10_000,
            http_timeout: Duration::from_secs(10),
            supported: BaseVersion::ALL.to_vec(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("upstream: {0}")]
    Upstream(String),
    #[error(transparent)]
    Runtime(#[from] RuntimeError),
}

struct Cache {
    /// event id -> program id (3.0.1 report checks and responses).
    event_program: BTreeMap<String, String>,
    /// Event ids deleted by the BL but kept for retention.
    hidden_events: BTreeSet<String>,
    service_token: Option<(String, tokio::time::Instant)>,
}

/// Shared gateway state.
#[derive(Clone)]
pub struct Gateway {
    cfg: Arc<GatewayConfig>,
    http: reqwest::Client,
    runtime: VtnRuntime,
    notifier: Notifier,
    cache: Arc<Mutex<Cache>>,
    /// Mirror of the journaled subscription base versions (non-3.1.0 only).
    sub_versions: Arc<Mutex<BTreeMap<String, String>>>,
    changes: tokio::sync::broadcast::Sender<ObjectChange>,
}

/// A successful write that went through the gateway (3.1 shape).
#[derive(Debug, Clone)]
pub struct ObjectChange {
    pub kind: ObjectKind,
    /// `CREATE`, `UPDATE` or `DELETE`.
    pub op: &'static str,
    pub object: Value,
}

fn problem(status: StatusCode, title: &str, detail: impl Into<String>) -> Response {
    let body = json!({"type": "about:blank", "title": title, "status": status.as_u16(), "detail": detail.into()});
    let mut r = (status, axum::Json(body)).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    r
}

fn runtime_problem(e: RuntimeError) -> Response {
    match e {
        RuntimeError::Overloaded => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "RESOURCE_EXHAUSTED",
            "request queue full",
        ),
        RuntimeError::Engine(EngineError::Overloaded) => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "RESOURCE_EXHAUSTED",
            "too many live commands",
        ),
        RuntimeError::Engine(e @ EngineError::IdConflict { .. }) => {
            problem(StatusCode::CONFLICT, "Conflict", e.to_string())
        }
        RuntimeError::Engine(e @ EngineError::HeartbeatRegress { .. }) => {
            problem(StatusCode::CONFLICT, "Conflict", e.to_string())
        }
        RuntimeError::Engine(e) => problem(StatusCode::BAD_REQUEST, "Bad Request", e.to_string()),
        e => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "Service Unavailable",
            e.to_string(),
        ),
    }
}

/// Claims the gateway reads (not verified here; the upstream VTN verifies the token).
#[derive(Debug, Clone, Default)]
pub struct Caller {
    pub sub: Option<String>,
    pub scopes: Vec<String>,
}

impl Caller {
    pub fn from_headers(h: &HeaderMap) -> Self {
        let Some(token) = h
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        else {
            return Self::default();
        };
        let Some(payload) = token.split('.').nth(1) else {
            return Self::default();
        };
        let Ok(bytes) =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('='))
        else {
            return Self::default();
        };
        let v: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        let mut scopes: Vec<String> = v
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        if let Some(arr) = v.get("scopes").and_then(Value::as_array) {
            scopes.extend(arr.iter().filter_map(|s| s.as_str().map(str::to_string)));
        }
        Self {
            sub: v.get("sub").and_then(Value::as_str).map(str::to_string),
            scopes,
        }
    }

    pub fn has(&self, s: &str) -> bool {
        self.scopes.iter().any(|x| x == s)
    }

    pub fn role(&self) -> Role {
        if self.has("write_programs") || self.has("write_events") {
            Role::Bl
        } else {
            Role::Ven
        }
    }
}

/// Parsed request path (after the version prefix).
#[derive(Debug, Clone, PartialEq)]
struct Route {
    kind: Option<ObjectKind>,
    /// Upstream path (3.1 layout), starting with '/'.
    path: String,
    id: Option<String>,
    path_ven_id: Option<String>,
}

fn route(rest: &str) -> Route {
    let segs: Vec<&str> = rest
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let kind = |s: &str| match s {
        "programs" => Some(ObjectKind::Program),
        "events" => Some(ObjectKind::Event),
        "reports" => Some(ObjectKind::Report),
        "subscriptions" => Some(ObjectKind::Subscription),
        "vens" => Some(ObjectKind::Ven),
        "resources" => Some(ObjectKind::Resource),
        _ => None,
    };
    match segs.as_slice() {
        ["vens", vid, "resources"] => Route {
            kind: Some(ObjectKind::Resource),
            path: "/resources".into(),
            id: None,
            path_ven_id: Some((*vid).into()),
        },
        ["vens", vid, "resources", rid] => Route {
            kind: Some(ObjectKind::Resource),
            path: format!("/resources/{rid}"),
            id: Some((*rid).into()),
            path_ven_id: Some((*vid).into()),
        },
        [k] => Route {
            kind: kind(k),
            path: format!("/{k}"),
            id: None,
            path_ven_id: None,
        },
        [k, id] => Route {
            kind: kind(k),
            path: format!("/{k}/{id}"),
            id: Some((*id).into()),
            path_ven_id: None,
        },
        _ => Route {
            kind: None,
            path: format!("/{}", segs.join("/")),
            id: None,
            path_ven_id: None,
        },
    }
}

/// 3.0.1 query -> 3.1 query (`targetType`+`targetValues` -> `targets`).
fn query_to_31(query: &str, ven_id: Option<&str>) -> String {
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let target_type = pairs
        .iter()
        .find(|(k, _)| k == "targetType")
        .map(|(_, v)| v.clone());
    let values: Vec<String> = pairs
        .iter()
        .filter(|(k, _)| k == "targetValues")
        .map(|(_, v)| v.clone())
        .collect();
    let mut out = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in &pairs {
        if k != "targetType" && k != "targetValues" {
            out.append_pair(k, v);
        }
    }
    if let Some(tt) = target_type {
        for t in compat::target_query_to_31(&tt, &values, &|_| None) {
            out.append_pair("targets", &t);
        }
    }
    if let Some(v) = ven_id {
        out.append_pair("venID", v);
    }
    out.finish()
}

fn accept_version(h: &HeaderMap) -> Option<String> {
    let accept = h.get(header::ACCEPT)?.to_str().ok()?;
    accept.split([';', ',']).find_map(|p| {
        p.trim()
            .strip_prefix("x-cems-oadr=")
            .map(|v| v.trim_matches('"').to_string())
    })
}

fn command_id_of(event: &Value) -> Option<String> {
    event.get("intervals")?.as_array()?.iter().find_map(|i| {
        dictionary::find_str(i.get("payloads")?, "X_CEMS_COMMAND_ID").map(str::to_string)
    })
}

fn resource_kind_from(attrs: &Value) -> Option<ResourceKindHint> {
    match dictionary::find_str(attrs, "X_CEMS_RESOURCE_KIND") {
        Some("STATION") => Some(ResourceKindHint::Station),
        Some("EVSE") => Some(ResourceKindHint::Evse),
        _ => None,
    }
}

struct Upstream {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Upstream {
    fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }
}

impl Gateway {
    /// Builds the gateway, reconciles in-flight intents and spawns the
    /// webhook sender and the retention executor.
    pub async fn start(
        cfg: GatewayConfig,
        runtime: VtnRuntime,
        effects: mpsc::Receiver<Effect>,
    ) -> Result<Self, GatewayError> {
        let http = reqwest::Client::builder()
            .timeout(cfg.http_timeout)
            .build()
            .map_err(|e| GatewayError::Upstream(e.to_string()))?;
        let notifier = Notifier::new(cfg.retry.clone(), cfg.delivery_capacity);
        let gw = Self {
            cfg: Arc::new(cfg),
            http: http.clone(),
            runtime,
            notifier: notifier.clone(),
            cache: Arc::new(Mutex::new(Cache {
                event_program: BTreeMap::new(),
                hidden_events: BTreeSet::new(),
                service_token: None,
            })),
            sub_versions: Arc::new(Mutex::new(BTreeMap::new())),
            changes: tokio::sync::broadcast::channel(4096).0,
        };
        tokio::spawn(notifier.run(http, gw.cfg.http_timeout));
        gw.restore_hidden().await?;
        if let Err(e) = gw.load_upstream_state().await {
            tracing::warn!("could not load subscriptions/VENs from upstream: {e}");
        }
        gw.reconcile().await?;
        let exec = gw.clone();
        tokio::spawn(exec.run_effects(effects));
        Ok(gw)
    }

    pub fn runtime(&self) -> &VtnRuntime {
        &self.runtime
    }

    /// Runs one 3.1.0 request through the gateway as the business layer, with
    /// the gateway's own service token (needs [`GatewayConfig::service`] with
    /// BL scopes). For an in-process BL bridge: the request takes exactly the
    /// HTTP path (command guard, idempotency, observers, notifications).
    ///
    /// `rest` is the path (and optional query) after `/openadr3/3.1.0`, e.g.
    /// `/events`, `/events/{id}` or `/events?programID=p&skip=50`. Returns the status and the JSON body (`null` if none).
    pub async fn service_call(
        &self,
        method: Method,
        rest: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, Value), GatewayError> {
        let token = self
            .service_token()
            .await
            .ok_or_else(|| GatewayError::Upstream("no service credentials".into()))?;
        let bytes = body
            .map(|b| serde_json::to_vec(b).unwrap_or_default())
            .unwrap_or_default();
        let mut req = http::Request::builder()
            .method(method)
            .uri(format!("{PREFIX_31}{rest}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if body.is_some() {
            req = req.header(header::CONTENT_TYPE, "application/json");
        }
        let req = req
            .body(Body::from(bytes))
            .map_err(|e| GatewayError::Upstream(e.to_string()))?;
        // `handle` takes the path; the query travels in the request URI.
        let path = rest.split_once('?').map_or(rest, |(p, _)| p);
        let resp = self.handle(Shape::V310, path, req).await;
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
            .await
            .map_err(|e| GatewayError::Upstream(e.to_string()))?;
        let v = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap_or(Value::Null)
        };
        Ok((status, v))
    }

    /// Live feed of writes (VEN registrations, resources, reports, ...).
    /// Lossy under lag (`RecvError::Lagged`); use it for flexibility and
    /// evidence, not for anything that must not be missed.
    pub fn changes(&self) -> tokio::sync::broadcast::Receiver<ObjectChange> {
        self.changes.subscribe()
    }

    pub fn notifier(&self) -> &Notifier {
        &self.notifier
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/x-cems/v1/profile", get(profile_handler))
            .fallback(dispatch)
            .with_state(self.clone())
    }

    // ---- upstream calls -------------------------------------------------------

    async fn service_token(&self) -> Option<String> {
        let svc = self.cfg.service.as_ref()?;
        if let Some((t, until)) = self.cache.lock().unwrap().service_token.clone()
            && tokio::time::Instant::now() < until
        {
            return Some(t);
        }
        let resp = self
            .http
            .post(&svc.token_url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", svc.client_id.as_str()),
                ("client_secret", svc.client_secret.as_str()),
            ])
            .send()
            .await
            .ok()?;
        let v: Value = resp.json().await.ok()?;
        let token = v.get("access_token")?.as_str()?.to_string();
        let ttl = v
            .get("expires_in")
            .and_then(Value::as_u64)
            .unwrap_or(60)
            .saturating_sub(15)
            .max(1);
        self.cache.lock().unwrap().service_token = Some((
            token.clone(),
            tokio::time::Instant::now() + Duration::from_secs(ttl),
        ));
        Some(token)
    }

    async fn call(
        &self,
        method: Method,
        path_and_query: &str,
        auth: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<Upstream, GatewayError> {
        let url = format!("{}{}", self.cfg.upstream, path_and_query);
        let mut req = self.http.request(method, url);
        if let Some(a) = auth {
            req = req.header(header::AUTHORIZATION, a);
        }
        if let Some(b) = body {
            req = req.header(header::CONTENT_TYPE, "application/json").body(b);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| GatewayError::Upstream(e.to_string()))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp
            .bytes()
            .await
            .map_err(|e| GatewayError::Upstream(e.to_string()))?;
        Ok(Upstream {
            status,
            headers,
            body,
        })
    }

    async fn service_get(&self, path: &str) -> Result<Value, GatewayError> {
        let token = self
            .service_token()
            .await
            .ok_or_else(|| GatewayError::Upstream("no service credentials".into()))?;
        let r = self
            .call(Method::GET, path, Some(&format!("Bearer {token}")), None)
            .await?;
        if !r.status.is_success() {
            return Err(GatewayError::Upstream(format!("GET {path}: {}", r.status)));
        }
        r.json()
            .ok_or_else(|| GatewayError::Upstream("invalid JSON".into()))
    }

    /// Pages with `skip` only: every list's default page is 50, and the 3.1 VTN
    /// rejects an explicit `limit` on `/vens` (query flattening), which used to
    /// make the start-up VEN/resource load fail.
    async fn service_list(&self, path: &str) -> Result<Vec<Value>, GatewayError> {
        let mut out = Vec::new();
        let sep = if path.contains('?') { '&' } else { '?' };
        for page in 0..10_000 {
            let v = self
                .service_get(&format!("{path}{sep}skip={}", page * 50))
                .await?;
            let items = v.as_array().cloned().unwrap_or_default();
            let n = items.len();
            out.extend(items);
            if n < 50 {
                break;
            }
        }
        Ok(out)
    }

    async fn load_upstream_state(&self) -> Result<(), GatewayError> {
        if self.cfg.service.is_none() {
            return Ok(());
        }
        // The 3.1 store does not keep the base version; the journal does.
        let versions = self.sub_versions.lock().unwrap().clone();
        for s in self.service_list("/subscriptions").await? {
            let shape = match s
                .get("id")
                .and_then(Value::as_str)
                .and_then(|id| versions.get(id))
            {
                Some(v) if v == "3.0.1" => Shape::V301,
                _ => Shape::V310,
            };
            if let Some(sub) = Sub::from_31(&s, shape) {
                self.notifier.upsert_sub(sub);
            }
        }
        for v in self
            .service_list("/vens")
            .await?
            .iter()
            .chain(self.service_list("/resources").await?.iter())
        {
            self.notifier.observe_owner(v);
        }
        Ok(())
    }

    /// Commands deleted by the BL but still in retention stay hidden after restart.
    async fn restore_hidden(&self) -> Result<(), GatewayError> {
        let state = self.runtime.snapshot().await?;
        *self.sub_versions.lock().unwrap() = state.subscription_versions.clone();
        let mut c = self.cache.lock().unwrap();
        for rec in state.commands.values() {
            if let (
                Some(eid),
                cems_oadr31c::wire_state::WireState::Terminal {
                    cause: cems_oadr31c::wire_state::TerminalCause::Deleted,
                    ..
                },
            ) = (&rec.event_id, &rec.state)
            {
                c.hidden_events.insert(eid.clone());
            }
        }
        Ok(())
    }

    /// Resolves write-ahead intents left by a crash between intent and commit.
    pub async fn reconcile(&self) -> Result<(), GatewayError> {
        for env in self.runtime.pending_intents().await? {
            let found = if self.cfg.service.is_some() {
                let events = self
                    .service_list(&format!("/events?programID={}", urlencode(&env.program_id)))
                    .await
                    .unwrap_or_default();
                events
                    .into_iter()
                    .find(|e| command_id_of(e).as_deref() == Some(env.command_id.as_str()))
            } else {
                None
            };
            match found.and_then(|e| e.get("id").and_then(Value::as_str).map(str::to_string)) {
                Some(event_id) => {
                    self.runtime
                        .commit_issue(env.command_id.clone(), event_id)
                        .await?;
                }
                None => {
                    self.runtime.abort_issue(env.command_id.clone()).await?;
                }
            }
        }
        Ok(())
    }

    async fn run_effects(self, mut effects: mpsc::Receiver<Effect>) {
        while let Some(effect) = effects.recv().await {
            self.execute(effect).await;
        }
    }

    /// Executes one runtime effect (retention purge).
    pub async fn execute(&self, effect: Effect) {
        match effect {
            Effect::DeleteEvent { event_id } => {
                let Some(token) = self.service_token().await else {
                    tracing::warn!(%event_id, "retention elapsed but no service credentials to delete it");
                    return;
                };
                match self
                    .call(
                        Method::DELETE,
                        &format!("/events/{event_id}"),
                        Some(&format!("Bearer {token}")),
                        None,
                    )
                    .await
                {
                    Ok(r) if r.status.is_success() || r.status == StatusCode::NOT_FOUND => {
                        let mut c = self.cache.lock().unwrap();
                        c.hidden_events.remove(&event_id);
                        c.event_program.remove(&event_id);
                    }
                    Ok(r) => {
                        tracing::warn!(%event_id, status = %r.status, "retention delete failed")
                    }
                    Err(e) => tracing::warn!(%event_id, "retention delete failed: {e}"),
                }
            }
        }
    }

    async fn event_program(&self, event_id: &str, auth: Option<&str>) -> Option<String> {
        if let Some(p) = self
            .cache
            .lock()
            .unwrap()
            .event_program
            .get(event_id)
            .cloned()
        {
            return Some(p);
        }
        let r = self
            .call(Method::GET, &format!("/events/{event_id}"), auth, None)
            .await
            .ok()?;
        let v = r.json().filter(|_| r.status.is_success())?;
        let p = v.get("programID")?.as_str()?.to_string();
        self.cache
            .lock()
            .unwrap()
            .event_program
            .insert(event_id.into(), p.clone());
        Some(p)
    }

    async fn program_rules(&self, program_id: &str, auth: Option<&str>) -> ProgramRules {
        match self
            .call(Method::GET, &format!("/programs/{program_id}"), auth, None)
            .await
        {
            Ok(r) if r.status.is_success() => r
                .json()
                .and_then(|v| v.get("attributes").cloned())
                .map(|a| ProgramRules::from_attributes(&a))
                .unwrap_or_default(),
            _ => ProgramRules::default(),
        }
    }

    async fn echo_check(&self, url: &str) -> Result<(), String> {
        let parsed = url::Url::parse(url).map_err(|e| format!("invalid callbackUrl: {e}"))?;
        if parsed.scheme() != "https"
            && !(self.cfg.allow_http_callbacks && parsed.scheme() == "http")
        {
            return Err("callbackUrl must use HTTPS".into());
        }
        let echo = uuid::Uuid::new_v4().to_string();
        let mut u = parsed;
        u.query_pairs_mut().append_pair("echo", &echo);
        let r = self
            .http
            .get(u)
            .send()
            .await
            .map_err(|e| format!("echo check failed: {e}"))?;
        if !r.status().is_success() {
            return Err(format!("echo check failed: {}", r.status()));
        }
        let body = r.text().await.unwrap_or_default();
        if !body.contains(&echo) {
            return Err("echo check failed: value not returned".into());
        }
        Ok(())
    }
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

async fn profile_handler(State(gw): State<Gateway>, req: Request) -> Response {
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if auth.is_none() {
        let mut r = problem(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            "bearer token required",
        );
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return r;
    }
    let program_id = req.uri().query().and_then(|q| {
        url::form_urlencoded::parse(q.as_bytes())
            .find(|(k, _)| k == "programID")
            .map(|(_, v)| v.into_owned())
    });
    let doc = match program_id {
        None => profile_document(&gw.cfg.supported, None),
        Some(pid) => match gw
            .call(
                Method::GET,
                &format!("/programs/{pid}"),
                auth.as_deref(),
                None,
            )
            .await
        {
            Ok(r) if r.status.is_success() => {
                let attrs = r
                    .json()
                    .and_then(|v| v.get("attributes").cloned())
                    .unwrap_or(json!([]));
                profile_document(&gw.cfg.supported, Some((&pid, &attrs)))
            }
            Ok(r) if r.status == StatusCode::NOT_FOUND => {
                let mut p = problem(StatusCode::NOT_FOUND, "Not Found", "unknown programID");
                if let Ok(body) = serde_json::to_vec(
                    &json!({"type": "about:blank", "title": "Not Found", "status": 404, "detail": "unknown programID", "x-cems-code": "UNKNOWN_PROGRAM"}),
                ) {
                    *p.body_mut() = Body::from(body);
                }
                return p;
            }
            Ok(r) => return passthrough(r, None),
            Err(e) => return problem(StatusCode::BAD_GATEWAY, "Bad Gateway", e.to_string()),
        },
    };
    axum::Json(doc).into_response()
}

fn passthrough(r: Upstream, version: Option<&'static str>) -> Response {
    let mut resp = Response::builder().status(r.status);
    if let Some(ct) = r.headers.get(header::CONTENT_TYPE) {
        resp = resp.header(header::CONTENT_TYPE, ct);
    }
    if let Some(v) = version {
        resp = resp.header(VERSION_HEADER, v);
    }
    resp.body(Body::from(r.body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn json_response(status: StatusCode, v: &Value, version: &'static str) -> Response {
    let mut r = (status, axum::Json(v)).into_response();
    r.headers_mut()
        .insert(VERSION_HEADER, HeaderValue::from_static(version));
    r
}

async fn dispatch(State(gw): State<Gateway>, req: Request) -> Response {
    let path = req.uri().path().to_string();
    let (version, shape, rest) = if let Some(r) = path.strip_prefix(PREFIX_301) {
        ("3.0.1", Shape::V301, r.to_string())
    } else if let Some(r) = path.strip_prefix(PREFIX_31) {
        ("3.1.0", Shape::V310, r.to_string())
    } else {
        return problem(
            StatusCode::NOT_FOUND,
            "Not Found",
            "use /openadr3/3.1.0 or /openadr3/3.0.1",
        );
    };
    if !gw.cfg.supported.iter().any(|v| v.as_str() == version) {
        return problem(
            StatusCode::NOT_FOUND,
            "Not Found",
            format!("base version {version} not served"),
        );
    }
    if let Some(asked) = accept_version(req.headers())
        && asked != version
    {
        let mut r = problem(
            StatusCode::NOT_ACCEPTABLE,
            "Not Acceptable",
            format!("path serves {version}, Accept asks {asked}"),
        );
        r.headers_mut()
            .insert(VERSION_HEADER, HeaderValue::from_static(version));
        return r;
    }
    let mut resp = gw.handle(shape, &rest, req).await;
    resp.headers_mut()
        .insert(VERSION_HEADER, HeaderValue::from_static(version));
    resp
}

impl Gateway {
    async fn handle(&self, shape: Shape, rest: &str, req: Request) -> Response {
        let method = req.method().clone();
        let headers = req.headers().clone();
        let query = req.uri().query().unwrap_or_default().to_string();
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let caller = Caller::from_headers(&headers);
        let body = match axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024).await {
            Ok(b) => b,
            Err(_) => {
                return problem(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Payload Too Large",
                    "body over 4 MiB",
                );
            }
        };
        let version: &'static str = if shape == Shape::V301 {
            "3.0.1"
        } else {
            "3.1.0"
        };

        if shape == Shape::V301 && rest.trim_matches('/') == "auth/token" && method == Method::POST
        {
            return self.relay_token(&headers, body).await;
        }

        let rt = route(rest);
        let Some(kind) = rt.kind else {
            // auth/server, notifiers, health, ...: plain pass-through.
            let pq = if query.is_empty() {
                rt.path.clone()
            } else {
                format!("{}?{query}", rt.path)
            };
            return match self
                .call(
                    method,
                    &pq,
                    auth.as_deref(),
                    (!body.is_empty()).then(|| body.to_vec()),
                )
                .await
            {
                Ok(r) => passthrough(r, Some(version)),
                Err(e) => problem(StatusCode::BAD_GATEWAY, "Bad Gateway", e.to_string()),
            };
        };

        // Hidden (BL-deleted, in retention) command events.
        if kind == ObjectKind::Event
            && let Some(id) = &rt.id
            && self.cache.lock().unwrap().hidden_events.contains(id)
        {
            return problem(StatusCode::NOT_FOUND, "Not Found", "event deleted");
        }

        // ---- request body (3.0.1 -> 3.1) ----
        let mut body_31: Option<Value> = None;
        let mut report_program: Option<String> = None;
        let mut embedded_resources = Vec::new();
        if matches!(method, Method::POST | Method::PUT) && !body.is_empty() {
            let Ok(v) = serde_json::from_slice::<Value>(&body) else {
                return problem(StatusCode::BAD_REQUEST, "Bad Request", "invalid JSON");
            };
            let v = if shape == Shape::V301 {
                let client_id = match (caller.role(), kind) {
                    (Role::Bl, ObjectKind::Ven) => {
                        v.get("venName").and_then(Value::as_str).map(str::to_string)
                    }
                    (Role::Bl, ObjectKind::Resource) => {
                        let vid = rt
                            .path_ven_id
                            .clone()
                            .or_else(|| v.get("venID").and_then(Value::as_str).map(str::to_string));
                        match vid {
                            Some(vid) => self.ven_client_id(&vid, auth.as_deref()).await,
                            None => None,
                        }
                    }
                    _ => None,
                };
                let ctx = RequestCtx {
                    role: caller.role(),
                    client_id,
                    path_ven_id: rt.path_ven_id.clone(),
                    resource_kind: &|_| None,
                };
                match compat::request_to_31(kind, v, &ctx) {
                    Ok(m) => {
                        report_program = m.report_program_id;
                        embedded_resources = m.embedded_resources;
                        m.body
                    }
                    Err(e) => {
                        return problem(StatusCode::BAD_REQUEST, "Bad Request", e.to_string());
                    }
                }
            } else {
                v
            };
            body_31 = Some(v);
        }

        // 3.0.1 report: programID must match the event's program.
        if let (Some(given), Some(b)) = (&report_program, &body_31)
            && let Some(eid) = b.get("eventID").and_then(Value::as_str)
        {
            match self.event_program(eid, auth.as_deref()).await {
                Some(p) => {
                    if let Err(e) = compat::check_report_program(given, &p) {
                        return problem(StatusCode::BAD_REQUEST, "Bad Request", e.to_string());
                    }
                }
                None => return problem(StatusCode::BAD_REQUEST, "Bad Request", "unknown eventID"),
            }
        }

        // Subscriptions: callback echo check before the object exists.
        if kind == ObjectKind::Subscription
            && let Some(b) = &body_31
        {
            for op in b
                .get("objectOperations")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let webhook = op
                    .get("mechanism")
                    .and_then(Value::as_str)
                    .is_none_or(|m| m == "WEBHOOK");
                match op.get("callbackUrl").and_then(Value::as_str) {
                    Some(url) if webhook => {
                        if let Err(e) = self.echo_check(url).await {
                            return problem(StatusCode::BAD_REQUEST, "Bad Request", e);
                        }
                    }
                    None if webhook => {
                        return problem(
                            StatusCode::BAD_REQUEST,
                            "Bad Request",
                            "WEBHOOK subscription needs callbackUrl",
                        );
                    }
                    _ => {
                        return problem(
                            StatusCode::BAD_REQUEST,
                            "Bad Request",
                            "only WEBHOOK notifications are offered",
                        );
                    }
                }
            }
        }

        // ---- command guard ----
        let mut reserved: Option<String> = None;
        if kind == ObjectKind::Event {
            match (&method, &body_31, &rt.id) {
                (&Method::POST, Some(b), None) => {
                    let rules = match b.get("programID").and_then(Value::as_str) {
                        Some(p) => self.program_rules(p, auth.as_deref()).await,
                        None => ProgramRules::default(),
                    };
                    // The VTN does not reject C-extension content (spec §8.4): VENs
                    // answer bad envelopes with REJECTED receipts. Only well-formed
                    // commands are tracked.
                    if let Ok(EventClass::Command(env)) = classify(b, &rules, chrono::Utc::now()) {
                        let cid = env.command_id.clone();
                        match self.runtime.reserve(*env).await {
                            Ok(IssueDecision::New) => reserved = Some(cid),
                            Ok(IssueDecision::Duplicate { event_id }) => {
                                return self
                                    .get_shaped(
                                        kind,
                                        &format!("/events/{event_id}"),
                                        auth.as_deref(),
                                        shape,
                                        StatusCode::CREATED,
                                    )
                                    .await;
                            }
                            Ok(IssueDecision::InFlight) => {
                                return problem(
                                    StatusCode::CONFLICT,
                                    "Conflict",
                                    "command creation in flight; retry",
                                );
                            }
                            Err(e) => return runtime_problem(e),
                        }
                    }
                }
                (&Method::PUT, Some(b), Some(id)) => {
                    let is_cmd = match self.runtime.is_command_event(id.clone()).await {
                        Ok(v) => v,
                        Err(e) => return runtime_problem(e),
                    };
                    match classify(b, &ProgramRules::default(), chrono::Utc::now()) {
                        Ok(EventClass::Heartbeat {
                            seq: Some(seq),
                            epoch,
                            ..
                        }) => {
                            if let Err(e) =
                                self.runtime.check_heartbeat(id.clone(), epoch, seq).await
                            {
                                return runtime_problem(e);
                            }
                        }
                        _ if is_cmd => {
                            return problem(
                                StatusCode::CONFLICT,
                                "Conflict",
                                "command events are immutable; issue a new command with X_CEMS_SUPERSEDES",
                            );
                        }
                        _ => {}
                    }
                }
                (&Method::DELETE, _, Some(id)) => {
                    match self.runtime.is_command_event(id.clone()).await {
                        Ok(true) => {
                            return self.delete_command_event(id, auth.as_deref(), shape).await;
                        }
                        Ok(false) => {}
                        Err(e) => return runtime_problem(e),
                    }
                }
                _ => {}
            }
        }

        // ---- forward ----
        let upstream_query = if shape == Shape::V301 {
            query_to_31(
                &query,
                if rt.id.is_none() {
                    rt.path_ven_id.as_deref()
                } else {
                    None
                },
            )
        } else {
            query.clone()
        };
        let pq = if upstream_query.is_empty() {
            rt.path.clone()
        } else {
            format!("{}?{upstream_query}", rt.path)
        };
        let fwd_body = body_31
            .as_ref()
            .map(|b| serde_json::to_vec(b).unwrap_or_default());
        let up = match self
            .call(method.clone(), &pq, auth.as_deref(), fwd_body)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                if let Some(cid) = reserved {
                    let _ = self.runtime.abort_issue(cid).await;
                }
                return problem(StatusCode::BAD_GATEWAY, "Bad Gateway", e.to_string());
            }
        };
        if !up.status.is_success() {
            if let Some(cid) = reserved {
                let _ = self.runtime.abort_issue(cid).await;
            }
            return passthrough(up, Some(version));
        }
        let Some(mut out) = up.json() else {
            return passthrough(up, Some(version));
        };

        // 3.0.1 single-object path: resource must belong to the path VEN.
        if let (Some(vid), Some(_)) = (&rt.path_ven_id, &rt.id)
            && out.get("venID").and_then(Value::as_str) != Some(vid.as_str())
        {
            return problem(
                StatusCode::NOT_FOUND,
                "Not Found",
                "resource not under this VEN",
            );
        }

        // ---- observers (3.1 objects) ----
        if method != Method::GET {
            self.observe_write(kind, &method, &out, reserved, shape, auth.as_deref())
                .await;
            if !embedded_resources.is_empty()
                && let Some(vid) = out.get("id").and_then(Value::as_str)
            {
                self.create_embedded(vid, embedded_resources, &caller, &headers, auth.as_deref())
                    .await;
            }
        } else if let Value::Array(items) = &mut out {
            // Reads: hide retained command events, narrow 3.0.1 VEN read_all.
            if kind == ObjectKind::Event {
                let hidden = self.cache.lock().unwrap().hidden_events.clone();
                items.retain(|e| {
                    e.get("id")
                        .and_then(Value::as_str)
                        .is_none_or(|id| !hidden.contains(id))
                });
                // Upstream pages count hidden events. A page shortened by hiding
                // reads as the last page and a client misses later events (e.g. its
                // heartbeat); offsets also drift. Page over visible events only.
                if !hidden.is_empty() && rt.id.is_none() {
                    match self
                        .visible_event_page(&rt.path, &upstream_query, &hidden, auth.as_deref())
                        .await
                    {
                        Ok(v) => *items = v,
                        Err(e) => {
                            return problem(StatusCode::BAD_GATEWAY, "Bad Gateway", e.to_string());
                        }
                    }
                }
            }
            if shape == Shape::V301 && caller.role() == Role::Ven && caller.has("read_all") {
                self.narrow(kind, items, &caller, auth.as_deref()).await;
            }
        } else if shape == Shape::V301
            && caller.role() == Role::Ven
            && caller.has("read_all")
            && let Some(sub) = &caller.sub
        {
            self.ensure_visibility(sub, auth.as_deref()).await;
            if !self
                .notifier
                .with_visibility(|v| v.visible(sub, kind, &out))
            {
                return problem(
                    StatusCode::NOT_FOUND,
                    "Not Found",
                    "not visible to this VEN",
                );
            }
        }

        // ---- response body (3.1 -> 3.0.1) ----
        let status = up.status;
        if shape == Shape::V301 {
            match self.to_301(kind, out, auth.as_deref()).await {
                Ok(v) => json_response(status, &v, version),
                Err(e) => problem(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal Server Error",
                    e.to_string(),
                ),
            }
        } else {
            json_response(status, &out, version)
        }
    }

    async fn ven_client_id(&self, ven_id: &str, auth: Option<&str>) -> Option<String> {
        let r = self
            .call(Method::GET, &format!("/vens/{ven_id}"), auth, None)
            .await
            .ok()?;
        r.json()?.get("clientID")?.as_str().map(str::to_string)
    }

    async fn create_embedded(
        &self,
        ven_id: &str,
        resources: Vec<Value>,
        caller: &Caller,
        headers: &HeaderMap,
        auth: Option<&str>,
    ) {
        let _ = headers;
        let client_id = if caller.role() == Role::Bl {
            self.ven_client_id(ven_id, auth).await
        } else {
            None
        };
        for r in resources {
            let kind_hint = r.get("attributes").and_then(resource_kind_from);
            let resolve = move |_: &str| kind_hint;
            let ctx = RequestCtx {
                role: caller.role(),
                client_id: client_id.clone(),
                path_ven_id: Some(ven_id.to_string()),
                resource_kind: &resolve,
            };
            match compat::request_to_31(ObjectKind::Resource, r, &ctx) {
                Ok(m) => match self
                    .call(
                        Method::POST,
                        "/resources",
                        auth,
                        Some(serde_json::to_vec(&m.body).unwrap_or_default()),
                    )
                    .await
                {
                    Ok(up) if up.status.is_success() => {
                        if let Some(v) = up.json() {
                            self.notifier.observe_owner(&v);
                            self.notifier
                                .publish(ObjectKind::Resource, "CREATE", &v, None);
                        }
                    }
                    Ok(up) => {
                        tracing::warn!(status = %up.status, "embedded 3.0.1 resource not created")
                    }
                    Err(e) => tracing::warn!("embedded 3.0.1 resource not created: {e}"),
                },
                Err(e) => tracing::warn!("embedded 3.0.1 resource invalid: {e}"),
            }
        }
    }

    async fn ensure_visibility(&self, client: &str, auth: Option<&str>) {
        if self.notifier.with_visibility(|v| v.known(client)) {
            return;
        }
        for path in ["/vens", "/resources"] {
            if let Ok(r) = self
                .call(Method::GET, &format!("{path}?limit=50"), auth, None)
                .await
                && let Some(Value::Array(items)) = r.json()
            {
                for i in items
                    .iter()
                    .filter(|i| i.get("clientID").and_then(Value::as_str) == Some(client))
                {
                    self.notifier.observe_owner(i);
                }
            }
        }
    }

    /// §8.2: a 3.0.1 VEN token's `read_all` only shows the VEN's own scope.
    async fn narrow(
        &self,
        kind: ObjectKind,
        items: &mut Vec<Value>,
        caller: &Caller,
        auth: Option<&str>,
    ) {
        let Some(sub) = &caller.sub else {
            items.clear();
            return;
        };
        self.ensure_visibility(sub, auth).await;
        self.notifier
            .with_visibility(|v| items.retain(|o| v.visible(sub, kind, o)));
    }

    async fn to_301(
        &self,
        kind: ObjectKind,
        out: Value,
        auth: Option<&str>,
    ) -> Result<Value, compat::MapError> {
        let profile_url = Some(format!("{}/x-cems/v1/profile", self.cfg.public_base_url));
        let one = |o: Value, program: Option<String>| {
            compat::response_to_301(
                kind,
                o,
                &ResponseCtx {
                    profile_url: profile_url.clone(),
                    report_program_id: program,
                },
            )
        };
        match out {
            Value::Array(items) => {
                let mut mapped = Vec::with_capacity(items.len());
                for o in items {
                    let program = self.report_program(kind, &o, auth).await;
                    mapped.push(one(o, program)?);
                }
                Ok(Value::Array(mapped))
            }
            o => {
                let program = self.report_program(kind, &o, auth).await;
                one(o, program)
            }
        }
    }

    async fn report_program(
        &self,
        kind: ObjectKind,
        o: &Value,
        auth: Option<&str>,
    ) -> Option<String> {
        if kind != ObjectKind::Report {
            return None;
        }
        let eid = o.get("eventID")?.as_str()?;
        self.event_program(eid, auth).await
    }

    async fn get_shaped(
        &self,
        kind: ObjectKind,
        path: &str,
        auth: Option<&str>,
        shape: Shape,
        status: StatusCode,
    ) -> Response {
        let version = if shape == Shape::V301 {
            "3.0.1"
        } else {
            "3.1.0"
        };
        match self.call(Method::GET, path, auth, None).await {
            Ok(r) if r.status.is_success() => {
                let v = r.json().unwrap_or_default();
                let v = if shape == Shape::V301 {
                    self.to_301(kind, v, auth).await.unwrap_or_default()
                } else {
                    v
                };
                json_response(status, &v, version)
            }
            Ok(r) => passthrough(r, Some(version)),
            Err(e) => problem(StatusCode::BAD_GATEWAY, "Bad Gateway", e.to_string()),
        }
    }

    /// BL DELETE of a command event: the VEN is told (DELETE notification),
    /// the engine records `Deleted`, and the object stays upstream until the
    /// 72 h retention ends so late receipts still land.
    /// The `skip`/`limit` page of the event list counted over visible events,
    /// read from upstream in full pages.
    async fn visible_event_page(
        &self,
        path: &str,
        query: &str,
        hidden: &BTreeSet<String>,
        auth: Option<&str>,
    ) -> Result<Vec<Value>, GatewayError> {
        const UP: usize = 50;
        let mut skip = 0usize;
        let mut limit = UP;
        let mut rest = Vec::new();
        for kv in query.split('&').filter(|kv| !kv.is_empty()) {
            match kv.split_once('=') {
                Some(("skip", v)) => skip = v.parse().unwrap_or(0),
                Some(("limit", v)) => limit = v.parse().unwrap_or(UP),
                _ => rest.push(kv),
            }
        }
        let rest = rest.join("&");
        let mut visible = Vec::new();
        let mut up_skip = 0usize;
        while visible.len() < skip + limit && up_skip < 100_000 {
            let sep = if rest.is_empty() { "" } else { "&" };
            let pq = format!("{path}?{rest}{sep}skip={up_skip}&limit={UP}");
            let r = self.call(Method::GET, &pq, auth, None).await?;
            let Some(Value::Array(page)) = r.json() else {
                break;
            };
            let n = page.len();
            visible.extend(page.into_iter().filter(|e| {
                e.get("id")
                    .and_then(Value::as_str)
                    .is_none_or(|id| !hidden.contains(id))
            }));
            if n < UP {
                break;
            }
            up_skip += UP;
        }
        Ok(visible.into_iter().skip(skip).take(limit).collect())
    }

    async fn delete_command_event(&self, id: &str, auth: Option<&str>, shape: Shape) -> Response {
        let version = if shape == Shape::V301 {
            "3.0.1"
        } else {
            "3.1.0"
        };
        let r = match self
            .call(Method::GET, &format!("/events/{id}"), auth, None)
            .await
        {
            Ok(r) => r,
            Err(e) => return problem(StatusCode::BAD_GATEWAY, "Bad Gateway", e.to_string()),
        };
        if !r.status.is_success() {
            return passthrough(r, Some(version));
        }
        let event = r.json().unwrap_or_default();
        if let Err(e) = self
            .runtime
            .submit(Input::EventDeleted {
                event_id: id.to_string(),
            })
            .await
        {
            return runtime_problem(e);
        }
        self.cache
            .lock()
            .unwrap()
            .hidden_events
            .insert(id.to_string());
        self.notifier
            .publish(ObjectKind::Event, "DELETE", &event, None);
        let v = if shape == Shape::V301 {
            self.to_301(ObjectKind::Event, event, auth)
                .await
                .unwrap_or_default()
        } else {
            event
        };
        json_response(StatusCode::OK, &v, version)
    }

    async fn observe_write(
        &self,
        kind: ObjectKind,
        method: &Method,
        out: &Value,
        reserved: Option<String>,
        shape: Shape,
        auth: Option<&str>,
    ) {
        let op = match *method {
            Method::POST => "CREATE",
            Method::PUT => "UPDATE",
            Method::DELETE => "DELETE",
            _ => return,
        };
        let id = out
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        match kind {
            ObjectKind::Program if op != "DELETE" => {
                let attrs = out.get("attributes").cloned().unwrap_or(json!([]));
                if ProgramRules::program_declares_profile(&attrs) {
                    let _ = self
                        .runtime
                        .submit(Input::ProgramRules {
                            program_id: id.clone(),
                            rules: ProgramRules::from_attributes(&attrs),
                        })
                        .await;
                }
            }
            ObjectKind::Event => {
                if let Some(p) = out.get("programID").and_then(Value::as_str) {
                    self.cache
                        .lock()
                        .unwrap()
                        .event_program
                        .insert(id.clone(), p.to_string());
                }
                if let Some(cid) = reserved {
                    if let Err(e) = self.runtime.commit_issue(cid, id.clone()).await {
                        tracing::error!(event = %id, "command issued but not recorded: {e}");
                    }
                } else if (op == "UPDATE" || op == "CREATE")
                    && let Ok(EventClass::Heartbeat {
                        seq: Some(seq),
                        epoch,
                        ..
                    }) = classify(out, &ProgramRules::default(), chrono::Utc::now())
                    && let Err(e) = self
                        .runtime
                        .submit(Input::HeartbeatUpdated {
                            event_id: id.clone(),
                            seq,
                            epoch,
                        })
                        .await
                {
                    tracing::warn!(event = %id, "heartbeat stored but not journaled: {e}");
                }
            }
            ObjectKind::Report if op != "DELETE" => {
                if let Some(eid) = out.get("eventID").and_then(Value::as_str) {
                    match receipts_from_report(out) {
                        Ok(rs) if !rs.is_empty() => {
                            // Only the VEN that owns the resource may confirm a command on it.
                            let client = out.get("clientID").and_then(Value::as_str);
                            let (rs, foreign): (Vec<_>, Vec<_>) = rs.into_iter().partition(|r| {
                                client.is_some_and(|c| {
                                    self.notifier.with_visibility(|v| {
                                        v.owns(c, &format!("x-cems:evse:{}", r.resource_name))
                                            || v.owns(
                                                c,
                                                &format!("x-cems:station:{}", r.resource_name),
                                            )
                                    })
                                })
                            });
                            if !foreign.is_empty() {
                                tracing::warn!(event = %eid, client = ?client, dropped = foreign.len(),
                                    "receipts for resources this client does not own ignored");
                            }
                            if !rs.is_empty()
                                && let Err(e) = self.runtime.receipts(eid.to_string(), rs).await
                            {
                                tracing::warn!(event = %eid, "receipts not applied: {e}");
                            }
                        }
                        Ok(_) => {}
                        Err(e) => tracing::warn!(event = %eid, "report receipts invalid: {e}"),
                    }
                }
                if is_flex_report(out)
                    && let Some(ven) = out.get("clientName").and_then(Value::as_str)
                {
                    let _ = self
                        .runtime
                        .submit(Input::FlexReport {
                            ven: ven.to_string(),
                        })
                        .await;
                }
            }
            ObjectKind::Subscription => {
                let version = (op != "DELETE" && shape == Shape::V301).then(|| "3.0.1".to_string());
                let known_301 = self
                    .sub_versions
                    .lock()
                    .unwrap()
                    .get(&id)
                    .is_some_and(|v| v == "3.0.1");
                // Journal the native base version before the notifier uses it,
                // so a restart restores 3.0.1 subscriptions in 3.0.1 shape.
                if version.is_some() != known_301 && !id.is_empty() {
                    match self
                        .runtime
                        .submit(Input::SubscriptionVersion {
                            subscription_id: id.clone(),
                            base_version: version.clone(),
                        })
                        .await
                    {
                        Ok(_) => {
                            let mut m = self.sub_versions.lock().unwrap();
                            match &version {
                                Some(v) => m.insert(id.clone(), v.clone()),
                                None => m.remove(&id),
                            };
                        }
                        Err(e) => {
                            tracing::warn!(subscription = %id, "subscription version not journaled: {e}")
                        }
                    }
                }
                if op == "DELETE" {
                    self.notifier.remove_sub(&id);
                } else if let Some(sub) = Sub::from_31(out, shape) {
                    self.notifier.upsert_sub(sub);
                }
            }
            ObjectKind::Ven | ObjectKind::Resource => {
                if op == "DELETE" {
                    self.notifier.forget_owner(&id);
                } else {
                    self.notifier.observe_owner(out);
                }
            }
            _ => {}
        }
        let report_program = if kind == ObjectKind::Report {
            self.report_program(kind, out, auth).await
        } else {
            None
        };
        self.notifier
            .publish(kind, op, out, report_program.as_deref());
        // Live feed for an in-process business layer (lossy: a lagging
        // receiver skips; durable items go through the runtime stream).
        let _ = self.changes.send(ObjectChange {
            kind,
            op,
            object: out.clone(),
        });
    }

    async fn relay_token(&self, headers: &HeaderMap, body: Bytes) -> Response {
        let Some(url) = &self.cfg.idp_token_url else {
            return problem(
                StatusCode::NOT_FOUND,
                "Not Found",
                "token relay not configured",
            );
        };
        let mut req = self.http.post(url).body(body.to_vec());
        for h in [header::CONTENT_TYPE, header::AUTHORIZATION] {
            if let Some(v) = headers.get(&h) {
                req = req.header(h, v);
            }
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => return problem(StatusCode::BAD_GATEWAY, "Bad Gateway", e.to_string()),
        };
        let status = resp.status();
        let bytes = resp.bytes().await.unwrap_or_default();
        let mut v: Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => return (status, bytes).into_response(),
        };
        if let Some(s) = v.get("scope").and_then(Value::as_str) {
            v["scope"] = json!(compat::scopes_to_301(s));
        }
        let mut r = (status, axum::Json(v)).into_response();
        r.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        r
    }
}

fn is_flex_report(report: &Value) -> bool {
    report
        .get("resources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|r| {
            r.get("intervals")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .flat_map(|i| {
            i.get("payloads")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter_map(|p| p.get("type").and_then(Value::as_str))
        .any(|t| {
            t.starts_with("X_CEMS_FLEX_")
                || t == "X_CEMS_AVAILABLE_KW"
                || t == "X_CEMS_UNCONTROLLED_KW"
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_301_ven_resources() {
        let r = route("/vens/v1/resources");
        assert_eq!(r.kind, Some(ObjectKind::Resource));
        assert_eq!(r.path, "/resources");
        assert_eq!(r.path_ven_id.as_deref(), Some("v1"));
        let r = route("/vens/v1/resources/r9");
        assert_eq!(r.path, "/resources/r9");
        assert_eq!(r.id.as_deref(), Some("r9"));
        assert_eq!(route("/events/e1").kind, Some(ObjectKind::Event));
        assert_eq!(route("/auth/server").kind, None);
    }

    #[test]
    fn query_301_targets() {
        let q = query_to_31(
            "programID=p1&targetType=X_CEMS_EVSE&targetValues=e1&targetValues=e2",
            Some("v1"),
        );
        assert_eq!(
            q,
            "programID=p1&targets=x-cems%3Aevse%3Ae1&targets=x-cems%3Aevse%3Ae2&venID=v1"
        );
    }

    #[test]
    fn accept_param() {
        let mut h = HeaderMap::new();
        h.insert(
            header::ACCEPT,
            HeaderValue::from_static("application/json; x-cems-oadr=3.0.1"),
        );
        assert_eq!(accept_version(&h).as_deref(), Some("3.0.1"));
    }
}
