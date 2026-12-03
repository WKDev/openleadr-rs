// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Webhook notifications (OpenADR3.1C is webhook only; no MQTT).
//!
//! The gateway sees every write that passes through it, so it builds the
//! notification itself: one notification id per operation, shared by all
//! subscribers and every retry. Deliveries go through the bounded
//! [`DeliveryQueue`] with its fixed backoff.

use cems_oadr_wire_301::compat::{self, ObjectKind, ResponseCtx};
use cems_oadr31c::webhook::{Delivery, DeliveryKey, DeliveryQueue, Outcome, RetryPolicy, Tick};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::Notify, time::Instant};

/// Base version a subscription was created over (decides the notification shape).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    V310,
    V301,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SubOp {
    pub objects: Vec<String>,
    /// 3.1 operation names.
    pub operations: Vec<String>,
    pub callback_url: Option<String>,
    pub bearer_token: Option<String>,
    pub webhook: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sub {
    pub id: String,
    pub client_id: Option<String>,
    pub program_id: Option<String>,
    pub ops: Vec<SubOp>,
    pub shape: Shape,
}

impl Sub {
    /// Builds a subscription from its stored 3.1 representation.
    pub fn from_31(v: &Value, shape: Shape) -> Option<Self> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        let strings = |o: &Value, k: &str| -> Vec<String> {
            o.get(k)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        };
        Some(Self {
            id: s("id")?,
            client_id: s("clientID"),
            program_id: s("programID"),
            ops: v
                .get("objectOperations")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|o| SubOp {
                    objects: strings(o, "objects"),
                    operations: strings(o, "operations"),
                    callback_url: o
                        .get("callbackUrl")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    bearer_token: o
                        .get("bearerToken")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    webhook: o
                        .get("mechanism")
                        .and_then(Value::as_str)
                        .is_none_or(|m| m == "WEBHOOK"),
                })
                .collect(),
            shape,
        })
    }
}

/// What a subscriber may see (3.1 privacy rules, kept from observed VEN/resource objects).
#[derive(Debug, Default)]
pub struct Visibility {
    /// clientID -> union of the VEN's and its resources' targets.
    targets: BTreeMap<String, BTreeSet<String>>,
    /// object id -> (clientID, targets) so updates replace old targets.
    owners: BTreeMap<String, (String, Vec<String>)>,
}

impl Visibility {
    pub fn observe(&mut self, object: &Value) {
        let Some(id) = object.get("id").and_then(Value::as_str) else {
            return;
        };
        // A resource belongs to its VEN's client; a VEN carries its own clientID.
        let client = match object.get("venID").and_then(Value::as_str) {
            Some(v) => match self.owners.get(v) {
                Some((c, _)) => c.clone(),
                None => return,
            },
            None => match object.get("clientID").and_then(Value::as_str) {
                Some(c) => c.to_string(),
                None => return,
            },
        };
        let client = client.as_str();
        let targets: Vec<String> = object
            .get("targets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|t| t.as_str().map(str::to_string))
            .collect();
        self.owners.insert(id.into(), (client.into(), targets));
        self.rebuild(client);
    }

    pub fn forget(&mut self, id: &str) {
        if let Some((client, _)) = self.owners.remove(id) {
            self.rebuild(&client);
        }
    }

    fn rebuild(&mut self, client: &str) {
        let set: BTreeSet<String> = self
            .owners
            .values()
            .filter(|(c, _)| c == client)
            .flat_map(|(_, t)| t.iter().cloned())
            .collect();
        self.targets.insert(client.into(), set);
    }

    /// Whether `client`'s VEN or one of its resources carries `target`.
    pub fn owns(&self, client: &str, target: &str) -> bool {
        self.targets
            .get(client)
            .is_some_and(|set| set.contains(target))
    }

    pub fn known(&self, client: &str) -> bool {
        self.targets.contains_key(client)
    }

    /// Programs and events: visible when untargeted or sharing a target.
    pub fn targets_visible(&self, client: &str, object: &Value) -> bool {
        let targets: Vec<&str> = object
            .get("targets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if targets.is_empty() {
            return true;
        }
        self.targets
            .get(client)
            .is_some_and(|set| targets.iter().any(|t| set.contains(*t)))
    }

    /// Whether `client` may see `object` of `kind` (3.1 representation).
    pub fn visible(&self, client: &str, kind: ObjectKind, object: &Value) -> bool {
        match kind {
            ObjectKind::Program | ObjectKind::Event => self.targets_visible(client, object),
            ObjectKind::Report
            | ObjectKind::Subscription
            | ObjectKind::Ven
            | ObjectKind::Resource => {
                object.get("clientID").and_then(Value::as_str) == Some(client)
            }
        }
    }
}

fn object_type(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Program => "PROGRAM",
        ObjectKind::Event => "EVENT",
        ObjectKind::Report => "REPORT",
        ObjectKind::Subscription => "SUBSCRIPTION",
        ObjectKind::Ven => "VEN",
        ObjectKind::Resource => "RESOURCE",
    }
}

fn program_of(kind: ObjectKind, object: &Value) -> Option<&str> {
    match kind {
        ObjectKind::Program => object.get("id").and_then(Value::as_str),
        _ => object.get("programID").and_then(Value::as_str),
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NotifierStats {
    pub delivered: u64,
    pub gave_up: u64,
    pub rejected_full: u64,
    pub attempts: u64,
}

struct Inner {
    subs: BTreeMap<String, Sub>,
    visibility: Visibility,
    queue: DeliveryQueue,
    attempts: u64,
}

/// Subscription registry plus webhook sender.
#[derive(Clone)]
pub struct Notifier {
    inner: Arc<Mutex<Inner>>,
    wake: Arc<Notify>,
    epoch: Instant,
}

impl Notifier {
    pub fn new(policy: RetryPolicy, capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                subs: BTreeMap::new(),
                visibility: Visibility::default(),
                queue: DeliveryQueue::new(policy, capacity),
                attempts: 0,
            })),
            wake: Arc::new(Notify::new()),
            epoch: Instant::now(),
        }
    }

    fn tick(&self) -> Tick {
        Instant::now().duration_since(self.epoch)
    }

    pub fn upsert_sub(&self, sub: Sub) {
        self.inner.lock().unwrap().subs.insert(sub.id.clone(), sub);
    }

    pub fn remove_sub(&self, id: &str) {
        self.inner.lock().unwrap().subs.remove(id);
    }

    pub fn subs(&self) -> Vec<Sub> {
        self.inner.lock().unwrap().subs.values().cloned().collect()
    }

    pub fn observe_owner(&self, object: &Value) {
        self.inner.lock().unwrap().visibility.observe(object);
    }

    pub fn forget_owner(&self, id: &str) {
        self.inner.lock().unwrap().visibility.forget(id);
    }

    pub fn with_visibility<R>(&self, f: impl FnOnce(&Visibility) -> R) -> R {
        f(&self.inner.lock().unwrap().visibility)
    }

    pub fn stats(&self) -> NotifierStats {
        let g = self.inner.lock().unwrap();
        NotifierStats {
            delivered: g.queue.delivered,
            gave_up: g.queue.gave_up,
            rejected_full: g.queue.rejected_full,
            attempts: g.attempts,
        }
    }

    /// Queues one notification for every matching webhook subscription.
    /// `report_program` gives a report's programID for 3.0.1 subscribers.
    /// Returns the notification id.
    pub fn publish(
        &self,
        kind: ObjectKind,
        operation: &str,
        object: &Value,
        report_program: Option<&str>,
    ) -> String {
        let notification_id = uuid::Uuid::new_v4().to_string();
        let now = self.tick();
        let mut g = self.inner.lock().unwrap();
        let ty = object_type(kind);
        let n31 = json!({"id": notification_id, "operation": operation, "objectType": ty, "object": object});
        let mut wanted = Vec::new();
        for sub in g.subs.values() {
            if let (Some(sp), Some(op)) = (&sub.program_id, program_of(kind, object))
                && sp != op
            {
                continue;
            }
            if let Some(client) = &sub.client_id
                && !g.visibility.visible(client, kind, object)
            {
                continue;
            }
            for op in &sub.ops {
                let matches = op.webhook
                    && op.objects.iter().any(|o| o == ty)
                    && op.operations.iter().any(|o| o == operation);
                let Some(url) = op.callback_url.clone().filter(|_| matches) else {
                    continue;
                };
                let body = match sub.shape {
                    Shape::V310 => n31.clone(),
                    Shape::V301 => {
                        let ctx = ResponseCtx {
                            report_program_id: report_program.map(str::to_string),
                            ..Default::default()
                        };
                        match compat::notification_to_301(n31.clone(), &ctx) {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::warn!(sub = %sub.id, "3.0.1 notification mapping failed: {e}");
                                continue;
                            }
                        }
                    }
                };
                wanted.push(Delivery {
                    key: DeliveryKey {
                        notification_id: notification_id.clone(),
                        subscription_id: format!("{}#{}", sub.id, url),
                    },
                    callback_url: url,
                    bearer_token: op.bearer_token.clone(),
                    body: serde_json::to_vec(&body).unwrap_or_default(),
                    attempts: 0,
                });
                break;
            }
        }
        for d in wanted {
            if g.queue.enqueue(d, now).is_err() {
                tracing::warn!("webhook delivery queue full; notification dropped");
            }
        }
        drop(g);
        self.wake.notify_one();
        notification_id
    }

    /// Runs the sender loop forever.
    pub async fn run(self, http: reqwest::Client, timeout: Duration) {
        loop {
            let (batch, next) = {
                let mut g = self.inner.lock().unwrap();
                let now = self.tick();
                let batch = g.queue.take_due(now);
                g.attempts += batch.len() as u64;
                (batch, g.queue.next_due())
            };
            for d in batch {
                let this = self.clone();
                let http = http.clone();
                tokio::spawn(async move {
                    let mut req = http
                        .post(&d.callback_url)
                        .header(http::header::CONTENT_TYPE, "application/json")
                        .timeout(timeout)
                        .body(d.body.clone());
                    if let Some(t) = &d.bearer_token {
                        req = req.bearer_auth(t);
                    }
                    let ok = matches!(req.send().await, Ok(r) if r.status().is_success());
                    let outcome = {
                        let mut g = this.inner.lock().unwrap();
                        g.queue.complete(&d.key, ok, this.tick())
                    };
                    if outcome == Outcome::GaveUp {
                        tracing::warn!(url = %d.callback_url, "webhook delivery gave up");
                    }
                    this.wake.notify_one();
                });
            }
            match next {
                Some(at) => {
                    let sleep = tokio::time::sleep_until(self.epoch + at);
                    tokio::select! { _ = sleep => {}, _ = self.wake.notified() => {} }
                }
                None => self.wake.notified().await,
            }
        }
    }
}
