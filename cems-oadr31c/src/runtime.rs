// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Tokio driver for [`VtnEngine`]: one actor task owns the engine, a bounded
//! request queue (full -> `Overloaded`, mapped to HTTP 503 / gRPC
//! `RESOURCE_EXHAUSTED`), monotonic timers on `tokio::time::Instant`, a
//! write-ahead journal and a non-blocking effect sink.
//!
//! The actor never awaits storage or network: effects go to a bounded
//! channel consumed elsewhere. The only blocking work is the journal append
//! that must precede every state change.

use crate::{
    command::CommandEnvelope,
    engine::{
        Applied, Effect, EngineError, EngineLimits, Input, IssueDecision, StreamItem, Tick,
        VtnEngine,
    },
    journal::{Journal, Record, Snapshot},
    profile::ProgramRules,
    receipt::Receipt,
};
use chrono::{DateTime, Utc};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::Instant,
};

/// Wall clock source. Only wire timestamps and deadline conversion use it.
pub trait WallClock: Send + Sync + 'static {
    fn now(&self) -> DateTime<Utc>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemWall;

impl WallClock for SystemWall {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Settable wall clock for tests (can be shifted to simulate NTP steps).
#[derive(Debug, Clone)]
pub struct ManualWall(Arc<Mutex<DateTime<Utc>>>);

impl ManualWall {
    pub fn new(at: DateTime<Utc>) -> Self {
        Self(Arc::new(Mutex::new(at)))
    }
    pub fn set(&self, at: DateTime<Utc>) {
        *self.0.lock().unwrap() = at;
    }
    pub fn shift(&self, by: chrono::Duration) {
        let mut g = self.0.lock().unwrap();
        *g += by;
    }
}

impl WallClock for ManualWall {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuntimeError {
    #[error("request queue full")]
    Overloaded,
    #[error("runtime stopped")]
    Closed,
    #[error(transparent)]
    Engine(#[from] EngineError),
    #[error("journal write failed: {0}")]
    Journal(String),
}

#[derive(Debug, Clone, Copy)]
pub struct RuntimeConfig {
    pub queue_capacity: usize,
    pub effect_capacity: usize,
    pub limits: EngineLimits,
    pub default_rules: ProgramRules,
    /// Write a snapshot every N records (0 = never).
    pub checkpoint_every: u64,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            queue_capacity: 1024,
            effect_capacity: 1024,
            limits: EngineLimits::default(),
            default_rules: ProgramRules::default(),
            checkpoint_every: 10_000,
        }
    }
}

/// Timer lateness statistics (fired tick minus due tick).
#[derive(Debug, Clone, Default)]
pub struct TimerStats {
    pub fired: u64,
    samples: VecDeque<Duration>,
}

impl TimerStats {
    const CAP: usize = 8192;

    fn record(&mut self, late: Duration) {
        self.fired += 1;
        if self.samples.len() == Self::CAP {
            self.samples.pop_front();
        }
        self.samples.push_back(late);
    }

    pub fn percentile(&self, p: f64) -> Option<Duration> {
        if self.samples.is_empty() {
            return None;
        }
        let mut v: Vec<_> = self.samples.iter().copied().collect();
        v.sort();
        let idx = ((v.len() as f64 - 1.0) * p).round() as usize;
        Some(v[idx])
    }
}

/// Minimum distance to the next timer for a checkpoint to run.
const CHECKPOINT_IDLE_WINDOW: Duration = Duration::from_millis(250);

type Reply<T> = oneshot::Sender<Result<T, RuntimeError>>;

enum Request {
    Reserve(Box<CommandEnvelope>, Reply<IssueDecision>),
    Input(Input, Reply<Applied>),
    CheckHeartbeat(String, String, i64, Reply<()>),
    IsCommandEvent(String, Reply<bool>),
    ReadStream(u64, Reply<Vec<(u64, StreamItem)>>),
    PendingIntents(Reply<Vec<CommandEnvelope>>),
    Snapshot(Reply<crate::engine::EngineState>),
    Stats(Reply<TimerStats>),
}

/// Cloneable handle to the runtime actor.
#[derive(Clone)]
pub struct VtnRuntime {
    tx: mpsc::Sender<Request>,
    cursor: watch::Receiver<u64>,
}

impl VtnRuntime {
    /// Recovers state from `journal`, rebuilds timers and spawns the actor.
    /// Returns the handle and the effect receiver.
    pub fn start<J: Journal>(
        mut journal: J,
        wall: Arc<dyn WallClock>,
        config: RuntimeConfig,
    ) -> std::io::Result<(Self, mpsc::Receiver<Effect>)> {
        let recovered = journal.recover()?;
        let mut engine = match &recovered.snapshot {
            Some(s) => VtnEngine::from_state(s.state.clone(), config.default_rules, config.limits),
            None => VtnEngine::new(config.default_rules, config.limits),
        };
        let mut n = recovered.snapshot.as_ref().map(|s| s.n).unwrap_or(0);
        for r in &recovered.records {
            engine.apply(&r.input, r.wall, None);
            n = r.n;
        }
        let epoch = Instant::now();
        engine.rebuild_timers(Tick::ZERO, wall.now());

        let (tx, rx) = mpsc::channel(config.queue_capacity);
        let (effect_tx, effect_rx) = mpsc::channel(config.effect_capacity);
        let (cursor_tx, cursor_rx) = watch::channel(engine.state.next_cursor);
        let actor = Actor {
            engine,
            journal,
            wall,
            epoch,
            n,
            since_checkpoint: 0,
            config,
            effect_tx,
            cursor_tx,
            stats: TimerStats::default(),
        };
        tokio::spawn(actor.run(rx));
        Ok((
            Self {
                tx,
                cursor: cursor_rx,
            },
            effect_rx,
        ))
    }

    async fn call<T>(&self, make: impl FnOnce(Reply<T>) -> Request) -> Result<T, RuntimeError> {
        let (tx, rx) = oneshot::channel();
        self.tx.try_send(make(tx)).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => RuntimeError::Overloaded,
            mpsc::error::TrySendError::Closed(_) => RuntimeError::Closed,
        })?;
        rx.await.map_err(|_| RuntimeError::Closed)?
    }

    /// Idempotency check; on `New` the intent is journaled before returning.
    pub async fn reserve(&self, envelope: CommandEnvelope) -> Result<IssueDecision, RuntimeError> {
        self.call(|r| Request::Reserve(Box::new(envelope), r)).await
    }

    pub async fn submit(&self, input: Input) -> Result<Applied, RuntimeError> {
        self.call(|r| Request::Input(input, r)).await
    }

    pub async fn commit_issue(
        &self,
        command_id: String,
        event_id: String,
    ) -> Result<Applied, RuntimeError> {
        self.submit(Input::CommandIssued {
            command_id,
            event_id,
        })
        .await
    }

    pub async fn abort_issue(&self, command_id: String) -> Result<Applied, RuntimeError> {
        self.submit(Input::IntentAborted { command_id }).await
    }

    pub async fn receipts(
        &self,
        event_id: String,
        receipts: Vec<Receipt>,
    ) -> Result<Applied, RuntimeError> {
        self.submit(Input::Receipts { event_id, receipts }).await
    }

    pub async fn check_heartbeat(
        &self,
        event_id: String,
        epoch: String,
        seq: i64,
    ) -> Result<(), RuntimeError> {
        self.call(|r| Request::CheckHeartbeat(event_id, epoch, seq, r))
            .await
    }

    pub async fn is_command_event(&self, event_id: String) -> Result<bool, RuntimeError> {
        self.call(|r| Request::IsCommandEvent(event_id, r)).await
    }

    pub async fn read_stream(&self, from: u64) -> Result<Vec<(u64, StreamItem)>, RuntimeError> {
        self.call(|r| Request::ReadStream(from, r)).await
    }

    pub async fn pending_intents(&self) -> Result<Vec<CommandEnvelope>, RuntimeError> {
        self.call(Request::PendingIntents).await
    }

    pub async fn snapshot(&self) -> Result<crate::engine::EngineState, RuntimeError> {
        self.call(Request::Snapshot).await
    }

    pub async fn timer_stats(&self) -> Result<TimerStats, RuntimeError> {
        self.call(Request::Stats).await
    }

    /// Watch for new stream items (value = next cursor).
    pub fn cursor_watch(&self) -> watch::Receiver<u64> {
        self.cursor.clone()
    }
}

struct Actor<J: Journal> {
    engine: VtnEngine,
    journal: J,
    wall: Arc<dyn WallClock>,
    epoch: Instant,
    n: u64,
    since_checkpoint: u64,
    config: RuntimeConfig,
    effect_tx: mpsc::Sender<Effect>,
    cursor_tx: watch::Sender<u64>,
    stats: TimerStats,
}

impl<J: Journal> Actor<J> {
    fn tick(&self) -> Tick {
        Instant::now().saturating_duration_since(self.epoch)
    }

    /// Journal first, then apply, then run effects (write-ahead).
    fn commit(&mut self, input: Input) -> Result<Applied, RuntimeError> {
        let wall = self.wall.now();
        let record = Record {
            n: self.n + 1,
            wall,
            input,
        };
        self.journal
            .append(&record)
            .map_err(|e| RuntimeError::Journal(e.to_string()))?;
        self.n = record.n;
        let tick = self.tick();
        let applied = self.engine.apply(&record.input, wall, Some(tick));
        for effect in &applied.effects {
            // Bounded and non-blocking; a full sink drops the effect, which is
            // safe because deletion is retried by the storage sweeper.
            let _ = self.effect_tx.try_send(effect.clone());
        }
        let _ = self.cursor_tx.send(self.engine.state.next_cursor);
        self.since_checkpoint += 1;
        // Checkpoints copy the whole state; only take one in an idle window so
        // that it cannot delay a due timer (deadline lateness budget, §14.4).
        let idle = self
            .engine
            .next_timer()
            .is_none_or(|t| t.saturating_sub(tick) > CHECKPOINT_IDLE_WINDOW);
        if self.config.checkpoint_every > 0
            && self.since_checkpoint >= self.config.checkpoint_every
            && idle
        {
            let snap = Snapshot {
                n: self.n,
                state: self.engine.state.clone(),
            };
            if self.journal.checkpoint(&snap).is_ok() {
                self.since_checkpoint = 0;
            }
        }
        Ok(applied)
    }

    fn fire_due(&mut self) {
        let now = self.tick();
        for (due_at, input) in self.engine.due(now) {
            self.stats.record(now.saturating_sub(due_at));
            if self.commit(input).is_err() {
                // Journal failure: stop firing; the timer stays and retries.
                break;
            }
        }
    }

    fn handle(&mut self, req: Request) {
        match req {
            Request::Reserve(env, reply) => {
                let res = self
                    .engine
                    .check_issue(&env)
                    .map_err(RuntimeError::from)
                    .and_then(|d| match d {
                        IssueDecision::New => self
                            .commit(Input::CommandIntent { envelope: *env })
                            .map(|_| IssueDecision::New),
                        other @ (IssueDecision::Duplicate { .. } | IssueDecision::InFlight) => {
                            Ok(other)
                        }
                    });
                let _ = reply.send(res);
            }
            Request::Input(input, reply) => {
                let res = match &input {
                    Input::HeartbeatUpdated {
                        event_id,
                        seq,
                        epoch,
                    } => self
                        .engine
                        .check_heartbeat(event_id, epoch, *seq)
                        .map_err(RuntimeError::from)
                        .and_then(|_| self.commit(input)),
                    _ => self.commit(input),
                };
                let _ = reply.send(res);
            }
            Request::CheckHeartbeat(event_id, epoch, seq, reply) => {
                let _ = reply.send(
                    self.engine
                        .check_heartbeat(&event_id, &epoch, seq)
                        .map_err(Into::into),
                );
            }
            Request::IsCommandEvent(event_id, reply) => {
                let _ = reply.send(Ok(self.engine.command_for_event(&event_id).is_some()));
            }
            Request::ReadStream(from, reply) => {
                let _ = reply.send(self.engine.read_stream(from).map_err(Into::into));
            }
            Request::PendingIntents(reply) => {
                let _ = reply.send(Ok(self.engine.pending_intents()));
            }
            Request::Snapshot(reply) => {
                let _ = reply.send(Ok(self.engine.state.clone()));
            }
            Request::Stats(reply) => {
                let _ = reply.send(Ok(self.stats.clone()));
            }
        }
    }

    async fn run(mut self, mut rx: mpsc::Receiver<Request>) {
        loop {
            let next = self.engine.next_timer().map(|t| self.epoch + t);
            tokio::select! {
                biased;
                _ = async { tokio::time::sleep_until(next.unwrap()).await }, if next.is_some() => {
                    self.fire_due();
                }
                req = rx.recv() => match req {
                    Some(r) => {
                        self.handle(r);
                        // Timers that became due while handling are fired next loop.
                    }
                    None => break,
                }
            }
        }
    }
}

impl VtnRuntime {
    /// Enqueues without waiting for the actor; fails fast when the queue is
    /// full. The receiver yields the result once the actor processed it.
    pub fn try_submit_nowait(
        &self,
        input: Input,
    ) -> Result<oneshot::Receiver<Result<Applied, RuntimeError>>, RuntimeError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .try_send(Request::Input(input, tx))
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => RuntimeError::Overloaded,
                mpsc::error::TrySendError::Closed(_) => RuntimeError::Closed,
            })?;
        Ok(rx)
    }
}
