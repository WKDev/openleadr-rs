// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! PostgreSQL write-ahead journal (feature `postgres`).
//!
//! Same contract as [`FileJournal`](crate::journal::FileJournal):
//!
//! - `append` returns only after the record is durably committed
//!   (`synchronous_commit = on`, one transaction per record).
//! - `recover` returns the latest snapshot and the contiguous records after it.
//! - `checkpoint` stores the snapshot and drops the prefix in one transaction.
//!
//! Records are stored as the exact JSON text the file journal would write, so
//! replay sees byte-identical inputs. One process owns a journal stream at a
//! time (session advisory lock); a second writer fails on open.
//!
//! The runtime actor calls the journal synchronously, so the connection lives
//! on a dedicated thread with its own single-threaded Tokio runtime. Calls
//! block the caller exactly like `fsync` does for the file journal.
//!
//! Ambiguous commits: when an INSERT fails without a clear answer (connection
//! lost), the journal reconnects and checks whether record `n` is present.
//! Present with the same body = committed, `Ok`. Absent = not written, `Err`
//! and the caller may retry with the same `n`. If it cannot tell (database
//! still down), the journal remembers the record; the next call resolves it
//! first. A record that turns out committed after the caller saw `Err` means
//! the in-memory state misses an input: with `fail_stop` (default) the process
//! exits so that a restart replays it; otherwise every further call fails.
//! Every operation has a client-side timeout, so a silently dead connection
//! cannot hold the caller.

use crate::journal::{Journal, Record, Recovered, Snapshot};
use sqlx::{Connection, PgConnection, Row};
use std::{io, sync::mpsc as std_mpsc, thread, time::Duration};

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS cems_journal (
        stream text NOT NULL,
        n bigint NOT NULL CHECK (n > 0),
        body json NOT NULL,
        PRIMARY KEY (stream, n)
    )",
    "CREATE TABLE IF NOT EXISTS cems_journal_snapshot (
        stream text PRIMARY KEY,
        n bigint NOT NULL CHECK (n >= 0),
        state json NOT NULL
    )",
];

enum Op {
    Append(Box<Record>),
    Recover,
    Checkpoint(Box<Snapshot>),
}

enum Reply {
    Unit(io::Result<()>),
    Recovered(Box<io::Result<Recovered>>),
}

type Request = (Op, std_mpsc::SyncSender<Reply>);

/// Journal stored in PostgreSQL. Several streams can share one database.
pub struct PgJournal {
    tx: std_mpsc::Sender<Request>,
}

impl std::fmt::Debug for PgJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgJournal").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct PgJournalConfig {
    /// `postgres://...` connection URL.
    pub url: String,
    /// Journal stream name (one per runtime).
    pub stream: String,
    /// Connect and append timeout (client side; a dead connection cannot
    /// hold the caller longer than this).
    pub timeout: Duration,
    /// Timeout for `recover` and `checkpoint` (whole-state reads and writes).
    pub bulk_timeout: Duration,
    /// Exit the process when the journal holds a record the caller saw fail
    /// (state diverged; only a restart and replay can fix it). Default true.
    pub fail_stop: bool,
}

impl PgJournalConfig {
    pub fn new(url: impl Into<String>, stream: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            stream: stream.into(),
            timeout: Duration::from_secs(5),
            bulk_timeout: Duration::from_secs(120),
            fail_stop: true,
        }
    }
}

impl PgJournal {
    /// Connects, creates the tables if missing and takes the stream lock.
    /// Fails if another process holds the stream.
    pub fn open(cfg: PgJournalConfig) -> io::Result<Self> {
        let (tx, rx) = std_mpsc::channel::<Request>();
        let (ready_tx, ready_rx) = std_mpsc::sync_channel::<io::Result<()>>(1);
        thread::Builder::new()
            .name(format!("cems-journal-{}", cfg.stream))
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                rt.block_on(async move {
                    let mut w = Worker {
                        cfg,
                        conn: None,
                        unresolved: None,
                        pid: None,
                        poisoned: None,
                    };
                    match w.connect().await {
                        Ok(()) => {
                            let _ = ready_tx.send(Ok(()));
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(e));
                            return;
                        }
                    }
                    while let Ok((op, reply)) = rx.recv() {
                        let short = w.cfg.timeout;
                        let bulk = w.cfg.bulk_timeout;
                        let r =
                            match op {
                                Op::Append(rec) => {
                                    let n = rec.n;
                                    let body = serde_json::to_string(&*rec).unwrap_or_default();
                                    match tokio::time::timeout(short, w.append(&rec)).await {
                                        Ok(r) => Reply::Unit(r),
                                        Err(_) => {
                                            // Outcome unknown: resolve before the next call.
                                            w.conn = None;
                                            w.unresolved = Some((n, body));
                                            Reply::Unit(Err(io::Error::new(
                                                io::ErrorKind::TimedOut,
                                                "postgres journal append timed out",
                                            )))
                                        }
                                    }
                                }
                                Op::Recover => Reply::Recovered(Box::new(
                                    match tokio::time::timeout(bulk, w.recover()).await {
                                        Ok(r) => r,
                                        Err(_) => {
                                            w.conn = None;
                                            Err(io::Error::new(
                                                io::ErrorKind::TimedOut,
                                                "postgres journal recover timed out",
                                            ))
                                        }
                                    },
                                )),
                                Op::Checkpoint(s) => Reply::Unit(
                                    match tokio::time::timeout(bulk, w.checkpoint(&s)).await {
                                        Ok(r) => r,
                                        Err(_) => {
                                            w.conn = None;
                                            Err(io::Error::new(
                                                io::ErrorKind::TimedOut,
                                                "postgres journal checkpoint timed out",
                                            ))
                                        }
                                    },
                                ),
                            };
                        if let (Some(msg), true) = (&w.poisoned, w.cfg.fail_stop) {
                            eprintln!("cems journal: {msg}; exiting for replay");
                            std::process::exit(70);
                        }
                        let _ = reply.send(r);
                    }
                    if let Some(c) = w.conn.take() {
                        let _ = c.close().await;
                    }
                });
            })?;
        ready_rx
            .recv()
            .map_err(|_| io::Error::other("journal thread exited"))??;
        Ok(Self { tx })
    }

    fn call(&self, op: Op) -> io::Result<Reply> {
        let (tx, rx) = std_mpsc::sync_channel(1);
        self.tx
            .send((op, tx))
            .map_err(|_| io::Error::other("journal thread exited"))?;
        rx.recv()
            .map_err(|_| io::Error::other("journal thread exited"))
    }
}

impl Journal for PgJournal {
    fn append(&mut self, record: &Record) -> io::Result<()> {
        match self.call(Op::Append(Box::new(record.clone())))? {
            Reply::Unit(r) => r,
            Reply::Recovered(_) => unreachable!(),
        }
    }

    fn recover(&mut self) -> io::Result<Recovered> {
        match self.call(Op::Recover)? {
            Reply::Recovered(r) => *r,
            Reply::Unit(_) => unreachable!(),
        }
    }

    fn checkpoint(&mut self, snapshot: &Snapshot) -> io::Result<()> {
        match self.call(Op::Checkpoint(Box::new(snapshot.clone())))? {
            Reply::Unit(r) => r,
            Reply::Recovered(_) => unreachable!(),
        }
    }
}

struct Worker {
    cfg: PgJournalConfig,
    conn: Option<PgConnection>,
    /// Record whose append outcome is unknown (the caller saw `Err`).
    unresolved: Option<(u64, String)>,
    /// Set once the journal holds a record the caller believes failed.
    poisoned: Option<String>,
    /// Server pid of the current (or last dropped) connection. A connection
    /// dropped on a client timeout may live on server side holding the stream
    /// lock (and a pending INSERT) until TCP keepalive notices; the next
    /// connect terminates it and waits, so its outcome is final before
    /// `resolve` looks.
    pid: Option<i32>,
}

fn db_err(e: sqlx::Error) -> io::Error {
    io::Error::other(format!("postgres journal: {e}"))
}

async fn try_lock(c: &mut PgConnection, stream: &str) -> io::Result<bool> {
    sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended('cems_journal:' || $1, 0))")
        .bind(stream)
        .fetch_one(c)
        .await
        .map_err(db_err)
}

fn to_i64(n: u64) -> io::Result<i64> {
    i64::try_from(n).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "n out of range"))
}

impl Worker {
    async fn connect(&mut self) -> io::Result<()> {
        self.conn = None;
        let mut c = tokio::time::timeout(self.cfg.timeout, PgConnection::connect(&self.cfg.url))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "postgres journal connect"))?
            .map_err(db_err)?;
        sqlx::query("SET synchronous_commit = on")
            .execute(&mut c)
            .await
            .map_err(db_err)?;
        for ddl in SCHEMA {
            // Concurrent first starts may race on CREATE; the loser retries once.
            if sqlx::query(ddl).execute(&mut c).await.is_err() {
                sqlx::query(ddl).execute(&mut c).await.map_err(db_err)?;
            }
        }
        let stale = self.pid.take();
        let mut locked = try_lock(&mut c, &self.cfg.stream).await?;
        if !locked && let Some(old) = stale {
            // Our own earlier session; end it (waits up to 5 s for it to exit).
            let _: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1, 5000)")
                .bind(old)
                .fetch_one(&mut c)
                .await
                .map_err(db_err)?;
            locked = try_lock(&mut c, &self.cfg.stream).await?;
        }
        if !locked {
            self.pid = stale;
            let _ = c.close().await;
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "journal stream {:?} is held by another process",
                    self.cfg.stream
                ),
            ));
        }
        self.pid = Some(
            sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut c)
                .await
                .map_err(db_err)?,
        );
        self.conn = Some(c);
        Ok(())
    }

    async fn conn(&mut self) -> io::Result<&mut PgConnection> {
        if self.conn.is_none() {
            self.connect().await?;
        }
        Ok(self.conn.as_mut().expect("connected"))
    }

    async fn body_at(&mut self, n: u64) -> io::Result<Option<String>> {
        let stream = self.cfg.stream.clone();
        let n = to_i64(n)?;
        let c = self.conn().await?;
        sqlx::query_scalar::<_, String>(
            "SELECT body::text FROM cems_journal WHERE stream = $1 AND n = $2",
        )
        .bind(stream)
        .bind(n)
        .fetch_optional(c)
        .await
        .map_err(db_err)
    }

    /// Resolves an earlier append whose outcome was unknown.
    async fn resolve(&mut self) -> io::Result<()> {
        if let Some(msg) = &self.poisoned {
            return Err(io::Error::other(msg.clone()));
        }
        let Some((n, _)) = self.unresolved.clone() else {
            return Ok(());
        };
        match self.body_at(n).await {
            Ok(None) => {
                self.unresolved = None;
                Ok(())
            }
            Ok(Some(_)) => {
                let msg = format!(
                    "journal record {n} was committed after the append reported failure; restart required"
                );
                self.poisoned = Some(msg.clone());
                Err(io::Error::other(msg))
            }
            Err(e) => {
                self.conn = None;
                Err(e)
            }
        }
    }

    async fn append(&mut self, record: &Record) -> io::Result<()> {
        self.resolve().await?;
        let body = serde_json::to_string(record).map_err(io::Error::other)?;
        let n = to_i64(record.n)?;
        let stream = self.cfg.stream.clone();
        let insert = match self.conn().await {
            Ok(c) => {
                sqlx::query("INSERT INTO cems_journal (stream, n, body) VALUES ($1, $2, $3::json)")
                    .bind(&stream)
                    .bind(n)
                    .bind(&body)
                    .execute(c)
                    .await
                    .map(|_| ())
                    .map_err(Some)
            }
            Err(e) => {
                // Not connected: nothing was sent, the record is not written.
                return Err(e);
            }
        };
        let err = match insert {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        let unique = matches!(
            &err,
            Some(sqlx::Error::Database(d)) if d.code().as_deref() == Some("23505")
        );
        if !unique {
            // Outcome unknown: reconnect and look.
            self.conn = None;
        }
        match self.body_at(record.n).await {
            Ok(Some(existing)) if existing == body => Ok(()),
            Ok(Some(_)) => {
                // Memory and journal disagree on an acknowledged position.
                let msg = format!(
                    "journal record {} already holds a different input; restart required",
                    record.n
                );
                self.poisoned = Some(msg.clone());
                Err(io::Error::new(io::ErrorKind::InvalidData, msg))
            }
            Ok(None) => Err(err
                .map(db_err)
                .unwrap_or_else(|| io::Error::other("append failed"))),
            Err(e) => {
                self.conn = None;
                self.unresolved = Some((record.n, body));
                Err(e)
            }
        }
    }

    async fn recover(&mut self) -> io::Result<Recovered> {
        self.resolve().await?;
        let stream = self.cfg.stream.clone();
        let c = self.conn().await?;
        let snap: Option<String> =
            sqlx::query_scalar("SELECT state::text FROM cems_journal_snapshot WHERE stream = $1")
                .bind(&stream)
                .fetch_optional(&mut *c)
                .await
                .map_err(db_err)?;
        let snap_n: Option<i64> =
            sqlx::query_scalar("SELECT n FROM cems_journal_snapshot WHERE stream = $1")
                .bind(&stream)
                .fetch_optional(&mut *c)
                .await
                .map_err(db_err)?;
        let snapshot = match (snap, snap_n) {
            (Some(state), Some(n)) => Some(Snapshot {
                n: u64::try_from(n).map_err(io::Error::other)?,
                state: serde_json::from_str(&state).map_err(io::Error::other)?,
            }),
            _ => None,
        };
        let floor = snapshot.as_ref().map(|s| s.n).unwrap_or(0);
        let rows = sqlx::query(
            "SELECT n, body::text AS body FROM cems_journal WHERE stream = $1 AND n > $2 ORDER BY n",
        )
        .bind(&stream)
        .bind(to_i64(floor)?)
        .fetch_all(&mut *c)
        .await
        .map_err(db_err)?;
        let mut records = Vec::with_capacity(rows.len());
        for (expect, row) in (floor + 1..).zip(rows) {
            let n: i64 = row.try_get("n").map_err(db_err)?;
            let body: String = row.try_get("body").map_err(db_err)?;
            let rec: Record = serde_json::from_str(&body).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("journal record {n}: {e}"),
                )
            })?;
            if rec.n != expect || i64::try_from(rec.n).ok() != Some(n) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("journal gap: expected record {expect}, found {n}"),
                ));
            }
            records.push(rec);
        }
        Ok(Recovered { snapshot, records })
    }

    async fn checkpoint(&mut self, snapshot: &Snapshot) -> io::Result<()> {
        self.resolve().await?;
        let stream = self.cfg.stream.clone();
        let state = serde_json::to_string(&snapshot.state).map_err(io::Error::other)?;
        let n = to_i64(snapshot.n)?;
        let c = self.conn().await?;
        let res: Result<(), sqlx::Error> = async {
            let mut tx = c.begin().await?;
            let written = sqlx::query(
                "INSERT INTO cems_journal_snapshot (stream, n, state) VALUES ($1, $2, $3::json)
                 ON CONFLICT (stream) DO UPDATE SET n = EXCLUDED.n, state = EXCLUDED.state
                 WHERE cems_journal_snapshot.n <= EXCLUDED.n",
            )
            .bind(&stream)
            .bind(n)
            .bind(&state)
            .execute(&mut *tx)
            .await?;
            if written.rows_affected() != 1 {
                // A newer snapshot is already stored: keep the records.
                return tx.rollback().await;
            }
            sqlx::query("DELETE FROM cems_journal WHERE stream = $1 AND n <= $2")
                .bind(&stream)
                .bind(n)
                .execute(&mut *tx)
                .await?;
            tx.commit().await
        }
        .await;
        // A failed checkpoint is harmless (the records stay); just reconnect next time.
        res.map_err(|e| {
            self.conn = None;
            db_err(e)
        })
    }
}
