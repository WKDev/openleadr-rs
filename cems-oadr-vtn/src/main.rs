// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! `cems-vtn`: OpenADR3.1C gateway in front of a 3.1 VTN.
//!
//! Environment:
//! - `CEMS_LISTEN` (default `0.0.0.0:8080`)
//! - `CEMS_UPSTREAM` 3.1 VTN base URL (required)
//! - `CEMS_PUBLIC_URL` public base URL of this gateway (required)
//! - `CEMS_JOURNAL_DIR` journal directory (default `./cems-journal`)
//! - `CEMS_JOURNAL_URL` `postgres://...` journal instead of the directory
//!   (feature `postgres`); `CEMS_JOURNAL_STREAM` stream name (default `vtn`)
//! - `CEMS_IDP_TOKEN_URL` IdP token endpoint (3.0.1 `/auth/token` relay, service auth)
//! - `CEMS_SERVICE_CLIENT_ID`, `CEMS_SERVICE_CLIENT_SECRET` gateway's own client
//! - `CEMS_BASE_VERSIONS` e.g. `3.1.0,3.0.1` (default both)

use cems_oadr_vtn::{Gateway, GatewayConfig, ServiceAuth};
use cems_oadr31c::{
    journal::FileJournal,
    profile::BaseVersion,
    runtime::{RuntimeConfig, SystemWall, VtnRuntime},
};
use std::{env, sync::Arc};

fn var(k: &str) -> Option<String> {
    env::var(k).ok().filter(|v| !v.is_empty())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let upstream = var("CEMS_UPSTREAM").ok_or("CEMS_UPSTREAM is required")?;
    let public = var("CEMS_PUBLIC_URL").ok_or("CEMS_PUBLIC_URL is required")?;
    let mut cfg = GatewayConfig::new(upstream, public);
    cfg.idp_token_url = var("CEMS_IDP_TOKEN_URL");
    if let (Some(url), Some(id), Some(secret)) = (
        var("CEMS_IDP_TOKEN_URL"),
        var("CEMS_SERVICE_CLIENT_ID"),
        var("CEMS_SERVICE_CLIENT_SECRET"),
    ) {
        cfg.service = Some(ServiceAuth {
            token_url: url,
            client_id: id,
            client_secret: secret,
        });
    }
    if let Some(v) = var("CEMS_BASE_VERSIONS") {
        cfg.supported = v
            .split(',')
            .filter_map(|s| BaseVersion::parse(s.trim()))
            .collect();
    }
    let (runtime, effects) = if let Some(url) = var("CEMS_JOURNAL_URL") {
        #[cfg(feature = "postgres")]
        {
            use cems_oadr31c::journal_pg::{PgJournal, PgJournalConfig};
            let stream = var("CEMS_JOURNAL_STREAM").unwrap_or_else(|| "vtn".into());
            let journal = PgJournal::open(PgJournalConfig::new(url, stream))?;
            VtnRuntime::start(journal, Arc::new(SystemWall), RuntimeConfig::default())?
        }
        #[cfg(not(feature = "postgres"))]
        {
            let _ = url;
            return Err("CEMS_JOURNAL_URL needs the postgres feature".into());
        }
    } else {
        let journal =
            FileJournal::open(var("CEMS_JOURNAL_DIR").unwrap_or_else(|| "./cems-journal".into()))?;
        VtnRuntime::start(journal, Arc::new(SystemWall), RuntimeConfig::default())?
    };
    let gw = Gateway::start(cfg, runtime, effects).await?;
    let listen = var("CEMS_LISTEN").unwrap_or_else(|| "0.0.0.0:8080".into());
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!(%listen, "cems-vtn listening");
    axum::serve(listener, gw.router()).await?;
    Ok(())
}
