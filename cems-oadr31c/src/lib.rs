// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! OpenADR3.1C, the C-EMS extension profile of OpenADR 3.1 (`openadr31c-v1`).
//!
//! OpenADR is a trademark of the OpenADR Alliance. OpenADR3.1C is not an
//! OpenADR Alliance release and is not certified by the Alliance.
//!
//! Protocol level only: payload dictionary (C1-C6), `x-cems:` targets,
//! command envelope validation, receipts, station cap precedence, the VTN
//! per-event wire state machine with monotonic timers and a write-ahead
//! journal, webhook delivery policy, and the VEN fail-safe state machine.
//! No allocation or market logic lives here.

pub mod cap;
pub mod command;
pub mod dictionary;
mod dictionary_gen;
pub mod duration;
pub mod engine;
pub mod journal;
#[cfg(feature = "postgres")]
pub mod journal_pg;
pub mod profile;
pub mod receipt;
pub mod runtime;
pub mod target;
pub mod ven;
pub mod webhook;
pub mod wire_state;
