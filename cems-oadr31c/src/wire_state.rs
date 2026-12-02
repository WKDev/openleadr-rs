// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Per-event wire state machine kept by the VTN for command and cap events
//! (spec §14.3): issued -> notified -> receipts (monotonic seq) -> terminal -> purged.
//!
//! Every (state, input) pair is handled by an explicit `match` without a
//! wildcard arm, so adding a state or an input is a compile error until all
//! transitions are decided.

use crate::receipt::{ReasonCode, ReceiptState};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActiveReceipt {
    Accepted,
    Clamped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminalCause {
    /// VEN receipt REJECTED / EXPIRED / SUPERSEDED / CANCELLED.
    Receipt(ReceiptState, Option<ReasonCode>),
    /// The VTN's own deadline timer elapsed before a terminal receipt.
    DeadlineElapsed,
    /// The BL deleted the event.
    Deleted,
    /// The BL issued a command with `X_CEMS_SUPERSEDES` pointing here.
    SupersededBy(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum WireState {
    Issued,
    Notified {
        last_seq: u32,
    },
    Active {
        receipt: ActiveReceipt,
        last_seq: u32,
        applied_kw: Option<f64>,
    },
    Terminal {
        cause: TerminalCause,
        last_seq: u32,
    },
    Purged {
        last_seq: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum WireInput {
    Notified,
    Receipt {
        seq: u32,
        state: ReceiptState,
        applied_kw: Option<f64>,
        reason: Option<ReasonCode>,
    },
    DeadlineElapsed,
    Deleted,
    SupersededBy(String),
    RetentionElapsed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignored {
    AlreadyNotified,
    StaleSeq,
    AfterTerminal,
    NotTerminal,
    Purged,
}

impl WireState {
    /// Progress rank; never decreases.
    pub fn rank(&self) -> u8 {
        match self {
            Self::Issued => 0,
            Self::Notified { .. } => 1,
            Self::Active { .. } => 2,
            Self::Terminal { .. } => 3,
            Self::Purged { .. } => 4,
        }
    }

    pub fn last_seq(&self) -> u32 {
        match self {
            Self::Issued => 0,
            Self::Notified { last_seq }
            | Self::Active { last_seq, .. }
            | Self::Terminal { last_seq, .. }
            | Self::Purged { last_seq } => *last_seq,
        }
    }

    pub fn is_terminal(&self) -> bool {
        match self {
            Self::Issued | Self::Notified { .. } | Self::Active { .. } => false,
            Self::Terminal { .. } | Self::Purged { .. } => true,
        }
    }

    fn on_receipt(
        last_seq: u32,
        seq: u32,
        state: ReceiptState,
        applied_kw: Option<f64>,
        reason: Option<ReasonCode>,
    ) -> Result<Self, Ignored> {
        if seq <= last_seq {
            return Err(Ignored::StaleSeq);
        }
        Ok(match state {
            ReceiptState::Accepted => Self::Active {
                receipt: ActiveReceipt::Accepted,
                last_seq: seq,
                applied_kw,
            },
            ReceiptState::Clamped => Self::Active {
                receipt: ActiveReceipt::Clamped,
                last_seq: seq,
                applied_kw,
            },
            ReceiptState::Rejected
            | ReceiptState::Expired
            | ReceiptState::Superseded
            | ReceiptState::Cancelled => Self::Terminal {
                cause: TerminalCause::Receipt(state, reason),
                last_seq: seq,
            },
        })
    }

    fn end(last_seq: u32, cause: TerminalCause) -> Self {
        Self::Terminal { cause, last_seq }
    }

    /// Pure transition function.
    pub fn step(&self, input: &WireInput) -> Result<WireState, Ignored> {
        use WireInput as I;
        match self {
            Self::Issued => match input {
                I::Notified => Ok(Self::Notified { last_seq: 0 }),
                I::Receipt {
                    seq,
                    state,
                    applied_kw,
                    reason,
                } => Self::on_receipt(0, *seq, *state, *applied_kw, *reason),
                I::DeadlineElapsed => Ok(Self::end(0, TerminalCause::DeadlineElapsed)),
                I::Deleted => Ok(Self::end(0, TerminalCause::Deleted)),
                I::SupersededBy(by) => Ok(Self::end(0, TerminalCause::SupersededBy(by.clone()))),
                I::RetentionElapsed => Err(Ignored::NotTerminal),
            },
            Self::Notified { last_seq } => match input {
                I::Notified => Err(Ignored::AlreadyNotified),
                I::Receipt {
                    seq,
                    state,
                    applied_kw,
                    reason,
                } => Self::on_receipt(*last_seq, *seq, *state, *applied_kw, *reason),
                I::DeadlineElapsed => Ok(Self::end(*last_seq, TerminalCause::DeadlineElapsed)),
                I::Deleted => Ok(Self::end(*last_seq, TerminalCause::Deleted)),
                I::SupersededBy(by) => Ok(Self::end(
                    *last_seq,
                    TerminalCause::SupersededBy(by.clone()),
                )),
                I::RetentionElapsed => Err(Ignored::NotTerminal),
            },
            Self::Active { last_seq, .. } => match input {
                I::Notified => Err(Ignored::AlreadyNotified),
                I::Receipt {
                    seq,
                    state,
                    applied_kw,
                    reason,
                } => Self::on_receipt(*last_seq, *seq, *state, *applied_kw, *reason),
                I::DeadlineElapsed => Ok(Self::end(*last_seq, TerminalCause::DeadlineElapsed)),
                I::Deleted => Ok(Self::end(*last_seq, TerminalCause::Deleted)),
                I::SupersededBy(by) => Ok(Self::end(
                    *last_seq,
                    TerminalCause::SupersededBy(by.clone()),
                )),
                I::RetentionElapsed => Err(Ignored::NotTerminal),
            },
            Self::Terminal { last_seq, .. } => match input {
                I::Notified
                | I::Receipt { .. }
                | I::DeadlineElapsed
                | I::Deleted
                | I::SupersededBy(_) => Err(Ignored::AfterTerminal),
                I::RetentionElapsed => Ok(Self::Purged {
                    last_seq: *last_seq,
                }),
            },
            Self::Purged { .. } => match input {
                I::Notified
                | I::Receipt { .. }
                | I::DeadlineElapsed
                | I::Deleted
                | I::SupersededBy(_)
                | I::RetentionElapsed => Err(Ignored::Purged),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn receipt(seq: u32, state: ReceiptState) -> WireInput {
        WireInput::Receipt {
            seq,
            state,
            applied_kw: Some(1.0),
            reason: None,
        }
    }

    #[test]
    fn vtn05_regressing_seq_and_post_terminal_are_ignored() {
        let s = WireState::Issued.step(&WireInput::Notified).unwrap();
        let s = s.step(&receipt(2, ReceiptState::Clamped)).unwrap();
        assert_eq!(
            s.step(&receipt(1, ReceiptState::Accepted)),
            Err(Ignored::StaleSeq)
        );
        let t = s.step(&receipt(3, ReceiptState::Expired)).unwrap();
        assert!(t.is_terminal());
        assert_eq!(
            t.step(&receipt(4, ReceiptState::Accepted)),
            Err(Ignored::AfterTerminal)
        );
        assert_eq!(
            t.step(&WireInput::DeadlineElapsed),
            Err(Ignored::AfterTerminal)
        );
        let p = t.step(&WireInput::RetentionElapsed).unwrap();
        assert_eq!(p, WireState::Purged { last_seq: 3 });
    }

    #[test]
    fn retention_only_after_terminal() {
        assert_eq!(
            WireState::Issued.step(&WireInput::RetentionElapsed),
            Err(Ignored::NotTerminal)
        );
    }

    fn arb_input() -> impl Strategy<Value = WireInput> {
        let state = prop_oneof![
            Just(ReceiptState::Accepted),
            Just(ReceiptState::Clamped),
            Just(ReceiptState::Rejected),
            Just(ReceiptState::Expired),
            Just(ReceiptState::Superseded),
            Just(ReceiptState::Cancelled),
        ];
        prop_oneof![
            Just(WireInput::Notified),
            (0u32..8, state).prop_map(|(seq, state)| WireInput::Receipt {
                seq,
                state,
                applied_kw: None,
                reason: None
            }),
            Just(WireInput::DeadlineElapsed),
            Just(WireInput::Deleted),
            Just(WireInput::SupersededBy("e2".into())),
            Just(WireInput::RetentionElapsed),
        ]
    }

    proptest! {
        /// Arbitrary orders of notifications, receipts and deadlines: no
        /// regression, no change after terminal (except purge), seq monotone.
        #[test]
        fn invariants_hold(inputs in proptest::collection::vec(arb_input(), 0..40)) {
            let mut s = WireState::Issued;
            let mut terminal_cause: Option<TerminalCause> = None;
            for i in &inputs {
                if let Ok(n) = s.step(i) {
                    prop_assert!(n.rank() >= s.rank());
                    prop_assert!(n.last_seq() >= s.last_seq());
                    if let WireInput::Receipt { seq, .. } = i { prop_assert!(*seq > s.last_seq()); }
                    if let Some(c) = &terminal_cause {
                        // Once terminal only a purge may follow, keeping the seq.
                        let purged = matches!(n, WireState::Purged { .. });
                        prop_assert!(purged);
                        prop_assert_eq!(n.last_seq(), s.last_seq());
                        let _ = c;
                    }
                    if let WireState::Terminal { cause, .. } = &n { terminal_cause = Some(cause.clone()); }
                    s = n;
                } else if s.is_terminal() {
                    prop_assert!(s.is_terminal());
                }
            }
        }

        /// The machine is deterministic: replaying the same inputs gives the same state.
        #[test]
        fn deterministic_replay(inputs in proptest::collection::vec(arb_input(), 0..40)) {
            let run = |inputs: &[WireInput]| inputs.iter().fold(WireState::Issued, |s, i| s.step(i).unwrap_or(s));
            prop_assert_eq!(run(&inputs), run(&inputs));
        }
    }
}
