// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Webhook delivery policy (spec §8.2, ADR "전달 결정성"): bounded queue,
//! fixed backoff schedule with a cap on attempts, and the same notification
//! id on every retry. Pure; the HTTP sender lives in the gateway crate.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

pub type Tick = Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Delay before attempt k+1 after a failed attempt k (fixed schedule).
    pub backoff: Vec<Duration>,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            backoff: [1, 2, 4, 8, 16, 30, 30, 30]
                .iter()
                .map(|s| Duration::from_secs(*s))
                .collect(),
        }
    }
}

impl RetryPolicy {
    pub fn max_attempts(&self) -> usize {
        self.backoff.len() + 1
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub key: DeliveryKey,
    pub callback_url: String,
    pub bearer_token: Option<String>,
    pub body: Vec<u8>,
    pub attempts: usize,
}

/// Identity of one delivery: the same notification to one subscription.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryKey {
    pub notification_id: String,
    pub subscription_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QueueError {
    #[error("delivery queue full")]
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    Retry { at: Tick },
    GaveUp,
}

#[derive(Debug, Clone)]
pub struct DeliveryQueue {
    policy: RetryPolicy,
    capacity: usize,
    items: BTreeMap<DeliveryKey, Delivery>,
    due: BTreeSet<(Tick, DeliveryKey)>,
    in_flight: BTreeSet<DeliveryKey>,
    pub delivered: u64,
    pub gave_up: u64,
    pub rejected_full: u64,
}

impl DeliveryQueue {
    pub fn new(policy: RetryPolicy, capacity: usize) -> Self {
        Self {
            policy,
            capacity,
            items: BTreeMap::new(),
            due: BTreeSet::new(),
            in_flight: BTreeSet::new(),
            delivered: 0,
            gave_up: 0,
            rejected_full: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Enqueues a delivery due now. Duplicate keys are ignored (idempotent).
    pub fn enqueue(&mut self, d: Delivery, now: Tick) -> Result<(), QueueError> {
        if self.items.contains_key(&d.key) {
            return Ok(());
        }
        if self.items.len() >= self.capacity {
            self.rejected_full += 1;
            return Err(QueueError::Full);
        }
        self.due.insert((now, d.key.clone()));
        self.items.insert(d.key.clone(), d);
        Ok(())
    }

    pub fn next_due(&self) -> Option<Tick> {
        self.due.first().map(|(t, _)| *t)
    }

    /// Takes every delivery due at `now` for sending.
    pub fn take_due(&mut self, now: Tick) -> Vec<Delivery> {
        let mut out = Vec::new();
        while let Some((t, k)) = self.due.first().cloned() {
            if t > now {
                break;
            }
            self.due.remove(&(t, k.clone()));
            if let Some(d) = self.items.get_mut(&k) {
                d.attempts += 1;
                self.in_flight.insert(k);
                out.push(d.clone());
            }
        }
        out
    }

    /// Records the result of one attempt.
    pub fn complete(&mut self, key: &DeliveryKey, ok: bool, now: Tick) -> Outcome {
        self.in_flight.remove(key);
        let Some(d) = self.items.get(key) else {
            return Outcome::GaveUp;
        };
        if ok {
            self.items.remove(key);
            self.delivered += 1;
            return Outcome::Delivered;
        }
        match self.policy.backoff.get(d.attempts - 1) {
            Some(delay) => {
                let at = now + *delay;
                self.due.insert((at, key.clone()));
                Outcome::Retry { at }
            }
            None => {
                self.items.remove(key);
                self.gave_up += 1;
                Outcome::GaveUp
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(n: &str) -> Delivery {
        Delivery {
            key: DeliveryKey {
                notification_id: n.into(),
                subscription_id: "s1".into(),
            },
            callback_url: "https://ven.example/cb".into(),
            bearer_token: None,
            body: b"{}".to_vec(),
            attempts: 0,
        }
    }

    #[test]
    fn mock_ven_outage_then_recovery_uses_fixed_backoff_and_same_id() {
        let policy = RetryPolicy {
            backoff: vec![Duration::from_secs(1), Duration::from_secs(2)],
        };
        let mut q = DeliveryQueue::new(policy, 10);
        q.enqueue(d("n1"), Tick::ZERO).unwrap();
        let mut now = Tick::ZERO;
        let mut sent_ids = Vec::new();
        // fail, fail, succeed
        for ok in [false, false, true] {
            let batch = q.take_due(now);
            assert_eq!(batch.len(), 1);
            sent_ids.push(batch[0].key.notification_id.clone());
            match q.complete(&batch[0].key, ok, now) {
                Outcome::Retry { at } => now = at,
                Outcome::Delivered => break,
                Outcome::GaveUp => panic!(),
            }
        }
        assert_eq!(now, Duration::from_secs(3));
        assert!(sent_ids.iter().all(|i| i == "n1"));
        assert_eq!(q.delivered, 1);
        assert!(q.is_empty());
    }

    #[test]
    fn gives_up_after_schedule_and_bounds_queue() {
        let policy = RetryPolicy {
            backoff: vec![Duration::from_secs(1)],
        };
        let mut q = DeliveryQueue::new(policy, 1);
        q.enqueue(d("n1"), Tick::ZERO).unwrap();
        assert_eq!(q.enqueue(d("n2"), Tick::ZERO), Err(QueueError::Full));
        assert_eq!(q.enqueue(d("n1"), Tick::ZERO), Ok(()));
        let b = q.take_due(Tick::ZERO);
        assert_eq!(
            q.complete(&b[0].key, false, Tick::ZERO),
            Outcome::Retry {
                at: Duration::from_secs(1)
            }
        );
        assert!(q.take_due(Duration::from_millis(999)).is_empty());
        let b = q.take_due(Duration::from_secs(1));
        assert_eq!(
            q.complete(&b[0].key, false, Duration::from_secs(1)),
            Outcome::GaveUp
        );
        assert_eq!(q.gave_up, 1);
        assert_eq!(q.rejected_full, 1);
    }
}
