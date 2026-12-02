// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Station cap precedence (spec §6A.2): caps always beat EVSE setpoints, and
//! several caps on one station combine per direction by taking the minimum.

use serde::{Deserialize, Serialize};

/// Effective cap of one station. `None` = no cap in that direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct EffectiveCap {
    pub import_kw: Option<f64>,
    pub export_kw: Option<f64>,
}

impl EffectiveCap {
    pub fn is_unbounded(&self) -> bool {
        self.import_kw.is_none() && self.export_kw.is_none()
    }
}

/// Minimum per direction over all active caps (priority is not used).
pub fn effective<I>(caps: I) -> EffectiveCap
where
    I: IntoIterator<Item = (Option<f64>, Option<f64>)>,
{
    let min = |a: Option<f64>, b: Option<f64>| match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    };
    caps.into_iter()
        .fold(EffectiveCap::default(), |acc, (i, e)| EffectiveCap {
            import_kw: min(acc.import_kw, i),
            export_kw: min(acc.export_kw, e),
        })
}

/// Result of fitting one EVSE setpoint under the station cap.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CapFit {
    /// Setpoint fits unchanged.
    Fits,
    /// Reduced to `applied_kw` (same direction, smaller magnitude). Receipt CLAMPED, detail STATION_CAP.
    Clamped { applied_kw: f64 },
    /// No headroom left in the setpoint direction. Receipt REJECTED STATION_CAP.
    NoHeadroom,
}

/// Fits `setpoint_kw` (GEN_POSITIVE) for one EVSE given the sum of every
/// other EVSE of the station (`others_kw`, GEN_POSITIVE, commanded and natural).
///
/// EV total = others + setpoint must satisfy `-import <= total <= export`.
/// No `max(0.5, 5%)` tolerance applies to cap clamps (§6A.5).
pub fn fit_setpoint(setpoint_kw: f64, others_kw: f64, cap: EffectiveCap) -> CapFit {
    if setpoint_kw == 0.0 {
        return CapFit::Fits;
    }
    let lower = cap.import_kw.map(|i| -i - others_kw);
    let upper = cap.export_kw.map(|e| e - others_kw);
    if setpoint_kw < 0.0 {
        match lower {
            Some(lb) if setpoint_kw < lb => {
                if lb < 0.0 {
                    CapFit::Clamped { applied_kw: lb }
                } else {
                    CapFit::NoHeadroom
                }
            }
            _ => CapFit::Fits,
        }
    } else {
        match upper {
            Some(ub) if setpoint_kw > ub => {
                if ub > 0.0 {
                    CapFit::Clamped { applied_kw: ub }
                } else {
                    CapFit::NoHeadroom
                }
            }
            _ => CapFit::Fits,
        }
    }
}

/// Headroom that a flexibility offer must reflect while a cap is active
/// (§6A.2 "유연성 반영"): `(charge_headroom, discharge_headroom)` magnitudes.
pub fn headroom(uncontrolled_kw: f64, cap: EffectiveCap) -> (Option<f64>, Option<f64>) {
    (
        cap.import_kw.map(|i| (i + uncontrolled_kw).max(0.0)),
        cap.export_kw.map(|e| (e - uncontrolled_kw).max(0.0)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn cap_v05_minimum_per_direction() {
        let e = effective([
            (Some(40.0), None),
            (Some(30.0), Some(5.0)),
            (None, Some(10.0)),
        ]);
        assert_eq!(
            e,
            EffectiveCap {
                import_kw: Some(30.0),
                export_kw: Some(5.0)
            }
        );
        assert!(effective(std::iter::empty()).is_unbounded());
    }

    #[test]
    fn cap_v03_and_v04() {
        let cap = EffectiveCap {
            import_kw: Some(40.0),
            export_kw: Some(0.0),
        };
        // others draw 29 kW; -22 would make -51 -> clamp to -11 (spec §6A.7 example).
        assert_eq!(
            fit_setpoint(-22.0, -29.0, cap),
            CapFit::Clamped { applied_kw: -11.0 }
        );
        // others already at the cap: no headroom.
        assert_eq!(fit_setpoint(-5.0, -40.0, cap), CapFit::NoHeadroom);
        // export cap 0 = no back-feed.
        assert_eq!(fit_setpoint(3.0, 0.0, cap), CapFit::NoHeadroom);
        // stop always fits.
        assert_eq!(fit_setpoint(0.0, -100.0, cap), CapFit::Fits);
        assert_eq!(fit_setpoint(-10.0, -10.0, cap), CapFit::Fits);
    }

    proptest! {
        /// After fitting, the EV total is within the cap, the direction is kept
        /// and the magnitude never grows.
        #[test]
        fn fit_respects_cap(sp in -50.0f64..50.0, others in -80.0f64..80.0,
                            imp in proptest::option::of(0.0f64..100.0),
                            exp in proptest::option::of(0.0f64..100.0)) {
            let cap = EffectiveCap { import_kw: imp, export_kw: exp };
            match fit_setpoint(sp, others, cap) {
                CapFit::Fits => {
                    if let (true, Some(i)) = (sp < 0.0, imp) { prop_assert!(others + sp >= -i - 1e-9); }
                    if let (true, Some(e)) = (sp > 0.0, exp) { prop_assert!(others + sp <= e + 1e-9); }
                }
                CapFit::Clamped { applied_kw } => {
                    prop_assert!(applied_kw.signum() == sp.signum());
                    prop_assert!(applied_kw.abs() < sp.abs());
                    let total = others + applied_kw;
                    if let (true, Some(i)) = (sp < 0.0, imp) { prop_assert!(total >= -i - 1e-9); }
                    if let (true, Some(e)) = (sp > 0.0, exp) { prop_assert!(total <= e + 1e-9); }
                }
                CapFit::NoHeadroom => prop_assert!(sp != 0.0),
            }
        }

        #[test]
        fn effective_is_order_independent(mut caps in proptest::collection::vec(
            (proptest::option::of(0.0f64..100.0), proptest::option::of(0.0f64..100.0)), 0..6)) {
            let a = effective(caps.clone());
            caps.reverse();
            prop_assert_eq!(a, effective(caps.clone()));
            for (i, e) in caps {
                if let Some(i) = i { prop_assert!(a.import_kw.unwrap() <= i); }
                if let Some(e) = e { prop_assert!(a.export_kw.unwrap() <= e); }
            }
        }
    }
}
