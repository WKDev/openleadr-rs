// Copyright (c) 2026 C-EMS. Licensed under the Apache License 2.0.
//! Minimal ISO 8601 duration parsing for program rules and `intervalPeriod.duration`.
//!
//! Years and months are nominal (365 and 30 days); OpenADR uses them only for
//! the open-ended `P9999Y` convention.

use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid ISO 8601 duration: {0}")]
pub struct DurationError(pub String);

pub fn parse(s: &str) -> Result<Duration, DurationError> {
    let err = || DurationError(s.to_string());
    let rest = s.strip_prefix('P').ok_or_else(err)?;
    if rest.is_empty() {
        return Err(err());
    }
    let mut total_ms: u128 = 0;
    let mut in_time = false;
    let mut num = String::new();
    let mut saw_component = false;
    for c in rest.chars() {
        match c {
            'T' if !in_time && num.is_empty() => in_time = true,
            '0'..='9' | '.' | ',' => num.push(if c == ',' { '.' } else { c }),
            unit => {
                if num.is_empty() {
                    return Err(err());
                }
                let value: f64 = num.parse().map_err(|_| err())?;
                num.clear();
                let secs = match (in_time, unit) {
                    (false, 'Y') => 365.0 * 86_400.0,
                    (false, 'M') => 30.0 * 86_400.0,
                    (false, 'W') => 7.0 * 86_400.0,
                    (false, 'D') => 86_400.0,
                    (true, 'H') => 3_600.0,
                    (true, 'M') => 60.0,
                    (true, 'S') => 1.0,
                    _ => return Err(err()),
                };
                total_ms += (value * secs * 1000.0).round() as u128;
                saw_component = true;
            }
        }
    }
    if !num.is_empty() || !saw_component {
        return Err(err());
    }
    Ok(Duration::from_millis(total_ms as u64))
}

/// Formats as `PTnS` / `PTn.mmmS`, the shape the profile uses for rules.
pub fn format(d: Duration) -> String {
    let ms = d.as_millis();
    if ms.is_multiple_of(1000) {
        format!("PT{}S", ms / 1000)
    } else {
        format!("PT{}.{:03}S", ms / 1000, ms % 1000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_shapes() {
        assert_eq!(parse("PT120S").unwrap(), Duration::from_secs(120));
        assert_eq!(parse("PT1H").unwrap(), Duration::from_secs(3600));
        assert_eq!(parse("PT72H").unwrap(), Duration::from_secs(72 * 3600));
        assert_eq!(parse("PT30M").unwrap(), Duration::from_secs(1800));
        assert_eq!(parse("P1DT2H").unwrap(), Duration::from_secs(93_600));
        assert_eq!(parse("PT0.5S").unwrap(), Duration::from_millis(500));
        assert_eq!(parse("PT0S").unwrap(), Duration::ZERO);
        assert!(parse("P9999Y").is_ok());
        for bad in ["", "P", "PT", "T1S", "P1H", "PT1D", "PTS", "PT1"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn format_round_trips() {
        for ms in [0u64, 1000, 120_000, 1500] {
            let d = Duration::from_millis(ms);
            assert_eq!(parse(&format(d)).unwrap(), d);
        }
    }
}
