//! The editable escalation ladder: strike number → block duration.
//!
//! The configuration file ships a default ladder (`ladder.steps`, indexed by
//! strike). Administrators can replace it in Settings with an explicit table
//! of `(strike, duration)` rows — "from strike N, block for X minutes/hours/
//! days, or permanently". The table is stored as a JSON setting and expanded
//! into the dense per-strike vector the Rules Engine already understands, so
//! every `escalate` action without its own override applies the edited ladder.
//!
//! Saving bumps the rules version; the daemon recompiles within a second.

use serde::{Deserialize, Serialize};

use crate::config::{BlockDuration, Config};
use crate::db::Db;

/// Database settings key holding the edited ladder.
pub const SETTING_KEY: &str = "ladder.steps";

/// Largest strike number the editor accepts; the dense expansion is bounded
/// by it.
pub const MAX_STRIKE: u32 = 1000;
/// Largest number of rows the editor accepts.
pub const MAX_STEPS: usize = 32;

/// One editor row: from this strike number, apply this block duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LadderStep {
    pub strike: u32,
    pub duration: BlockDuration,
}

/// The configured default ladder expressed as editor rows (strike 1..N).
pub fn from_config(cfg: &Config) -> Vec<LadderStep> {
    cfg.ladder
        .steps
        .iter()
        .enumerate()
        .map(|(i, duration)| LadderStep {
            strike: (i + 1) as u32,
            duration: *duration,
        })
        .collect()
}

/// The stored editor table, when one exists and parses.
pub fn load(db: &Db) -> Option<Vec<LadderStep>> {
    let value = db.get_setting(SETTING_KEY).ok().flatten()?;
    let steps: Vec<LadderStep> = serde_json::from_value(value).ok()?;
    validate(steps).ok()
}

/// Sort and check an editor table. Duplicate strikes, out-of-range strikes and
/// an empty table are rejected with a message the UI can show.
pub fn validate(mut steps: Vec<LadderStep>) -> Result<Vec<LadderStep>, String> {
    if steps.is_empty() {
        return Err("the ladder needs at least one step".into());
    }
    if steps.len() > MAX_STEPS {
        return Err(format!("the ladder accepts at most {MAX_STEPS} steps"));
    }
    steps.sort_by_key(|step| step.strike);
    for step in &steps {
        if step.strike < 1 || step.strike > MAX_STRIKE {
            return Err(format!("strike must be 1..={MAX_STRIKE}"));
        }
        if let BlockDuration::Temporary(secs) = step.duration
            && secs <= 0
        {
            return Err("duration must be positive".into());
        }
    }
    for pair in steps.windows(2) {
        if pair[0].strike == pair[1].strike {
            return Err(format!("strike {} is defined twice", pair[0].strike));
        }
    }
    Ok(steps)
}

/// Expand editor rows into the dense per-strike vector used by the Rules
/// Engine: strike `s` gets the duration of the highest row at or below `s`.
/// Strikes below the first row use the first row's duration; strikes beyond
/// the last row repeat the last duration (permanent absorbs everything).
pub fn expand(steps: &[LadderStep]) -> Vec<BlockDuration> {
    let Ok(steps) = validate(steps.to_vec()) else {
        return Vec::new();
    };
    let max = steps.last().map(|step| step.strike).unwrap_or(1);
    let mut out = Vec::with_capacity(max as usize);
    let mut current = steps[0].duration;
    let mut rows = steps.iter().peekable();
    for strike in 1..=max {
        while let Some(next) = rows.peek() {
            if next.strike <= strike {
                current = next.duration;
                rows.next();
            } else {
                break;
            }
        }
        out.push(current);
    }
    out
}

/// The ladder the Rules Engine should compile with: the edited table when one
/// is stored, otherwise the configured default.
pub fn effective_steps(db: &Db, cfg: &Config) -> Vec<BlockDuration> {
    match load(db) {
        Some(steps) => {
            let expanded = expand(&steps);
            if expanded.is_empty() {
                cfg.ladder.steps.clone()
            } else {
                expanded
            }
        }
        None => cfg.ladder.steps.clone(),
    }
}

/// Seconds per editor unit; `permanent` has none.
pub fn unit_secs(unit: &str) -> Option<i64> {
    match unit {
        "minutes" => Some(60),
        "hours" => Some(3_600),
        "days" => Some(86_400),
        _ => None,
    }
}

/// Split a duration into the editor's value + unit fields. Whole days win
/// over hours, hours over minutes; anything finer rounds up to minutes.
pub fn split_duration(duration: BlockDuration) -> (i64, &'static str) {
    match duration {
        BlockDuration::Permanent => (0, "permanent"),
        BlockDuration::Temporary(secs) => {
            for (unit, div) in [("days", 86_400), ("hours", 3_600), ("minutes", 60)] {
                if secs % div == 0 {
                    return (secs / div, unit);
                }
            }
            ((secs + 59) / 60, "minutes")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(strike: u32, duration: &str) -> LadderStep {
        LadderStep {
            strike,
            duration: duration.parse().unwrap(),
        }
    }

    #[test]
    fn expansion_fills_gaps_and_repeats_the_last_step() {
        let steps = vec![step(1, "1h"), step(3, "24h"), step(5, "permanent")];
        let dense = expand(&steps);
        assert_eq!(dense.len(), 5);
        assert_eq!(dense[0], "1h".parse::<BlockDuration>().unwrap());
        assert_eq!(dense[1], "1h".parse::<BlockDuration>().unwrap());
        assert_eq!(dense[2], "24h".parse::<BlockDuration>().unwrap());
        assert_eq!(dense[3], "24h".parse::<BlockDuration>().unwrap());
        assert_eq!(dense[4], BlockDuration::Permanent);
    }

    #[test]
    fn first_step_above_one_covers_earlier_strikes() {
        let dense = expand(&[step(2, "30m"), step(4, "2h")]);
        assert_eq!(dense.len(), 4);
        assert_eq!(dense[0], "30m".parse::<BlockDuration>().unwrap());
    }

    #[test]
    fn validation_rejects_duplicates_and_bad_strikes() {
        assert!(validate(vec![step(1, "1h"), step(1, "2h")]).is_err());
        assert!(validate(vec![step(0, "1h")]).is_err());
        assert!(validate(vec![step(MAX_STRIKE + 1, "1h")]).is_err());
        assert!(validate(Vec::new()).is_err());
        assert!(validate(vec![step(3, "1h"), step(1, "2h")]).is_ok());
    }

    #[test]
    fn duration_splits_into_editor_units() {
        assert_eq!(split_duration("48h".parse().unwrap()), (2, "days"));
        assert_eq!(split_duration("90m".parse().unwrap()), (90, "minutes"));
        assert_eq!(split_duration("2h".parse().unwrap()), (2, "hours"));
        assert_eq!(split_duration(BlockDuration::Permanent), (0, "permanent"));
        assert_eq!(split_duration(BlockDuration::Temporary(61)), (2, "minutes"));
    }
}
