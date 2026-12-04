//! `Budget` / `Spent`. `remaining()` returning `Option` forces the search loop
//! to handle "out of budget" — it cannot accidentally run past the budget.

use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Budget {
    pub wall: Duration,
    pub gpu_seconds: f64,
    pub max_candidates: u64,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Spent {
    pub wall: Duration,
    pub gpu_seconds: f64,
    pub candidates: u64,
}

impl Spent {
    pub fn add_candidates(&mut self, n: u64) {
        self.candidates = self.candidates.saturating_add(n);
    }
}

impl Budget {
    /// `Some` remaining budget if not exhausted, `None` if exhausted.
    pub fn remaining(&self, s: &Spent) -> Option<Budget> {
        if self.exhausted(s) {
            return None;
        }
        Some(Budget {
            wall: self.wall.saturating_sub(s.wall),
            gpu_seconds: (self.gpu_seconds - s.gpu_seconds).max(0.0),
            max_candidates: self.max_candidates.saturating_sub(s.candidates),
        })
    }

    pub fn exhausted(&self, s: &Spent) -> bool {
        s.wall >= self.wall
            // gpu budget 0.0 means "not measured / no GPU in this run", not
            // "zero GPU allowed" — only enforced when a positive budget is set.
            || (self.gpu_seconds > 0.0 && s.gpu_seconds >= self.gpu_seconds)
            || s.candidates >= self.max_candidates
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_never_overruns() {
        let b = Budget { wall: Duration::from_secs(1), gpu_seconds: 0.0, max_candidates: 100 };
        let s = Spent { wall: Duration::from_secs(2), gpu_seconds: 0.0, candidates: 1 };
        assert!(b.exhausted(&s));
        assert!(b.remaining(&s).is_none());
    }

    #[test]
    fn budget_remaining_is_consistent() {
        let b = Budget { wall: Duration::from_secs(10), gpu_seconds: 100.0, max_candidates: 1000 };
        let s = Spent { wall: Duration::from_secs(3), gpu_seconds: 40.0, candidates: 700 };
        let r = b.remaining(&s).expect("not exhausted");
        assert_eq!(r.wall, Duration::from_secs(7));
        assert!((r.gpu_seconds - 60.0).abs() < 1e-9);
        assert_eq!(r.max_candidates, 300);
    }

    #[test]
    fn zero_gpu_budget_means_not_measured() {
        // A CPU-only run sets gpu budget 0.0 and must NOT be exhausted by it.
        let b = Budget { wall: Duration::from_secs(10), gpu_seconds: 0.0, max_candidates: 1000 };
        let s = Spent { wall: Duration::from_secs(0), gpu_seconds: 0.0, candidates: 0 };
        assert!(b.remaining(&s).is_some());
        assert!(!b.exhausted(&s));
    }
}
