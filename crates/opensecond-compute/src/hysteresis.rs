//! Quota and cooldown hysteresis state machine (`AccountHealthState` and `HysteresisConfig`).
//!
//! Replaces binary hard cutoffs with enter/exit deadbands on 5-hour and 7-day rolling limits
//! (`85% -> 70%` and `90% -> 80%` by default), exponential cooldown backoff on quota hits, and a
//! single-concurrency warmup probing window (`Recovering`) before restoring full eligibility.

use serde::{Deserialize, Serialize};

use crate::error::RoutingError;

/// Default maximum cooldown ceiling in milliseconds (`60` minutes).
pub const DEFAULT_MAX_COOLDOWN_MS: i64 = 3_600_000;

/// Health and routing eligibility state of a provider account instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountHealthState {
    /// Full routing eligibility (`+10.0` health bonus).
    Healthy,
    /// Approaching window exhaustion (`>= 85%` 5h or `>= 90%` 7d); only sticky turns below hard stop
    /// or last-resort fallback are admitted.
    Draining {
        /// Timestamp in milliseconds when draining began.
        entered_at_ms: i64,
    },
    /// Temporarily excluded after a structured [`QuotaHit`].
    CoolingDown {
        /// Timestamp in milliseconds when cooldown ends and [`AccountHealthState::Recovering`] begins.
        until_ms: i64,
        /// Structured reason or hit kind for observability.
        reason: String,
        /// Consecutive quota hits without a successful recovery.
        consecutive_hits: u32,
    },
    /// Post-cooldown warmup probe window (`-10.0` penalty, bounded probe concurrency).
    Recovering {
        /// Timestamp in milliseconds when the warmup probe window completes.
        until_ms: i64,
    },
    /// Externally disabled, missing auth, or offline runner.
    Unavailable {
        /// Operator-visible unavailability reason.
        reason: String,
    },
}

/// Thresholds and backoff timings governing quota hysteresis transitions.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct HysteresisConfig {
    /// Five-hour utilization percentage at or above which `Healthy` enters `Draining` (`85.0`).
    pub drain_enter_5h_pct: f32,
    /// Five-hour utilization percentage at or below which `Draining` returns to `Healthy` (`70.0`).
    pub drain_exit_5h_pct: f32,
    /// Seven-day utilization percentage at or above which `Healthy` enters `Draining` (`90.0`).
    pub drain_enter_7d_pct: f32,
    /// Seven-day utilization percentage at or below which `Draining` returns to `Healthy` (`80.0`).
    pub drain_exit_7d_pct: f32,
    /// Hard-stop utilization percentage (`95.0`) above which no new or sticky turns are admitted.
    pub hard_stop_pct: f32,
    /// Initial cooldown duration in milliseconds on first quota hit (`900_000`, 15 minutes).
    pub base_cooldown_ms: i64,
    /// Duration of the post-cooldown `Recovering` warmup probe window in milliseconds (`300_000`, 5 minutes).
    pub recovering_window_ms: i64,
    /// Score bonus applied to the active session's current target when healthy or draining below hard stop (`12.0`).
    pub sticky_bonus: f32,
    /// Maximum concurrent probe sessions allowed on a `Recovering` target (`1`).
    pub max_probe_concurrency: u32,
}

impl Default for HysteresisConfig {
    fn default() -> Self {
        Self {
            drain_enter_5h_pct: 85.0,
            drain_exit_5h_pct: 70.0,
            drain_enter_7d_pct: 90.0,
            drain_exit_7d_pct: 80.0,
            hard_stop_pct: 95.0,
            base_cooldown_ms: 900_000,
            recovering_window_ms: 300_000,
            sticky_bonus: 12.0,
            max_probe_concurrency: 1,
        }
    }
}

impl HysteresisConfig {
    /// Validates threshold ordering, finiteness, and timing bounds.
    ///
    /// # Errors
    /// Returns [`RoutingError::InvalidPolicy`] when any percentage lies outside `0.0..=100.0`, an
    /// exit threshold is not strictly below its enter threshold, `hard_stop_pct` is below an enter
    /// threshold, or timing/concurrency bounds are invalid.
    pub fn validate(&self) -> Result<(), RoutingError> {
        let checks = [
            ("drain_exit_5h_pct", self.drain_exit_5h_pct),
            ("drain_enter_5h_pct", self.drain_enter_5h_pct),
            ("drain_exit_7d_pct", self.drain_exit_7d_pct),
            ("drain_enter_7d_pct", self.drain_enter_7d_pct),
            ("hard_stop_pct", self.hard_stop_pct),
        ];
        for (name, value) in checks {
            if !value.is_finite() || !(0.0..=100.0).contains(&value) {
                return Err(RoutingError::InvalidPolicy {
                    reason: format!("{name} must be a finite percentage in 0.0..=100.0"),
                });
            }
        }
        if self.drain_exit_5h_pct >= self.drain_enter_5h_pct {
            return Err(RoutingError::InvalidPolicy {
                reason: "drain_exit_5h_pct must be strictly less than drain_enter_5h_pct"
                    .to_owned(),
            });
        }
        if self.drain_exit_7d_pct >= self.drain_enter_7d_pct {
            return Err(RoutingError::InvalidPolicy {
                reason: "drain_exit_7d_pct must be strictly less than drain_enter_7d_pct"
                    .to_owned(),
            });
        }
        if self.drain_enter_5h_pct > self.hard_stop_pct
            || self.drain_enter_7d_pct > self.hard_stop_pct
        {
            return Err(RoutingError::InvalidPolicy {
                reason: "hard_stop_pct must be >= drain_enter_5h_pct and drain_enter_7d_pct"
                    .to_owned(),
            });
        }
        if self.base_cooldown_ms <= 0 {
            return Err(RoutingError::InvalidPolicy {
                reason: "base_cooldown_ms must be positive".to_owned(),
            });
        }
        if self.recovering_window_ms < 0 {
            return Err(RoutingError::InvalidPolicy {
                reason: "recovering_window_ms must be non-negative".to_owned(),
            });
        }
        if !self.sticky_bonus.is_finite() || self.sticky_bonus < 0.0 {
            return Err(RoutingError::InvalidPolicy {
                reason: "sticky_bonus must be finite and non-negative".to_owned(),
            });
        }
        if self.max_probe_concurrency == 0 {
            return Err(RoutingError::InvalidPolicy {
                reason: "max_probe_concurrency must be at least 1".to_owned(),
            });
        }
        Ok(())
    }
}

/// Latest observed usage, reset timestamps, session count, and health state for one target.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TargetUsageSnapshot {
    /// Device name matching [`ComputeTarget::device`](crate::types::ComputeTarget::device).
    pub device: String,
    /// Instance identifier matching [`ComputeTarget::instance_id`](crate::types::ComputeTarget::instance_id).
    pub instance_id: String,
    /// Current 5-hour window utilization (`0.0..=100.0`).
    pub used_5h_pct: Option<f32>,
    /// Current 7-day window utilization (`0.0..=100.0`).
    pub used_7d_pct: Option<f32>,
    /// Unix timestamp in milliseconds when the 5-hour window resets.
    pub resets_5h_ms: Option<i64>,
    /// Unix timestamp in milliseconds when the 7-day window resets.
    pub resets_7d_ms: Option<i64>,
    /// Number of currently running turns on this `(device, instance_id)` target.
    pub active_sessions: u32,
    /// Current persisted hysteresis state.
    pub health: AccountHealthState,
}

/// Structured quota or rate-limit failure reported by a runner or driver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaHit {
    /// Classification such as `"five_hour"`, `"seven_day"`, `"rate_limit"`, or `"overloaded"`.
    pub kind: String,
    /// Optional provider `Retry-After` hint in milliseconds.
    pub retry_after_ms: Option<i64>,
    /// Optional absolute reset Unix timestamp in milliseconds.
    pub reset_at_ms: Option<i64>,
    /// Raw diagnostic message from the driver.
    pub message: String,
}

/// Computes effective window utilization percentage, resetting expired windows to `0.0`.
///
/// Non-finite (`NaN` / infinity) readings fail closed to `100.0` so corrupt telemetry cannot
/// trigger optimistic routing.
pub fn effective_used_pct(used_pct: Option<f32>, resets_ms: Option<i64>, now_ms: i64) -> f32 {
    if resets_ms.is_some_and(|reset_at| reset_at <= now_ms) {
        return 0.0;
    }
    used_pct.map_or(0.0, |used| {
        if used.is_finite() {
            used.clamp(0.0, 100.0)
        } else {
            100.0
        }
    })
}

/// Computes effective remaining quota headroom percentage in `0.0..=100.0`.
pub fn effective_headroom_pct(used_pct: Option<f32>, resets_ms: Option<i64>, now_ms: i64) -> f32 {
    (100.0 - effective_used_pct(used_pct, resets_ms, now_ms)).clamp(0.0, 100.0)
}

/// Advances [`AccountHealthState`] deterministically using default `4x` max cooldown backoff.
///
/// For default `base_cooldown_ms = 900_000` (15 minutes), the maximum backoff cap is `3_600_000`
/// (60 minutes), giving `15m -> 30m -> 60m` exponential progression when no provider reset hint is
/// supplied.
pub fn advance_health_state(
    current: &AccountHealthState,
    usage: &TargetUsageSnapshot,
    hit: Option<&QuotaHit>,
    cfg: &HysteresisConfig,
    now_ms: i64,
) -> AccountHealthState {
    let default_cap = cfg.base_cooldown_ms.saturating_mul(4).max(1);
    advance_health_state_with_cap(current, usage, hit, cfg, now_ms, default_cap)
}

/// Advances [`AccountHealthState`] deterministically with an explicit `max_cooldown_ms` cap.
pub fn advance_health_state_with_cap(
    current: &AccountHealthState,
    usage: &TargetUsageSnapshot,
    hit: Option<&QuotaHit>,
    cfg: &HysteresisConfig,
    now_ms: i64,
    max_cooldown_ms: i64,
) -> AccountHealthState {
    if matches!(current, AccountHealthState::Unavailable { .. }) {
        return current.clone();
    }

    if let Some(quota_hit) = hit {
        let consecutive_hits = match current {
            AccountHealthState::CoolingDown {
                consecutive_hits, ..
            } => consecutive_hits.saturating_add(1),
            AccountHealthState::Recovering { .. } => 2,
            AccountHealthState::Healthy
            | AccountHealthState::Draining { .. }
            | AccountHealthState::Unavailable { .. } => 1,
        };

        let effective_cap = max_cooldown_ms.max(cfg.base_cooldown_ms.max(1));
        let until_ms = if let Some(reset_at) = quota_hit.reset_at_ms.filter(|&r| r > now_ms) {
            reset_at
        } else if let Some(retry_after) = quota_hit.retry_after_ms.filter(|&d| d > 0) {
            now_ms.saturating_add(retry_after)
        } else {
            let shift = consecutive_hits.saturating_sub(1).min(16);
            let multiplier = 1_i64 << shift;
            let backoff = cfg
                .base_cooldown_ms
                .max(1)
                .saturating_mul(multiplier)
                .min(effective_cap);
            now_ms.saturating_add(backoff)
        };

        let reason = if !quota_hit.kind.trim().is_empty() {
            quota_hit.kind.clone()
        } else if !quota_hit.message.trim().is_empty() {
            quota_hit.message.clone()
        } else {
            "quota_hit".to_owned()
        };

        return AccountHealthState::CoolingDown {
            until_ms,
            reason,
            consecutive_hits,
        };
    }

    let five_h_used = effective_used_pct(usage.used_5h_pct, usage.resets_5h_ms, now_ms);
    let seven_d_used = effective_used_pct(usage.used_7d_pct, usage.resets_7d_ms, now_ms);
    let should_enter_drain =
        five_h_used >= cfg.drain_enter_5h_pct || seven_d_used >= cfg.drain_enter_7d_pct;
    let within_exit_band =
        five_h_used <= cfg.drain_exit_5h_pct && seven_d_used <= cfg.drain_exit_7d_pct;

    match current {
        AccountHealthState::Healthy => {
            if should_enter_drain {
                AccountHealthState::Draining {
                    entered_at_ms: now_ms,
                }
            } else {
                AccountHealthState::Healthy
            }
        }
        AccountHealthState::Draining { entered_at_ms } => {
            if within_exit_band {
                AccountHealthState::Healthy
            } else {
                AccountHealthState::Draining {
                    entered_at_ms: *entered_at_ms,
                }
            }
        }
        AccountHealthState::CoolingDown { until_ms, .. } => {
            if now_ms >= *until_ms {
                AccountHealthState::Recovering {
                    until_ms: now_ms.saturating_add(cfg.recovering_window_ms.max(0)),
                }
            } else {
                current.clone()
            }
        }
        AccountHealthState::Recovering { until_ms } => {
            if now_ms >= *until_ms {
                if within_exit_band {
                    AccountHealthState::Healthy
                } else {
                    AccountHealthState::Draining {
                        entered_at_ms: now_ms,
                    }
                }
            } else {
                AccountHealthState::Recovering {
                    until_ms: *until_ms,
                }
            }
        }
        AccountHealthState::Unavailable { .. } => current.clone(),
    }
}
