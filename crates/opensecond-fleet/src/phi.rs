//! Hayashibara et al. (2004) Phi Accrual Failure Detector with pure-Rust IEEE-754 `erfc`
//! (Cody 1969 rational Chebyshev approximation) and underflow-free `erfcx` tail computation.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::error::{ConfigError, LifecycleError};

/// Default sliding window length of heartbeat inter-arrival intervals.
pub const DEFAULT_WINDOW_SIZE: usize = 200;

/// Default lower bound on inter-arrival standard deviation (milliseconds).
pub const DEFAULT_MIN_STD_DEV_MS: f64 = 500.0;

/// Default acceptable network/GC pause margin added to the mean inter-arrival interval (ms).
pub const DEFAULT_ACCEPTABLE_PAUSE_MS: f64 = 3_000.0;

/// Default suspicion threshold (`phi >= 8.0` corresponds to `P_later <= 10^-8`).
pub const DEFAULT_SUSPECT_THRESHOLD: f64 = 8.0;

/// Default offline threshold (`phi >= 12.0` corresponds to `P_later <= 10^-12`).
pub const DEFAULT_OFFLINE_THRESHOLD: f64 = 12.0;

/// Default bootstrap inter-arrival estimate before the second heartbeat arrives (milliseconds).
pub const DEFAULT_INITIAL_INTERVAL_MS: f64 = 20_000.0;

// Cody (1969) Chebyshev rational approximation coefficients for `erf`/`erfc`.
const A: [f64; 5] = [
    3.161_123_743_870_565_6,
    113.864_154_151_050_16,
    377.485_237_685_302,
    3_209.377_589_138_469_5,
    0.185_777_706_184_603_15,
];
const B: [f64; 4] = [
    23.601_290_952_344_12,
    244.024_637_934_444_17,
    1_282.616_526_077_372_3,
    2_844.236_833_439_171,
];
const C: [f64; 9] = [
    0.564_188_496_988_670_1,
    8.883_149_794_388_376,
    66.119_190_637_141_63,
    298.635_138_197_400_1,
    881.952_221_241_769,
    1_712.047_612_634_070_6,
    2_051.078_377_826_071_5,
    1_230.339_354_797_997_2,
    2.153_115_354_744_038_5e-8,
];
const D: [f64; 8] = [
    15.744_926_110_709_835,
    117.693_950_891_312_5,
    537.181_101_862_009_9,
    1_621.389_574_566_690_2,
    3_290.799_235_733_459_6,
    4_362.619_090_143_247,
    3_439.367_674_143_721_6,
    1_230.339_354_803_749_4,
];
const P: [f64; 6] = [
    0.305_326_634_961_232_34,
    0.360_344_899_949_804_44,
    0.125_781_726_111_229_25,
    0.016_083_785_148_742_28,
    6.587_491_615_298_378e-4,
    0.016_315_387_137_302_098,
];
const Q: [f64; 5] = [
    2.568_520_192_289_822,
    1.872_952_849_923_460_5,
    0.527_905_102_951_428_4,
    0.060_518_341_312_441_32,
    0.002_335_204_976_268_692,
];

/// `1 / sqrt(pi)` = `FRAC_2_SQRT_PI / 2`.
const FRAC_1_SQRT_PI: f64 = 0.564_189_583_547_756_3;

/// Evaluates `erfcx(y) = exp(y^2) * erfc(y)` for `y > 4.0` without exponential underflow.
fn erfcx_gt4(y: f64) -> f64 {
    let inv_y2 = 1.0 / (y * y);
    let mut xnum = P[5] * inv_y2;
    let mut xden = inv_y2;
    for idx in 0..4 {
        xnum = (xnum + P[idx]) * inv_y2;
        xden = (xden + Q[idx]) * inv_y2;
    }
    let ratio = inv_y2 * (xnum + P[4]) / (xden + Q[4]);
    (FRAC_1_SQRT_PI - ratio) / y
}

/// Pure-Rust IEEE-754 complementary error function `erfc(x)` using W. J. Cody's (1969)
/// rational Chebyshev approximation across `[0, 0.46875]`, `(0.46875, 4]`, and `(4, inf)`.
#[must_use]
pub fn erfc(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    let y = x.abs();
    if y <= 0.46875 {
        let y_sq = if y > 1.11e-16 { y * y } else { 0.0 };
        let mut xnum = A[4] * y_sq;
        let mut xden = y_sq;
        for idx in 0..3 {
            xnum = (xnum + A[idx]) * y_sq;
            xden = (xden + B[idx]) * y_sq;
        }
        let erf_val = x * (xnum + A[3]) / (xden + B[3]);
        1.0 - erf_val
    } else if y <= 4.0 {
        let mut xnum = C[8] * y;
        let mut xden = y;
        for idx in 0..7 {
            xnum = (xnum + C[idx]) * y;
            xden = (xden + D[idx]) * y;
        }
        let ratio = (xnum + C[7]) / (xden + D[7]);
        let y_trunc = (y * 16.0).trunc() / 16.0;
        let delta = (y - y_trunc) * (y + y_trunc);
        let res = (-y_trunc * y_trunc).exp() * (-delta).exp() * ratio;
        if x < 0.0 { 2.0 - res } else { res }
    } else if y >= 26.543 {
        if x < 0.0 { 2.0 } else { 0.0 }
    } else {
        let ratio = erfcx_gt4(y);
        let y_trunc = (y * 16.0).trunc() / 16.0;
        let delta = (y - y_trunc) * (y + y_trunc);
        let res = (-y_trunc * y_trunc).exp() * (-delta).exp() * ratio;
        if x < 0.0 { 2.0 - res } else { res }
    }
}

/// Computes `phi(dt) = -log10(P_later(dt))` from elapsed milliseconds and Gaussian inter-arrival
/// statistics `(mean_ms, std_dev_ms)` plus `acceptable_pause_ms`.
///
/// Uses `erfcx` above `x = 4.0` (`z > 4 * sqrt(2)`) so extreme silence stays finite, smooth,
/// and strictly monotonic without floating-point underflow to `0.0`.
#[must_use]
pub fn phi_from_stats(
    elapsed_ms: f64,
    mean_ms: f64,
    std_dev_ms: f64,
    acceptable_pause_ms: f64,
) -> f64 {
    if !elapsed_ms.is_finite()
        || !mean_ms.is_finite()
        || !std_dev_ms.is_finite()
        || !acceptable_pause_ms.is_finite()
        || std_dev_ms <= 0.0
    {
        if elapsed_ms.is_infinite() && elapsed_ms.is_sign_positive() && std_dev_ms > 0.0 {
            return f64::INFINITY;
        }
        return 0.0;
    }
    let dt = elapsed_ms.max(0.0);
    let z = (dt - (mean_ms + acceptable_pause_ms)) / std_dev_ms;
    let x = z * std::f64::consts::FRAC_1_SQRT_2;
    if x > 4.0 {
        if x >= 1e150 {
            return f64::INFINITY;
        }
        let tail = 0.5 * erfcx_gt4(x);
        return ((x * x - tail.ln()) / std::f64::consts::LN_10).max(0.0);
    }
    let p_later = 0.5 * erfc(x);
    if p_later >= 1.0 {
        0.0
    } else {
        (-p_later.log10()).max(0.0)
    }
}

/// Configuration for [`PhiDetector`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct PhiConfig {
    /// Maximum number of recent inter-arrival intervals retained (`>= 1`).
    pub window_size: usize,
    /// Minimum standard deviation floor preventing division by tiny LAN jitter (`> 0.0`, ms).
    pub min_std_dev_ms: f64,
    /// Pause allowance added to the empirical mean before computing suspicion (`>= 0.0`, ms).
    pub acceptable_pause_ms: f64,
    /// Threshold above which a node transitions to [`Liveness::Suspect`] (`> 0.0`).
    pub suspect_threshold: f64,
    /// Threshold above which a node transitions to [`Liveness::Offline`] (`> suspect_threshold`).
    pub offline_threshold: f64,
}

impl Default for PhiConfig {
    fn default() -> Self {
        Self {
            window_size: DEFAULT_WINDOW_SIZE,
            min_std_dev_ms: DEFAULT_MIN_STD_DEV_MS,
            acceptable_pause_ms: DEFAULT_ACCEPTABLE_PAUSE_MS,
            suspect_threshold: DEFAULT_SUSPECT_THRESHOLD,
            offline_threshold: DEFAULT_OFFLINE_THRESHOLD,
        }
    }
}

impl PhiConfig {
    /// Constructs and validates a [`PhiConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any parameter is non-finite, out of range, or if
    /// `offline_threshold <= suspect_threshold`.
    pub fn new(
        window_size: usize,
        min_std_dev_ms: f64,
        acceptable_pause_ms: f64,
        suspect_threshold: f64,
        offline_threshold: f64,
    ) -> Result<Self, ConfigError> {
        let cfg = Self {
            window_size,
            min_std_dev_ms,
            acceptable_pause_ms,
            suspect_threshold,
            offline_threshold,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates invariants on all detector parameters.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `window_size == 0`, any float is non-finite, signs violate
    /// domain constraints, or `offline_threshold <= suspect_threshold`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.window_size == 0 {
            return Err(ConfigError::ZeroWindowSize);
        }
        check_positive("min_std_dev_ms", self.min_std_dev_ms)?;
        check_non_negative("acceptable_pause_ms", self.acceptable_pause_ms)?;
        check_positive("suspect_threshold", self.suspect_threshold)?;
        if !self.offline_threshold.is_finite() {
            return Err(ConfigError::NonFiniteParameter {
                name: "offline_threshold",
            });
        }
        if self.offline_threshold <= self.suspect_threshold {
            return Err(ConfigError::InvalidThresholdOrder {
                lower_name: "suspect_threshold",
                upper_name: "offline_threshold",
            });
        }
        Ok(())
    }
}

/// Liveness classification emitted by [`PhiDetector::liveness`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Liveness {
    /// Suspicion score `phi < suspect_threshold`.
    Alive,
    /// Suspicion score `suspect_threshold <= phi < offline_threshold`.
    Suspect,
    /// Suspicion score `phi >= offline_threshold`.
    Offline,
}

impl Liveness {
    /// Lowercase string label (`alive`, `suspect`, or `offline`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alive => "alive",
            Self::Suspect => "suspect",
            Self::Offline => "offline",
        }
    }
}

/// Streaming Phi Accrual failure detector tracking a bounded window of heartbeat inter-arrivals.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PhiDetector {
    config: PhiConfig,
    initial_interval_ms: f64,
    last_heartbeat_ms: Option<u64>,
    intervals: VecDeque<u64>,
}

impl PhiDetector {
    /// Constructs a [`PhiDetector`] with [`DEFAULT_INITIAL_INTERVAL_MS`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `config` fails validation.
    pub fn new(config: PhiConfig) -> Result<Self, ConfigError> {
        Self::with_initial_interval_ms(config, DEFAULT_INITIAL_INTERVAL_MS)
    }

    /// Constructs a [`PhiDetector`] with an explicit bootstrap interval before the second heartbeat.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `config` fails validation or `initial_interval_ms` is not
    /// finite and strictly positive.
    pub fn with_initial_interval_ms(
        config: PhiConfig,
        initial_interval_ms: f64,
    ) -> Result<Self, ConfigError> {
        config.validate()?;
        check_positive("initial_interval_ms", initial_interval_ms)?;
        Ok(Self {
            config,
            initial_interval_ms,
            last_heartbeat_ms: None,
            intervals: VecDeque::with_capacity(config.window_size),
        })
    }

    /// Records a heartbeat observed at caller-supplied `now_ms`.
    ///
    /// Returns `Ok(None)` on the very first heartbeat, `Ok(Some(0))` when `now_ms` equals the
    /// previous heartbeat timestamp (without distorting the interval window), or `Ok(Some(dt))`
    /// after appending `dt` to the bounded sliding window.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::ClockRegression`] if `now_ms < last_heartbeat_ms`.
    pub fn record_heartbeat(&mut self, now_ms: u64) -> Result<Option<u64>, LifecycleError> {
        let Some(prev) = self.last_heartbeat_ms else {
            self.last_heartbeat_ms = Some(now_ms);
            return Ok(None);
        };
        if now_ms < prev {
            return Err(LifecycleError::ClockRegression {
                previous_ms: prev,
                now_ms,
            });
        }
        let dt = now_ms - prev;
        if dt == 0 {
            return Ok(Some(0));
        }
        if self.intervals.len() == self.config.window_size {
            self.intervals.pop_front();
        }
        self.intervals.push_back(dt);
        self.last_heartbeat_ms = Some(now_ms);
        Ok(Some(dt))
    }

    /// Returns the `(mean_ms, std_dev_ms)` currently governing [`Self::phi`], or `None` if no
    /// heartbeat has ever been recorded.
    #[must_use]
    pub fn effective_stats(&self) -> Option<(f64, f64)> {
        self.last_heartbeat_ms?;
        if self.intervals.is_empty() {
            let bootstrap_std = (self.initial_interval_ms / 4.0).max(self.config.min_std_dev_ms);
            return Some((self.initial_interval_ms, bootstrap_std));
        }
        let count = u64_to_f64(self.intervals.len() as u64);
        let sum: f64 = self.intervals.iter().map(|&dt| u64_to_f64(dt)).sum();
        let mean = sum / count;
        let variance = self
            .intervals
            .iter()
            .map(|&dt| {
                let diff = u64_to_f64(dt) - mean;
                diff * diff
            })
            .sum::<f64>()
            / count;
        let std_dev = variance.sqrt().max(self.config.min_std_dev_ms);
        Some((mean, std_dev))
    }

    /// Evaluates the suspicion level `phi(now_ms)` without mutating detector state.
    ///
    /// Returns `0.0` before the first heartbeat.
    #[must_use]
    pub fn phi(&self, now_ms: u64) -> f64 {
        let Some(last) = self.last_heartbeat_ms else {
            return 0.0;
        };
        let Some((mean, std_dev)) = self.effective_stats() else {
            return 0.0;
        };
        let elapsed_ms = u64_to_f64(now_ms.saturating_sub(last));
        phi_from_stats(elapsed_ms, mean, std_dev, self.config.acceptable_pause_ms)
    }

    /// Classifies node [`Liveness`] at `now_ms`.
    #[must_use]
    pub fn liveness(&self, now_ms: u64) -> Liveness {
        if self.last_heartbeat_ms.is_none() {
            return Liveness::Alive;
        }
        let score = self.phi(now_ms);
        if score >= self.config.offline_threshold {
            Liveness::Offline
        } else if score >= self.config.suspect_threshold {
            Liveness::Suspect
        } else {
            Liveness::Alive
        }
    }

    /// Returns the detector's validated configuration.
    #[must_use]
    pub const fn config(&self) -> &PhiConfig {
        &self.config
    }

    /// Returns the timestamp of the most recent heartbeat, if any.
    #[must_use]
    pub const fn last_heartbeat_ms(&self) -> Option<u64> {
        self.last_heartbeat_ms
    }

    /// Returns the number of inter-arrival deltas stored in the sliding window.
    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.intervals.len()
    }

    /// Returns the inter-arrival deltas currently stored in the window.
    #[must_use]
    pub const fn intervals(&self) -> &VecDeque<u64> {
        &self.intervals
    }

    /// Returns the current effective mean inter-arrival interval in milliseconds, if initialized.
    #[must_use]
    pub fn mean_ms(&self) -> Option<f64> {
        self.effective_stats().map(|(mean, _)| mean)
    }

    /// Returns the current effective standard deviation in milliseconds (clamped by
    /// `min_std_dev_ms`), if initialized.
    #[must_use]
    pub fn std_dev_ms(&self) -> Option<f64> {
        self.effective_stats().map(|(_, std_dev)| std_dev)
    }
}

fn check_positive(name: &'static str, value: f64) -> Result<(), ConfigError> {
    if !value.is_finite() {
        return Err(ConfigError::NonFiniteParameter { name });
    }
    if value <= 0.0 {
        return Err(ConfigError::NonPositiveParameter { name });
    }
    Ok(())
}

fn check_non_negative(name: &'static str, value: f64) -> Result<(), ConfigError> {
    if !value.is_finite() {
        return Err(ConfigError::NonFiniteParameter { name });
    }
    if value < 0.0 {
        return Err(ConfigError::NegativeParameter { name });
    }
    Ok(())
}

#[expect(
    clippy::cast_precision_loss,
    reason = "millisecond intervals and counts fit well below 2^53 precision ceiling"
)]
const fn u64_to_f64(value: u64) -> f64 {
    value as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erfc_symmetry_and_special_values() {
        assert!((erfc(0.0) - 1.0).abs() < 1e-15);
        assert!(erfc(f64::NAN).is_nan());
        for x in [0.1, 0.46875, 1.0, 2.5, 4.0, 6.0, 12.0] {
            let sum = erfc(x) + erfc(-x);
            assert!((sum - 2.0).abs() < 1e-14, "symmetry failed at {x}: {sum}");
        }
    }

    #[test]
    fn phi_detector_distinguishes_lan_from_jittery_wifi_and_clamps_floor() {
        let cfg = PhiConfig::default();

        // Zero-jitter LAN every 20s -> std_dev clamped to min_std_dev_ms (500ms).
        let mut lan = PhiDetector::new(cfg).unwrap();
        assert_eq!(lan.liveness(10_000), Liveness::Alive);
        assert!(lan.phi(10_000).abs() < 1e-15);
        assert_eq!(lan.record_heartbeat(20_000).unwrap(), None);
        for i in 2..=6 {
            assert_eq!(lan.record_heartbeat(i * 20_000).unwrap(), Some(20_000));
        }
        assert!((lan.mean_ms().unwrap() - 20_000.0).abs() < 1e-9);
        assert!((lan.std_dev_ms().unwrap() - cfg.min_std_dev_ms).abs() < 1e-9);

        // Jittery Wi-Fi averaging 20s with +/-3s swings -> std_dev = 3000ms.
        let mut wifi = PhiDetector::new(cfg).unwrap();
        let deltas = [17_000_u64, 23_000, 17_000, 23_000, 17_000, 23_000];
        let mut ts = 20_000;
        wifi.record_heartbeat(ts).unwrap();
        for dt in deltas {
            ts += dt;
            wifi.record_heartbeat(ts).unwrap();
        }
        assert!((wifi.mean_ms().unwrap() - 20_000.0).abs() < 1e-9);
        assert!((wifi.std_dev_ms().unwrap() - 3_000.0).abs() < 1e-9);

        // At 26_000 ms (z = 6.0 on LAN): LAN is Suspect while Wi-Fi stays Alive.
        // At 27_000 ms (z = 8.0 on LAN): LAN crosses into Offline while Wi-Fi remains Alive.
        let lan_last = lan.last_heartbeat_ms().unwrap();
        let wifi_last = wifi.last_heartbeat_ms().unwrap();
        assert_eq!(lan.liveness(lan_last + 26_000), Liveness::Suspect);
        assert_eq!(lan.liveness(lan_last + 27_000), Liveness::Offline);
        assert_eq!(wifi.liveness(wifi_last + 27_000), Liveness::Alive);

        // Extreme silence stays finite and strictly increasing without underflow.
        let p_far_1 = lan.phi(lan_last + 120_000);
        let p_far_2 = lan.phi(lan_last + 240_000);
        assert!(p_far_1.is_finite() && p_far_2.is_finite());
        assert!(p_far_2 > p_far_1);
    }

    #[test]
    fn phi_detector_enforces_window_eviction_and_monotonic_clock() {
        let cfg = PhiConfig::new(3, 100.0, 500.0, 5.0, 8.0).unwrap();
        let mut det = PhiDetector::new(cfg).unwrap();
        det.record_heartbeat(1_000).unwrap();
        det.record_heartbeat(2_000).unwrap();
        det.record_heartbeat(3_000).unwrap();
        det.record_heartbeat(4_000).unwrap();
        assert_eq!(det.sample_count(), 3);
        det.record_heartbeat(8_000).unwrap();
        assert_eq!(det.sample_count(), 3);
        assert_eq!(
            det.intervals().iter().copied().collect::<Vec<_>>(),
            vec![1_000, 1_000, 4_000]
        );

        // Duplicate timestamp does not corrupt window.
        assert_eq!(det.record_heartbeat(8_000).unwrap(), Some(0));
        assert_eq!(det.sample_count(), 3);

        // Clock regression returns typed error.
        assert_eq!(
            det.record_heartbeat(7_999),
            Err(LifecycleError::ClockRegression {
                previous_ms: 8_000,
                now_ms: 7_999,
            })
        );
    }
}
