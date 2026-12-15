//! Host telemetry samples (CPU, Linux PSI stalls, memory, disk, GPU/VRAM, battery, active
//! sessions, and cgroup cap headroom) paired with an exponential moving average (EWMA) smoother.

use serde::{Deserialize, Serialize};

use crate::error::{ConfigError, LifecycleError};

/// One gibibyte (`1024^3` bytes).
pub const GIB: u64 = 1024 * 1024 * 1024;

/// Default EWMA smoothing factor (`alpha = 0.3`).
pub const DEFAULT_EWMA_ALPHA: f64 = 0.3;

/// Raw point-in-time machine telemetry snapshot emitted by a node runner.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySample {
    /// Normalized aggregate CPU utilization in `[0.0, 1.0]`.
    pub cpu_usage: Option<f64>,
    /// Linux Pressure Stall Information `some`/`full` CPU stall share in `[0.0, 1.0]`.
    pub cpu_psi: Option<f64>,
    /// Linux Pressure Stall Information memory stall share in `[0.0, 1.0]`.
    pub mem_psi: Option<f64>,
    /// Linux Pressure Stall Information I/O stall share in `[0.0, 1.0]`.
    pub io_psi: Option<f64>,
    /// Immediately allocatable system RAM in bytes.
    pub ram_available_bytes: Option<u64>,
    /// Total physical RAM in bytes.
    pub ram_total_bytes: Option<u64>,
    /// Free disk space on the workspace mount in bytes.
    pub disk_free_bytes: Option<u64>,
    /// Total disk capacity on the workspace mount in bytes.
    pub disk_total_bytes: Option<u64>,
    /// Busiest GPU compute utilization in `[0.0, 1.0]`.
    pub gpu_util: Option<f64>,
    /// Free GPU VRAM across candidate devices in bytes.
    pub vram_free_bytes: Option<u64>,
    /// Total GPU VRAM across candidate devices in bytes.
    pub vram_total_bytes: Option<u64>,
    /// Battery state of charge in `[0.0, 100.0]`.
    pub battery_percent: Option<f64>,
    /// Whether the machine is connected to external power (`Some(false)` means discharging/unplugged).
    pub battery_plugged: Option<bool>,
    /// Number of currently running agent/workload sessions reported by the runner.
    pub active_sessions: Option<u32>,
    /// Remaining headroom beneath the runner's cgroup memory cap in bytes.
    pub mem_cap_headroom_bytes: Option<u64>,
}

impl TelemetrySample {
    /// Validates finite bounds (`[0.0, 1.0]` for ratios, `[0.0, 100.0]` for battery percent) and
    /// `available <= total` consistency when both fields are supplied.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::InvalidTelemetry`] if any field violates domain invariants.
    pub fn validate(&self) -> Result<(), LifecycleError> {
        check_unit_range("cpu_usage", self.cpu_usage)?;
        check_unit_range("cpu_psi", self.cpu_psi)?;
        check_unit_range("mem_psi", self.mem_psi)?;
        check_unit_range("io_psi", self.io_psi)?;
        check_unit_range("gpu_util", self.gpu_util)?;

        if let Some(pct) = self.battery_percent
            && (!pct.is_finite() || !(0.0..=100.0).contains(&pct))
        {
            return Err(LifecycleError::InvalidTelemetry {
                reason: format!("battery_percent={pct} must be finite and within [0.0, 100.0]"),
            });
        }
        check_avail_le_total(
            "ram_available_bytes",
            "ram_total_bytes",
            self.ram_available_bytes,
            self.ram_total_bytes,
        )?;
        check_avail_le_total(
            "disk_free_bytes",
            "disk_total_bytes",
            self.disk_free_bytes,
            self.disk_total_bytes,
        )?;
        check_avail_le_total(
            "vram_free_bytes",
            "vram_total_bytes",
            self.vram_free_bytes,
            self.vram_total_bytes,
        )?;
        Ok(())
    }

    /// Combines this sample with `previous`, keeping each `Some` field from `self` and falling
    /// back to `previous` for any omitted (`None`) field.
    #[must_use]
    pub fn merge_previous(&self, previous: Option<&Self>) -> Self {
        let Some(prev) = previous else {
            return self.clone();
        };
        Self {
            cpu_usage: self.cpu_usage.or(prev.cpu_usage),
            cpu_psi: self.cpu_psi.or(prev.cpu_psi),
            mem_psi: self.mem_psi.or(prev.mem_psi),
            io_psi: self.io_psi.or(prev.io_psi),
            ram_available_bytes: self.ram_available_bytes.or(prev.ram_available_bytes),
            ram_total_bytes: self.ram_total_bytes.or(prev.ram_total_bytes),
            disk_free_bytes: self.disk_free_bytes.or(prev.disk_free_bytes),
            disk_total_bytes: self.disk_total_bytes.or(prev.disk_total_bytes),
            gpu_util: self.gpu_util.or(prev.gpu_util),
            vram_free_bytes: self.vram_free_bytes.or(prev.vram_free_bytes),
            vram_total_bytes: self.vram_total_bytes.or(prev.vram_total_bytes),
            battery_percent: self.battery_percent.or(prev.battery_percent),
            battery_plugged: self.battery_plugged.or(prev.battery_plugged),
            active_sessions: self.active_sessions.or(prev.active_sessions),
            mem_cap_headroom_bytes: self.mem_cap_headroom_bytes.or(prev.mem_cap_headroom_bytes),
        }
    }
}

/// Computes one exponentially weighted moving average step:
/// `alpha * current + (1.0 - alpha) * previous`, bootstrapping directly to `current` when
/// `previous` is `None`.
#[must_use]
pub fn ewma_step(previous: Option<f64>, current: f64, alpha: f64) -> f64 {
    previous.map_or(current, |prev| alpha * current + (1.0 - alpha) * prev)
}

/// Exponentially weighted moving average tracker over streaming [`TelemetrySample`] observations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EwmaMetrics {
    /// Smoothing factor `alpha` in `(0.0, 1.0]`.
    pub alpha: f64,
    /// Number of telemetry samples ingested so far.
    pub sample_count: u64,
    /// Smoothed CPU usage in `[0.0, 1.0]`.
    pub cpu_usage: Option<f64>,
    /// Smoothed CPU PSI stall share in `[0.0, 1.0]`.
    pub cpu_psi: Option<f64>,
    /// Smoothed memory PSI stall share in `[0.0, 1.0]`.
    pub mem_psi: Option<f64>,
    /// Smoothed I/O PSI stall share in `[0.0, 1.0]`.
    pub io_psi: Option<f64>,
    /// Smoothed GPU utilization in `[0.0, 1.0]`.
    pub gpu_util: Option<f64>,
    /// Smoothed available system RAM in bytes.
    pub ram_available_bytes: Option<f64>,
    /// Latest reported total physical RAM in bytes.
    pub ram_total_bytes: Option<u64>,
    /// Smoothed free disk space in bytes.
    pub disk_free_bytes: Option<f64>,
    /// Latest reported total disk capacity in bytes.
    pub disk_total_bytes: Option<u64>,
    /// Smoothed free GPU VRAM in bytes.
    pub vram_free_bytes: Option<f64>,
    /// Latest reported total GPU VRAM in bytes.
    pub vram_total_bytes: Option<u64>,
    /// Latest reported battery percentage in `[0.0, 100.0]`.
    pub battery_percent: Option<f64>,
    /// Latest reported AC power connectivity.
    pub battery_plugged: Option<bool>,
    /// Latest reported active session count.
    pub active_sessions: Option<u32>,
    /// Smoothed memory-cap headroom in bytes.
    pub mem_cap_headroom_bytes: Option<f64>,
}

impl Default for EwmaMetrics {
    fn default() -> Self {
        Self {
            alpha: DEFAULT_EWMA_ALPHA,
            sample_count: 0,
            cpu_usage: None,
            cpu_psi: None,
            mem_psi: None,
            io_psi: None,
            gpu_util: None,
            ram_available_bytes: None,
            ram_total_bytes: None,
            disk_free_bytes: None,
            disk_total_bytes: None,
            vram_free_bytes: None,
            vram_total_bytes: None,
            battery_percent: None,
            battery_plugged: None,
            active_sessions: None,
            mem_cap_headroom_bytes: None,
        }
    }
}

impl EwmaMetrics {
    /// Creates an empty [`EwmaMetrics`] smoother with smoothing factor `alpha` in `(0.0, 1.0]`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `alpha` is not finite or lies outside `(0.0, 1.0]`.
    pub fn new(alpha: f64) -> Result<Self, ConfigError> {
        if !alpha.is_finite() {
            return Err(ConfigError::NonFiniteParameter { name: "alpha" });
        }
        if alpha <= 0.0 || alpha > 1.0 {
            return Err(ConfigError::OutOfRange {
                name: "alpha",
                expected: "(0.0, 1.0]",
            });
        }
        Ok(Self {
            alpha,
            ..Self::default()
        })
    }

    /// Validates `sample` and updates all present smoothed metrics and gauges.
    ///
    /// Omitted (`None`) fields preserve their prior smoothed values.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::InvalidTelemetry`] if `sample` fails validation.
    pub fn update(&mut self, sample: &TelemetrySample) -> Result<(), LifecycleError> {
        sample.validate()?;
        let alpha = self.alpha;

        if let Some(v) = sample.cpu_usage {
            self.cpu_usage = Some(ewma_step(self.cpu_usage, v, alpha));
        }
        if let Some(v) = sample.cpu_psi {
            self.cpu_psi = Some(ewma_step(self.cpu_psi, v, alpha));
        }
        if let Some(v) = sample.mem_psi {
            self.mem_psi = Some(ewma_step(self.mem_psi, v, alpha));
        }
        if let Some(v) = sample.io_psi {
            self.io_psi = Some(ewma_step(self.io_psi, v, alpha));
        }
        if let Some(v) = sample.gpu_util {
            self.gpu_util = Some(ewma_step(self.gpu_util, v, alpha));
        }
        if let Some(v) = sample.ram_available_bytes {
            self.ram_available_bytes =
                Some(ewma_step(self.ram_available_bytes, u64_to_f64(v), alpha));
        }
        if let Some(v) = sample.ram_total_bytes {
            self.ram_total_bytes = Some(v);
        }
        if let Some(v) = sample.disk_free_bytes {
            self.disk_free_bytes = Some(ewma_step(self.disk_free_bytes, u64_to_f64(v), alpha));
        }
        if let Some(v) = sample.disk_total_bytes {
            self.disk_total_bytes = Some(v);
        }
        if let Some(v) = sample.vram_free_bytes {
            self.vram_free_bytes = Some(ewma_step(self.vram_free_bytes, u64_to_f64(v), alpha));
        }
        if let Some(v) = sample.vram_total_bytes {
            self.vram_total_bytes = Some(v);
        }
        if let Some(v) = sample.battery_percent {
            self.battery_percent = Some(v);
        }
        if let Some(v) = sample.battery_plugged {
            self.battery_plugged = Some(v);
        }
        if let Some(v) = sample.active_sessions {
            self.active_sessions = Some(v);
        }
        if let Some(v) = sample.mem_cap_headroom_bytes {
            self.mem_cap_headroom_bytes =
                Some(ewma_step(self.mem_cap_headroom_bytes, u64_to_f64(v), alpha));
        }
        self.sample_count = self.sample_count.saturating_add(1);
        Ok(())
    }
}

fn check_unit_range(name: &'static str, value: Option<f64>) -> Result<(), LifecycleError> {
    if let Some(v) = value
        && (!v.is_finite() || !(0.0..=1.0).contains(&v))
    {
        return Err(LifecycleError::InvalidTelemetry {
            reason: format!("{name}={v} must be finite and within [0.0, 1.0]"),
        });
    }
    Ok(())
}

fn check_avail_le_total(
    avail_name: &'static str,
    total_name: &'static str,
    avail: Option<u64>,
    total: Option<u64>,
) -> Result<(), LifecycleError> {
    if let (Some(a), Some(t)) = (avail, total)
        && a > t
    {
        return Err(LifecycleError::InvalidTelemetry {
            reason: format!("{avail_name}={a} exceeds {total_name}={t}"),
        });
    }
    Ok(())
}

#[expect(
    clippy::cast_precision_loss,
    reason = "byte counters fit comfortably within f64 dynamic range for EWMA smoothing"
)]
pub(crate) const fn u64_to_f64(value: u64) -> f64 {
    value as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_validation_rejects_invalid_ranges_and_inconsistent_totals() {
        let mut bad_cpu = TelemetrySample {
            cpu_usage: Some(1.01),
            ..TelemetrySample::default()
        };
        assert!(bad_cpu.validate().is_err());

        bad_cpu.cpu_usage = Some(f64::NAN);
        assert!(bad_cpu.validate().is_err());

        let bad_bat = TelemetrySample {
            battery_percent: Some(120.0),
            ..TelemetrySample::default()
        };
        assert!(bad_bat.validate().is_err());

        let bad_ram = TelemetrySample {
            ram_available_bytes: Some(32 * GIB),
            ram_total_bytes: Some(16 * GIB),
            ..TelemetrySample::default()
        };
        assert!(bad_ram.validate().is_err());
    }

    #[test]
    fn ewma_absorbs_single_spike_and_preserves_missing_fields() {
        let mut ewma = EwmaMetrics::new(0.3).unwrap();
        let baseline = TelemetrySample {
            cpu_usage: Some(0.20),
            ram_available_bytes: Some(16 * GIB),
            ram_total_bytes: Some(32 * GIB),
            ..TelemetrySample::default()
        };
        ewma.update(&baseline).unwrap();
        assert!((ewma.cpu_usage.unwrap() - 0.20).abs() < 1e-12);

        // Single 100% spike lifts EWMA to 0.3*1.0 + 0.7*0.2 = 0.44, far below threshold.
        let spike = TelemetrySample {
            cpu_usage: Some(1.0),
            ..TelemetrySample::default()
        };
        ewma.update(&spike).unwrap();
        assert!((ewma.cpu_usage.unwrap() - 0.44).abs() < 1e-12);
        assert!(
            (ewma.ram_available_bytes.unwrap() - u64_to_f64(16 * GIB)).abs() < 1e-6,
            "missing RAM field must keep prior smoothed value"
        );
        assert_eq!(ewma.sample_count, 2);
    }

    #[test]
    fn ewma_alpha_bounds_checked() {
        assert!(EwmaMetrics::new(0.0).is_err());
        assert!(EwmaMetrics::new(-0.1).is_err());
        assert!(EwmaMetrics::new(1.1).is_err());
        assert!(EwmaMetrics::new(f64::INFINITY).is_err());
        assert!(EwmaMetrics::new(1.0).is_ok());
    }
}
