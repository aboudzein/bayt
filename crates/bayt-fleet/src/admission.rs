//! Schmitt-trigger hysteresis admission controller eliminating `Admit` <-> `Pressured`
//! oscillation across transient resource bursts.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::telemetry::{EwmaMetrics, GIB};

/// Specific resource or battery pressure condition blocking new work admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PressureReason {
    /// Smoothed CPU utilization reached or stayed above the hysteresis band.
    CpuUsage,
    /// Smoothed Linux CPU PSI stall ratio reached or stayed above the hysteresis band.
    CpuPsi,
    /// Smoothed Linux memory PSI stall ratio reached or stayed above the hysteresis band.
    MemPsi,
    /// Smoothed Linux I/O PSI stall ratio reached or stayed above the hysteresis band.
    IoPsi,
    /// Smoothed available RAM fell into or remained inside the low-RAM hysteresis band.
    LowRam,
    /// Smoothed free disk space fell into or remained inside the low-disk hysteresis band.
    LowDisk,
    /// Smoothed cgroup memory-cap headroom fell into or remained inside the hysteresis band.
    LowCapHeadroom,
    /// Node is running on battery without AC power and below the battery hysteresis band.
    LowBatteryUnplugged,
}

impl PressureReason {
    /// Short `snake_case` label describing this pressure reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CpuUsage => "cpu_usage",
            Self::CpuPsi => "cpu_psi",
            Self::MemPsi => "mem_psi",
            Self::IoPsi => "io_psi",
            Self::LowRam => "low_ram",
            Self::LowDisk => "low_disk",
            Self::LowCapHeadroom => "low_cap_headroom",
            Self::LowBatteryUnplugged => "low_battery_unplugged",
        }
    }
}

/// Admission status produced by evaluating [`EwmaMetrics`] against [`HysteresisThresholds`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AdmissionState {
    /// No resource pressure condition is latched; node is eligible for `Ready`.
    #[default]
    Admit,
    /// One or more resource pressure conditions are latched; node transitions to `Pressured`.
    Pressured {
        /// Active latched pressure causes.
        reasons: BTreeSet<PressureReason>,
    },
}

impl AdmissionState {
    /// Returns `true` if no pressure conditions are active.
    #[must_use]
    pub const fn is_admitting(&self) -> bool {
        matches!(self, Self::Admit)
    }

    /// Returns `true` if at least one pressure condition is latched.
    #[must_use]
    pub const fn is_pressured(&self) -> bool {
        matches!(self, Self::Pressured { .. })
    }

    /// Returns the active pressure reasons when [`AdmissionState::Pressured`].
    #[must_use]
    pub const fn reasons(&self) -> Option<&BTreeSet<PressureReason>> {
        match self {
            Self::Admit => None,
            Self::Pressured { reasons } => Some(reasons),
        }
    }

    /// Returns `true` if `reason` is currently latched.
    #[must_use]
    pub fn contains(&self, reason: PressureReason) -> bool {
        self.reasons()
            .is_some_and(|reasons| reasons.contains(&reason))
    }
}

/// Dual-threshold Schmitt-trigger hysteresis bands for admission control.
///
/// For upper-bounded metrics (`cpu_usage`, `cpu_psi`, `mem_psi`, `io_psi`), pressure enters at
/// `value >= enter_*` and clears only once `value <= recover_*`, requiring `recover_* < enter_*`.
///
/// For lower-bounded metrics (`min_ram_bytes`, `min_disk_bytes`, `min_cap_headroom_bytes`,
/// `battery_percent`), pressure enters at `value <= enter_*` and clears only once
/// `value >= recover_*`, requiring `enter_* < recover_*`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct HysteresisThresholds {
    /// Smoothed CPU usage at or above which `CpuUsage` latches (`(recover_cpu_usage, 1.0]`).
    pub enter_cpu_usage: f64,
    /// Smoothed CPU usage at or below which `CpuUsage` recovers (`[0.0, enter_cpu_usage)`).
    pub recover_cpu_usage: f64,
    /// Smoothed CPU PSI ratio at or above which `CpuPsi` latches (`(recover_cpu_psi, 1.0]`).
    pub enter_cpu_psi: f64,
    /// Smoothed CPU PSI ratio at or below which `CpuPsi` recovers (`[0.0, enter_cpu_psi)`).
    pub recover_cpu_psi: f64,
    /// Smoothed memory PSI ratio at or above which `MemPsi` latches (`(recover_mem_psi, 1.0]`).
    pub enter_mem_psi: f64,
    /// Smoothed memory PSI ratio at or below which `MemPsi` recovers (`[0.0, enter_mem_psi)`).
    pub recover_mem_psi: f64,
    /// Smoothed I/O PSI ratio at or above which `IoPsi` latches (`(recover_io_psi, 1.0]`).
    pub enter_io_psi: f64,
    /// Smoothed I/O PSI ratio at or below which `IoPsi` recovers (`[0.0, enter_io_psi)`).
    pub recover_io_psi: f64,
    /// Available RAM in bytes at or below which `LowRam` latches (`< recover_min_ram_bytes`).
    pub enter_min_ram_bytes: u64,
    /// Available RAM in bytes at or above which `LowRam` recovers (`> enter_min_ram_bytes`).
    pub recover_min_ram_bytes: u64,
    /// Free disk in bytes at or below which `LowDisk` latches (`< recover_min_disk_bytes`).
    pub enter_min_disk_bytes: u64,
    /// Free disk in bytes at or above which `LowDisk` recovers (`> enter_min_disk_bytes`).
    pub recover_min_disk_bytes: u64,
    /// Cgroup cap headroom in bytes at or below which `LowCapHeadroom` latches.
    pub enter_min_cap_headroom_bytes: u64,
    /// Cgroup cap headroom in bytes at or above which `LowCapHeadroom` recovers.
    pub recover_min_cap_headroom_bytes: u64,
    /// Battery percentage (while unplugged) at or below which `LowBatteryUnplugged` latches.
    pub enter_battery_percent: f64,
    /// Battery percentage (while unplugged) at or above which `LowBatteryUnplugged` recovers.
    pub recover_battery_percent: f64,
}

impl Default for HysteresisThresholds {
    fn default() -> Self {
        Self {
            enter_cpu_usage: 0.85,
            recover_cpu_usage: 0.70,
            enter_cpu_psi: 0.25,
            recover_cpu_psi: 0.10,
            enter_mem_psi: 0.20,
            recover_mem_psi: 0.08,
            enter_io_psi: 0.30,
            recover_io_psi: 0.12,
            enter_min_ram_bytes: 4 * GIB,
            recover_min_ram_bytes: 6 * GIB,
            enter_min_disk_bytes: 15 * GIB,
            recover_min_disk_bytes: 20 * GIB,
            enter_min_cap_headroom_bytes: 2 * GIB,
            recover_min_cap_headroom_bytes: 3 * GIB,
            enter_battery_percent: 20.0,
            recover_battery_percent: 30.0,
        }
    }
}

impl HysteresisThresholds {
    /// Validates finite domains, unit bounds, and strict non-zero deadbands on every pair of
    /// `enter_*` and `recover_*` thresholds.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any parameter is non-finite, out of range, or has a zero or
    /// inverted hysteresis deadband.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_upper_ratio(
            "recover_cpu_usage",
            self.recover_cpu_usage,
            "enter_cpu_usage",
            self.enter_cpu_usage,
        )?;
        validate_upper_ratio(
            "recover_cpu_psi",
            self.recover_cpu_psi,
            "enter_cpu_psi",
            self.enter_cpu_psi,
        )?;
        validate_upper_ratio(
            "recover_mem_psi",
            self.recover_mem_psi,
            "enter_mem_psi",
            self.enter_mem_psi,
        )?;
        validate_upper_ratio(
            "recover_io_psi",
            self.recover_io_psi,
            "enter_io_psi",
            self.enter_io_psi,
        )?;

        validate_lower_bytes(
            "enter_min_ram_bytes",
            self.enter_min_ram_bytes,
            "recover_min_ram_bytes",
            self.recover_min_ram_bytes,
        )?;
        validate_lower_bytes(
            "enter_min_disk_bytes",
            self.enter_min_disk_bytes,
            "recover_min_disk_bytes",
            self.recover_min_disk_bytes,
        )?;
        validate_lower_bytes(
            "enter_min_cap_headroom_bytes",
            self.enter_min_cap_headroom_bytes,
            "recover_min_cap_headroom_bytes",
            self.recover_min_cap_headroom_bytes,
        )?;

        validate_battery_band(self.enter_battery_percent, self.recover_battery_percent)
    }
}

/// Evaluates Schmitt-trigger hysteresis across all resource dimensions using `previous` admission
/// state and smoothed `metrics`.
///
/// Missing (`None`) metrics preserve whether their reason was already latched, except
/// `LowBatteryUnplugged` which clears immediately when AC power is plugged (`battery_plugged ==
/// Some(true)`).
///
/// # Errors
///
/// Returns [`ConfigError`] if `thresholds` fail validation.
pub fn evaluate_admission(
    previous: &AdmissionState,
    metrics: &EwmaMetrics,
    thresholds: &HysteresisThresholds,
) -> Result<AdmissionState, ConfigError> {
    thresholds.validate()?;
    let mut reasons = BTreeSet::new();

    if latch_upper(
        metrics.cpu_usage,
        thresholds.enter_cpu_usage,
        thresholds.recover_cpu_usage,
        previous.contains(PressureReason::CpuUsage),
    ) {
        reasons.insert(PressureReason::CpuUsage);
    }
    if latch_upper(
        metrics.cpu_psi,
        thresholds.enter_cpu_psi,
        thresholds.recover_cpu_psi,
        previous.contains(PressureReason::CpuPsi),
    ) {
        reasons.insert(PressureReason::CpuPsi);
    }
    if latch_upper(
        metrics.mem_psi,
        thresholds.enter_mem_psi,
        thresholds.recover_mem_psi,
        previous.contains(PressureReason::MemPsi),
    ) {
        reasons.insert(PressureReason::MemPsi);
    }
    if latch_upper(
        metrics.io_psi,
        thresholds.enter_io_psi,
        thresholds.recover_io_psi,
        previous.contains(PressureReason::IoPsi),
    ) {
        reasons.insert(PressureReason::IoPsi);
    }

    if latch_lower(
        metrics.ram_available_bytes,
        u64_to_f64(thresholds.enter_min_ram_bytes),
        u64_to_f64(thresholds.recover_min_ram_bytes),
        previous.contains(PressureReason::LowRam),
    ) {
        reasons.insert(PressureReason::LowRam);
    }
    if latch_lower(
        metrics.disk_free_bytes,
        u64_to_f64(thresholds.enter_min_disk_bytes),
        u64_to_f64(thresholds.recover_min_disk_bytes),
        previous.contains(PressureReason::LowDisk),
    ) {
        reasons.insert(PressureReason::LowDisk);
    }
    if latch_lower(
        metrics.mem_cap_headroom_bytes,
        u64_to_f64(thresholds.enter_min_cap_headroom_bytes),
        u64_to_f64(thresholds.recover_min_cap_headroom_bytes),
        previous.contains(PressureReason::LowCapHeadroom),
    ) {
        reasons.insert(PressureReason::LowCapHeadroom);
    }

    let was_battery = previous.contains(PressureReason::LowBatteryUnplugged);
    let battery_latched = match metrics.battery_plugged {
        Some(false) => latch_lower(
            metrics.battery_percent,
            thresholds.enter_battery_percent,
            thresholds.recover_battery_percent,
            was_battery,
        ),
        Some(true) | None => false,
    };
    if battery_latched {
        reasons.insert(PressureReason::LowBatteryUnplugged);
    }

    if reasons.is_empty() {
        Ok(AdmissionState::Admit)
    } else {
        Ok(AdmissionState::Pressured { reasons })
    }
}

const fn latch_upper(value: Option<f64>, enter: f64, recover: f64, was_latched: bool) -> bool {
    let Some(v) = value else {
        return was_latched;
    };
    if was_latched { v > recover } else { v >= enter }
}

const fn latch_lower(value: Option<f64>, enter: f64, recover: f64, was_latched: bool) -> bool {
    let Some(v) = value else {
        return was_latched;
    };
    if was_latched { v < recover } else { v <= enter }
}

fn validate_upper_ratio(
    recover_name: &'static str,
    recover: f64,
    enter_name: &'static str,
    enter: f64,
) -> Result<(), ConfigError> {
    if !recover.is_finite() {
        return Err(ConfigError::NonFiniteParameter { name: recover_name });
    }
    if !enter.is_finite() {
        return Err(ConfigError::NonFiniteParameter { name: enter_name });
    }
    if !(0.0..=1.0).contains(&recover) {
        return Err(ConfigError::OutOfRange {
            name: recover_name,
            expected: "[0.0, 1.0]",
        });
    }
    if !(0.0..=1.0).contains(&enter) {
        return Err(ConfigError::OutOfRange {
            name: enter_name,
            expected: "[0.0, 1.0]",
        });
    }
    if recover >= enter {
        return Err(ConfigError::InvalidThresholdOrder {
            lower_name: recover_name,
            upper_name: enter_name,
        });
    }
    Ok(())
}

const fn validate_lower_bytes(
    enter_name: &'static str,
    enter: u64,
    recover_name: &'static str,
    recover: u64,
) -> Result<(), ConfigError> {
    if enter >= recover {
        return Err(ConfigError::InvalidThresholdOrder {
            lower_name: enter_name,
            upper_name: recover_name,
        });
    }
    Ok(())
}

fn validate_battery_band(enter: f64, recover: f64) -> Result<(), ConfigError> {
    if !enter.is_finite() {
        return Err(ConfigError::NonFiniteParameter {
            name: "enter_battery_percent",
        });
    }
    if !recover.is_finite() {
        return Err(ConfigError::NonFiniteParameter {
            name: "recover_battery_percent",
        });
    }
    if !(0.0..=100.0).contains(&enter) {
        return Err(ConfigError::OutOfRange {
            name: "enter_battery_percent",
            expected: "[0.0, 100.0]",
        });
    }
    if !(0.0..=100.0).contains(&recover) {
        return Err(ConfigError::OutOfRange {
            name: "recover_battery_percent",
            expected: "[0.0, 100.0]",
        });
    }
    if enter >= recover {
        return Err(ConfigError::InvalidThresholdOrder {
            lower_name: "enter_battery_percent",
            upper_name: "recover_battery_percent",
        });
    }
    Ok(())
}

#[expect(
    clippy::cast_precision_loss,
    reason = "threshold byte bounds fit well inside IEEE-754 double precision for hysteresis comparison"
)]
const fn u64_to_f64(value: u64) -> f64 {
    value as f64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::TelemetrySample;

    #[test]
    fn thresholds_reject_equal_or_inverted_bands() {
        let mut inverted_cpu = HysteresisThresholds::default();
        inverted_cpu.recover_cpu_usage = inverted_cpu.enter_cpu_usage;
        assert!(inverted_cpu.validate().is_err());

        let mut inverted_ram = HysteresisThresholds::default();
        inverted_ram.enter_min_ram_bytes = inverted_ram.recover_min_ram_bytes + 1;
        assert!(inverted_ram.validate().is_err());

        let bad_battery = HysteresisThresholds {
            recover_battery_percent: 101.0,
            ..HysteresisThresholds::default()
        };
        assert!(bad_battery.validate().is_err());
    }

    #[test]
    fn schmitt_trigger_holds_deadband_and_clears_battery_on_plug_in() {
        let thresholds = HysteresisThresholds::default();
        let mut ewma = EwmaMetrics::new(1.0).unwrap();
        let mut state = AdmissionState::Admit;

        // Inside deadband (0.78 in (0.70, 0.85)): stays Admit.
        ewma.update(&TelemetrySample {
            cpu_usage: Some(0.78),
            ram_available_bytes: Some(5 * GIB),
            battery_percent: Some(25.0),
            battery_plugged: Some(false),
            ..TelemetrySample::default()
        })
        .unwrap();
        state = evaluate_admission(&state, &ewma, &thresholds).unwrap();
        assert_eq!(state, AdmissionState::Admit);

        // Cross upper CPU enter (0.86) and lower unplugged battery (15%).
        ewma.update(&TelemetrySample {
            cpu_usage: Some(0.86),
            battery_percent: Some(15.0),
            battery_plugged: Some(false),
            ..TelemetrySample::default()
        })
        .unwrap();
        state = evaluate_admission(&state, &ewma, &thresholds).unwrap();
        assert!(state.contains(PressureReason::CpuUsage));
        assert!(state.contains(PressureReason::LowBatteryUnplugged));
        assert!(!state.contains(PressureReason::LowRam));

        // CPU returns inside deadband (0.75) -> stays latched! Plugging in AC clears battery.
        ewma.update(&TelemetrySample {
            cpu_usage: Some(0.75),
            battery_plugged: Some(true),
            ..TelemetrySample::default()
        })
        .unwrap();
        state = evaluate_admission(&state, &ewma, &thresholds).unwrap();
        assert!(state.contains(PressureReason::CpuUsage));
        assert!(!state.contains(PressureReason::LowBatteryUnplugged));

        // CPU drops to recover_cpu_usage (0.70) -> recovers to Admit.
        ewma.update(&TelemetrySample {
            cpu_usage: Some(0.70),
            ..TelemetrySample::default()
        })
        .unwrap();
        state = evaluate_admission(&state, &ewma, &thresholds).unwrap();
        assert_eq!(state, AdmissionState::Admit);
    }
}
