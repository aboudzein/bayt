//! Deterministic truncated exponential control-plane reconnect backoff with SHA-256-derived
//! equal jitter (Brooker 2015), overflow-safe for all `attempt: u32`.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::ConfigError;
use crate::id::{NodeId, put_bytes};

/// Domain tag prefixed onto `(node_id, attempt)` before deriving reconnect jitter.
pub const RECONNECT_JITTER_TAG: &str = "bayt-fleet-reconnect-jitter-v1";

/// Deterministic truncated exponential backoff configuration for control-plane reconnects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ReconnectConfig {
    /// Initial backoff ceiling at `attempt == 0` in milliseconds (`>= 1`).
    pub base_delay_ms: u64,
    /// Hard upper bound on backoff delay in milliseconds (`>= base_delay_ms`).
    pub max_delay_ms: u64,
    /// Exponential factor applied per subsequent reconnect attempt (`>= 1`).
    pub multiplier: u32,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            base_delay_ms: 1_000,
            max_delay_ms: 60_000,
            multiplier: 2,
        }
    }
}

impl ReconnectConfig {
    /// Constructs and validates a [`ReconnectConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `base_delay_ms == 0`, `max_delay_ms < base_delay_ms`, or
    /// `multiplier == 0`.
    pub const fn new(
        base_delay_ms: u64,
        max_delay_ms: u64,
        multiplier: u32,
    ) -> Result<Self, ConfigError> {
        let cfg = Self {
            base_delay_ms,
            max_delay_ms,
            multiplier,
        };
        if let Err(err) = cfg.validate() {
            return Err(err);
        }
        Ok(cfg)
    }

    /// Validates backoff configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `base_delay_ms == 0`, `max_delay_ms < base_delay_ms`, or
    /// `multiplier == 0`.
    pub const fn validate(&self) -> Result<(), ConfigError> {
        if self.base_delay_ms == 0 {
            return Err(ConfigError::ZeroBaseDelay);
        }
        if self.max_delay_ms < self.base_delay_ms {
            return Err(ConfigError::MaxDelayBelowBase {
                base_delay_ms: self.base_delay_ms,
                max_delay_ms: self.max_delay_ms,
            });
        }
        if self.multiplier == 0 {
            return Err(ConfigError::ZeroMultiplier);
        }
        Ok(())
    }

    /// Computes the uncapped-jitter exponential ceiling `min(base_delay_ms * multiplier^attempt,
    /// max_delay_ms)` in bounded $O(1)$ iterations even when `attempt == u32::MAX`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the configuration is invalid.
    pub fn raw_backoff_ms(&self, attempt: u32) -> Result<u64, ConfigError> {
        self.validate()?;
        if attempt == 0 || self.multiplier == 1 {
            return Ok(self.base_delay_ms);
        }
        let factor = u64::from(self.multiplier);
        let mut delay = self.base_delay_ms;
        for _ in 0..attempt {
            delay = delay.saturating_mul(factor).min(self.max_delay_ms);
            if delay >= self.max_delay_ms {
                break;
            }
        }
        Ok(delay)
    }

    /// Returns the inclusive `(min_delay_ms, max_delay_ms)` equal-jitter interval
    /// `[ceil(cap / 2), cap]` for `attempt`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the configuration is invalid.
    pub fn jitter_bounds_ms(&self, attempt: u32) -> Result<(u64, u64), ConfigError> {
        let cap = self.raw_backoff_ms(attempt)?;
        Ok((cap.div_ceil(2), cap))
    }

    /// Derives a deterministic 64-bit hash from `(RECONNECT_JITTER_TAG, node_id, attempt)` via
    /// SHA-256.
    #[must_use]
    pub fn jitter_hash_u64(node_id: &NodeId, attempt: u32) -> u64 {
        let mut buf = Vec::with_capacity(64);
        put_bytes(&mut buf, RECONNECT_JITTER_TAG.as_bytes());
        put_bytes(&mut buf, node_id.as_str().as_bytes());
        buf.extend_from_slice(&attempt.to_be_bytes());
        let digest: [u8; 32] = Sha256::digest(&buf).into();
        u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ])
    }

    /// Computes the deterministic reconnect delay in milliseconds for `(node_id, attempt)` within
    /// `[ceil(cap / 2), cap]`, overflow-safe for all `attempt: u32` and all `max_delay_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the configuration is invalid.
    pub fn delay_ms(&self, node_id: &NodeId, attempt: u32) -> Result<u64, ConfigError> {
        let cap = self.raw_backoff_ms(attempt)?;
        let floor = cap.div_ceil(2);
        let spread = cap - floor;
        if spread == 0 {
            return Ok(floor);
        }
        let hash = Self::jitter_hash_u64(node_id, attempt);
        let offset = hash % (spread + 1);
        Ok(floor + offset)
    }
}

/// Computes the deterministic truncated exponential reconnect delay with SHA-256 equal jitter for
/// `(node_id, attempt)` under `config`.
///
/// # Errors
///
/// Returns [`ConfigError`] if `config` fails validation.
pub fn reconnect_delay_ms(
    config: &ReconnectConfig,
    node_id: &NodeId,
    attempt: u32,
) -> Result<u64, ConfigError> {
    config.delay_ms(node_id, attempt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_handles_u32_max_and_multiplier_one_and_u64_max() {
        let node = NodeId::new("linux-pc").unwrap();

        let constant = ReconnectConfig::new(500, 10_000, 1).unwrap();
        assert_eq!(constant.raw_backoff_ms(u32::MAX).unwrap(), 500);
        let d_const = reconnect_delay_ms(&constant, &node, u32::MAX).unwrap();
        assert!((250..=500).contains(&d_const));

        let huge = ReconnectConfig::new(1_000, u64::MAX, 2).unwrap();
        assert_eq!(huge.raw_backoff_ms(u32::MAX).unwrap(), u64::MAX);
        let d_huge = reconnect_delay_ms(&huge, &node, u32::MAX).unwrap();
        assert!(d_huge >= u64::MAX.div_ceil(2));

        let invalid_zero = ReconnectConfig::new(0, 1_000, 2);
        assert_eq!(invalid_zero, Err(ConfigError::ZeroBaseDelay));
        let invalid_order = ReconnectConfig::new(2_000, 1_000, 2);
        assert!(matches!(
            invalid_order,
            Err(ConfigError::MaxDelayBelowBase { .. })
        ));
    }
}
