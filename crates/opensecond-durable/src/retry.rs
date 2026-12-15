//! Deterministic exponential retry backoff with SHA-256-derived jitter.
//!
//! Zero random number generators and zero global state are used: jitter is derived deterministically
//! from `(work_id, attempt)` so replays and multiple coordinators compute identical retry windows.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::RetryError;
use crate::id::{WorkId, put_bytes};

/// Domain tag prefixed onto `(work_id, attempt)` before deriving deterministic retry jitter.
pub const RETRY_JITTER_TAG: &str = "bayt-durable-retry-jitter-v1";

/// Deterministic exponential backoff policy with bounded hash-derived equal jitter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RetryPolicy {
    /// Maximum total attempts permitted (`>= 1`).
    pub max_attempts: u32,
    /// Initial backoff delay before jitter on attempt 1, in seconds (`>= 1`).
    pub base_delay_secs: u64,
    /// Hard ceiling on backoff delay before jitter, in seconds (`>= base_delay_secs`).
    pub max_delay_secs: u64,
    /// Exponential factor applied per subsequent attempt (`>= 1`).
    pub backoff_multiplier: u32,
}

impl RetryPolicy {
    /// Constructs and validates a [`RetryPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`RetryError`] if `max_attempts == 0`, `base_delay_secs == 0`,
    /// `max_delay_secs < base_delay_secs`, or `backoff_multiplier == 0`.
    pub const fn new(
        max_attempts: u32,
        base_delay_secs: u64,
        max_delay_secs: u64,
        backoff_multiplier: u32,
    ) -> Result<Self, RetryError> {
        let policy = Self {
            max_attempts,
            base_delay_secs,
            max_delay_secs,
            backoff_multiplier,
        };
        if let Err(err) = policy.validate() {
            return Err(err);
        }
        Ok(policy)
    }

    /// Validates invariants on all policy parameters.
    ///
    /// # Errors
    ///
    /// Returns [`RetryError`] if any bound is zero or `max_delay_secs < base_delay_secs`.
    pub const fn validate(&self) -> Result<(), RetryError> {
        if self.max_attempts == 0 {
            return Err(RetryError::ZeroMaxAttempts);
        }
        if self.base_delay_secs == 0 {
            return Err(RetryError::ZeroBaseDelay);
        }
        if self.max_delay_secs < self.base_delay_secs {
            return Err(RetryError::MaxDelayBelowBase {
                base_delay_secs: self.base_delay_secs,
                max_delay_secs: self.max_delay_secs,
            });
        }
        if self.backoff_multiplier == 0 {
            return Err(RetryError::ZeroMultiplier);
        }
        Ok(())
    }

    /// Computes the uncapped-jitter raw exponential backoff ceiling for 1-based `attempt`:
    /// `min(base_delay_secs * backoff_multiplier^(attempt - 1), max_delay_secs)`.
    ///
    /// # Errors
    ///
    /// Returns [`RetryError`] if policy validation fails, `attempt == 0`, or
    /// `attempt >= max_attempts`.
    pub fn raw_backoff_secs(&self, attempt: u32) -> Result<u64, RetryError> {
        self.validate()?;
        if attempt == 0 {
            return Err(RetryError::InvalidAttempt { attempt });
        }
        if attempt >= self.max_attempts {
            return Err(RetryError::AttemptsExhausted {
                attempt,
                max_attempts: self.max_attempts,
            });
        }
        let mut delay = self.base_delay_secs;
        let factor = u64::from(self.backoff_multiplier);
        for _ in 1..attempt {
            delay = delay.saturating_mul(factor).min(self.max_delay_secs);
            if delay >= self.max_delay_secs {
                break;
            }
        }
        Ok(delay)
    }

    /// Returns the inclusive `(min_delay_secs, max_delay_secs)` equal-jitter interval
    /// `[ceil(cap / 2), cap]` for `attempt`.
    ///
    /// # Errors
    ///
    /// Returns [`RetryError`] if [`Self::raw_backoff_secs`] fails.
    pub fn jitter_bounds(&self, attempt: u32) -> Result<(u64, u64), RetryError> {
        let cap = self.raw_backoff_secs(attempt)?;
        Ok((cap.div_ceil(2), cap))
    }

    /// Derives a deterministic 64-bit hash value from `(RETRY_JITTER_TAG, work_id, attempt)`
    /// via SHA-256.
    #[must_use]
    pub fn jitter_hash_u64(work_id: &WorkId, attempt: u32) -> u64 {
        let mut buf = Vec::with_capacity(64);
        put_bytes(&mut buf, RETRY_JITTER_TAG.as_bytes());
        put_bytes(&mut buf, work_id.as_str().as_bytes());
        buf.extend_from_slice(&attempt.to_be_bytes());
        let digest: [u8; 32] = Sha256::digest(&buf).into();
        u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ])
    }

    /// Computes the deterministic retry delay in seconds for `(work_id, attempt)` within
    /// `[ceil(cap / 2), cap]`.
    ///
    /// # Errors
    ///
    /// Returns [`RetryError`] if [`Self::raw_backoff_secs`] fails.
    pub fn delay_secs(&self, work_id: &WorkId, attempt: u32) -> Result<u64, RetryError> {
        let cap = self.raw_backoff_secs(attempt)?;
        let floor = cap.div_ceil(2);
        let spread = cap - floor;
        if spread == 0 {
            return Ok(floor);
        }
        let h = Self::jitter_hash_u64(work_id, attempt);
        let offset = h % (spread + 1);
        Ok(floor + offset)
    }

    /// Returns the next `ready_at` timestamp (`Some(now + delay)`), or `None` when `attempt >=
    /// max_attempts`.
    ///
    /// # Errors
    ///
    /// Returns [`RetryError`] if the policy is invalid or `attempt == 0`.
    pub fn next_ready_at(
        &self,
        work_id: &WorkId,
        attempt: u32,
        now: u64,
    ) -> Result<Option<u64>, RetryError> {
        self.validate()?;
        if attempt == 0 {
            return Err(RetryError::InvalidAttempt { attempt });
        }
        if attempt >= self.max_attempts {
            return Ok(None);
        }
        let delay = self.delay_secs(work_id, attempt)?;
        Ok(Some(now.saturating_add(delay)))
    }
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            base_delay_secs: 5,
            max_delay_secs: 300,
            backoff_multiplier: 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_and_deterministic_jitter_stay_within_bounds() {
        let policy = RetryPolicy::new(6, 10, 120, 2).unwrap();
        let w1 = WorkId::new("task:5595").unwrap();
        let w2 = WorkId::new("task:5596").unwrap();

        assert_eq!(policy.raw_backoff_secs(1).unwrap(), 10);
        assert_eq!(policy.raw_backoff_secs(2).unwrap(), 20);
        assert_eq!(policy.raw_backoff_secs(3).unwrap(), 40);
        assert_eq!(policy.raw_backoff_secs(4).unwrap(), 80);
        assert_eq!(policy.raw_backoff_secs(5).unwrap(), 120);
        assert_eq!(
            policy.raw_backoff_secs(6),
            Err(RetryError::AttemptsExhausted {
                attempt: 6,
                max_attempts: 6
            })
        );

        for attempt in 1..=5 {
            let (lo, hi) = policy.jitter_bounds(attempt).unwrap();
            let d1 = policy.delay_secs(&w1, attempt).unwrap();
            let d1_repeat = policy.delay_secs(&w1, attempt).unwrap();
            let d2 = policy.delay_secs(&w2, attempt).unwrap();
            assert_eq!(d1, d1_repeat);
            assert!(d1 >= lo && d1 <= hi);
            assert!(d2 >= lo && d2 <= hi);
        }
        assert_eq!(policy.next_ready_at(&w1, 6, 1_000).unwrap(), None);
    }
}
