//! Deterministic period spend caps and accounting ledgers.
//!
//! Spend caps are strictly fail-closed: an explicit [`BudgetCap`] can refuse an effect, and a
//! missing cap refuses any spend (`NoCapConfigured`), while staying within cap never by itself
//! grants authority over an action.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::effect::{CurrencyCode, MoneyAmount};
use crate::error::BudgetError;
use crate::principal::PrincipalId;

/// Validated accounting period key in canonical `YYYY-MM` or `YYYY-MM-DD` form.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeriodKey(String);

impl PeriodKey {
    /// Validates and constructs a [`PeriodKey`] (`YYYY-MM` or `YYYY-MM-DD`).
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::InvalidPeriod`] if the format or calendar date is invalid.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, BudgetError> {
        Self::parse(raw.as_ref())
    }

    /// Parses a string slice into a [`PeriodKey`].
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::InvalidPeriod`] on malformed or out-of-range dates.
    pub fn parse(text: &str) -> Result<Self, BudgetError> {
        let bytes = text.as_bytes();
        let err = || BudgetError::InvalidPeriod {
            value: text.to_owned(),
        };

        if bytes.len() == 7 {
            if bytes[4] != b'-'
                || !bytes[0..4].iter().all(u8::is_ascii_digit)
                || !bytes[5..7].iter().all(u8::is_ascii_digit)
            {
                return Err(err());
            }
            let month: u8 = text[5..7].parse().map_err(|_| err())?;
            if !(1..=12).contains(&month) {
                return Err(err());
            }
            return Ok(Self(text.to_owned()));
        }

        if bytes.len() == 10 {
            if bytes[4] != b'-'
                || bytes[7] != b'-'
                || !bytes[0..4].iter().all(u8::is_ascii_digit)
                || !bytes[5..7].iter().all(u8::is_ascii_digit)
                || !bytes[8..10].iter().all(u8::is_ascii_digit)
            {
                return Err(err());
            }
            let year: u16 = text[0..4].parse().map_err(|_| err())?;
            let month: u8 = text[5..7].parse().map_err(|_| err())?;
            let day: u8 = text[8..10].parse().map_err(|_| err())?;
            if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
                return Err(err());
            }
            return Ok(Self(text.to_owned()));
        }

        Err(err())
    }

    /// Computes the deterministic UTC calendar month `YYYY-MM` for `unix_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::InvalidPeriod`] if `unix_secs` falls outside years `1970..=9999`.
    pub fn month_utc(unix_secs: u64) -> Result<Self, BudgetError> {
        let (year, month, _) = utc_civil_from_secs(unix_secs)?;
        Ok(Self(format!("{year:04}-{month:02}")))
    }

    /// Computes the deterministic UTC calendar day `YYYY-MM-DD` for `unix_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::InvalidPeriod`] if `unix_secs` falls outside years `1970..=9999`.
    pub fn day_utc(unix_secs: u64) -> Result<Self, BudgetError> {
        let (year, month, day) = utc_civil_from_secs(unix_secs)?;
        Ok(Self(format!("{year:04}-{month:02}-{day:02}")))
    }

    /// Returns the period key as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[allow(
    clippy::manual_is_multiple_of,
    reason = "u16::is_multiple_of is unavailable on MSRV 1.88"
)]
const fn is_leap_year(year: u16) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn utc_civil_from_secs(unix_secs: u64) -> Result<(u16, u8, u8), BudgetError> {
    let days = i64::try_from(unix_secs / 86_400).map_err(|_| BudgetError::InvalidPeriod {
        value: unix_secs.to_string(),
    })?;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year_i64 = y + i64::from(m <= 2);

    if !(1970..=9999).contains(&year_i64) {
        return Err(BudgetError::InvalidPeriod {
            value: unix_secs.to_string(),
        });
    }
    let year = u16::try_from(year_i64).map_err(|_| BudgetError::InvalidPeriod {
        value: unix_secs.to_string(),
    })?;
    let month = u8::try_from(m).map_err(|_| BudgetError::InvalidPeriod {
        value: unix_secs.to_string(),
    })?;
    let day = u8::try_from(d).map_err(|_| BudgetError::InvalidPeriod {
        value: unix_secs.to_string(),
    })?;
    Ok((year, month, day))
}

impl AsRef<str> for PeriodKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for PeriodKey {
    type Err = BudgetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for PeriodKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for PeriodKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeriodKey({:?})", self.0)
    }
}

impl Serialize for PeriodKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PeriodKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Per-period spending ceiling configured for a principal.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BudgetCap {
    /// Maximum cumulative minor units allowed per accounting period.
    pub max_minor_units: u64,
    /// Currency in which this cap is denominated.
    pub currency: CurrencyCode,
}

impl BudgetCap {
    /// Constructs a [`BudgetCap`] with explicit `max_minor_units` and `currency`.
    #[must_use]
    pub const fn new(max_minor_units: u64, currency: CurrencyCode) -> Self {
        Self {
            max_minor_units,
            currency,
        }
    }
}

/// Checks whether spending `amount` on top of `spent_minor_units` stays within `cap` (returning the
/// remaining headroom in minor units), failing closed when no cap is configured.
///
/// # Errors
///
/// Returns [`BudgetError`] if `cap` is `None`, currencies differ, integer addition overflows, or
/// the new total exceeds `cap.max_minor_units`.
pub fn check_budget(
    spent_minor_units: u64,
    amount: &MoneyAmount,
    cap: Option<&BudgetCap>,
    principal: &PrincipalId,
    period: &PeriodKey,
) -> Result<u64, BudgetError> {
    let Some(cap) = cap else {
        return Err(BudgetError::NoCapConfigured {
            principal: principal.clone(),
            period: period.clone(),
        });
    };
    if cap.currency != amount.currency {
        return Err(BudgetError::CurrencyMismatch {
            cap_currency: cap.currency.as_str().to_owned(),
            request_currency: amount.currency.as_str().to_owned(),
        });
    }
    let total = spent_minor_units
        .checked_add(amount.minor_units)
        .ok_or(BudgetError::Overflow {
            spent: spent_minor_units,
            requested: amount.minor_units,
        })?;
    if total > cap.max_minor_units {
        return Err(BudgetError::CapExceeded {
            spent: spent_minor_units,
            requested: amount.minor_units,
            cap: cap.max_minor_units,
            currency: cap.currency.as_str().to_owned(),
        });
    }
    Ok(cap.max_minor_units - total)
}

/// Deterministic in-memory spend caps and per-period spending totals.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetLedger {
    caps: BTreeMap<PrincipalId, BudgetCap>,
    spent: BTreeMap<PrincipalId, BTreeMap<PeriodKey, BTreeMap<CurrencyCode, u64>>>,
}

impl BudgetLedger {
    /// Creates an empty [`BudgetLedger`] with no configured caps (fail-closed for all spends).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            caps: BTreeMap::new(),
            spent: BTreeMap::new(),
        }
    }

    /// Configures or replaces the per-period [`BudgetCap`] for `principal`.
    pub fn set_cap(&mut self, principal: PrincipalId, cap: BudgetCap) {
        self.caps.insert(principal, cap);
    }

    /// Removes any configured [`BudgetCap`] for `principal`.
    pub fn remove_cap(&mut self, principal: &PrincipalId) -> Option<BudgetCap> {
        self.caps.remove(principal)
    }

    /// Returns the configured [`BudgetCap`] for `principal`, if any.
    #[must_use]
    pub fn cap_for(&self, principal: &PrincipalId) -> Option<&BudgetCap> {
        self.caps.get(principal)
    }

    /// Returns cumulative minor units already spent by `principal` in `period` and `currency`.
    #[must_use]
    pub fn spent(
        &self,
        principal: &PrincipalId,
        period: &PeriodKey,
        currency: &CurrencyCode,
    ) -> u64 {
        self.spent
            .get(principal)
            .and_then(|periods| periods.get(period))
            .and_then(|currencies| currencies.get(currency))
            .copied()
            .unwrap_or(0)
    }

    /// Checks whether `amount` is within `principal`'s configured cap for `period`, returning the
    /// remaining headroom in minor units without mutating the ledger.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError`] if no cap exists, currencies differ, addition overflows, or the cap
    /// is exceeded.
    pub fn check(
        &self,
        principal: &PrincipalId,
        period: &PeriodKey,
        amount: &MoneyAmount,
    ) -> Result<u64, BudgetError> {
        let already = self.spent(principal, period, &amount.currency);
        check_budget(already, amount, self.caps.get(principal), principal, period)
    }

    /// Verifies `amount` against `principal`'s cap and commits the spend to `period`, returning
    /// the remaining headroom in minor units.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError`] if the spend fails [`Self::check`]; nothing is mutated on error.
    pub fn record_spend(
        &mut self,
        principal: &PrincipalId,
        period: &PeriodKey,
        amount: &MoneyAmount,
    ) -> Result<u64, BudgetError> {
        let remaining = self.check(principal, period, amount)?;
        let current = self.spent(principal, period, &amount.currency);
        let updated = current
            .checked_add(amount.minor_units)
            .ok_or(BudgetError::Overflow {
                spent: current,
                requested: amount.minor_units,
            })?;
        self.spent
            .entry(principal.clone())
            .or_default()
            .entry(period.clone())
            .or_default()
            .insert(amount.currency.clone(), updated);
        Ok(remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_period_keys_and_leap_years() {
        assert_eq!(PeriodKey::day_utc(0).unwrap().as_str(), "1970-01-01");
        assert_eq!(PeriodKey::month_utc(0).unwrap().as_str(), "1970-01");
        // 2024-02-29 00:00:00 UTC = 1709164800
        assert_eq!(
            PeriodKey::day_utc(1_709_164_800).unwrap().as_str(),
            "2024-02-29"
        );
        // 2026-12-12 00:00:00 UTC = 1797033600
        assert_eq!(
            PeriodKey::month_utc(1_797_033_600).unwrap().as_str(),
            "2026-12"
        );
        assert!(PeriodKey::parse("2025-02-29").is_err());
        assert!(PeriodKey::parse("2024-02-29").is_ok());
        assert!(PeriodKey::parse("2026-13").is_err());
    }

    #[test]
    fn ledger_fails_closed_and_enforces_cap_and_currency() {
        let actor = PrincipalId::new("worker-a").unwrap();
        let period = PeriodKey::new("2026-12").unwrap();
        let usd = CurrencyCode::new("USD").unwrap();
        let eur = CurrencyCode::new("EUR").unwrap();

        let mut ledger = BudgetLedger::new();
        assert!(matches!(
            ledger.check(&actor, &period, &MoneyAmount::new(100, usd.clone())),
            Err(BudgetError::NoCapConfigured { .. })
        ));

        ledger.set_cap(actor.clone(), BudgetCap::new(10_000, usd.clone()));
        assert_eq!(
            ledger
                .record_spend(&actor, &period, &MoneyAmount::new(4_000, usd.clone()))
                .unwrap(),
            6_000
        );
        assert_eq!(
            ledger.record_spend(&actor, &period, &MoneyAmount::new(6_001, usd.clone())),
            Err(BudgetError::CapExceeded {
                spent: 4_000,
                requested: 6_001,
                cap: 10_000,
                currency: "USD".to_owned(),
            })
        );
        assert!(matches!(
            ledger.check(&actor, &period, &MoneyAmount::new(100, eur)),
            Err(BudgetError::CurrencyMismatch { .. })
        ));
    }
}
