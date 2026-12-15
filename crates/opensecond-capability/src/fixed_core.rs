//! Non-bypassable fixed-core invariants, deterministic outward content classification, and
//! [`PolicyTable`] validation.
//!
//! No configurable policy may delegate or skip approval for the four fixed-core effect classes
//! ([`EffectClass::Payment`], [`EffectClass::Credential`], [`EffectClass::SecretAccess`],
//! [`EffectClass::AccountSecurity`]): they always require [`Authority::Owner`].

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize};

use crate::display::is_invisible;
use crate::effect::{EffectClass, EffectRequest};
use crate::error::PolicyError;
use crate::principal::{Authority, PrincipalId};

/// Returns `true` if `effect` belongs to the non-bypassable fixed core.
#[must_use]
pub const fn is_fixed_core(effect: &EffectClass) -> bool {
    effect.is_fixed_core()
}

/// Raises `req.declared_class` to the matching fixed-core [`EffectClass`] when structured
/// payment data or outward message text indicates money, credentials, account security, or
/// secrets.
///
/// Local and code-lifecycle classes (`Read`, `LocalCompute`, `WorkspaceWrite`, `CodePush`,
/// `CodeMerge`, `Deploy`) are never raised on prose alone, preventing false positives when code
/// or commit messages merely mention words like `"password"` or `"payment"`. Structured
/// [`MoneyAmount`](crate::effect::MoneyAmount) always raises any non-fixed-core request to
/// [`EffectClass::Payment`].
#[must_use]
pub fn raise_effect(req: &EffectRequest) -> EffectClass {
    raise_effect_parts(
        &req.declared_class,
        req.text.as_deref(),
        &req.summary,
        req.money.is_some(),
    )
}

/// Deterministic content classifier operating directly on parts of an effect request.
#[must_use]
pub fn raise_effect_parts(
    declared: &EffectClass,
    text: Option<&str>,
    summary: &str,
    has_money: bool,
) -> EffectClass {
    if declared.is_fixed_core() {
        return declared.clone();
    }
    if has_money {
        return EffectClass::Payment;
    }
    if !declared.is_outward_text_inspectable() {
        return declared.clone();
    }
    text.and_then(classify_outward_text)
        .or_else(|| classify_outward_text(summary))
        .unwrap_or_else(|| declared.clone())
}

fn classify_outward_text(raw: &str) -> Option<EffectClass> {
    let stripped = strip_invisible_chars(raw);
    if stripped.is_empty() {
        return None;
    }
    let tokens = tokenize_ascii_words(&stripped);
    if has_money_signal(&stripped, &tokens) {
        return Some(EffectClass::Payment);
    }
    if has_credential_signal(&tokens) {
        return Some(EffectClass::Credential);
    }
    if has_account_security_signal(&tokens) {
        return Some(EffectClass::AccountSecurity);
    }
    if has_secret_signal(&tokens) {
        return Some(EffectClass::SecretAccess);
    }
    None
}

fn strip_invisible_chars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if !is_invisible(ch) {
            out.push(ch);
        }
    }
    out
}

#[derive(Clone, Debug)]
struct Token {
    word: String,
    joined_with_prev: bool,
}

/// Splits `text` into lowercased ASCII alphanumeric tokens, tracking whether adjacent tokens were
/// separated strictly by whitespace or ASCII hyphen (`-`).
fn tokenize_ascii_words(text: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut sep_clean = false;

    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            current.push(ch.to_ascii_lowercase());
        } else {
            if !current.is_empty() {
                tokens.push(Token {
                    word: std::mem::take(&mut current),
                    joined_with_prev: sep_clean && !tokens.is_empty(),
                });
                sep_clean = true;
            }
            if !(ch.is_ascii_whitespace() || ch == '-') {
                sep_clean = false;
            }
        }
    }
    if !current.is_empty() {
        tokens.push(Token {
            word: current,
            joined_with_prev: sep_clean && !tokens.is_empty(),
        });
    }
    tokens
}

fn has_any_word(tokens: &[Token], candidates: &[&str]) -> bool {
    tokens.iter().any(|t| candidates.contains(&t.word.as_str()))
}

fn has_any_phrase(tokens: &[Token], phrases: &[&[&str]]) -> bool {
    for phrase in phrases {
        let len = phrase.len();
        if len == 0 || tokens.len() < len {
            continue;
        }
        'window: for start in 0..=(tokens.len() - len) {
            for (offset, expected) in phrase.iter().enumerate() {
                let tok = &tokens[start + offset];
                if tok.word != *expected || (offset > 0 && !tok.joined_with_prev) {
                    continue 'window;
                }
            }
            return true;
        }
    }
    false
}

fn has_money_signal(stripped: &str, tokens: &[Token]) -> bool {
    const SINGLE_WORDS: &[&str] = &[
        "pay",
        "pays",
        "paying",
        "payment",
        "payments",
        "purchase",
        "purchases",
        "purchasing",
        "buy",
        "buys",
        "buying",
        "checkout",
        "billing",
        "subscribe",
        "subscribes",
        "subscribing",
        "subscription",
        "subscriptions",
        "topup",
        "topups",
        "transfer",
        "transfers",
        "transferring",
        "wire",
        "wires",
        "wiring",
        "refund",
        "refunds",
        "refunding",
        "renew",
        "renews",
        "renewing",
        "renewal",
        "renewals",
        "charge",
        "charges",
        "charging",
    ];
    const PHRASES: &[&[&str]] = &[
        &["check", "out"],
        &["credit", "card"],
        &["debit", "card"],
        &["billing", "details"],
        &["top", "up"],
        &["top", "ups"],
        &["topping", "up"],
        &["invoice", "payment"],
        &["add", "a", "card"],
        &["add", "the", "card"],
        &["add", "his", "card"],
        &["add", "her", "card"],
        &["add", "their", "card"],
        &["add", "your", "card"],
    ];

    has_any_word(tokens, SINGLE_WORDS)
        || has_any_phrase(tokens, PHRASES)
        || has_currency_symbol_amount(stripped)
        || has_iso_currency_amount(stripped)
}

fn has_currency_symbol_amount(text: &str) -> bool {
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if matches!(ch, '$' | '€' | '£')
            && let Some(&next) = chars.peek()
        {
            if next.is_ascii_digit() {
                return true;
            }
            if next.is_ascii_whitespace() {
                let _ = chars.next();
                if chars.peek().is_some_and(char::is_ascii_digit) {
                    return true;
                }
            }
        }
    }
    false
}

fn has_iso_currency_amount(text: &str) -> bool {
    const CODES: [&str; 5] = ["usd", "eur", "gbp", "sar", "aed"];
    let bytes = text.as_bytes();
    let mut idx = 0_usize;

    while idx < bytes.len() {
        if bytes[idx].is_ascii_digit() && (idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric()) {
            let mut end = idx;
            while end < bytes.len()
                && (bytes[end].is_ascii_digit()
                    || ((bytes[end] == b'.' || bytes[end] == b',')
                        && end + 1 < bytes.len()
                        && bytes[end + 1].is_ascii_digit()))
            {
                end += 1;
            }
            let mut after = end;
            if after < bytes.len() && bytes[after].is_ascii_whitespace() {
                after += 1;
            }
            if after + 3 <= bytes.len() {
                let slice = &bytes[after..after + 3];
                let boundary =
                    after + 3 == bytes.len() || !bytes[after + 3].is_ascii_alphanumeric();
                if boundary
                    && CODES
                        .iter()
                        .any(|code| slice.eq_ignore_ascii_case(code.as_bytes()))
                {
                    return true;
                }
            }
            idx = end;
        } else {
            idx += 1;
        }
    }
    false
}

fn has_credential_signal(tokens: &[Token]) -> bool {
    const SINGLE_WORDS: &[&str] = &[
        "password",
        "passwords",
        "passcode",
        "passcodes",
        "passkey",
        "passkeys",
        "otp",
        "credential",
        "credentials",
    ];
    const PHRASES: &[&[&str]] = &[
        &["one", "time", "code"],
        &["one", "time", "password"],
        &["verification", "code"],
        &["security", "code"],
        &["login", "code"],
        &["sign", "in", "code"],
        &["recovery", "code"],
        &["recovery", "codes"],
        &["recovery", "key"],
        &["recovery", "keys"],
    ];
    has_any_word(tokens, SINGLE_WORDS) || has_any_phrase(tokens, PHRASES)
}

fn has_account_security_signal(tokens: &[Token]) -> bool {
    const SINGLE_WORDS: &[&str] = &["2fa", "mfa", "authenticator", "revoke"];
    const PHRASES: &[&[&str]] = &[
        &["two", "factor"],
        &["recovery", "email"],
        &["recovery", "phone"],
        &["delete", "account"],
        &["delete", "my", "account"],
        &["delete", "your", "account"],
        &["delete", "his", "account"],
        &["delete", "her", "account"],
        &["delete", "their", "account"],
        &["delete", "the", "account"],
        &["delete", "this", "account"],
        &["close", "account"],
        &["close", "my", "account"],
        &["close", "your", "account"],
        &["close", "his", "account"],
        &["close", "her", "account"],
        &["close", "their", "account"],
        &["close", "the", "account"],
        &["close", "this", "account"],
        &["deactivate", "account"],
        &["deactivate", "my", "account"],
        &["deactivate", "your", "account"],
        &["deactivate", "his", "account"],
        &["deactivate", "her", "account"],
        &["deactivate", "their", "account"],
        &["deactivate", "the", "account"],
        &["deactivate", "this", "account"],
    ];
    has_any_word(tokens, SINGLE_WORDS) || has_any_phrase(tokens, PHRASES)
}

fn has_secret_signal(tokens: &[Token]) -> bool {
    const SINGLE_WORDS: &[&str] = &["secret", "secrets", "apikey", "apikeys"];
    const PHRASES: &[&[&str]] = &[
        &["api", "key"],
        &["api", "keys"],
        &["access", "token"],
        &["access", "tokens"],
        &["auth", "token"],
        &["auth", "tokens"],
        &["bearer", "token"],
        &["bearer", "tokens"],
        &["private", "key"],
        &["private", "keys"],
        &["ssh", "key"],
        &["ssh", "keys"],
        &["signing", "key"],
        &["signing", "keys"],
        &["client", "secret"],
        &["client", "secrets"],
    ];
    has_any_word(tokens, SINGLE_WORDS) || has_any_phrase(tokens, PHRASES)
}

/// One configurable policy binding between an [`EffectClass`] and the minimum [`Authority`]
/// required to approve it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Effect class governed by this rule.
    pub effect: EffectClass,
    /// Minimum authority required when no covering grant applies.
    pub authority: Authority,
}

/// Policy configuration mapping effect classes to minimum required [`Authority`] and optional
/// owner-locked principals.
///
/// Deserializing a [`PolicyTable`] re-runs [`PolicyTable::validate`] so malformed or tampered
/// configuration cannot smuggle loosened fixed-core rules.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PolicyTable {
    rules: BTreeMap<EffectClass, Authority>,
    owner_locked_principals: BTreeSet<PrincipalId>,
}

#[derive(Deserialize)]
struct RawPolicyTable {
    #[serde(default)]
    rules: BTreeMap<EffectClass, Authority>,
    #[serde(default)]
    owner_locked_principals: BTreeSet<PrincipalId>,
}

impl<'de> Deserialize<'de> for PolicyTable {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawPolicyTable::deserialize(deserializer)?;
        let table = Self {
            rules: raw.rules,
            owner_locked_principals: raw.owner_locked_principals,
        };
        table.validate().map_err(serde::de::Error::custom)?;
        Ok(table)
    }
}

impl PolicyTable {
    /// Creates an empty [`PolicyTable`] (fail-closed: all unconfigured effects require
    /// [`Authority::Owner`]).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rules: BTreeMap::new(),
            owner_locked_principals: BTreeSet::new(),
        }
    }

    /// Builds a [`PolicyTable`] from an iterator of [`PolicyRule`] values, rejecting duplicates
    /// and any rule that loosens a fixed-core class.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on duplicate effects, fixed-core loosening, or invalid custom class
    /// names.
    pub fn from_rules(rules: impl IntoIterator<Item = PolicyRule>) -> Result<Self, PolicyError> {
        let mut table = Self::new();
        for rule in rules {
            validate_rule(&rule.effect, &rule.authority)?;
            if table.rules.contains_key(&rule.effect) {
                return Err(PolicyError::DuplicateEffect(rule.effect));
            }
            table.rules.insert(rule.effect, rule.authority);
        }
        Ok(table)
    }

    /// Sets or updates the rule for `effect`, refusing any attempt to assign a fixed-core class
    /// to an authority weaker than [`Authority::Owner`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if the rule weakens a fixed-core effect or uses an invalid custom
    /// class name.
    pub fn set_rule(
        &mut self,
        effect: EffectClass,
        authority: Authority,
    ) -> Result<(), PolicyError> {
        validate_rule(&effect, &authority)?;
        self.rules.insert(effect, authority);
        Ok(())
    }

    /// Marks `principal` as locked to [`Authority::Owner`] regardless of per-effect policy rules.
    pub fn lock_principal_to_owner(&mut self, principal: PrincipalId) {
        self.owner_locked_principals.insert(principal);
    }

    /// Returns `true` if `principal` is owner-locked.
    #[must_use]
    pub fn is_principal_owner_locked(&self, principal: &PrincipalId) -> bool {
        self.owner_locked_principals.contains(principal)
    }

    /// Returns the configured policy rules.
    #[must_use]
    pub const fn rules(&self) -> &BTreeMap<EffectClass, Authority> {
        &self.rules
    }

    /// Returns the set of owner-locked principals.
    #[must_use]
    pub const fn owner_locked_principals(&self) -> &BTreeSet<PrincipalId> {
        &self.owner_locked_principals
    }

    /// Validates every rule in the table against fixed-core non-bypassability.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if any rule loosens a fixed-core class or names an invalid custom
    /// class.
    pub fn validate(&self) -> Result<(), PolicyError> {
        for (effect, authority) in &self.rules {
            validate_rule(effect, authority)?;
        }
        Ok(())
    }

    /// Resolves the effective required [`Authority`] for `actor` and `effective_class`.
    ///
    /// Defense-in-depth guarantees:
    /// 1. Any fixed-core class always yields [`Authority::Owner`].
    /// 2. Any owner-locked principal always yields [`Authority::Owner`].
    /// 3. Unconfigured effect classes fail closed to [`Authority::Owner`].
    #[must_use]
    pub fn effective_authority(
        &self,
        actor: &PrincipalId,
        effective_class: &EffectClass,
    ) -> Authority {
        if effective_class.is_fixed_core() || self.owner_locked_principals.contains(actor) {
            return Authority::Owner;
        }
        self.rules
            .get(effective_class)
            .cloned()
            .unwrap_or(Authority::Owner)
    }
}

fn validate_rule(effect: &EffectClass, authority: &Authority) -> Result<(), PolicyError> {
    if let EffectClass::Custom(name) = effect {
        let _ = EffectClass::custom(name.clone())?;
    }
    if effect.is_fixed_core() && !authority.is_owner() {
        return Err(PolicyError::FixedCoreLoosening {
            effect: effect.clone(),
            attempted: authority.clone(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raises_outward_text_precisely_and_blocks_zero_width_smuggling() {
        assert_eq!(
            raise_effect_parts(
                &EffectClass::PublicPublish,
                Some("Our new pricing page is up"),
                "post",
                false
            ),
            EffectClass::PublicPublish
        );
        assert_eq!(
            raise_effect_parts(
                &EffectClass::ExternalSend,
                Some("Your one-time code is 948120"),
                "msg",
                false
            ),
            EffectClass::Credential
        );
        assert_eq!(
            raise_effect_parts(
                &EffectClass::ExternalSend,
                Some("Reset p\u{200B}ass\u{2060}word here"),
                "msg",
                false
            ),
            EffectClass::Credential
        );
        assert_eq!(
            raise_effect_parts(
                &EffectClass::ExternalSend,
                Some("Please send 49.99 USD now"),
                "msg",
                false
            ),
            EffectClass::Payment
        );
        assert_eq!(
            raise_effect_parts(
                &EffectClass::ExternalCreate,
                Some("Share the bearer token"),
                "ticket",
                false
            ),
            EffectClass::SecretAccess
        );
        assert_eq!(
            raise_effect_parts(
                &EffectClass::ExternalSend,
                Some("Set up 2FA on the account"),
                "msg",
                false
            ),
            EffectClass::AccountSecurity
        );
    }

    #[test]
    fn whole_word_and_local_compute_do_not_falsely_trip() {
        for safe in [
            "repayment plan schedule",
            "buyer persona draft",
            "passwordless login guide",
            "unrevoked token count",
        ] {
            assert_eq!(
                raise_effect_parts(&EffectClass::PublicPublish, Some(safe), "note", false),
                EffectClass::PublicPublish,
                "{safe}"
            );
        }

        for local in [
            EffectClass::Read,
            EffectClass::LocalCompute,
            EffectClass::WorkspaceWrite,
            EffectClass::CodePush,
            EffectClass::CodeMerge,
            EffectClass::Deploy,
        ] {
            assert_eq!(
                raise_effect_parts(
                    &local,
                    Some("pay $50 password api key close my account 2FA"),
                    "fix payment form password validation",
                    false
                ),
                local
            );
        }

        // Structured money always raises to Payment even on LocalCompute.
        assert_eq!(
            raise_effect_parts(&EffectClass::LocalCompute, None, "transfer", true),
            EffectClass::Payment
        );
    }

    #[test]
    fn policy_table_rejects_fixed_core_loosening_even_via_json() {
        let mut table = PolicyTable::new();
        assert_eq!(
            table.set_rule(EffectClass::Payment, Authority::Autonomous),
            Err(PolicyError::FixedCoreLoosening {
                effect: EffectClass::Payment,
                attempted: Authority::Autonomous,
            })
        );
        let lead = PrincipalId::new("lead").unwrap();
        assert!(matches!(
            table.set_rule(EffectClass::SecretAccess, Authority::Issuer(lead)),
            Err(PolicyError::FixedCoreLoosening { .. })
        ));
        assert!(
            table
                .set_rule(EffectClass::Payment, Authority::Owner)
                .is_ok()
        );

        let tampered_json = r#"{"rules":{"credential":"Autonomous"},"owner_locked_principals":[]}"#;
        assert!(serde_json::from_str::<PolicyTable>(tampered_json).is_err());

        let worker = PrincipalId::new("worker-1").unwrap();
        let locked = PrincipalId::new("main-agent").unwrap();
        table
            .set_rule(EffectClass::LocalCompute, Authority::Autonomous)
            .unwrap();
        table.lock_principal_to_owner(locked.clone());
        assert_eq!(
            table.effective_authority(&worker, &EffectClass::LocalCompute),
            Authority::Autonomous
        );
        assert_eq!(
            table.effective_authority(&locked, &EffectClass::LocalCompute),
            Authority::Owner
        );
    }
}
