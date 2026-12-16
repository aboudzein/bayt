//! Non-bypassable fixed-core invariants, deterministic outward content classification, and
//! [`PolicyTable`] validation.
//!
//! No configurable policy may delegate or skip approval for the four fixed-core effect classes
//! ([`EffectClass::Payment`], [`EffectClass::Credential`], [`EffectClass::SecretAccess`],
//! [`EffectClass::AccountSecurity`]): they always require [`Authority::Owner`], or are tightened
//! further to [`PolicyAction::Deny`] ("never").
//!
//! # Policy resolution
//!
//! [`PolicyTable::resolve`] decides what an effect needs, in this order:
//!
//! 1. A global [`PolicyAction::Deny`] for the effective class: never allowed.
//! 2. Any matching [`PolicyScope`] rule set to [`PolicyAction::Deny`]: never allowed. A `Deny`
//!    at any level wins over every other rule, however specific.
//! 3. A fixed-core class or an owner-locked principal: [`Authority::Owner`].
//! 4. The most specific matching scoped rule (ties resolve to the stricter requirement).
//! 5. The global rule for the class.
//! 6. Otherwise [`Authority::Owner`] (fail closed).
//!
//! So a scoped rule can set a connection's own defaults for non-fixed-core actions (for example
//! `lights` autonomous, `lock_door` owner-approved, `change_automations` never), but it can never
//! loosen a fixed-core class below `Owner` or lift a `Deny` set anywhere else.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::display::is_invisible;
use crate::effect::{ActionGroup, EffectClass, EffectRequest, ResourceId};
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

/// What a policy rule demands for a matching effect.
///
/// Strictness forms a lattice: `Require(Autonomous)` < `Require(Issuer(_))` <
/// `Require(Owner)` < `Deny`, with two different issuers incomparable (their join is `Owner`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PolicyAction {
    /// The effect needs approval from at least this authority, unless a covering grant applies.
    /// `Require(Authority::Autonomous)` means the effect runs without asking.
    Require(Authority),
    /// The effect is never allowed: no [`CapabilityGrant`](crate::grant::CapabilityGrant),
    /// elevation, or owner approval can authorize it.
    Deny,
}

impl PolicyAction {
    /// Runs without asking (`Require(Authority::Autonomous)`).
    pub const ALLOW: Self = Self::Require(Authority::Autonomous);
    /// Asks the owner (`Require(Authority::Owner)`).
    pub const ASK_OWNER: Self = Self::Require(Authority::Owner);

    /// Returns `true` if this action is [`PolicyAction::Deny`].
    #[must_use]
    pub const fn is_deny(&self) -> bool {
        matches!(self, Self::Deny)
    }

    /// Returns the required authority, or `None` for [`PolicyAction::Deny`].
    #[must_use]
    pub const fn required_authority(&self) -> Option<&Authority> {
        match self {
            Self::Require(authority) => Some(authority),
            Self::Deny => None,
        }
    }

    /// Returns `true` if every authority that satisfies `self` also satisfies `other`, so
    /// replacing `other` with `self` never loosens policy.
    #[must_use]
    pub fn is_at_least_as_strict_as(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Deny, _) => true,
            (Self::Require(_), Self::Deny) => false,
            (Self::Require(mine), Self::Require(theirs)) => mine.satisfies(theirs),
        }
    }

    /// Returns the least strict action at least as strict as both `self` and `other`.
    #[must_use]
    pub fn stricter(self, other: Self) -> Self {
        if self.is_at_least_as_strict_as(&other) {
            self
        } else if other.is_at_least_as_strict_as(&self) {
            other
        } else {
            Self::ASK_OWNER
        }
    }
}

impl fmt::Display for PolicyAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Require(Authority::Autonomous) => f.write_str("allow"),
            Self::Require(authority) => write!(f, "require {authority}"),
            Self::Deny => f.write_str("never"),
        }
    }
}

/// Selector of a scoped policy rule: which resource, action group, and effect class it covers.
///
/// Every `Some` field must equal the request's value for the rule to match; `None` matches any
/// value. A scope must name a `resource` or an `action_group` (a rule keyed only by effect class
/// is a global rule: use [`PolicyTable::set_action`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PolicyScope {
    /// Resource or connection the rule applies to (for example `"connection:home-assistant"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceId>,
    /// Action group the rule applies to (for example `"lock_door"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_group: Option<ActionGroup>,
    /// Effective class the rule applies to, matched after fixed-core raising.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<EffectClass>,
}

impl PolicyScope {
    /// A scope covering every action on `resource`.
    #[must_use]
    pub const fn resource(resource: ResourceId) -> Self {
        Self {
            resource: Some(resource),
            action_group: None,
            effect: None,
        }
    }

    /// A scope covering `action_group` on every resource.
    #[must_use]
    pub const fn action_group(action_group: ActionGroup) -> Self {
        Self {
            resource: None,
            action_group: Some(action_group),
            effect: None,
        }
    }

    /// Narrows this scope to `action_group`.
    #[must_use]
    pub fn with_action_group(mut self, action_group: ActionGroup) -> Self {
        self.action_group = Some(action_group);
        self
    }

    /// Narrows this scope to the effective class `effect`.
    #[must_use]
    pub fn with_effect(mut self, effect: EffectClass) -> Self {
        self.effect = Some(effect);
        self
    }

    /// Returns `true` if this scope covers an effect of `effective_class` on `resource` in
    /// `action_group`.
    #[must_use]
    pub fn matches(
        &self,
        effective_class: &EffectClass,
        resource: Option<&ResourceId>,
        action_group: Option<&ActionGroup>,
    ) -> bool {
        self.resource.as_ref().is_none_or(|r| Some(r) == resource)
            && self
                .action_group
                .as_ref()
                .is_none_or(|g| Some(g) == action_group)
            && self.effect.as_ref().is_none_or(|e| e == effective_class)
    }

    /// Number of fields the scope pins down; a higher count is more specific.
    #[must_use]
    pub const fn specificity(&self) -> u8 {
        self.resource.is_some() as u8
            + self.action_group.is_some() as u8
            + self.effect.is_some() as u8
    }

    fn validate(&self, action: &PolicyAction) -> Result<(), PolicyError> {
        if self.resource.is_none() && self.action_group.is_none() {
            return Err(PolicyError::UnscopedRule);
        }
        if let Some(effect) = &self.effect {
            validate_action(effect, action)?;
        }
        Ok(())
    }
}

impl fmt::Display for PolicyScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::with_capacity(3);
        if let Some(resource) = &self.resource {
            parts.push(format!("resource `{resource}`"));
        }
        if let Some(group) = &self.action_group {
            parts.push(format!("action group `{group}`"));
        }
        if let Some(effect) = &self.effect {
            parts.push(format!("effect `{effect}`"));
        }
        if parts.is_empty() {
            f.write_str("any")
        } else {
            f.write_str(&parts.join(", "))
        }
    }
}

/// One serialized scoped policy rule: a [`PolicyScope`] and the [`PolicyAction`] it demands.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScopedPolicy {
    /// What the rule covers.
    pub scope: PolicyScope,
    /// What the rule demands.
    pub action: PolicyAction,
}

/// Why [`PolicyTable::resolve`] refused an effect outright.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PolicyDenial {
    /// Effective class of the refused effect.
    pub effective_class: EffectClass,
    /// The scoped rule that denied it, or `None` for the global rule on the class.
    pub scope: Option<PolicyScope>,
}

impl fmt::Display for PolicyDenial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.scope {
            Some(scope) => write!(f, "`{}` is never allowed on {scope}", self.effective_class),
            None => write!(f, "`{}` is never allowed", self.effective_class),
        }
    }
}

/// Policy configuration mapping effect classes to minimum required [`Authority`] or
/// [`PolicyAction::Deny`], scoped per-resource and per-action-group rules, and owner-locked
/// principals.
///
/// Deserializing a [`PolicyTable`] re-runs [`PolicyTable::validate`] so malformed or tampered
/// configuration cannot smuggle loosened fixed-core rules. Tables serialized before `Deny` and
/// scoped rules existed deserialize unchanged, and tables without them serialize to the same JSON
/// as before.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PolicyTable {
    rules: BTreeMap<EffectClass, Authority>,
    owner_locked_principals: BTreeSet<PrincipalId>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    denied: BTreeSet<EffectClass>,
    #[serde(
        skip_serializing_if = "BTreeMap::is_empty",
        serialize_with = "serialize_scoped"
    )]
    scoped: BTreeMap<PolicyScope, PolicyAction>,
}

fn serialize_scoped<S: Serializer>(
    scoped: &BTreeMap<PolicyScope, PolicyAction>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(scoped.iter().map(|(scope, action)| ScopedPolicy {
        scope: scope.clone(),
        action: action.clone(),
    }))
}

#[derive(Deserialize)]
struct RawPolicyTable {
    #[serde(default)]
    rules: BTreeMap<EffectClass, Authority>,
    #[serde(default)]
    owner_locked_principals: BTreeSet<PrincipalId>,
    #[serde(default)]
    denied: BTreeSet<EffectClass>,
    #[serde(default)]
    scoped: Vec<ScopedPolicy>,
}

impl<'de> Deserialize<'de> for PolicyTable {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawPolicyTable::deserialize(deserializer)?;
        let mut scoped = BTreeMap::new();
        for rule in raw.scoped {
            if scoped.contains_key(&rule.scope) {
                return Err(serde::de::Error::custom(PolicyError::DuplicateScope(
                    rule.scope,
                )));
            }
            scoped.insert(rule.scope, rule.action);
        }
        let table = Self {
            rules: raw.rules,
            owner_locked_principals: raw.owner_locked_principals,
            denied: raw.denied,
            scoped,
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
            denied: BTreeSet::new(),
            scoped: BTreeMap::new(),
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
    /// to an authority weaker than [`Authority::Owner`]. Replaces a `Deny` on `effect`.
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
        self.denied.remove(&effect);
        self.rules.insert(effect, authority);
        Ok(())
    }

    /// Marks `effect` as never allowed ([`PolicyAction::Deny`]), replacing any authority rule.
    ///
    /// This is always permitted for fixed-core classes because it only tightens them: for
    /// example `set_deny(EffectClass::Payment)` makes an agent that can never pay.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidEffectClass`] if `effect` is an invalid custom class.
    pub fn set_deny(&mut self, effect: EffectClass) -> Result<(), PolicyError> {
        validate_action(&effect, &PolicyAction::Deny)?;
        self.rules.remove(&effect);
        self.denied.insert(effect);
        Ok(())
    }

    /// Sets the global [`PolicyAction`] for `effect` (see [`Self::set_rule`] and
    /// [`Self::set_deny`]).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if the action weakens a fixed-core effect or `effect` is an invalid
    /// custom class.
    pub fn set_action(
        &mut self,
        effect: EffectClass,
        action: PolicyAction,
    ) -> Result<(), PolicyError> {
        match action {
            PolicyAction::Require(authority) => self.set_rule(effect, authority),
            PolicyAction::Deny => self.set_deny(effect),
        }
    }

    /// Removes the global rule or `Deny` for `effect`, returning what was set. The class then
    /// fails closed to [`Authority::Owner`].
    pub fn remove_rule(&mut self, effect: &EffectClass) -> Option<PolicyAction> {
        if self.denied.remove(effect) {
            return Some(PolicyAction::Deny);
        }
        self.rules.remove(effect).map(PolicyAction::Require)
    }

    /// Returns the global [`PolicyAction`] configured for `effect`, if any.
    #[must_use]
    pub fn action(&self, effect: &EffectClass) -> Option<PolicyAction> {
        if self.denied.contains(effect) {
            return Some(PolicyAction::Deny);
        }
        self.rules.get(effect).cloned().map(PolicyAction::Require)
    }

    /// Sets or replaces the scoped rule for `scope`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::UnscopedRule`] if `scope` names neither a resource nor an action
    /// group, or [`PolicyError::FixedCoreLoosening`] if it pins a fixed-core class to anything
    /// other than `Require(Owner)` or `Deny`.
    pub fn set_scoped_rule(
        &mut self,
        scope: PolicyScope,
        action: PolicyAction,
    ) -> Result<(), PolicyError> {
        scope.validate(&action)?;
        self.scoped.insert(scope, action);
        Ok(())
    }

    /// Removes the scoped rule for `scope`, returning its action.
    pub fn remove_scoped_rule(&mut self, scope: &PolicyScope) -> Option<PolicyAction> {
        self.scoped.remove(scope)
    }

    /// Returns the scoped rules, ordered by scope.
    #[must_use]
    pub const fn scoped_rules(&self) -> &BTreeMap<PolicyScope, PolicyAction> {
        &self.scoped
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

    /// Returns the configured global authority rules (classes set to `Deny` are in
    /// [`Self::denied`] instead).
    #[must_use]
    pub const fn rules(&self) -> &BTreeMap<EffectClass, Authority> {
        &self.rules
    }

    /// Returns the effect classes globally set to [`PolicyAction::Deny`].
    #[must_use]
    pub const fn denied(&self) -> &BTreeSet<EffectClass> {
        &self.denied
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
    /// Returns [`PolicyError`] if any rule loosens a fixed-core class, names an invalid custom
    /// class, sets both an authority and `Deny` for one class, or is scoped to nothing.
    pub fn validate(&self) -> Result<(), PolicyError> {
        for (effect, authority) in &self.rules {
            validate_rule(effect, authority)?;
            if self.denied.contains(effect) {
                return Err(PolicyError::DuplicateEffect(effect.clone()));
            }
        }
        for effect in &self.denied {
            validate_action(effect, &PolicyAction::Deny)?;
        }
        for (scope, action) in &self.scoped {
            scope.validate(action)?;
        }
        Ok(())
    }

    /// Resolves what `actor` needs to perform an effect of `effective_class` on `resource` in
    /// `action_group`, following the order in the [module docs](self).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyDenial`] when a global or matching scoped rule is
    /// [`PolicyAction::Deny`].
    pub fn resolve(
        &self,
        actor: &PrincipalId,
        effective_class: &EffectClass,
        resource: Option<&ResourceId>,
        action_group: Option<&ActionGroup>,
    ) -> Result<Authority, PolicyDenial> {
        if self.denied.contains(effective_class) {
            return Err(PolicyDenial {
                effective_class: effective_class.clone(),
                scope: None,
            });
        }

        // Most specific matching scoped rule; equally specific rules combine to the stricter.
        let mut best: Option<(u8, PolicyAction)> = None;
        for scope in candidate_scopes(effective_class, resource, action_group) {
            let Some(action) = self.scoped.get(&scope) else {
                continue;
            };
            if action.is_deny() {
                return Err(PolicyDenial {
                    effective_class: effective_class.clone(),
                    scope: Some(scope),
                });
            }
            let rank = scope.specificity();
            best = Some(match best.take() {
                Some((best_rank, best_action)) if best_rank > rank => (best_rank, best_action),
                Some((best_rank, best_action)) if best_rank == rank => {
                    (rank, best_action.stricter(action.clone()))
                }
                _ => (rank, action.clone()),
            });
        }

        if effective_class.is_fixed_core() || self.owner_locked_principals.contains(actor) {
            return Ok(Authority::Owner);
        }
        if let Some((_, PolicyAction::Require(authority))) = best {
            return Ok(authority);
        }
        Ok(self
            .rules
            .get(effective_class)
            .cloned()
            .unwrap_or(Authority::Owner))
    }

    /// Resolves policy for `req` using its effective class, resource, and action group.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyDenial`] when the request is never allowed.
    pub fn resolve_request(&self, req: &EffectRequest) -> Result<Authority, PolicyDenial> {
        self.resolve(
            &req.actor,
            &req.effective_class(),
            req.resource.as_ref(),
            req.action_group.as_ref(),
        )
    }

    /// Resolves the effective required [`Authority`] for `actor` and `effective_class` from global
    /// rules alone (no resource or action group).
    ///
    /// Defense-in-depth guarantees:
    /// 1. Any fixed-core class always yields [`Authority::Owner`].
    /// 2. Any owner-locked principal always yields [`Authority::Owner`].
    /// 3. Unconfigured effect classes fail closed to [`Authority::Owner`].
    /// 4. A class set to [`PolicyAction::Deny`] yields [`Authority::Owner`] here; use
    ///    [`Self::resolve`] to see the denial. The reference monitor always refuses it.
    #[must_use]
    pub fn effective_authority(
        &self,
        actor: &PrincipalId,
        effective_class: &EffectClass,
    ) -> Authority {
        self.resolve(actor, effective_class, None, None)
            .unwrap_or(Authority::Owner)
    }
}

/// Every scope key that could match an effect, without the unscoped (effect-only) keys.
fn candidate_scopes(
    effective_class: &EffectClass,
    resource: Option<&ResourceId>,
    action_group: Option<&ActionGroup>,
) -> Vec<PolicyScope> {
    let resources: Vec<Option<ResourceId>> = match resource {
        Some(r) => vec![Some(r.clone()), None],
        None => vec![None],
    };
    let groups: Vec<Option<ActionGroup>> = match action_group {
        Some(g) => vec![Some(g.clone()), None],
        None => vec![None],
    };
    let mut out = Vec::with_capacity(6);
    for res in &resources {
        for group in &groups {
            if res.is_none() && group.is_none() {
                continue;
            }
            for effect in [Some(effective_class.clone()), None] {
                out.push(PolicyScope {
                    resource: res.clone(),
                    action_group: group.clone(),
                    effect,
                });
            }
        }
    }
    out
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

fn validate_action(effect: &EffectClass, action: &PolicyAction) -> Result<(), PolicyError> {
    match action {
        PolicyAction::Require(authority) => validate_rule(effect, authority),
        PolicyAction::Deny => {
            if let EffectClass::Custom(name) = effect {
                let _ = EffectClass::custom(name.clone())?;
            }
            Ok(())
        }
    }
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
