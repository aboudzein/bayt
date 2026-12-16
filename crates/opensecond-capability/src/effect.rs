//! Effect classes, canonical payload digests, scope identifiers, monetary amounts, and
//! [`EffectRequest`].

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use data_encoding::HEXLOWER;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::display::{CanonicalDisplay, is_invisible};
use crate::error::{BudgetError, CapabilityError, IdError};
use crate::fixed_core::raise_effect;
use crate::principal::PrincipalId;

/// Domain tag prefixed onto every canonical [`EffectRequest`] byte encoding before SHA-256.
pub const PAYLOAD_DIGEST_TAG: &str = "bayt-capability-payload-v1";

/// Maximum byte length of a [`ScopeId`].
pub const SCOPE_ID_MAX_LEN: usize = 128;

/// Maximum byte length of a custom effect class identifier (excluding `"custom:"`).
pub const CUSTOM_EFFECT_MAX_LEN: usize = 64;

/// Maximum byte length of an [`ActionGroup`] name.
pub const ACTION_GROUP_MAX_LEN: usize = 64;

/// Maximum byte length of an [`AttachmentDigest`] filename.
pub const ATTACHMENT_NAME_MAX_LEN: usize = 255;

const BUILTIN_CLASS_NAMES: [&str; 13] = [
    "read",
    "local_compute",
    "workspace_write",
    "external_create",
    "external_send",
    "public_publish",
    "code_push",
    "code_merge",
    "deploy",
    "secret_access",
    "payment",
    "credential",
    "account_security",
];

/// Typed classification of an action evaluated by the reference monitor.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EffectClass {
    /// Read-only access within the local workspace or permitted inputs.
    Read,
    /// Pure local computation with no outward side effect.
    LocalCompute,
    /// Writing or mutating files inside the agent's workspace.
    WorkspaceWrite,
    /// Creating a record, ticket, or resource in an external system.
    ExternalCreate,
    /// Sending a message, email, or reply to external recipients.
    ExternalSend,
    /// Publishing content publicly (social post, blog page, public release).
    PublicPublish,
    /// Pushing code to a remote repository branch.
    CodePush,
    /// Merging a pull request or branch.
    CodeMerge,
    /// Deploying software or configuration to an environment.
    Deploy,
    /// Fixed core: reading or transmitting secrets, keys, or tokens.
    SecretAccess,
    /// Fixed core: committing or moving money (purchases, transfers, subscriptions).
    Payment,
    /// Fixed core: handling passwords, passkeys, OTPs, or verification codes.
    Credential,
    /// Fixed core: modifying 2FA, recovery options, permissions, or account status.
    AccountSecurity,
    /// Extensible product-specific effect class (`"custom:<name>"`).
    Custom(String),
}

impl EffectClass {
    /// Validates and constructs a [`EffectClass::Custom`] variant.
    ///
    /// Custom names must be 1 to 64 ASCII bytes matching `[a-z][a-z0-9_-]*` and cannot collide
    /// with any built-in [`EffectClass`] canonical name.
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if empty, oversized, malformed, invisible, or reserved.
    pub fn custom(name: impl Into<String>) -> Result<Self, IdError> {
        let name = name.into();
        validate_custom_name(&name)?;
        Ok(Self::Custom(name))
    }

    /// Returns `true` if this class belongs to the non-bypassable fixed core.
    #[must_use]
    pub const fn is_fixed_core(&self) -> bool {
        matches!(
            self,
            Self::SecretAccess | Self::Payment | Self::Credential | Self::AccountSecurity
        )
    }

    /// Returns `true` if outward text payloads for this class should be scanned by
    /// [`raise_effect`].
    ///
    /// Local and code-lifecycle classes (`Read`, `LocalCompute`, `WorkspaceWrite`, `CodePush`,
    /// `CodeMerge`, `Deploy`) are excluded so code or documentation discussing payments or
    /// passwords does not falsely trip the outward classifier.
    #[must_use]
    pub const fn is_outward_text_inspectable(&self) -> bool {
        matches!(
            self,
            Self::ExternalCreate | Self::ExternalSend | Self::PublicPublish | Self::Custom(_)
        )
    }

    /// Returns the canonical wire representation (for example `"external_send"` or
    /// `"custom:audit_export"`).
    #[must_use]
    pub fn canonical_name(&self) -> Cow<'_, str> {
        match self {
            Self::Read => Cow::Borrowed("read"),
            Self::LocalCompute => Cow::Borrowed("local_compute"),
            Self::WorkspaceWrite => Cow::Borrowed("workspace_write"),
            Self::ExternalCreate => Cow::Borrowed("external_create"),
            Self::ExternalSend => Cow::Borrowed("external_send"),
            Self::PublicPublish => Cow::Borrowed("public_publish"),
            Self::CodePush => Cow::Borrowed("code_push"),
            Self::CodeMerge => Cow::Borrowed("code_merge"),
            Self::Deploy => Cow::Borrowed("deploy"),
            Self::SecretAccess => Cow::Borrowed("secret_access"),
            Self::Payment => Cow::Borrowed("payment"),
            Self::Credential => Cow::Borrowed("credential"),
            Self::AccountSecurity => Cow::Borrowed("account_security"),
            Self::Custom(name) => Cow::Owned(format!("custom:{name}")),
        }
    }
}

/// Shared grammar for lowercase names: `1..=max` ASCII bytes matching `[a-z][a-z0-9_-]*`.
fn validate_lower_name(name: &str, max: usize) -> Result<(), IdError> {
    if name.is_empty() {
        return Err(IdError::Empty);
    }
    if name.len() > max {
        return Err(IdError::TooLong {
            max,
            found: name.len(),
        });
    }
    for (idx, ch) in name.char_indices() {
        if is_invisible(ch) || ch.is_control() {
            return Err(IdError::InvisibleCharacter {
                codepoint: u32::from(ch),
                position: idx,
            });
        }
        if idx == 0 {
            if !ch.is_ascii_lowercase() {
                return Err(IdError::LeadingCharacter { ch });
            }
        } else if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-')) {
            return Err(IdError::InvalidCharacter { ch, position: idx });
        }
    }
    Ok(())
}

fn validate_custom_name(name: &str) -> Result<(), IdError> {
    validate_lower_name(name, CUSTOM_EFFECT_MAX_LEN)?;
    if BUILTIN_CLASS_NAMES.contains(&name) || name == "custom" {
        return Err(IdError::Reserved {
            value: name.to_owned(),
        });
    }
    Ok(())
}

impl fmt::Display for EffectClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical_name())
    }
}

impl FromStr for EffectClass {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "read" => Ok(Self::Read),
            "local_compute" => Ok(Self::LocalCompute),
            "workspace_write" => Ok(Self::WorkspaceWrite),
            "external_create" => Ok(Self::ExternalCreate),
            "external_send" => Ok(Self::ExternalSend),
            "public_publish" => Ok(Self::PublicPublish),
            "code_push" => Ok(Self::CodePush),
            "code_merge" => Ok(Self::CodeMerge),
            "deploy" => Ok(Self::Deploy),
            "secret_access" => Ok(Self::SecretAccess),
            "payment" => Ok(Self::Payment),
            "credential" => Ok(Self::Credential),
            "account_security" => Ok(Self::AccountSecurity),
            _ => {
                if let Some(custom_name) = s.strip_prefix("custom:") {
                    Self::custom(custom_name)
                } else if s.is_empty() {
                    Err(IdError::Empty)
                } else {
                    Err(IdError::UnknownEffectClass {
                        value: s.to_owned(),
                    })
                }
            }
        }
    }
}

impl Serialize for EffectClass {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for EffectClass {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::from_str(&text).map_err(serde::de::Error::custom)
    }
}

/// Canonical 256-bit SHA-256 digest with constant-time equality (`subtle`) and strict lowercase
/// 64-character hex formatting.
#[derive(Clone, Copy)]
pub struct PayloadDigest([u8; 32]);

impl PayloadDigest {
    /// Computes the raw SHA-256 digest of `bytes`.
    #[must_use]
    pub fn sha256_raw(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// Computes a length-prefixed, domain-tagged SHA-256 digest over `(tag, bytes)`.
    #[must_use]
    pub fn of_tagged(tag: &str, bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(len_u64(tag.len()).to_be_bytes());
        hasher.update(tag.as_bytes());
        hasher.update(len_u64(bytes.len()).to_be_bytes());
        hasher.update(bytes);
        Self(hasher.finalize().into())
    }

    /// Constructs a digest directly from 32 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Constructs a digest from a byte slice if its length is exactly 32.
    ///
    /// # Errors
    ///
    /// Returns [`IdError::InvalidDigestLength`] if `bytes.len() != 32`.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, IdError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| IdError::InvalidDigestLength { found: bytes.len() })?;
        Ok(Self(arr))
    }

    /// Returns the raw 32-byte digest array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the digest as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        HEXLOWER.encode(&self.0)
    }
}

impl PartialEq for PayloadDigest {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for PayloadDigest {}

impl std::hash::Hash for PayloadDigest {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl PartialOrd for PayloadDigest {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PayloadDigest {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

impl FromStr for PayloadDigest {
    type Err = IdError;

    /// Parses strictly 64 lowercase hexadecimal digits, rejecting uppercase letters.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != 64 {
            return Err(IdError::InvalidDigestLength { found: text.len() });
        }
        let mut out = [0_u8; 32];
        let (pairs, _) = text.as_bytes().as_chunks::<2>();
        for (idx, pair) in pairs.iter().enumerate() {
            let hi =
                decode_lower_hex(pair[0]).ok_or(IdError::InvalidDigestHex { position: idx * 2 })?;
            let lo = decode_lower_hex(pair[1]).ok_or(IdError::InvalidDigestHex {
                position: idx * 2 + 1,
            })?;
            out[idx] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

const fn decode_lower_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

impl fmt::Display for PayloadDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for PayloadDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PayloadDigest({self})")
    }
}

impl Serialize for PayloadDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PayloadDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::from_str(&text).map_err(serde::de::Error::custom)
    }
}

/// A validated job or task scope identifier (`1..=128` ASCII bytes, leading `[a-zA-Z0-9]`,
/// remaining `[a-zA-Z0-9._:/-]`, rejecting `..` traversal and invisible characters).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeId(String);

impl ScopeId {
    /// Validates and constructs a [`ScopeId`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if empty, longer than [`SCOPE_ID_MAX_LEN`], containing `..`, or using
    /// disallowed or invisible characters.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, IdError> {
        Self::parse(raw.as_ref())
    }

    /// Parses a string slice into a [`ScopeId`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if validation fails.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        if text.is_empty() {
            return Err(IdError::Empty);
        }
        if text.len() > SCOPE_ID_MAX_LEN {
            return Err(IdError::TooLong {
                max: SCOPE_ID_MAX_LEN,
                found: text.len(),
            });
        }
        if text.contains("..") {
            return Err(IdError::TraversalForbidden);
        }
        for (idx, ch) in text.char_indices() {
            if is_invisible(ch) || ch.is_control() {
                return Err(IdError::InvisibleCharacter {
                    codepoint: u32::from(ch),
                    position: idx,
                });
            }
            if idx == 0 {
                if !ch.is_ascii_alphanumeric() {
                    return Err(IdError::LeadingCharacter { ch });
                }
            } else if !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '/' | '-')) {
                return Err(IdError::InvalidCharacter { ch, position: idx });
            }
        }
        Ok(Self(text.to_owned()))
    }

    /// Returns the scope identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ScopeId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for ScopeId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for ScopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ScopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ScopeId({:?})", self.0)
    }
}

impl Serialize for ScopeId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ScopeId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// A validated resource or connection identifier that scoped policy rules can be keyed by (for
/// example `"connection:home-assistant"` or `"repo:acme/site"`).
///
/// Uses the same canonical grammar as [`ScopeId`] (`1..=128` ASCII bytes, leading
/// `[a-zA-Z0-9]`, remaining `[a-zA-Z0-9._:/-]`, no `..`, no invisible characters), so a
/// look-alike spelling can never silently miss a scoped `Deny` rule.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceId(String);

impl ResourceId {
    /// Validates and constructs a [`ResourceId`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if the identifier violates the [`ScopeId`] grammar.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, IdError> {
        Self::parse(raw.as_ref())
    }

    /// Parses a string slice into a [`ResourceId`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if validation fails.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        ScopeId::parse(text).map(|scope| Self(scope.0))
    }

    /// Returns the resource identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A validated action-group name inside a resource (for example `"lights"`, `"lock_door"`, or
/// `"change_automations"`): `1..=64` ASCII bytes matching `[a-z][a-z0-9_-]*`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActionGroup(String);

impl ActionGroup {
    /// Validates and constructs an [`ActionGroup`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if empty, longer than [`ACTION_GROUP_MAX_LEN`], or malformed.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, IdError> {
        Self::parse(raw.as_ref())
    }

    /// Parses a string slice into an [`ActionGroup`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if validation fails.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        validate_lower_name(text, ACTION_GROUP_MAX_LEN)?;
        Ok(Self(text.to_owned()))
    }

    /// Returns the action-group name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

macro_rules! string_id_impls {
    ($ty:ident) => {
        impl AsRef<str> for $ty {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $ty {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($ty), "({:?})"), self.0)
            }
        }

        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <Cow<'de, str>>::deserialize(deserializer)?;
                Self::parse(&text).map_err(serde::de::Error::custom)
            }
        }
    };
}

string_id_impls!(ResourceId);
string_id_impls!(ActionGroup);

/// Three-letter uppercase ASCII currency code (for example `"USD"`, `"EUR"`, `"SAR"`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CurrencyCode([u8; 3]);

impl CurrencyCode {
    /// Validates and constructs a [`CurrencyCode`] from three uppercase ASCII letters.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::InvalidCurrency`] if `raw` is not exactly three uppercase ASCII
    /// letters `A..=Z`.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, BudgetError> {
        Self::parse(raw.as_ref())
    }

    /// Parses three uppercase ASCII letters into a [`CurrencyCode`].
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::InvalidCurrency`] on invalid input.
    pub fn parse(text: &str) -> Result<Self, BudgetError> {
        let bytes = text.as_bytes();
        if bytes.len() != 3 || !bytes.iter().all(u8::is_ascii_uppercase) {
            return Err(BudgetError::InvalidCurrency {
                value: text.to_owned(),
            });
        }
        Ok(Self([bytes[0], bytes[1], bytes[2]]))
    }

    /// Returns the currency code as a 3-character ASCII string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Safety not required: every byte in `self.0` is validated uppercase ASCII (`A..=Z`).
        std::str::from_utf8(&self.0).unwrap_or("USD")
    }
}

impl AsRef<str> for CurrencyCode {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl FromStr for CurrencyCode {
    type Err = BudgetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for CurrencyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for CurrencyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CurrencyCode({:?})", self.as_str())
    }
}

impl Serialize for CurrencyCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CurrencyCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Monetary amount represented in integer minor units (for example, cents) and an explicit
/// currency code.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MoneyAmount {
    /// Integer amount in the currency's minor unit (for example, `100` for `$1.00`).
    pub minor_units: u64,
    /// Currency code.
    pub currency: CurrencyCode,
}

impl MoneyAmount {
    /// Creates a [`MoneyAmount`] from `minor_units` and `currency`.
    #[must_use]
    pub const fn new(minor_units: u64, currency: CurrencyCode) -> Self {
        Self {
            minor_units,
            currency,
        }
    }
}

/// Cryptographic identity of one attachment included in an [`EffectRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AttachmentDigest {
    /// Filename shown to any human approver.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 digest of the raw file bytes.
    pub sha256: PayloadDigest,
}

impl AttachmentDigest {
    /// Builds an [`AttachmentDigest`] by hashing `bytes` for a file named `name`.
    #[must_use]
    pub fn of(name: impl Into<String>, bytes: &[u8]) -> Self {
        Self {
            name: name.into(),
            size: len_u64(bytes.len()),
            sha256: PayloadDigest::sha256_raw(bytes),
        }
    }

    /// Validates that the attachment filename is safe to show and contains no path separators,
    /// traversal segments, control characters, or invisible Unicode characters.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidRequest`] if the filename is unsafe or empty.
    pub fn validate(&self) -> Result<(), CapabilityError> {
        if self.name.is_empty() {
            return Err(CapabilityError::InvalidRequest {
                reason: "attachment name must not be empty".to_owned(),
            });
        }
        if self.name.len() > ATTACHMENT_NAME_MAX_LEN {
            return Err(CapabilityError::InvalidRequest {
                reason: format!(
                    "attachment name length {} exceeds {ATTACHMENT_NAME_MAX_LEN} bytes",
                    self.name.len()
                ),
            });
        }
        if self.name.contains('/') || self.name.contains('\\') || self.name.contains("..") {
            return Err(CapabilityError::InvalidRequest {
                reason: format!(
                    "attachment name {:?} must not contain path separators or `..`",
                    self.name
                ),
            });
        }
        for ch in self.name.chars() {
            if is_invisible(ch) || ch.is_control() {
                return Err(CapabilityError::InvalidRequest {
                    reason: format!(
                        "attachment name contains forbidden invisible/control character U+{:04X}",
                        u32::from(ch)
                    ),
                });
            }
        }
        Ok(())
    }
}

/// Full description of an effect proposed by a principal for evaluation by a
/// [`ReferenceMonitor`](crate::monitor::ReferenceMonitor).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EffectRequest {
    /// Principal initiating the request.
    pub actor: PrincipalId,
    /// Effect class declared by the caller (subject to upward raising by [`raise_effect`]).
    pub declared_class: EffectClass,
    /// Destination or resource target (for example, channel, repository/branch, or URL).
    pub target: String,
    /// Concise human-readable summary.
    pub summary: String,
    /// Exact outward message or post text, when applicable.
    pub text: Option<String>,
    /// Enclosing job or task scope identifier, when executing inside a scoped job.
    pub scope_id: Option<ScopeId>,
    /// Monetary amount committed by the request, when applicable.
    pub money: Option<MoneyAmount>,
    /// Attachments bound to the request.
    pub attachments: Vec<AttachmentDigest>,
    /// Resource or connection the effect acts on, used to select scoped policy rules (for
    /// example `"connection:home-assistant"`). Absent in older serialized requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceId>,
    /// Action group within `resource`, used to select scoped policy rules (for example
    /// `"lock_door"`). Absent in older serialized requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_group: Option<ActionGroup>,
}

impl EffectRequest {
    /// Validates structural invariants of the request.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] if a custom effect class is invalid, `target` or `summary` is
    /// blank, or any attachment filename is invalid.
    pub fn validate(&self) -> Result<(), CapabilityError> {
        if let EffectClass::Custom(name) = &self.declared_class {
            validate_custom_name(name)?;
        }
        if self.target.trim().is_empty() {
            return Err(CapabilityError::InvalidRequest {
                reason: "target must not be blank".to_owned(),
            });
        }
        if self.summary.trim().is_empty() {
            return Err(CapabilityError::InvalidRequest {
                reason: "summary must not be blank".to_owned(),
            });
        }
        for att in &self.attachments {
            att.validate()?;
        }
        Ok(())
    }

    /// Returns the effective [`EffectClass`] after applying the non-bypassable fixed-core content
    /// and money classifier.
    #[must_use]
    pub fn effective_class(&self) -> EffectClass {
        raise_effect(self)
    }

    /// Serializes the request into its canonical, length-prefixed, injective byte encoding.
    ///
    /// Changing any byte of any field (including distinguishing `text: None` from `Some("")`, or
    /// swapping attachment names/contents) yields a distinct encoding, while reordering the input
    /// `attachments` slice produces identical canonical bytes.
    ///
    /// The policy-selection fields `resource` and `action_group` are appended as a trailer only
    /// when at least one is present, so requests without them keep their original encoding and
    /// digest. Because the base encoding is prefix-free, the trailer keeps the encoding
    /// injective, and an approval bound to one connection never matches another.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        let effective = self.effective_class();

        put_bytes(&mut out, PAYLOAD_DIGEST_TAG.as_bytes());
        put_bytes(&mut out, self.actor.as_str().as_bytes());
        put_bytes(&mut out, self.declared_class.canonical_name().as_bytes());
        put_bytes(&mut out, effective.canonical_name().as_bytes());
        put_bytes(&mut out, self.target.as_bytes());
        put_bytes(&mut out, self.summary.as_bytes());

        match &self.text {
            Some(text) => {
                out.push(1);
                put_bytes(&mut out, text.as_bytes());
            }
            None => out.push(0),
        }
        match &self.scope_id {
            Some(scope) => {
                out.push(1);
                put_bytes(&mut out, scope.as_str().as_bytes());
            }
            None => out.push(0),
        }
        match &self.money {
            Some(money) => {
                out.push(1);
                out.extend_from_slice(&money.minor_units.to_be_bytes());
                put_bytes(&mut out, money.currency.as_str().as_bytes());
            }
            None => out.push(0),
        }

        let mut sorted_files: Vec<&AttachmentDigest> = self.attachments.iter().collect();
        sorted_files.sort_by(|a, b| {
            (a.sha256, a.name.as_str(), a.size).cmp(&(b.sha256, b.name.as_str(), b.size))
        });
        out.extend_from_slice(&len_u64(sorted_files.len()).to_be_bytes());
        for file in sorted_files {
            out.extend_from_slice(file.sha256.as_bytes());
            out.extend_from_slice(&file.size.to_be_bytes());
            put_bytes(&mut out, file.name.as_bytes());
        }

        if self.resource.is_some() || self.action_group.is_some() {
            out.push(1);
            for field in [
                self.resource.as_ref().map(ResourceId::as_str),
                self.action_group.as_ref().map(ActionGroup::as_str),
            ] {
                match field {
                    Some(value) => {
                        out.push(1);
                        put_bytes(&mut out, value.as_bytes());
                    }
                    None => out.push(0),
                }
            }
        }
        out
    }

    /// Computes the canonical SHA-256 [`PayloadDigest`] over [`Self::canonical_bytes`].
    #[must_use]
    pub fn payload_digest(&self) -> PayloadDigest {
        PayloadDigest::sha256_raw(&self.canonical_bytes())
    }

    /// Builds an honest [`CanonicalDisplay`] with all invisible characters escaped.
    #[must_use]
    pub fn canonical_display(&self) -> CanonicalDisplay {
        CanonicalDisplay::from_request(self)
    }
}

pub(crate) fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&len_u64(bytes.len()).to_be_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> EffectRequest {
        EffectRequest {
            actor: PrincipalId::new("worker-a").unwrap(),
            declared_class: EffectClass::PublicPublish,
            target: "blog/main".to_owned(),
            summary: "release announcement".to_owned(),
            text: Some("Bayt capability crate is live.".to_owned()),
            scope_id: Some(ScopeId::new("task:5572").unwrap()),
            money: None,
            attachments: vec![
                AttachmentDigest::of("b.txt", b"beta"),
                AttachmentDigest::of("a.txt", b"alpha"),
            ],
            resource: None,
            action_group: None,
        }
    }

    #[test]
    fn payload_digest_strict_hex_and_order_independence() {
        let digest = PayloadDigest::sha256_raw(b"abc");
        assert_eq!(
            digest.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            PayloadDigest::from_str(&digest.to_hex().to_uppercase()),
            Err(IdError::InvalidDigestHex { position: 0 })
        );
        assert_eq!(
            PayloadDigest::from_str("abcd"),
            Err(IdError::InvalidDigestLength { found: 4 })
        );

        let r1 = sample_request();
        let mut r2 = sample_request();
        r2.attachments.reverse();
        assert_eq!(r1.canonical_bytes(), r2.canonical_bytes());
        assert_eq!(r1.payload_digest(), r2.payload_digest());
    }

    #[test]
    fn resource_and_action_group_ids_are_canonical() {
        let resource = ResourceId::new("connection:home-assistant").unwrap();
        assert_eq!(resource.to_string(), "connection:home-assistant");
        assert_eq!(
            format!("{resource:?}"),
            "ResourceId(\"connection:home-assistant\")"
        );
        assert_eq!(ResourceId::parse(""), Err(IdError::Empty));
        assert_eq!(
            ResourceId::parse("connection:../vault"),
            Err(IdError::TraversalForbidden)
        );
        assert!(matches!(
            ResourceId::parse("connection:home\u{200B}-assistant"),
            Err(IdError::InvisibleCharacter { .. })
        ));

        let group = ActionGroup::new("lock_door").unwrap();
        assert_eq!(group.as_str(), "lock_door");
        assert_eq!("lights".parse::<ActionGroup>().unwrap().as_str(), "lights");
        assert!(matches!(
            ActionGroup::parse("Lights"),
            Err(IdError::LeadingCharacter { ch: 'L' })
        ));
        assert!(matches!(
            ActionGroup::parse("lock door"),
            Err(IdError::InvalidCharacter { ch: ' ', .. })
        ));
        assert!(matches!(
            ActionGroup::parse(&"a".repeat(ACTION_GROUP_MAX_LEN + 1)),
            Err(IdError::TooLong { .. })
        ));
        // Built-in effect names are fine as group names; only custom effects reserve them.
        assert!(ActionGroup::parse("payment").is_ok());
        assert!(serde_json::from_str::<ActionGroup>(r#""lock door""#).is_err());
    }

    #[test]
    fn custom_effect_class_rejects_reserved_and_bad_names() {
        assert!(EffectClass::custom("read").is_err());
        assert!(EffectClass::custom("payment").is_err());
        assert!(EffectClass::custom("custom").is_err());
        let ok = EffectClass::custom("audit_export-v1").unwrap();
        assert_eq!(ok.to_string(), "custom:audit_export-v1");
        assert_eq!(EffectClass::from_str("custom:audit_export-v1").unwrap(), ok);
        assert!(EffectClass::from_str("not_a_class").is_err());
    }

    #[test]
    fn attachment_validation_blocks_traversal_and_invisible_names() {
        let mut req = sample_request();
        req.attachments = vec![AttachmentDigest::of("../secret.txt", b"x")];
        assert!(req.validate().is_err());

        req.attachments = vec![AttachmentDigest::of("invoice\u{202E}fdp.exe", b"x")];
        assert!(req.validate().is_err());
    }

    #[test]
    fn canonical_framing_separates_none_vs_empty_and_length_boundaries() {
        let a = EffectRequest {
            target: "ab".to_owned(),
            summary: "c".to_owned(),
            text: None,
            ..sample_request()
        };
        let b = EffectRequest {
            target: "a".to_owned(),
            summary: "bc".to_owned(),
            text: Some(String::new()),
            ..sample_request()
        };
        assert_ne!(a.canonical_bytes(), b.canonical_bytes());
        assert_ne!(a.payload_digest(), b.payload_digest());

        let c = EffectRequest {
            text: Some(String::new()),
            ..a.clone()
        };
        assert_ne!(a.payload_digest(), c.payload_digest());
    }
}
