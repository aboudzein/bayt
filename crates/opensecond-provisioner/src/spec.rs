//! [`ProvisionSpec`], [`ServerId`], and the input rules that keep every user-supplied value out of
//! reach of shell and YAML parsing.
//!
//! Each field gets an allow-list, never a deny-list: a value either matches its narrow character
//! set or is rejected before anything is rendered. The renderer then quotes the value as well, so
//! an injection would need both checks to fail.

use std::collections::BTreeSet;
use std::fmt;

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};

use crate::error::ValidationError;
use crate::offer::ProviderKind;

/// Most SSH keys a spec may carry.
pub const MAX_SSH_KEYS: usize = 16;
/// Longest SSH public key line, in bytes (a 16384-bit RSA key fits).
pub const MAX_SSH_KEY_LEN: usize = 4096;
/// Longest hostname, in bytes (RFC 1123).
pub const MAX_HOSTNAME_LEN: usize = 253;

/// SSH public key algorithms accepted in `ssh_public_keys`.
pub const SSH_KEY_TYPES: [&str; 7] = [
    "ssh-ed25519",
    // Split so the text does not read as an email address.
    concat!("sk-ssh-ed25519@", "openssh.com"),
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    concat!("sk-ecdsa-sha2-nistp256@", "openssh.com"),
    "ssh-rsa",
];

/// Everything needed to create one self-hosted OpenSecond server.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProvisionSpec {
    /// Where the server runs.
    pub provider: ProviderKind,
    /// The provider's region id (`nyc3`, `sfo3`, `ash`, `hil`): `[a-z0-9-]`, at most 64 bytes.
    pub region: String,
    /// The provider's size id (`s-2vcpu-4gb`, `cpx21`): `[a-z0-9-]`, at most 64 bytes.
    pub size: String,
    /// Lowercase RFC 1123 hostname (`opensecond-1` or `opensecond.example.com`).
    pub hostname: String,
    /// OpenSSH public keys allowed to log in as root (`ssh-ed25519 AAAA... ops@example.com`).
    /// At least one is required: password login is disabled.
    pub ssh_public_keys: Vec<String>,
    /// A one-time code from an existing primary server; when set, the new server joins it
    /// instead of starting a fresh installation. `[A-Za-z0-9_-]`, 8 to 256 bytes.
    pub join_primary_code: Option<String>,
    /// Put the server's data on a LUKS2-encrypted volume.
    pub enable_encrypted_data_volume: bool,
    /// Turn on the provider's automatic backups (billed by the provider).
    pub enable_backups: bool,
    /// The OpenSecond release to install (`0.1.0-alpha.19`); `None` installs the newest.
    pub opensecond_version: Option<String>,
}

impl ProvisionSpec {
    /// Checks every field against its allow-list.
    ///
    /// The provider is not checked here: [`ProviderKind::GenericLinux`] specs still render valid
    /// cloud-init. The orchestrator rejects providers without an API itself.
    ///
    /// # Errors
    ///
    /// The first [`ValidationError`] found, checking fields in declaration order.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_slug("region", &self.region)?;
        validate_slug("size", &self.size)?;
        validate_hostname(&self.hostname)?;
        validate_ssh_keys(&self.ssh_public_keys)?;
        if let Some(code) = &self.join_primary_code {
            validate_join_code(code)?;
        }
        if let Some(version) = &self.opensecond_version {
            validate_version(version)?;
        }
        Ok(())
    }
}

/// A provider's server id, checked so it can be placed in a URL path as is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ServerId(pub(crate) String);

impl ServerId {
    /// Wraps a server id made of `[A-Za-z0-9_-]`, 1 to 64 bytes.
    ///
    /// # Errors
    ///
    /// [`ValidationError::Empty`], [`ValidationError::TooLong`], or
    /// [`ValidationError::InvalidCharacter`].
    pub fn new(id: impl Into<String>) -> Result<Self, ValidationError> {
        let id = id.into();
        check_chars("server id", &id, 64, |b| {
            b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
        })?;
        Ok(Self(id))
    }

    /// The id text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ServerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for ServerId {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ServerId> for String {
    fn from(id: ServerId) -> Self {
        id.0
    }
}

/// Checks that `value` is non-empty, at most `max` bytes, and that every byte passes `allowed`.
pub(crate) fn check_chars(
    field: &'static str,
    value: &str,
    max: usize,
    allowed: impl Fn(u8) -> bool,
) -> Result<(), ValidationError> {
    if value.is_empty() {
        return Err(ValidationError::Empty { field });
    }
    if value.len() > max {
        return Err(ValidationError::TooLong { field, max });
    }
    match value.bytes().position(|b| !allowed(b)) {
        Some(position) => Err(ValidationError::InvalidCharacter { field, position }),
        None => Ok(()),
    }
}

/// A region or size id: `[a-z0-9-]`, at most 64 bytes.
pub(crate) fn validate_slug(field: &'static str, value: &str) -> Result<(), ValidationError> {
    check_chars(field, value, 64, |b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
    })
}

/// A lowercase RFC 1123 hostname.
pub(crate) fn validate_hostname(hostname: &str) -> Result<(), ValidationError> {
    check_chars("hostname", hostname, MAX_HOSTNAME_LEN, |b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
    })?;
    for label in hostname.split('.') {
        if label.is_empty() {
            return Err(ValidationError::InvalidHostname {
                reason: "empty label (leading, trailing, or doubled dot)",
            });
        }
        if label.len() > 63 {
            return Err(ValidationError::InvalidHostname {
                reason: "a label is longer than 63 bytes",
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ValidationError::InvalidHostname {
                reason: "a label starts or ends with a hyphen",
            });
        }
    }
    if hostname.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(ValidationError::InvalidHostname {
            reason: "all-numeric names look like IP addresses",
        });
    }
    Ok(())
}

/// A one-time join code: `[A-Za-z0-9_-]`, 8 to 256 bytes.
pub(crate) fn validate_join_code(code: &str) -> Result<(), ValidationError> {
    check_chars("join_primary_code", code, 256, |b| {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
    })?;
    if code.len() < 8 {
        return Err(ValidationError::TooShort {
            field: "join_primary_code",
            min: 8,
        });
    }
    Ok(())
}

/// A release version: `[0-9A-Za-z.+-]`, at most 64 bytes, starting with a digit; one leading `v`
/// is accepted and kept.
pub(crate) fn validate_version(version: &str) -> Result<(), ValidationError> {
    check_chars("opensecond_version", version, 64, |b| {
        b.is_ascii_alphanumeric() || b == b'.' || b == b'+' || b == b'-'
    })?;
    let digits = version.strip_prefix('v').unwrap_or(version);
    if !digits.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return Err(ValidationError::InvalidCharacter {
            field: "opensecond_version",
            position: version.len() - digits.len(),
        });
    }
    Ok(())
}

fn validate_ssh_keys(keys: &[String]) -> Result<(), ValidationError> {
    if keys.is_empty() {
        return Err(ValidationError::NoSshKeys);
    }
    if keys.len() > MAX_SSH_KEYS {
        return Err(ValidationError::TooManySshKeys { max: MAX_SSH_KEYS });
    }
    let mut seen = BTreeSet::new();
    for (index, key) in keys.iter().enumerate() {
        let blob = validate_ssh_key(index, key)?;
        if !seen.insert(blob) {
            return Err(ValidationError::DuplicateSshKey { index });
        }
    }
    Ok(())
}

/// Checks one `type base64 [comment]` line and returns its base64 blob for duplicate detection.
fn validate_ssh_key(index: usize, key: &str) -> Result<&str, ValidationError> {
    let invalid = |reason| ValidationError::InvalidSshKey { index, reason };
    if key.len() > MAX_SSH_KEY_LEN {
        return Err(invalid("longer than 4096 bytes"));
    }
    if key.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return Err(invalid("holds a control or non-ASCII character"));
    }
    let mut parts = key.splitn(3, ' ');
    let key_type = parts.next().unwrap_or_default();
    let blob = parts.next().unwrap_or_default();
    let comment = parts.next();
    if !SSH_KEY_TYPES.contains(&key_type) {
        return Err(invalid(
            "the first word is not a supported key type (options are not allowed)",
        ));
    }
    if blob.is_empty() {
        return Err(invalid("missing base64 key data"));
    }
    let decoded = BASE64
        .decode(blob.as_bytes())
        .map_err(|_| invalid("key data is not valid base64"))?;
    // The blob starts with the key type as an SSH string: a 4-byte big-endian length, then bytes.
    let declared = decoded
        .get(..4)
        .and_then(|len| <[u8; 4]>::try_from(len).ok())
        .map(u32::from_be_bytes)
        .and_then(|len| usize::try_from(len).ok());
    let embedded = declared.and_then(|len| decoded.get(4..4 + len));
    if embedded != Some(key_type.as_bytes()) {
        return Err(invalid("key data does not match its key type"));
    }
    if let Some(comment) = comment {
        let ok = !comment.is_empty()
            && comment.len() <= 256
            && comment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" @._+:=,-".contains(&b) || b == b'/');
        if !ok {
            return Err(invalid(
                "the comment may only hold letters, digits, spaces, and @._+:=,-/",
            ));
        }
    }
    Ok(blob)
}
