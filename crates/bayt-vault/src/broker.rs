//! Non-exportable credential broker (`os_cap_<base32>` capability leases, strict target host
//! allowlisting, outbound header/query injection, and upstream response secret scrubbing).
//!
//! Instead of placing plaintext API keys inside an assistant process or its environment, the
//! coding assistant receives an opaque [`ProxyToken`] bound to a [`ProxyLease`] and submits
//! [`BrokerRequest`] descriptions to a privileged broker process. [`prepare_outbound`] verifies
//! the token, lease window, HTTP method, and canonicalized target host before injecting the
//! secret, [`export_raw`] refuses direct export whenever `allow_export` is `false`, and
//! [`redact_response`] strips echoed raw, `Base64`, `Base64URL`, and RFC 3986 percent-encoded
//! representations from upstream HTTP response bodies.

use std::collections::BTreeSet;
use std::fmt;

use data_encoding::{BASE32_NOPAD, BASE64, BASE64_NOPAD, BASE64URL, BASE64URL_NOPAD};
use serde::{Deserialize, Serialize};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::BrokerError;
use crate::id::{ContentDigest, SecretName};
use crate::secret::{KEY_LEN, SecretBytes};

/// Prefix required on every formatted capability proxy token.
pub const PROXY_TOKEN_PREFIX: &str = "os_cap_";

/// Number of entropy bytes encoded in a [`ProxyToken`] (`256` bits).
pub const PROXY_TOKEN_BYTES: usize = KEY_LEN;

/// Domain tag used when hashing a [`ProxyToken`] into its stored `token_digest`.
pub const PROXY_TOKEN_DIGEST_TAG: &str = "bayt-vault-proxy-token-v1";

/// Replacement bytes written by [`redact_response`] when a secret representation is scrubbed.
pub const REDACTED_MARKER: &[u8] = b"[REDACTED]";

const PROXY_TOKEN_B32_LEN: usize = 52;
const HOST_MAX_LEN: usize = 253;
const LABEL_MAX_LEN: usize = 63;

/// HTTP method permitted on a [`SecretBinding`] and carried in a [`BrokerRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HttpMethod {
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `PATCH`
    Patch,
    /// `DELETE`
    Delete,
    /// `HEAD`
    Head,
    /// `OPTIONS`
    Options,
}

impl HttpMethod {
    /// Returns the canonical uppercase HTTP method token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where the broker injects an authorized secret into an outbound HTTP request.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum InjectionMode {
    /// Injects `Authorization: Bearer <secret>`.
    BearerHeader,
    /// Injects `<name>: <prefix><secret>`.
    Header {
        /// Destination HTTP header name (for example `"x-api-key"`).
        name: String,
        /// Optional literal prefix prepended before the secret (for example `"Token "`).
        prefix: String,
    },
    /// Appends `?<name>=<percent_encoded_secret>` (or `&<name>=...`) to `target_path`.
    QueryParam {
        /// Query parameter key name (for example `"api_key"`).
        name: String,
    },
}

/// Canonicalizes and strictly validates a target DNS hostname (`1..=253` ASCII bytes).
///
/// Rejects empty strings, trailing or leading dots, empty labels (`..`), ports (`:`), userinfo
/// (`@`), paths (`/`, `\`), query/fragment delimiters (`?`, `#`), wildcards (`*`), whitespace,
/// control characters, labels longer than 63 bytes, and leading/trailing hyphens on labels.
///
/// # Errors
///
/// Returns [`BrokerError::InvalidHost`] if `raw` is not a strict DNS hostname.
pub fn canonicalize_host(raw: &str) -> Result<String, BrokerError> {
    if raw.is_empty() {
        return Err(BrokerError::InvalidHost {
            host: raw.to_owned(),
            reason: "host must not be empty".to_owned(),
        });
    }
    if raw.len() > HOST_MAX_LEN {
        return Err(BrokerError::InvalidHost {
            host: raw.to_owned(),
            reason: format!("host length {} exceeds maximum {HOST_MAX_LEN}", raw.len()),
        });
    }
    if raw.starts_with('.') || raw.ends_with('.') {
        return Err(BrokerError::InvalidHost {
            host: raw.to_owned(),
            reason: "leading or trailing dot is forbidden".to_owned(),
        });
    }
    for label in raw.split('.') {
        if label.is_empty() {
            return Err(BrokerError::InvalidHost {
                host: raw.to_owned(),
                reason: "empty DNS label".to_owned(),
            });
        }
        if label.len() > LABEL_MAX_LEN {
            return Err(BrokerError::InvalidHost {
                host: raw.to_owned(),
                reason: format!("label `{label}` exceeds {LABEL_MAX_LEN} bytes"),
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(BrokerError::InvalidHost {
                host: raw.to_owned(),
                reason: format!("label `{label}` cannot start or end with `-`"),
            });
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(BrokerError::InvalidHost {
                host: raw.to_owned(),
                reason: format!("label `{label}` contains disallowed characters"),
            });
        }
    }
    Ok(raw.to_ascii_lowercase())
}

/// Policy binding governing where and how a named secret may be injected by the broker.
///
/// Defaults `allow_export` to `false` via [`SecretBinding::new`] and `serde(default)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecretBinding {
    /// Bound secret slot name.
    pub name: SecretName,
    /// Strict allowlist of canonical DNS hostnames the secret may be sent to.
    pub allowed_hosts: BTreeSet<String>,
    /// Allowed HTTP methods.
    pub allowed_methods: BTreeSet<HttpMethod>,
    /// Outbound injection mode.
    pub injection: InjectionMode,
    /// Whether [`export_raw`] is permitted (`false` by default).
    #[serde(default)]
    pub allow_export: bool,
}

impl SecretBinding {
    /// Creates a non-exportable (`allow_export: false`) binding after canonicalizing
    /// `allowed_hosts` and validating methods and injection parameters.
    ///
    /// # Errors
    ///
    /// Returns [`BrokerError::InvalidHost`], [`BrokerError::InvalidBinding`],
    /// [`BrokerError::InvalidHeaderName`], [`BrokerError::InvalidHeaderValue`], or
    /// [`BrokerError::InvalidQueryParam`].
    pub fn new(
        name: SecretName,
        allowed_hosts: impl IntoIterator<Item = String>,
        allowed_methods: BTreeSet<HttpMethod>,
        injection: InjectionMode,
    ) -> Result<Self, BrokerError> {
        let mut canonical_hosts = BTreeSet::new();
        for host in allowed_hosts {
            canonical_hosts.insert(canonicalize_host(&host)?);
        }
        let binding = Self {
            name,
            allowed_hosts: canonical_hosts,
            allowed_methods,
            injection,
            allow_export: false,
        };
        binding.validate()?;
        Ok(binding)
    }

    /// Validates that the binding has non-empty valid hosts, methods, and injection fields.
    ///
    /// # Errors
    ///
    /// Returns [`BrokerError`] if any invariant fails.
    pub fn validate(&self) -> Result<(), BrokerError> {
        if self.allowed_hosts.is_empty() {
            return Err(BrokerError::InvalidBinding {
                reason: "allowed_hosts must not be empty".to_owned(),
            });
        }
        for host in &self.allowed_hosts {
            let _ = canonicalize_host(host)?;
        }
        if self.allowed_methods.is_empty() {
            return Err(BrokerError::InvalidBinding {
                reason: "allowed_methods must not be empty".to_owned(),
            });
        }
        match &self.injection {
            InjectionMode::BearerHeader => {}
            InjectionMode::Header { name, prefix } => {
                validate_header_name(name)?;
                if name.eq_ignore_ascii_case("host") {
                    return Err(BrokerError::ForbiddenHeaderOverride { name: name.clone() });
                }
                validate_header_value(name, prefix)?;
            }
            InjectionMode::QueryParam { name } => {
                validate_query_param_name(name)?;
            }
        }
        Ok(())
    }
}

/// Opaque object-capability token (`os_cap_<52 lowercase base32 chars>`) held by an untrusted
/// assistant in place of a raw secret.
///
/// Zeroized on drop; `Debug` always prints `ProxyToken(os_cap_<redacted>)`; `Display`, `Serialize`,
/// `Deserialize`, `Clone`, and `Copy` are omitted to avoid accidental token leakage.
pub struct ProxyToken(String);

impl ProxyToken {
    /// Derives a canonical `os_cap_<base32>` token deterministically from 32 caller-supplied
    /// entropy bytes.
    #[must_use]
    pub fn from_entropy(entropy: [u8; PROXY_TOKEN_BYTES]) -> Self {
        let encoded = Zeroizing::new(BASE32_NOPAD.encode(&entropy).to_ascii_lowercase());
        let mut token = String::with_capacity(PROXY_TOKEN_PREFIX.len() + PROXY_TOKEN_B32_LEN);
        token.push_str(PROXY_TOKEN_PREFIX);
        token.push_str(&encoded);
        Self(token)
    }

    /// Parses and canonically validates an `os_cap_<base32>` capability token string.
    ///
    /// # Errors
    ///
    /// Returns [`BrokerError::InvalidTokenFormat`] if the prefix, length, lowercase `Base32`
    /// alphabet, or trailing zero-bit padding check fails.
    pub fn parse(text: &str) -> Result<Self, BrokerError> {
        let Some(suffix) = text.strip_prefix(PROXY_TOKEN_PREFIX) else {
            return Err(BrokerError::InvalidTokenFormat);
        };
        if suffix.len() != PROXY_TOKEN_B32_LEN
            || !suffix
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        {
            return Err(BrokerError::InvalidTokenFormat);
        }
        let upper = Zeroizing::new(suffix.to_ascii_uppercase());
        let decoded = Zeroizing::new(
            BASE32_NOPAD
                .decode(upper.as_bytes())
                .map_err(|_| BrokerError::InvalidTokenFormat)?,
        );
        if decoded.len() != PROXY_TOKEN_BYTES {
            return Err(BrokerError::InvalidTokenFormat);
        }
        Ok(Self(text.to_owned()))
    }

    /// Borrows the raw `os_cap_...` placeholder string (for issuing to an authorized sandbox).
    #[must_use]
    pub fn expose_token(&self) -> &str {
        &self.0
    }

    /// Computes the canonical domain-tagged SHA-256 [`ContentDigest`] stored in [`ProxyLease`].
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::of_tagged(PROXY_TOKEN_DIGEST_TAG, self.0.as_bytes())
    }
}

impl Zeroize for ProxyToken {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for ProxyToken {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ProxyToken {}

impl ConstantTimeEq for ProxyToken {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_bytes().ct_eq(other.0.as_bytes())
    }
}

impl PartialEq for ProxyToken {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for ProxyToken {}

impl fmt::Debug for ProxyToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyToken(os_cap_<redacted>)")
    }
}

/// Time-bounded, host-scoped, revocable lease authorizing a [`ProxyToken`] digest to invoke a
/// named secret through the broker.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProxyLease {
    /// SHA-256 digest of the capability [`ProxyToken`] (`token.digest()`).
    pub token_digest: ContentDigest,
    /// Secret name this lease unlocks.
    pub secret_name: SecretName,
    /// Subject/principal identifier (for example `"agent-worker-01"`).
    pub subject: String,
    /// Optional execution scope identifier (for example `"task:5597"`).
    pub scope_id: Option<String>,
    /// Canonical host allowlist permitted to this specific lease (intersected with binding hosts).
    pub allowed_hosts: BTreeSet<String>,
    /// Inclusive start Unix timestamp (seconds).
    pub issued_at: u64,
    /// Exclusive expiration Unix timestamp (seconds; active on `[issued_at, expires_at)`).
    pub expires_at: u64,
    /// Explicit revocation flag.
    pub revoked: bool,
}

impl ProxyLease {
    /// Mints a new active [`ProxyLease`] for `token` over `[issued_at, issued_at + ttl_secs)`.
    ///
    /// # Errors
    ///
    /// Returns [`BrokerError::InvalidLease`] if `subject` is blank, `ttl_secs == 0`, `expires_at`
    /// overflows, or `allowed_hosts` is empty, or [`BrokerError::InvalidHost`] if any host is
    /// invalid.
    pub fn mint(
        token: &ProxyToken,
        secret_name: SecretName,
        subject: impl Into<String>,
        scope_id: Option<String>,
        allowed_hosts: impl IntoIterator<Item = String>,
        issued_at: u64,
        ttl_secs: u64,
    ) -> Result<Self, BrokerError> {
        if ttl_secs == 0 {
            return Err(BrokerError::InvalidLease {
                reason: "ttl_secs must be at least 1".to_owned(),
            });
        }
        let expires_at =
            issued_at
                .checked_add(ttl_secs)
                .ok_or_else(|| BrokerError::InvalidLease {
                    reason: "lease expiration timestamp overflowed u64".to_owned(),
                })?;
        let mut canonical_hosts = BTreeSet::new();
        for host in allowed_hosts {
            canonical_hosts.insert(canonicalize_host(&host)?);
        }
        let lease = Self {
            token_digest: token.digest(),
            secret_name,
            subject: subject.into(),
            scope_id,
            allowed_hosts: canonical_hosts,
            issued_at,
            expires_at,
            revoked: false,
        };
        lease.validate()?;
        Ok(lease)
    }

    /// Permanently revokes this lease in memory.
    pub const fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Returns `true` if the lease is not revoked and `now` lies in `[issued_at, expires_at)`.
    #[must_use]
    pub const fn is_active(&self, now: u64) -> bool {
        !self.revoked && now >= self.issued_at && now < self.expires_at
    }

    /// Validates structural invariants on this lease.
    ///
    /// # Errors
    ///
    /// Returns [`BrokerError::InvalidLease`] or [`BrokerError::InvalidHost`].
    pub fn validate(&self) -> Result<(), BrokerError> {
        if self.subject.trim().is_empty() || self.subject.chars().any(char::is_control) {
            return Err(BrokerError::InvalidLease {
                reason: "subject must be non-blank and free of control characters".to_owned(),
            });
        }
        if let Some(scope) = &self.scope_id
            && (scope.trim().is_empty() || scope.chars().any(char::is_control))
        {
            return Err(BrokerError::InvalidLease {
                reason: "scope_id must be non-blank and free of control characters".to_owned(),
            });
        }
        if self.expires_at <= self.issued_at {
            return Err(BrokerError::InvalidLease {
                reason: "expires_at must be strictly greater than issued_at".to_owned(),
            });
        }
        if self.allowed_hosts.is_empty() {
            return Err(BrokerError::InvalidLease {
                reason: "lease allowed_hosts must not be empty".to_owned(),
            });
        }
        for host in &self.allowed_hosts {
            let _ = canonicalize_host(host)?;
        }
        Ok(())
    }
}

/// Outbound HTTP request description submitted by an assistant presenting a [`ProxyToken`].
#[derive(Debug)]
pub struct BrokerRequest {
    /// Capability token placeholder presented by the caller.
    pub token: ProxyToken,
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: HttpMethod,
    /// Target host name (canonicalized and verified against allowlists).
    pub target_host: String,
    /// Request path starting with `/` (plus optional query/fragment).
    pub target_path: String,
    /// Additional HTTP request headers supplied by the caller.
    pub headers: Vec<(String, String)>,
}

/// Outbound HTTP request populated with the injected credential by [`prepare_outbound`].
///
/// Zeroized on drop (`target_path` and all `headers`); `Debug` omits headers and path query
/// strings so injected secrets never appear in logs. Intentionally omits `Serialize` and `Clone`.
pub struct InjectedRequest {
    /// Verified HTTP method.
    pub method: HttpMethod,
    /// Verified canonical lowercase target host.
    pub target_host: String,
    /// Verified target path (carrying injected query parameter when [`InjectionMode::QueryParam`]
    /// is configured).
    pub target_path: String,
    /// Verified headers containing the injected credential header when configured.
    pub headers: Vec<(String, String)>,
}

impl Zeroize for InjectedRequest {
    fn zeroize(&mut self) {
        self.target_path.zeroize();
        for (name, value) in &mut self.headers {
            name.zeroize();
            value.zeroize();
        }
        self.headers.clear();
    }
}

impl Drop for InjectedRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for InjectedRequest {}

impl fmt::Debug for InjectedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InjectedRequest")
            .field("method", &self.method)
            .field("target_host", &self.target_host)
            .field("target_path", &"<redacted>")
            .field("header_count", &self.headers.len())
            .finish()
    }
}

/// Authorizes `req` against `binding` and `lease` at timestamp `now`, returning an
/// [`InjectedRequest`] carrying the real credential only if every check passes.
///
/// Checks in fail-closed order:
/// 1. Validates `binding` and `lease`, and ensures `binding.name == lease.secret_name`.
/// 2. Compares `req.token.digest()` against `lease.token_digest` in constant time.
/// 3. Rejects revoked, future (`now < issued_at`), or expired (`now >= expires_at`) leases.
/// 4. Enforces `binding.allowed_methods`.
/// 5. Strictly canonicalizes `req.target_host` and checks membership in **both**
///    `binding.allowed_hosts` and `lease.allowed_hosts` (blocking SSRF and arbitrary redirect
///    exfiltration).
/// 6. Validates `req.target_path` and caller headers (forbidding `Host` override and CRLF
///    injection).
/// 7. Injects the UTF-8 secret into the target header or RFC 3986 percent-encoded query param.
///
/// # Errors
///
/// Returns [`BrokerError`] on any authorization, host-allowlist, token, lease, or header error.
pub fn prepare_outbound(
    binding: &SecretBinding,
    lease: &ProxyLease,
    req: &BrokerRequest,
    secret: &SecretBytes,
    now: u64,
) -> Result<InjectedRequest, BrokerError> {
    binding.validate()?;
    lease.validate()?;

    if binding.name != lease.secret_name {
        return Err(BrokerError::SecretMismatch {
            binding: binding.name.clone(),
            lease: lease.secret_name.clone(),
        });
    }
    if req.token.digest() != lease.token_digest {
        return Err(BrokerError::InvalidToken);
    }
    if lease.revoked {
        return Err(BrokerError::LeaseRevoked {
            secret: lease.secret_name.clone(),
        });
    }
    if now < lease.issued_at {
        return Err(BrokerError::LeaseNotYetValid {
            issued_at: lease.issued_at,
            now,
        });
    }
    if now >= lease.expires_at {
        return Err(BrokerError::LeaseExpired {
            expires_at: lease.expires_at,
            now,
        });
    }
    if !binding.allowed_methods.contains(&req.method) {
        return Err(BrokerError::MethodNotAllowed { method: req.method });
    }

    let target_host = canonicalize_host(&req.target_host)?;
    let binding_hosts = canonical_host_set(&binding.allowed_hosts)?;
    let lease_hosts = canonical_host_set(&lease.allowed_hosts)?;
    if !(binding_hosts.contains(&target_host) && lease_hosts.contains(&target_host)) {
        return Err(BrokerError::HostNotAllowed { host: target_host });
    }

    validate_target_path(&req.target_path)?;
    for (name, value) in &req.headers {
        validate_header_name(name)?;
        if name.eq_ignore_ascii_case("host") {
            return Err(BrokerError::ForbiddenHeaderOverride { name: name.clone() });
        }
        validate_header_value(name, value)?;
    }

    let secret_str =
        std::str::from_utf8(secret.expose_secret()).map_err(|_| BrokerError::InvalidSecretUtf8)?;
    if has_crlf_or_nul(secret_str) {
        return Err(BrokerError::InvalidHeaderValue {
            name: "credential".to_owned(),
        });
    }

    let mut target_path = req.target_path.clone();
    let mut headers = req.headers.clone();
    match &binding.injection {
        InjectionMode::BearerHeader => {
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
            headers.push(("Authorization".to_owned(), format!("Bearer {secret_str}")));
        }
        InjectionMode::Header { name, prefix } => {
            validate_header_value(name, secret_str)?;
            headers.retain(|(h, _)| !h.eq_ignore_ascii_case(name));
            headers.push((name.clone(), format!("{prefix}{secret_str}")));
        }
        InjectionMode::QueryParam { name } => {
            let encoded = percent_encode_rfc3986(secret_str.as_bytes(), true);
            target_path = append_query_param(&target_path, name, &encoded);
        }
    }

    Ok(InjectedRequest {
        method: req.method,
        target_host,
        target_path,
        headers,
    })
}

/// Refuses raw secret export whenever `binding.allow_export` is `false`.
///
/// # Errors
///
/// Returns [`BrokerError::ExportForbidden`] whenever `binding.allow_export == false`, or validation
/// errors from [`SecretBinding::validate`].
pub fn export_raw(
    binding: &SecretBinding,
    secret: &SecretBytes,
) -> Result<SecretBytes, BrokerError> {
    binding.validate()?;
    if !binding.allow_export {
        return Err(BrokerError::ExportForbidden {
            secret: binding.name.clone(),
        });
    }
    Ok(SecretBytes::from_slice(secret.expose_secret()))
}

/// Percent-encodes `input` per RFC 3986 unreserved characters (`A-Za-z0-9-._~`) using uppercase or
/// lowercase hexadecimal escapes (`%XX` vs `%xx`).
#[must_use]
pub fn percent_encode_rfc3986(input: &[u8], uppercase: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let table = if uppercase { UPPER } else { LOWER };
    let mut out = String::with_capacity(input.len() * 3);
    for &byte in input {
        if is_rfc3986_unreserved(byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(table[usize::from(byte >> 4)]));
            out.push(char::from(table[usize::from(byte & 0x0F)]));
        }
    }
    out
}

/// Scrubs every secret in `secrets` from `body` by replacing raw bytes as well as `Base64`,
/// `Base64URL`, and percent-encoded representations with `[REDACTED]`.
#[must_use]
pub fn redact_response(body: &[u8], secrets: &[&SecretBytes]) -> Vec<u8> {
    let mut needles: Vec<Vec<u8>> = Vec::new();
    for secret in secrets {
        let raw = secret.expose_secret();
        if raw.is_empty() {
            continue;
        }
        needles.push(raw.to_vec());
        needles.push(BASE64.encode(raw).into_bytes());
        needles.push(BASE64_NOPAD.encode(raw).into_bytes());
        needles.push(BASE64URL.encode(raw).into_bytes());
        needles.push(BASE64URL_NOPAD.encode(raw).into_bytes());

        let pct_upper = percent_encode_rfc3986(raw, true);
        let pct_lower = percent_encode_rfc3986(raw, false);
        if raw.contains(&b' ') {
            needles.push(pct_upper.replace("%20", "+").into_bytes());
            needles.push(pct_lower.replace("%20", "+").into_bytes());
        }
        needles.push(pct_upper.into_bytes());
        needles.push(pct_lower.into_bytes());
        needles.push(percent_encode_all(raw, true).into_bytes());
        needles.push(percent_encode_all(raw, false).into_bytes());
    }

    needles.retain(|needle| !needle.is_empty());
    needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    needles.dedup();

    if needles.is_empty() || body.is_empty() {
        for needle in &mut needles {
            needle.zeroize();
        }
        return body.to_vec();
    }

    let mut out = Vec::with_capacity(body.len());
    let mut idx = 0_usize;
    while idx < body.len() {
        let rest = &body[idx..];
        if let Some(matched) = needles.iter().find(|needle| rest.starts_with(needle)) {
            out.extend_from_slice(REDACTED_MARKER);
            idx += matched.len();
        } else {
            out.push(body[idx]);
            idx += 1;
        }
    }

    for needle in &mut needles {
        needle.zeroize();
    }
    out
}

fn canonical_host_set(hosts: &BTreeSet<String>) -> Result<BTreeSet<String>, BrokerError> {
    let mut out = BTreeSet::new();
    for host in hosts {
        out.insert(canonicalize_host(host)?);
    }
    Ok(out)
}

const fn is_rfc3986_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn percent_encode_all(input: &[u8], uppercase: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let table = if uppercase { UPPER } else { LOWER };
    let mut out = String::with_capacity(input.len() * 3);
    for &byte in input {
        out.push('%');
        out.push(char::from(table[usize::from(byte >> 4)]));
        out.push(char::from(table[usize::from(byte & 0x0F)]));
    }
    out
}

fn append_query_param(target_path: &str, name: &str, encoded_value: &str) -> String {
    let (base, fragment) = match target_path.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (target_path, None),
    };
    let sep = if base.contains('?') { '&' } else { '?' };
    match fragment {
        Some(frag) => format!("{base}{sep}{name}={encoded_value}#{frag}"),
        None => format!("{base}{sep}{name}={encoded_value}"),
    }
}

fn validate_target_path(path: &str) -> Result<(), BrokerError> {
    if !path.starts_with('/') {
        return Err(BrokerError::InvalidPath {
            reason: "target_path must start with `/`".to_owned(),
        });
    }
    if path
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F || b.is_ascii_whitespace())
    {
        return Err(BrokerError::InvalidPath {
            reason: "target_path must not contain control or whitespace characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_header_name(name: &str) -> Result<(), BrokerError> {
    if name.is_empty() || !name.bytes().all(is_http_token_byte) {
        return Err(BrokerError::InvalidHeaderName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

fn validate_header_value(name: &str, value: &str) -> Result<(), BrokerError> {
    if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
        return Err(BrokerError::InvalidHeaderValue {
            name: name.to_owned(),
        });
    }
    Ok(())
}

fn has_crlf_or_nul(value: &str) -> bool {
    value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

const fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn validate_query_param_name(name: &str) -> Result<(), BrokerError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    {
        return Err(BrokerError::InvalidQueryParam {
            name: name.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_binding() -> SecretBinding {
        SecretBinding::new(
            SecretName::new("openai-api-key").unwrap(),
            ["Api.OpenAI.com".to_owned()],
            BTreeSet::from([HttpMethod::Post, HttpMethod::Get]),
            InjectionMode::BearerHeader,
        )
        .unwrap()
    }

    #[test]
    fn broker_injects_only_for_allowed_host_method_and_active_lease() {
        let binding = sample_binding();
        let token = ProxyToken::from_entropy([0x9A; PROXY_TOKEN_BYTES]);
        assert!(token.expose_token().starts_with(PROXY_TOKEN_PREFIX));
        assert_eq!(
            ProxyToken::parse(token.expose_token()).unwrap().digest(),
            token.digest()
        );

        let lease = ProxyLease::mint(
            &token,
            binding.name.clone(),
            "agent-worker",
            Some("task:5597".to_owned()),
            ["api.openai.com".to_owned()],
            1_000,
            600,
        )
        .unwrap();

        let secret_val = "demo-broker-val-9876";
        let secret = SecretBytes::from_utf8(secret_val);
        let ok_req = BrokerRequest {
            token: ProxyToken::parse(token.expose_token()).unwrap(),
            method: HttpMethod::Post,
            target_host: "API.OPENAI.COM".to_owned(),
            target_path: "/v1/responses".to_owned(),
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        };
        let injected = prepare_outbound(&binding, &lease, &ok_req, &secret, 1_100).unwrap();
        assert_eq!(injected.target_host, "api.openai.com");
        assert!(
            injected
                .headers
                .iter()
                .any(|(k, v)| k == "Authorization" && v == &format!("Bearer {secret_val}"))
        );
        assert!(!format!("{injected:?}").contains(secret_val));

        // Prompt-injected SSRF host is rejected without injecting credential.
        let evil_req = BrokerRequest {
            token: ProxyToken::parse(token.expose_token()).unwrap(),
            method: HttpMethod::Post,
            target_host: "evil.example".to_owned(),
            target_path: "/steal".to_owned(),
            headers: Vec::new(),
        };
        assert!(matches!(
            prepare_outbound(&binding, &lease, &evil_req, &secret, 1_100),
            Err(BrokerError::HostNotAllowed { .. })
        ));

        // Disallowed method is rejected.
        let del_req = BrokerRequest {
            token: ProxyToken::parse(token.expose_token()).unwrap(),
            method: HttpMethod::Delete,
            target_host: "api.openai.com".to_owned(),
            target_path: "/v1/files".to_owned(),
            headers: Vec::new(),
        };
        assert!(matches!(
            prepare_outbound(&binding, &lease, &del_req, &secret, 1_100),
            Err(BrokerError::MethodNotAllowed {
                method: HttpMethod::Delete
            })
        ));

        // Expired and revoked leases are rejected.
        assert!(matches!(
            prepare_outbound(&binding, &lease, &ok_req, &secret, 1_600),
            Err(BrokerError::LeaseExpired { .. })
        ));
        let mut revoked_lease = lease;
        revoked_lease.revoke();
        assert!(matches!(
            prepare_outbound(&binding, &revoked_lease, &ok_req, &secret, 1_100),
            Err(BrokerError::LeaseRevoked { .. })
        ));

        // Raw export fails when allow_export == false.
        assert!(matches!(
            export_raw(&binding, &secret),
            Err(BrokerError::ExportForbidden { .. })
        ));
    }

    #[test]
    fn host_canonicalization_rejects_smuggling_and_query_injection_keeps_fragment() {
        for bad in [
            "",
            "api.openai.com:443",
            "user@host.example",
            "api.openai.com/v1",
            "api..openai.com",
            "-bad.example",
            "*.openai.com",
            ".leading.dot",
        ] {
            assert!(canonicalize_host(bad).is_err(), "accepted bad host {bad}");
        }

        let q_binding = SecretBinding::new(
            SecretName::new("maps-api-key").unwrap(),
            ["maps.example".to_owned()],
            BTreeSet::from([HttpMethod::Get]),
            InjectionMode::QueryParam {
                name: "key".to_owned(),
            },
        )
        .unwrap();
        let token = ProxyToken::from_entropy([0x12; PROXY_TOKEN_BYTES]);
        let lease = ProxyLease::mint(
            &token,
            q_binding.name.clone(),
            "agent",
            None,
            ["maps.example".to_owned()],
            10,
            100,
        )
        .unwrap();
        let secret = SecretBytes::from_utf8("abc+/=123");
        let req = BrokerRequest {
            token,
            method: HttpMethod::Get,
            target_host: "maps.example".to_owned(),
            target_path: "/geocode?q=beirut#frag".to_owned(),
            headers: Vec::new(),
        };
        let out = prepare_outbound(&q_binding, &lease, &req, &secret, 20).unwrap();
        assert_eq!(
            out.target_path,
            "/geocode?q=beirut&key=abc%2B%2F%3D123#frag"
        );
    }

    #[test]
    fn redact_response_scrubs_raw_base64_and_percent_encoded_secrets() {
        let secret = SecretBytes::from_utf8("sk+secret/token=9988");
        let raw = secret.expose_secret();
        let b64 = BASE64.encode(raw);
        let b64url = BASE64URL_NOPAD.encode(raw);
        let pct = percent_encode_rfc3986(raw, true);

        let body = format!(
            "echoed raw={s}, b64={b64}, b64url={b64url}, pct={pct}, safe=ok",
            s = std::str::from_utf8(raw).unwrap()
        );
        let redacted = String::from_utf8(redact_response(body.as_bytes(), &[&secret])).unwrap();
        assert_eq!(
            redacted,
            "echoed raw=[REDACTED], b64=[REDACTED], b64url=[REDACTED], pct=[REDACTED], safe=ok"
        );
    }
}
