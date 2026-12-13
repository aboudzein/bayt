//! Typed errors returned by identifier validation, key derivation, envelope encryption,
//! multi-device wrapping, rollback-protected cloud sync, credential brokering, and OS
//! privilege-separation posture audits.

use serde::{Deserialize, Serialize};

use crate::broker::HttpMethod;
use crate::id::{ContentDigest, DeviceId, KeyEpoch, SecretName, VaultId, Version};

/// Monotonic counter kind that overflowed `u64::MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CounterKind {
    /// Vault key epoch (`KeyEpoch`).
    KeyEpoch,
    /// Per-secret monotonic version (`Version`).
    Version,
}

impl std::fmt::Display for CounterKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyEpoch => f.write_str("key epoch"),
            Self::Version => f.write_str("secret version"),
        }
    }
}

/// Which monotonic field regressed or disappeared during cloud sync rollback verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RollbackField {
    /// Manifest-wide epoch regressed behind the locally seen manifest epoch.
    ManifestEpoch,
    /// A secret slot's version regressed behind the locally seen version watermark.
    SlotVersion,
    /// A secret slot's epoch regressed behind the locally seen epoch watermark.
    SlotEpoch,
    /// A previously synced secret slot vanished silently from the remote manifest.
    MissingSlot,
}

impl std::fmt::Display for RollbackField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ManifestEpoch => f.write_str("manifest epoch"),
            Self::SlotVersion => f.write_str("slot version"),
            Self::SlotEpoch => f.write_str("slot epoch"),
            Self::MissingSlot => f.write_str("missing previously seen slot"),
        }
    }
}

/// Why a string is not a valid canonical identifier, counter, or SHA-256 [`ContentDigest`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum IdError {
    /// The input string is empty.
    #[error("identifier must not be empty")]
    Empty,
    /// The input exceeds the maximum byte length for this identifier type.
    #[error("identifier length {found} exceeds maximum {max} bytes")]
    TooLong {
        /// Maximum allowed length in bytes.
        max: usize,
        /// Observed length in bytes.
        found: usize,
    },
    /// The leading character does not match the allowed starting alphabet.
    #[error("invalid leading character {ch:?}")]
    LeadingCharacter {
        /// The disallowed leading character.
        ch: char,
    },
    /// The trailing character does not match the allowed ending alphabet.
    #[error("invalid trailing character {ch:?}")]
    TrailingCharacter {
        /// The disallowed trailing character.
        ch: char,
    },
    /// A character outside the allowed ASCII alphabet appeared.
    #[error("invalid character {ch:?} at byte {position}")]
    InvalidCharacter {
        /// The disallowed character.
        ch: char,
        /// Zero-based UTF-8 byte offset.
        position: usize,
    },
    /// A control character appeared inside an identifier.
    #[error("control character U+{codepoint:04X} forbidden at byte {position}")]
    ControlCharacter {
        /// Unicode scalar value of the rejected control character.
        codepoint: u32,
        /// Zero-based UTF-8 byte offset.
        position: usize,
    },
    /// An identifier contains `..` path traversal or path separators.
    #[error("path traversal and path separators are forbidden")]
    TraversalForbidden,
    /// Incrementing a monotonic counter would overflow `u64::MAX`.
    #[error("{kind} overflowed u64::MAX")]
    Overflow {
        /// Counter type that overflowed.
        kind: CounterKind,
    },
    /// A SHA-256 hex digest is not 64 bytes long.
    #[error("expected 64 lowercase hex characters, found {found}")]
    InvalidDigestLength {
        /// Observed byte length.
        found: usize,
    },
    /// A SHA-256 hex digest contains an uppercase or non-hex character.
    #[error("invalid lowercase hex character at byte {position}")]
    InvalidDigestHex {
        /// Zero-based byte offset of the invalid character.
        position: usize,
    },
}

/// Why key derivation, recovery key parsing, envelope sealing/unsealing, or device wrapping
/// failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// Configured `Argon2id` parameters failed validation.
    #[error("invalid Argon2id parameters: {reason}")]
    InvalidArgon2Params {
        /// Validation failure description.
        reason: String,
    },
    /// The salt is shorter than the required minimum length.
    #[error("salt length {found} bytes is below minimum {min} bytes")]
    SaltTooShort {
        /// Minimum salt length in bytes.
        min: usize,
        /// Provided salt length in bytes.
        found: usize,
    },
    /// The salt exceeds the maximum supported length.
    #[error("salt length {found} bytes exceeds maximum {max} bytes")]
    SaltTooLong {
        /// Maximum salt length in bytes.
        max: usize,
        /// Provided salt length in bytes.
        found: usize,
    },
    /// Key derivation (`Argon2id` or `HKDF-SHA256`) failed.
    #[error("key derivation failed: {reason}")]
    KdfFailed {
        /// Derivation failure description.
        reason: String,
    },
    /// A subkey domain tag was empty.
    #[error("subkey domain tag must not be empty")]
    InvalidDomainTag,
    /// A recovery key string did not match `BAYT-XXXX-...` structural rules.
    #[error("invalid recovery key format: {reason}")]
    InvalidRecoveryKeyFormat {
        /// Format failure description.
        reason: String,
    },
    /// The recovery key's embedded SHA-256 checksum failed constant-time verification.
    #[error("recovery key checksum mismatch")]
    InvalidRecoveryKeyChecksum,
    /// A key or digest slice had an unexpected byte length.
    #[error("invalid key length: expected {expected} bytes, found {found}")]
    InvalidKeyLength {
        /// Expected byte length.
        expected: usize,
        /// Observed byte length.
        found: usize,
    },
    /// A ciphertext or wrapped key buffer was shorter than the minimum Poly1305 tag size.
    #[error("ciphertext length {found} bytes is below minimum {min} bytes")]
    InvalidCiphertextLength {
        /// Minimum valid ciphertext length including the 16-byte tag.
        min: usize,
        /// Observed length in bytes.
        found: usize,
    },
    /// A `KeyEpoch` value of `0` was provided where an active epoch (`>= 1`) is required.
    #[error("key epoch must be at least 1")]
    ZeroEpoch,
    /// A `Version` value of `0` was provided where a secret version (`>= 1`) is required.
    #[error("secret version must be at least 1")]
    ZeroVersion,
    /// Re-wrapping a DEK requires advancing strictly to a higher `KeyEpoch`.
    #[error("target epoch {target} must be strictly greater than current epoch {current}")]
    EpochNotAdvanced {
        /// Current envelope epoch.
        current: KeyEpoch,
        /// Requested target epoch.
        target: KeyEpoch,
    },
    /// Envelope metadata did not match the caller's expected slot, vault, version, or epoch.
    #[error("sealed secret metadata mismatch")]
    MetadataMismatch,
    /// AEAD authentication failed during decryption or key unwrap.
    #[error("AEAD authentication failed")]
    AuthenticationFailed,
    /// `X25519` Diffie-Hellman yielded the non-contributory all-zero point.
    #[error("X25519 key agreement produced a non-contributory shared secret")]
    WeakKeyExchange,
    /// A `DeviceKeyEnvelope` was addressed to a different `DeviceId`.
    #[error("device id mismatch: expected `{expected}`, found `{found}`")]
    DeviceMismatch {
        /// Expected device identifier.
        expected: DeviceId,
        /// Device identifier recorded in the envelope.
        found: DeviceId,
    },
    /// A `DeviceKeyEnvelope` belongs to a different `VaultId`.
    #[error("vault id mismatch: expected `{expected}`, found `{found}`")]
    VaultMismatch {
        /// Expected vault identifier.
        expected: VaultId,
        /// Vault identifier recorded in the envelope.
        found: VaultId,
    },
    /// A `DeviceKeyEnvelope` belongs to a different `KeyEpoch`.
    #[error("key epoch mismatch: expected {expected}, found {found}")]
    EpochMismatch {
        /// Expected key epoch.
        expected: KeyEpoch,
        /// Epoch recorded in the envelope.
        found: KeyEpoch,
    },
}

/// Why cloud manifest verification or rollback-protected sync planning failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum SyncError {
    /// The remote manifest's `VaultId` does not match the local watermark state.
    #[error("manifest vault_id `{found}` does not match local vault `{expected}`")]
    VaultMismatch {
        /// Local vault identifier.
        expected: VaultId,
        /// Remote manifest vault identifier.
        found: VaultId,
    },
    /// Manifest or slot epoch was `0`.
    #[error("manifest and slot epochs must be at least 1")]
    ZeroEpoch,
    /// A remote slot had version `0`.
    #[error("slot `{secret}` has invalid version 0")]
    ZeroVersion {
        /// Secret slot with version zero.
        secret: SecretName,
    },
    /// A slot's epoch exceeded the containing manifest's epoch.
    #[error("slot `{secret}` epoch {slot_epoch} exceeds manifest epoch {manifest_epoch}")]
    EpochInconsistency {
        /// Secret slot whose epoch exceeded the manifest.
        secret: SecretName,
        /// Epoch claimed by the slot.
        slot_epoch: KeyEpoch,
        /// Epoch claimed by the manifest header.
        manifest_epoch: KeyEpoch,
    },
    /// The remote state regressed behind locally committed monotonic watermarks.
    #[error("rollback detected on {field} (local={local}, remote={remote})")]
    RollbackDetected {
        /// Affected secret name, or `None` for manifest-level epoch rollback.
        secret: Option<SecretName>,
        /// Field that regressed.
        field: RollbackField,
        /// Locally recorded monotonic watermark.
        local: u64,
        /// Older value offered by the remote state.
        remote: u64,
    },
    /// A remote slot rewrote its digest or tombstone status without advancing version or epoch.
    #[error("equivocation detected for `{secret}` at version {version}, epoch {epoch}")]
    EquivocationDetected {
        /// Secret slot that changed without advancing `(version, epoch)`.
        secret: SecretName,
        /// Unchanged version.
        version: Version,
        /// Unchanged epoch.
        epoch: KeyEpoch,
    },
    /// A non-tombstoned manifest slot had no corresponding ciphertext blob supplied.
    #[error("missing ciphertext blob for slot `{secret}`")]
    MissingBlob {
        /// Secret slot missing its ciphertext blob.
        secret: SecretName,
    },
    /// The supplied ciphertext blob's metadata disagreed with the manifest slot.
    #[error("ciphertext blob metadata mismatch for `{secret}`: {reason}")]
    BlobMetadataMismatch {
        /// Secret slot whose blob metadata disagreed.
        secret: SecretName,
        /// Specific mismatch description.
        reason: String,
    },
    /// The supplied ciphertext blob's canonical SHA-256 digest disagreed with the manifest slot.
    #[error("digest mismatch for `{secret}`: expected {expected}, actual {actual}")]
    DigestMismatch {
        /// Secret slot with mismatched blob digest.
        secret: SecretName,
        /// Canonical digest pinned in the manifest slot.
        expected: ContentDigest,
        /// Canonical digest computed over the supplied blob.
        actual: ContentDigest,
    },
}

/// Why credential brokering, request preparation, raw export, or token validation failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum BrokerError {
    /// Raw secret export was denied because `allow_export` is `false`.
    #[error("raw export forbidden for secret `{secret}`")]
    ExportForbidden {
        /// Secret whose export was denied.
        secret: SecretName,
    },
    /// A capability proxy token string did not match `os_cap_<base32>`.
    #[error("invalid proxy token format")]
    InvalidTokenFormat,
    /// The presented proxy token digest did not match the lease in constant time.
    #[error("invalid proxy token")]
    InvalidToken,
    /// The proxy lease has been revoked.
    #[error("proxy lease for `{secret}` has been revoked")]
    LeaseRevoked {
        /// Secret bound to the revoked lease.
        secret: SecretName,
    },
    /// Caller timestamp precedes `lease.issued_at`.
    #[error("proxy lease is not valid until {issued_at} (now={now})")]
    LeaseNotYetValid {
        /// Lease issuance timestamp.
        issued_at: u64,
        /// Caller-supplied current timestamp.
        now: u64,
    },
    /// Caller timestamp reached or exceeded `lease.expires_at`.
    #[error("proxy lease expired at {expires_at} (now={now})")]
    LeaseExpired {
        /// Lease expiration timestamp.
        expires_at: u64,
        /// Caller-supplied current timestamp.
        now: u64,
    },
    /// Lease secret name differs from the binding's secret name.
    #[error("lease secret `{lease}` does not match binding secret `{binding}`")]
    SecretMismatch {
        /// Secret name on the binding.
        binding: SecretName,
        /// Secret name on the lease.
        lease: SecretName,
    },
    /// HTTP method is not permitted by the binding.
    #[error("HTTP method `{method}` is not allowed by binding")]
    MethodNotAllowed {
        /// Rejected HTTP method.
        method: HttpMethod,
    },
    /// Canonical target host is not permitted by both the binding and the lease.
    #[error("target host `{host}` is outside allowed hosts")]
    HostNotAllowed {
        /// Rejected canonicalized target host.
        host: String,
    },
    /// Target host or allowlist host failed strict DNS hostname validation.
    #[error("invalid host `{host}`: {reason}")]
    InvalidHost {
        /// Raw invalid host string.
        host: String,
        /// Validation failure description.
        reason: String,
    },
    /// Outbound HTTP request path failed validation.
    #[error("invalid target path: {reason}")]
    InvalidPath {
        /// Path validation failure description.
        reason: String,
    },
    /// An HTTP header name contained invalid characters or was empty.
    #[error("invalid HTTP header name `{name}`")]
    InvalidHeaderName {
        /// Invalid header name.
        name: String,
    },
    /// An HTTP header value or injected credential contained CR, LF, or NUL bytes.
    #[error("invalid HTTP header value for `{name}`")]
    InvalidHeaderValue {
        /// Header name whose value was invalid.
        name: String,
    },
    /// Caller attempted to smuggle a conflicting `Host` header.
    #[error("caller cannot override reserved header `{name}`")]
    ForbiddenHeaderOverride {
        /// Reserved header name.
        name: String,
    },
    /// Query parameter injection name was empty or contained unsafe characters.
    #[error("invalid query parameter name `{name}`")]
    InvalidQueryParam {
        /// Invalid parameter name.
        name: String,
    },
    /// Secret bytes could not be injected into an HTTP header or query string because they are
    /// not valid UTF-8.
    #[error("secret is not valid UTF-8 for HTTP credential injection")]
    InvalidSecretUtf8,
    /// `SecretBinding` failed structural validation.
    #[error("invalid secret binding: {reason}")]
    InvalidBinding {
        /// Validation failure description.
        reason: String,
    },
    /// `ProxyLease` failed structural validation.
    #[error("invalid proxy lease: {reason}")]
    InvalidLease {
        /// Validation failure description.
        reason: String,
    },
}

/// Why an OS privilege-separation [`IsolationBoundary`](crate::isolation::IsolationBoundary)
/// specification failed validation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum IsolationError {
    /// A required field on an isolation boundary specification was blank.
    #[error("isolation boundary field `{field}` must not be empty")]
    EmptyField {
        /// Name of the empty field.
        field: String,
    },
    /// A filesystem or socket path on an isolation boundary failed validation.
    #[error("invalid path `{path}` for `{field}`")]
    InvalidPath {
        /// Name of the field holding the path.
        field: String,
        /// Rejected path string.
        path: String,
    },
}

/// Top-level crate error unifying identifier, cryptography, sync, broker, and isolation errors.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum VaultError {
    /// Identifier, counter, or digest failure.
    #[error(transparent)]
    Id(#[from] IdError),
    /// Key derivation, AEAD envelope, recovery key, or device wrapping failure.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Cloud sync manifest verification or rollback failure.
    #[error(transparent)]
    Sync(#[from] SyncError),
    /// Credential broker authorization, host allowlist, or export failure.
    #[error(transparent)]
    Broker(#[from] BrokerError),
    /// OS privilege-separation specification failure.
    #[error(transparent)]
    Isolation(#[from] IsolationError),
}
