//! Typed errors for spec validation, rendering, provider calls, and provisioning runs.
//!
//! Messages never echo a secret: a rejected join code or API token is reported by field and byte
//! position only.

use crate::offer::ProviderKind;
use crate::orchestrator::ProvisionStage;

/// Why a [`ProvisionSpec`](crate::spec::ProvisionSpec), a
/// [`GenericLinuxSpec`](crate::cloud_init::GenericLinuxSpec), or a provider setting was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ValidationError {
    /// A required text field is empty.
    #[error("{field} must not be empty")]
    Empty {
        /// Name of the empty field.
        field: &'static str,
    },
    /// A text field is longer than its limit.
    #[error("{field} must be at most {max} bytes")]
    TooLong {
        /// Name of the field.
        field: &'static str,
        /// Maximum length in bytes.
        max: usize,
    },
    /// A text field is shorter than its minimum.
    #[error("{field} must be at least {min} bytes")]
    TooShort {
        /// Name of the field.
        field: &'static str,
        /// Minimum length in bytes.
        min: usize,
    },
    /// A text field holds a byte outside its allowed character set.
    #[error("{field} holds a disallowed character at byte {position}")]
    InvalidCharacter {
        /// Name of the field.
        field: &'static str,
        /// Zero-based byte offset of the first disallowed character.
        position: usize,
    },
    /// The hostname is not a lowercase RFC 1123 name.
    #[error("invalid hostname: {reason}")]
    InvalidHostname {
        /// Which rule the hostname broke.
        reason: &'static str,
    },
    /// No SSH public key was given; password login is disabled, so the box would be unreachable.
    #[error("at least one SSH public key is required (password login is disabled)")]
    NoSshKeys,
    /// More SSH public keys than the limit.
    #[error("at most {max} SSH public keys are allowed")]
    TooManySshKeys {
        /// Maximum number of keys.
        max: usize,
    },
    /// An SSH public key is malformed.
    #[error("SSH public key #{index} is invalid: {reason}")]
    InvalidSshKey {
        /// Zero-based index of the key in `ssh_public_keys`.
        index: usize,
        /// Which rule the key broke.
        reason: &'static str,
    },
    /// The same SSH public key appears twice.
    #[error("SSH public key #{index} repeats an earlier key")]
    DuplicateSshKey {
        /// Zero-based index of the repeated key.
        index: usize,
    },
    /// The provider cannot be driven through an API (for example [`ProviderKind::GenericLinux`]).
    #[error("{provider} has no provisioning API; use render_generic_linux_command instead")]
    UnsupportedProvider {
        /// The provider named in the spec.
        provider: ProviderKind,
    },
    /// The spec names a different provider from the adapter the orchestrator holds.
    #[error("the spec targets {spec} but the orchestrator drives {adapter}")]
    ProviderMismatch {
        /// The provider named in the spec.
        spec: ProviderKind,
        /// The provider the adapter talks to.
        adapter: ProviderKind,
    },
    /// The region is not in the provider's catalog.
    #[error("region `{region}` is not offered")]
    UnknownRegion {
        /// The requested region id.
        region: String,
    },
    /// The size is not in the provider's catalog, or is no longer sold.
    #[error("size `{size}` is not offered")]
    UnknownSize {
        /// The requested size id.
        size: String,
    },
    /// The size exists but is not sold in the requested region.
    #[error("size `{size}` is not offered in region `{region}`")]
    SizeNotInRegion {
        /// The requested size id.
        size: String,
        /// The requested region id.
        region: String,
    },
    /// A URL is malformed, not HTTPS, or plain HTTP to a non-loopback host.
    #[error("invalid URL: {reason}")]
    InvalidUrl {
        /// Which rule the URL broke.
        reason: &'static str,
    },
    /// The rendered cloud-init document is larger than every supported provider accepts.
    #[error("rendered user data is {size} bytes; the limit is {max}")]
    UserDataTooLarge {
        /// Rendered size in bytes.
        size: usize,
        /// Limit in bytes.
        max: usize,
    },
}

/// Why a [`HttpTransport`](crate::http::HttpTransport) could not deliver a request or read its
/// response (DNS, TCP, TLS, or a client-side timeout).
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[error("transport error: {message}")]
pub struct TransportError {
    /// What went wrong, as the transport reports it.
    pub message: String,
}

impl TransportError {
    /// Wraps a transport failure message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Why a [`CloudProvider`](crate::providers::CloudProvider) call failed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ProviderError {
    /// The request never got an HTTP status back. The provider may or may not have acted on it.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// The provider answered with a non-success status.
    #[error("provider API returned HTTP {status}{}: {message}", code.as_deref().map(|c| format!(" ({c})")).unwrap_or_default())]
    Api {
        /// HTTP status code.
        status: u16,
        /// Provider error code, when the body carried one (`not_found`, `invalid_input`, ...).
        code: Option<String>,
        /// Provider error message, or a placeholder when the body had none.
        message: String,
    },
    /// The provider answered with a success status but a body this crate cannot read.
    #[error("cannot read the provider's {what}: {message}")]
    Decode {
        /// Which response was being read.
        what: &'static str,
        /// Parser message.
        message: String,
    },
    /// The provider returned an id that cannot be used safely in a URL path.
    #[error("the provider returned an unusable server id")]
    InvalidServerId,
}

impl ProviderError {
    /// Whether retrying the same call may succeed: transport failures, HTTP 429, and HTTP 5xx.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::Api { status, .. } => *status == 429 || (500..=599).contains(status),
            Self::Decode { .. } | Self::InvalidServerId => false,
        }
    }
}

/// Why a [`HealthProbe`](crate::orchestrator::HealthProbe) could not get an answer. Probe errors
/// are always treated as transient: the orchestrator keeps polling until its deadline.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[error("health probe error: {message}")]
pub struct ProbeError {
    /// What went wrong, as the probe reports it.
    pub message: String,
}

impl ProbeError {
    /// Wraps a probe failure message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Why rendering or provisioning failed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ProvisionError {
    /// The input was rejected before anything was rendered or created.
    #[error(transparent)]
    Invalid(#[from] ValidationError),
    /// A provider API call failed.
    #[error(transparent)]
    Provider(#[from] ProviderError),
    /// A waiting stage passed its deadline.
    #[error("{stage} timed out after {waited_secs} s (last seen: {last_observation})")]
    Timeout {
        /// The stage that timed out.
        stage: ProvisionStage,
        /// Seconds waited, by the orchestrator's clock.
        waited_secs: u64,
        /// The last status or error observed before giving up.
        last_observation: String,
    },
    /// The health probe reported that the on-host bootstrap failed.
    #[error("bootstrap failed: {reason}")]
    BootstrapFailed {
        /// The reason the probe reported.
        reason: String,
    },
    /// The health probe reported that the installed server is failing.
    #[error("the server is unhealthy: {reason}")]
    Unhealthy {
        /// The reason the probe reported.
        reason: String,
    },
    /// The provider reported the server in a state it will not recover from on its own.
    #[error("the server entered state `{status}` while provisioning")]
    ServerFailed {
        /// The provider's status text.
        status: String,
    },
}
