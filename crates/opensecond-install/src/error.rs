//! Typed errors returned by specification validation, planning, host execution, migration, and
//! uninstallation.

use crate::platform::HostPath;

/// Why a string is not a valid [`ContentHash`](crate::hash::ContentHash).
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum HashError {
    /// The digest text is not 64 hexadecimal characters.
    #[error("expected 64 lowercase hex characters, found {found}")]
    Length {
        /// Number of bytes in the input string.
        found: usize,
    },
    /// The digest contains an uppercase letter or non-hexadecimal character.
    #[error("invalid lowercase hex character at byte {position}")]
    Character {
        /// Zero-based byte offset of the invalid character.
        position: usize,
    },
}

/// Why a string or standard path is not a valid normalized [`HostPath`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum PathError {
    /// The path is empty.
    #[error("path is empty")]
    Empty,
    /// The path contains an interior NUL byte.
    #[error("path contains a NUL byte")]
    NulByte,
    /// The path contains an ASCII control character.
    #[error("path contains a control character")]
    ControlChar,
    /// The path is not UTF-8.
    #[error("path is not valid UTF-8")]
    NonUtf8,
    /// The path is relative rather than absolute.
    #[error("path must be absolute: {path}")]
    NotAbsolute {
        /// The rejected input text.
        path: String,
    },
    /// The path contains a parent-traversal segment (`..`).
    #[error("path must not contain parent traversal (`..`): {path}")]
    ParentTraversal {
        /// The rejected input text.
        path: String,
    },
    /// A Windows UNC path is missing a server or share component.
    #[error("incomplete UNC path: {path}")]
    InvalidUnc {
        /// The rejected input text.
        path: String,
    },
    /// A relative segment passed to [`HostPath::join`] is empty, absolute, or invalid.
    #[error("invalid relative path segment: {segment}")]
    InvalidRelativeSegment {
        /// The rejected segment.
        segment: String,
    },
}

/// Why an identifier is not a valid [`AppId`](crate::platform::AppId).
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum AppIdError {
    /// Empty or longer than 128 bytes.
    #[error("application id must be 1 to 128 ASCII characters")]
    Length,
    /// Contains disallowed characters or starts with punctuation.
    #[error("application id must start with [a-z0-9] and contain only [a-z0-9._-]")]
    Format,
}

/// Why a string is not a valid [`Platform`](crate::platform::Platform).
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
#[error("unknown platform `{value}`; expected linux, macos, or windows")]
pub struct PlatformParseError {
    /// The unrecognized string.
    pub value: String,
}

/// Why a string is not a valid [`Browser`](crate::platform::Browser).
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
#[error("unknown browser `{value}`; expected chrome, chromium, brave, edge, or firefox")]
pub struct BrowserParseError {
    /// The unrecognized string.
    pub value: String,
}

/// Why an [`AppSpec`](crate::spec::AppSpec) failed validation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ValidationError {
    /// A required text field is empty.
    #[error("{field} must not be empty")]
    EmptyField {
        /// Name of the empty field.
        field: &'static str,
    },
    /// A text field contains a control character.
    #[error("{field} must not contain control characters")]
    ControlCharacter {
        /// Name of the offending field.
        field: &'static str,
    },
    /// `state.schema_version` was zero.
    #[error("state schema_version must be at least 1")]
    ZeroSchemaVersion,
    /// An executable name, service unit name, host name, or URL scheme is invalid.
    #[error("invalid {field}: {reason}")]
    InvalidIdentifier {
        /// Field name.
        field: &'static str,
        /// Human-readable reason.
        reason: String,
    },
    /// Two managed planes share or nest directories improperly.
    #[error("plane isolation violation between {first} and {second}")]
    PlaneOverlap {
        /// First path.
        first: HostPath,
        /// Second path.
        second: HostPath,
    },
    /// Two managed entries write to the same destination path.
    #[error("duplicate managed target path: {path}")]
    DuplicateTargetPath {
        /// Conflicting path.
        path: HostPath,
    },
    /// An active managed target or unit collides with a declared legacy path or unit.
    #[error("active {kind} `{target}` collides with legacy declaration")]
    LegacyCollision {
        /// `"path"` or `"unit"`.
        kind: &'static str,
        /// Colliding identifier or path.
        target: String,
    },
    /// A native messaging spec targets a browser family without an allowlist entry for it.
    #[error("native messaging host `{host_name}` targets {browser} without an allowlist entry")]
    MissingBrowserAllowlist {
        /// Native messaging host identifier.
        host_name: String,
        /// Browser name.
        browser: String,
    },
    /// A path joining operation failed during validation.
    #[error(transparent)]
    Path(#[from] PathError),
}

/// Why an [`InstallReceipt`](crate::receipt::InstallReceipt) could not be read or validated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReceiptError {
    /// JSON parsing failed.
    #[error("invalid receipt JSON: {message}")]
    Json {
        /// Parser error text.
        message: String,
    },
    /// Receipt `schema_version` does not match the supported version.
    #[error("unsupported receipt schema version {found}; expected {expected}")]
    UnsupportedSchemaVersion {
        /// Version found in JSON.
        found: u32,
        /// Version supported by this crate.
        expected: u32,
    },
    /// The receipt contains duplicate entry paths.
    #[error("receipt contains duplicate entry path: {path}")]
    DuplicateEntry {
        /// Duplicated path.
        path: HostPath,
    },
}

/// Failure during host inspection or action execution.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HostError {
    /// A required source file is missing.
    #[error("source file missing: {path}")]
    MissingSource {
        /// Missing source path.
        path: HostPath,
    },
    /// A copied file's SHA-256 digest did not match the declared hash.
    #[error("source file `{path}` hash mismatch: expected {expected}, found {actual}")]
    HashMismatch {
        /// Source path.
        path: HostPath,
        /// Declared SHA-256 hex digest.
        expected: String,
        /// Observed SHA-256 hex digest.
        actual: String,
    },
    /// Expected a directory or parent path that does not exist or is a file.
    #[error("not a directory: {path}")]
    NotADirectory {
        /// Offending path.
        path: HostPath,
    },
    /// An underlying OS or mock I/O operation failed.
    #[error("host operation `{operation}` failed for `{target}`: {message}")]
    Io {
        /// Operation label.
        operation: &'static str,
        /// Path or service name.
        target: String,
        /// Error detail.
        message: String,
    },
}

/// Failure while computing a reconciliation or doctor plan.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PlanError {
    /// Specification failed validation.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// Existing receipt was invalid JSON or had an unsupported schema version.
    #[error(transparent)]
    Receipt(#[from] ReceiptError),
    /// An unmanaged file or symlink already exists at a managed target path.
    #[error("unmanaged conflict at `{path}` ({reason})")]
    UnmanagedConflict {
        /// Conflicting path.
        path: HostPath,
        /// Conflict explanation.
        reason: String,
    },
    /// Inspecting the host failed.
    #[error(transparent)]
    Host(#[from] HostError),
}

/// Failure during migration planning or execution.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MigrateError {
    /// Target specification or migration specification is invalid.
    #[error("invalid migration specification: {message}")]
    InvalidSpec {
        /// Reason string.
        message: String,
    },
    /// Target [`AppSpec`](crate::spec::AppSpec) validation failed.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// A required transfer source does not exist before mutation begins.
    #[error("required migration source does not exist: {path}")]
    MissingSource {
        /// Missing source path.
        path: HostPath,
    },
    /// Planning the target reconcile failed.
    #[error(transparent)]
    Plan(#[from] PlanError),
    /// Host operation failed before mutation or during rollback.
    #[error(transparent)]
    Host(#[from] HostError),
    /// Serialization or deserialization of snapshot or marker metadata failed.
    #[error("migration metadata error: {message}")]
    Metadata {
        /// Error detail.
        message: String,
    },
}

/// Failure while reading a receipt or planning uninstallation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum UninstallError {
    /// No receipt exists at the requested path.
    #[error("install receipt not found: {path}")]
    MissingReceipt {
        /// Expected receipt path.
        path: HostPath,
    },
    /// Reading or parsing the receipt failed.
    #[error(transparent)]
    Receipt(#[from] ReceiptError),
    /// Inspecting the host failed.
    #[error(transparent)]
    Host(#[from] HostError),
}
