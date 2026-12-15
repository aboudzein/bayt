//! Versioned installation receipt (`install-receipt.json`) for deterministic drift
//! checks, upgrade pruning, and receipt-driven uninstallation.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::ReceiptError;
use crate::hash::ContentHash;
use crate::platform::{AppId, Browser, FileMode, HostPath, Platform};
use crate::spec::Plane;

/// Current JSON schema version written and read by this crate.
pub const RECEIPT_SCHEMA_VERSION: u32 = 1;

/// Kind of managed host artifact recorded in [`InstallReceipt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedEntryKind {
    /// Managed executable in `bin_dir`.
    Binary,
    /// Single root supervisor unit/plist/task definition.
    ServiceUnit,
    /// Optional systemd slice unit.
    ServiceSlice,
    /// Browser Native Messaging JSON manifest.
    NativeMessagingManifest,
    /// CLI symbolic link shim.
    CliShim,
    /// Custom URL scheme descriptor file.
    UrlSchemeHandler,
}

/// Content descriptor of a managed entry recorded in [`InstallReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ManagedTarget {
    /// Regular or executable file verified by SHA-256 and permission profile.
    File {
        /// SHA-256 digest of file bytes.
        sha256: ContentHash,
        /// Permission profile.
        mode: FileMode,
    },
    /// Symbolic link pointing to `destination`.
    Symlink {
        /// Link target path.
        destination: HostPath,
    },
}

/// One managed file or symlink owned by an installation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ManagedEntry {
    /// Normalized path on the host.
    pub path: HostPath,
    /// Semantic kind of artifact.
    pub kind: ManagedEntryKind,
    /// Plane this artifact belongs to.
    pub plane: Plane,
    /// Hash/mode or symlink target.
    pub target: ManagedTarget,
}

/// Recorded state directories from Plane 3 at the time of install.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StateDirsRecord {
    /// Long-lived user data directory.
    pub data_dir: HostPath,
    /// User configuration directory.
    pub config_dir: HostPath,
    /// Runtime state directory.
    pub state_dir: HostPath,
    /// Cache directory.
    pub cache_dir: HostPath,
}

/// Recorded supervisor service owned by an installation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ManagedServiceRecord {
    /// Platform service/unit name.
    pub unit_name: String,
    /// Platform reverse-DNS label.
    pub label: String,
    /// Path to the service definition file.
    pub unit_path: HostPath,
    /// Optional systemd slice name.
    pub slice_name: Option<String>,
    /// Optional systemd slice unit path.
    pub slice_path: Option<HostPath>,
}

/// Recorded browser Native Messaging registration owned by an installation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ManagedNativeMessagingRecord {
    /// Browser type.
    pub browser: Browser,
    /// Native messaging host identifier.
    pub host_name: String,
    /// Path to `<host_name>.json`.
    pub manifest_path: HostPath,
    /// SHA-256 digest of the manifest file.
    pub sha256: ContentHash,
}

/// Canonical installation receipt persisted at `install-receipt.json`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InstallReceipt {
    /// Receipt format version; must equal [`RECEIPT_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Installed application identifier.
    pub app_id: AppId,
    /// Application release version.
    pub app_version: String,
    /// Plane 3 user state schema version.
    pub state_schema_version: u32,
    /// Target host platform.
    pub platform: Platform,
    /// Caller-supplied Unix timestamp in seconds when this receipt was produced.
    pub installed_at_unix_secs: u64,
    /// Path where this receipt is stored.
    pub receipt_path: HostPath,
    /// Plane 1 binary directory.
    pub bin_dir: HostPath,
    /// Plane 3 state directories.
    pub state_dirs: StateDirsRecord,
    /// Sorted list of all managed files and symlinks.
    pub entries: Vec<ManagedEntry>,
    /// Managed supervisor service records.
    pub services: Vec<ManagedServiceRecord>,
    /// Managed Native Messaging registrations.
    pub native_messaging: Vec<ManagedNativeMessagingRecord>,
}

impl InstallReceipt {
    /// Serializes this receipt into deterministic pretty JSON with a trailing newline.
    ///
    /// # Errors
    ///
    /// Returns [`ReceiptError::Json`] if serialization fails.
    pub fn to_json_pretty(&self) -> Result<String, ReceiptError> {
        let mut json = serde_json::to_string_pretty(self).map_err(|err| ReceiptError::Json {
            message: err.to_string(),
        })?;
        json.push('\n');
        Ok(json)
    }

    /// Parses and validates an installation receipt from JSON text.
    ///
    /// # Errors
    ///
    /// Returns [`ReceiptError`] if the JSON is malformed, `schema_version` is unsupported, or
    /// entry paths are duplicated.
    pub fn from_json(json: &str) -> Result<Self, ReceiptError> {
        let receipt: Self = serde_json::from_str(json).map_err(|err| ReceiptError::Json {
            message: err.to_string(),
        })?;
        if receipt.schema_version != RECEIPT_SCHEMA_VERSION {
            return Err(ReceiptError::UnsupportedSchemaVersion {
                found: receipt.schema_version,
                expected: RECEIPT_SCHEMA_VERSION,
            });
        }
        let mut seen = BTreeSet::new();
        for entry in &receipt.entries {
            if !seen.insert(&entry.path) {
                return Err(ReceiptError::DuplicateEntry {
                    path: entry.path.clone(),
                });
            }
        }
        Ok(receipt)
    }

    /// Compares all structural fields against `desired`, ignoring `installed_at_unix_secs` so
    /// re-running reconciliation at a later timestamp produces zero churn.
    #[must_use]
    pub fn matches_desired(&self, desired: &Self) -> bool {
        self.schema_version == desired.schema_version
            && self.app_id == desired.app_id
            && self.app_version == desired.app_version
            && self.state_schema_version == desired.state_schema_version
            && self.platform == desired.platform
            && self.receipt_path == desired.receipt_path
            && self.bin_dir == desired.bin_dir
            && self.state_dirs == desired.state_dirs
            && self.entries == desired.entries
            && self.services == desired.services
            && self.native_messaging == desired.native_messaging
    }

    /// Looks up a managed entry by normalized path.
    #[must_use]
    pub fn entry(&self, path: &HostPath) -> Option<&ManagedEntry> {
        self.entries.iter().find(|entry| &entry.path == path)
    }

    /// Returns whether `path` is owned by this receipt.
    #[must_use]
    pub fn contains_path(&self, path: &HostPath) -> bool {
        self.entry(path).is_some()
    }
}
