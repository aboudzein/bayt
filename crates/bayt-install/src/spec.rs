//! Three-plane declarative application lifecycle specification (`AppSpec`).
//!
//! Every installation is split cleanly into three isolated planes:
//!
//! 1. **Immutable binaries** (`BinaryPlane`): versioned executables managed by content hash.
//! 2. **Declarative OS hooks** (`HooksPlane`): a single root supervisor daemon (`ServiceSpec`),
//!    optional browser Native Messaging manifests (`NativeMessagingSpec`), CLI symlinks
//!    (`CliShimSpec`), URL scheme handlers (`UrlSchemeSpec`), and legacy units/paths to retire.
//! 3. **Portable versioned user state** (`StatePlane`): `data_dir`, `config_dir`, `state_dir`,
//!    and `cache_dir` with an integer `schema_version`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::adapters;
use crate::error::ValidationError;
use crate::hash::ContentHash;
use crate::platform::{AppId, Browser, FileMode, HostPath, Platform};

/// The three architectural planes of a managed installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plane {
    /// Immutable executables in `bin_dir`.
    Binaries,
    /// Declarative OS hooks (services, native messaging manifests, CLI shims, URL schemes).
    Hooks,
    /// Portable versioned user data, configuration, state, and cache.
    State,
}

/// Content source for a managed file write.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileContent {
    /// Literal bytes materialized directly into the destination file.
    Inline {
        /// Exact file bytes.
        bytes: Vec<u8>,
    },
    /// Existing file on the host copied verbatim after verifying its SHA-256 digest.
    CopyFrom {
        /// Source file path on the host.
        source: HostPath,
        /// Expected SHA-256 digest of the source file.
        sha256: ContentHash,
    },
}

impl FileContent {
    /// Wraps raw literal bytes as inline file content.
    #[must_use]
    pub fn inline(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Inline {
            bytes: bytes.into(),
        }
    }

    /// Returns the deterministic SHA-256 digest of this content without performing I/O.
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        match self {
            Self::Inline { bytes } => ContentHash::of(bytes),
            Self::CopyFrom { sha256, .. } => *sha256,
        }
    }
}

/// One managed executable placed inside [`BinaryPlane::bin_dir`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ManagedExecutable {
    /// Single file name inside `bin_dir` (for example, `opensecond`).
    pub name: String,
    /// Executable bytes or verified copy source.
    pub content: FileContent,
    /// File mode (typically [`FileMode::Executable`]).
    pub mode: FileMode,
}

impl ManagedExecutable {
    /// Returns the full normalized destination path inside `bin_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::Path`] or [`ValidationError::InvalidIdentifier`] if `name` is
    /// not a single safe file name.
    pub fn target_path(&self, bin_dir: &HostPath) -> Result<HostPath, ValidationError> {
        validate_single_filename("executable.name", &self.name)?;
        Ok(bin_dir.join(&self.name)?)
    }
}

/// Plane 1: immutable binaries managed by the installer.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BinaryPlane {
    /// Directory receiving managed executables.
    pub bin_dir: HostPath,
    /// Executables to materialize inside `bin_dir`.
    pub executables: Vec<ManagedExecutable>,
}

/// Restart behavior for the single root supervisor daemon.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    /// Restart unconditionally whenever the daemon exits.
    Always,
    /// Restart only when the daemon exits with a non-zero status or signal.
    #[default]
    OnFailure,
    /// Never restart automatically.
    Never,
}

/// Windows service registration mode.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum WindowsServiceMode {
    /// Per-user Scheduled Task (no administrator elevation required).
    #[default]
    TaskScheduler,
    /// Native Windows Service (`sc.exe` / Service Control Manager specification).
    WindowsService,
}

/// Optional systemd resource-control slice attached to [`ServiceSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SliceSpec {
    /// Slice unit name, with or without the `.slice` suffix (for example, `app-opensecond`).
    pub name: String,
    /// Human-readable description placed in the unit file.
    pub description: String,
    /// Optional systemd `MemoryMax=` limit (for example, `2G`).
    pub memory_max: Option<String>,
    /// Optional systemd `CPUQuota=` limit (for example, `200%`).
    pub cpu_quota: Option<String>,
}

/// Single root supervisor daemon specification.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServiceSpec {
    /// Service unit identifier on Linux/Windows, with or without `.service` suffix.
    pub unit_name: String,
    /// Reverse-DNS label on macOS `LaunchAgent` (for example, `dev.opensecond.daemon`).
    pub label: String,
    /// Human-readable service description.
    pub description: String,
    /// Absolute path to the supervised executable.
    pub program: HostPath,
    /// Command-line arguments passed after `program`.
    pub args: Vec<String>,
    /// Optional working directory for the daemon process.
    pub working_dir: Option<HostPath>,
    /// Environment variables injected into the daemon environment.
    pub env: BTreeMap<String, String>,
    /// Supervisor restart policy.
    pub restart: RestartPolicy,
    /// Delay in seconds before restarting after exit.
    pub restart_delay_secs: u32,
    /// Optional standard output log path.
    pub stdout_log: Option<HostPath>,
    /// Optional standard error log path.
    pub stderr_log: Option<HostPath>,
    /// Directory where the service definition file (`.service`, `.plist`, or `.xml`/`.json`) is
    /// written.
    pub unit_dir: HostPath,
    /// Optional systemd resource slice (Linux only).
    pub slice: Option<SliceSpec>,
    /// Windows service adapter selection (Windows only).
    pub windows_mode: WindowsServiceMode,
}

/// One browser installation target for a [`NativeMessagingSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BrowserTarget {
    /// Target browser kind.
    pub browser: Browser,
    /// Directory where `<host_name>.json` is written.
    pub manifest_dir: HostPath,
}

/// Declarative browser Native Messaging host registration.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NativeMessagingSpec {
    /// Native messaging host identifier (for example, `dev.opensecond.host`).
    pub host_name: String,
    /// Human-readable description placed inside the JSON manifest.
    pub description: String,
    /// Absolute path to the native messaging host executable.
    pub executable: HostPath,
    /// Browser targets receiving manifests.
    pub browsers: Vec<BrowserTarget>,
    /// Chromium extension origins (`chrome-extension://.../`).
    pub allowed_origins: Vec<String>,
    /// Firefox extension IDs (`addon@example.org`).
    pub allowed_extensions: Vec<String>,
}

/// Declarative CLI symlink shim pointing from `link_path` to `target`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CliShimSpec {
    /// Symlink path exposed on `$PATH`.
    pub link_path: HostPath,
    /// Target executable path.
    pub target: HostPath,
}

/// Declarative custom URL scheme handler (for example, `opensecond://`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UrlSchemeSpec {
    /// RFC 3986 scheme name (`[a-z][a-z0-9+.-]*`).
    pub scheme: String,
    /// Human-readable handler description.
    pub description: String,
    /// Executable invoked when opening URLs of `scheme`.
    pub executable: HostPath,
    /// Directory receiving the platform handler descriptor file.
    pub handler_dir: HostPath,
}

/// Legacy supervisor unit or task to stop, disable, and optionally delete.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LegacyUnitSpec {
    /// Legacy service/unit name (for example, `legacy-app.service`).
    pub name: String,
    /// Optional legacy unit/plist/definition file path to remove if present.
    pub unit_path: Option<HostPath>,
}

/// Kind of legacy host path to remove during reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyPathKind {
    /// Legacy regular file.
    File,
    /// Legacy symbolic link.
    Symlink,
}

/// Legacy file or symlink retired during reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LegacyPathSpec {
    /// Legacy file or symlink path.
    pub path: HostPath,
    /// Expected entry type.
    pub kind: LegacyPathKind,
    /// Human-readable reason shown in plan logs.
    pub description: String,
}

/// Plane 2: declarative operating-system hooks managed by the installer.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct HooksPlane {
    /// Single root supervisor daemon, if any.
    pub service: Option<ServiceSpec>,
    /// Browser Native Messaging host registrations.
    pub native_messaging: Vec<NativeMessagingSpec>,
    /// CLI symbolic links.
    pub cli_shims: Vec<CliShimSpec>,
    /// Custom URL scheme handlers.
    pub url_schemes: Vec<UrlSchemeSpec>,
    /// Legacy service units to stop, disable, and delete.
    pub legacy_units: Vec<LegacyUnitSpec>,
    /// Legacy host paths to remove.
    pub legacy_paths: Vec<LegacyPathSpec>,
}

/// Plane 3: portable versioned user data, configuration, state, and cache directories.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StatePlane {
    /// Long-lived user data and secrets directory.
    pub data_dir: HostPath,
    /// User configuration directory.
    pub config_dir: HostPath,
    /// Runtime state and migration/install metadata directory.
    pub state_dir: HostPath,
    /// Rebuildable cache directory.
    pub cache_dir: HostPath,
    /// Monotonic schema version (>= 1) for user state.
    pub schema_version: u32,
}

impl StatePlane {
    /// Returns all four directories in creation order.
    #[must_use]
    pub fn all_dirs(&self) -> [&HostPath; 4] {
        [
            &self.data_dir,
            &self.config_dir,
            &self.state_dir,
            &self.cache_dir,
        ]
    }
}

/// Complete three-plane desired state for an application on a host.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AppSpec {
    /// Stable lowercase application identifier.
    pub app_id: AppId,
    /// Human-readable application name.
    pub display_name: String,
    /// Semantic or build version string of this release.
    pub version: String,
    /// Target operating system platform.
    pub platform: Platform,
    /// Canonical location of `install-receipt.json`.
    pub receipt_path: HostPath,
    /// Plane 1: immutable executables.
    pub binaries: BinaryPlane,
    /// Plane 2: declarative OS hooks.
    pub hooks: HooksPlane,
    /// Plane 3: portable versioned user state.
    pub state: StatePlane,
}

impl AppSpec {
    /// Validates structural invariants, identifier formats, three-plane isolation, duplicate
    /// targets, and legacy-path collisions.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] describing the first violated invariant.
    pub fn validate(&self) -> Result<(), ValidationError> {
        check_non_empty_text("display_name", &self.display_name)?;
        check_non_empty_text("version", &self.version)?;
        if self.state.schema_version == 0 {
            return Err(ValidationError::ZeroSchemaVersion);
        }

        validate_plane_isolation(self)?;

        let mut active_targets: BTreeSet<HostPath> = BTreeSet::new();
        insert_unique_target(&mut active_targets, &self.receipt_path)?;

        for exe in &self.binaries.executables {
            let path = exe.target_path(&self.binaries.bin_dir)?;
            check_not_in_protected_state(&path, &self.state)?;
            insert_unique_target(&mut active_targets, &path)?;
        }

        let mut active_unit_names: BTreeSet<String> = BTreeSet::new();
        if let Some(svc) = &self.hooks.service {
            validate_service(svc, &self.state)?;
            active_unit_names.insert(normalize_unit_token(&svc.unit_name));
            active_unit_names.insert(svc.label.clone());
            for artifact in adapters::render_service_artifacts(self.platform, svc) {
                check_not_in_protected_state(&artifact.path, &self.state)?;
                insert_unique_target(&mut active_targets, &artifact.path)?;
            }
        }

        validate_native_messaging(self, &mut active_targets)?;
        validate_shims_and_schemes(self, &mut active_targets)?;
        validate_legacy_items(self, &active_targets, &active_unit_names)?;

        Ok(())
    }
}

fn validate_plane_isolation(spec: &AppSpec) -> Result<(), ValidationError> {
    for state_dir in spec.state.all_dirs() {
        if paths_overlap(&spec.binaries.bin_dir, state_dir) {
            return Err(ValidationError::PlaneOverlap {
                first: spec.binaries.bin_dir.clone(),
                second: state_dir.clone(),
            });
        }
        if let Some(svc) = &spec.hooks.service
            && (svc.unit_dir.starts_with_dir(state_dir) || state_dir.starts_with_dir(&svc.unit_dir))
        {
            return Err(ValidationError::PlaneOverlap {
                first: svc.unit_dir.clone(),
                second: state_dir.clone(),
            });
        }
    }
    Ok(())
}

fn check_not_in_protected_state(
    path: &HostPath,
    state: &StatePlane,
) -> Result<(), ValidationError> {
    for dir in [&state.data_dir, &state.config_dir] {
        if path.starts_with_dir(dir) {
            return Err(ValidationError::PlaneOverlap {
                first: path.clone(),
                second: dir.clone(),
            });
        }
    }
    Ok(())
}

fn validate_service(svc: &ServiceSpec, state: &StatePlane) -> Result<(), ValidationError> {
    validate_unit_token("service.unit_name", &svc.unit_name)?;
    validate_label("service.label", &svc.label)?;
    check_non_empty_text("service.description", &svc.description)?;
    for arg in &svc.args {
        check_no_control_chars("service.args", arg)?;
    }
    for (key, value) in &svc.env {
        if key.is_empty() || key.contains('=') {
            return Err(ValidationError::InvalidIdentifier {
                field: "service.env.key",
                reason: format!("invalid environment key `{key}`"),
            });
        }
        check_no_control_chars("service.env.key", key)?;
        check_no_control_chars("service.env.value", value)?;
    }
    if let Some(slice) = &svc.slice {
        validate_unit_token("service.slice.name", &slice.name)?;
        check_non_empty_text("service.slice.description", &slice.description)?;
        if let Some(mem) = &slice.memory_max {
            check_non_empty_text("service.slice.memory_max", mem)?;
        }
        if let Some(cpu) = &slice.cpu_quota {
            check_non_empty_text("service.slice.cpu_quota", cpu)?;
        }
    }
    // `state` parameter is kept symmetric with sibling validators even when logs are allowed in
    // `state_dir`/`cache_dir`.
    let _ = state;
    Ok(())
}

fn validate_native_messaging(
    spec: &AppSpec,
    active_targets: &mut BTreeSet<HostPath>,
) -> Result<(), ValidationError> {
    let mut seen_host_browser: BTreeSet<(String, Browser)> = BTreeSet::new();
    for nm in &spec.hooks.native_messaging {
        validate_nm_host_name(&nm.host_name)?;
        check_non_empty_text("native_messaging.description", &nm.description)?;
        for origin in &nm.allowed_origins {
            check_non_empty_text("native_messaging.allowed_origins", origin)?;
        }
        for ext in &nm.allowed_extensions {
            check_non_empty_text("native_messaging.allowed_extensions", ext)?;
        }
        let has_chromium = nm.browsers.iter().any(|t| t.browser.is_chromium_family());
        let has_firefox = nm.browsers.iter().any(|t| t.browser.is_firefox());
        if has_chromium && nm.allowed_origins.is_empty() {
            return Err(ValidationError::MissingBrowserAllowlist {
                host_name: nm.host_name.clone(),
                browser: "chromium-family browser".to_owned(),
            });
        }
        if has_firefox && nm.allowed_extensions.is_empty() {
            return Err(ValidationError::MissingBrowserAllowlist {
                host_name: nm.host_name.clone(),
                browser: "firefox".to_owned(),
            });
        }
        for target in &nm.browsers {
            if !seen_host_browser.insert((nm.host_name.clone(), target.browser)) {
                return Err(ValidationError::InvalidIdentifier {
                    field: "native_messaging.browsers",
                    reason: format!("duplicate target ({}, {})", nm.host_name, target.browser),
                });
            }
            let path =
                adapters::native_messaging::manifest_path(&target.manifest_dir, &nm.host_name)?;
            check_not_in_protected_state(&path, &spec.state)?;
            insert_unique_target(active_targets, &path)?;
        }
    }
    Ok(())
}

fn validate_shims_and_schemes(
    spec: &AppSpec,
    active_targets: &mut BTreeSet<HostPath>,
) -> Result<(), ValidationError> {
    for shim in &spec.hooks.cli_shims {
        if shim.link_path == shim.target {
            return Err(ValidationError::InvalidIdentifier {
                field: "cli_shims",
                reason: format!("symlink `{}` cannot point to itself", shim.link_path),
            });
        }
        check_not_in_protected_state(&shim.link_path, &spec.state)?;
        insert_unique_target(active_targets, &shim.link_path)?;
    }

    let mut seen_schemes: BTreeSet<String> = BTreeSet::new();
    for scheme in &spec.hooks.url_schemes {
        validate_url_scheme(&scheme.scheme)?;
        check_non_empty_text("url_schemes.description", &scheme.description)?;
        if !seen_schemes.insert(scheme.scheme.clone()) {
            return Err(ValidationError::InvalidIdentifier {
                field: "url_schemes.scheme",
                reason: format!("duplicate URL scheme `{}`", scheme.scheme),
            });
        }
        let artifact = adapters::render_url_scheme_artifact(spec.platform, &spec.app_id, scheme)?;
        check_not_in_protected_state(&artifact.path, &spec.state)?;
        insert_unique_target(active_targets, &artifact.path)?;
    }
    Ok(())
}

fn validate_legacy_items(
    spec: &AppSpec,
    active_targets: &BTreeSet<HostPath>,
    active_unit_names: &BTreeSet<String>,
) -> Result<(), ValidationError> {
    for unit in &spec.hooks.legacy_units {
        validate_unit_token("legacy_units.name", &unit.name)?;
        if active_unit_names.contains(&normalize_unit_token(&unit.name)) {
            return Err(ValidationError::LegacyCollision {
                kind: "unit",
                target: unit.name.clone(),
            });
        }
        if let Some(path) = &unit.unit_path {
            check_not_in_protected_state(path, &spec.state)?;
            if active_targets.contains(path) {
                return Err(ValidationError::LegacyCollision {
                    kind: "path",
                    target: path.to_string(),
                });
            }
        }
    }
    for legacy in &spec.hooks.legacy_paths {
        check_non_empty_text("legacy_paths.description", &legacy.description)?;
        check_not_in_protected_state(&legacy.path, &spec.state)?;
        if active_targets.contains(&legacy.path) {
            return Err(ValidationError::LegacyCollision {
                kind: "path",
                target: legacy.path.to_string(),
            });
        }
    }
    Ok(())
}

fn paths_overlap(a: &HostPath, b: &HostPath) -> bool {
    a.starts_with_dir(b) || b.starts_with_dir(a)
}

fn insert_unique_target(
    targets: &mut BTreeSet<HostPath>,
    path: &HostPath,
) -> Result<(), ValidationError> {
    if !targets.insert(path.clone()) {
        return Err(ValidationError::DuplicateTargetPath { path: path.clone() });
    }
    Ok(())
}

fn check_non_empty_text(field: &'static str, text: &str) -> Result<(), ValidationError> {
    if text.trim().is_empty() {
        return Err(ValidationError::EmptyField { field });
    }
    check_no_control_chars(field, text)
}

fn check_no_control_chars(field: &'static str, text: &str) -> Result<(), ValidationError> {
    if text.chars().any(char::is_control) {
        return Err(ValidationError::ControlCharacter { field });
    }
    Ok(())
}

fn validate_single_filename(field: &'static str, name: &str) -> Result<(), ValidationError> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(ValidationError::InvalidIdentifier {
            field,
            reason: format!("invalid file name `{name}`"),
        });
    }
    if name.contains(['/', '\\', '\0']) || name.chars().any(char::is_control) {
        return Err(ValidationError::InvalidIdentifier {
            field,
            reason: format!("file name `{name}` contains separators or control characters"),
        });
    }
    Ok(())
}

fn validate_unit_token(field: &'static str, token: &str) -> Result<(), ValidationError> {
    if token.is_empty() || token.starts_with('.') || token.starts_with('-') || token.contains("..")
    {
        return Err(ValidationError::InvalidIdentifier {
            field,
            reason: format!("invalid unit identifier `{token}`"),
        });
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
    {
        return Err(ValidationError::InvalidIdentifier {
            field,
            reason: format!("disallowed characters in unit identifier `{token}`"),
        });
    }
    Ok(())
}

fn validate_label(field: &'static str, label: &str) -> Result<(), ValidationError> {
    if label.is_empty() || label.starts_with('.') || label.starts_with('-') || label.contains("..")
    {
        return Err(ValidationError::InvalidIdentifier {
            field,
            reason: format!("invalid service label `{label}`"),
        });
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ValidationError::InvalidIdentifier {
            field,
            reason: format!("disallowed characters in service label `{label}`"),
        });
    }
    Ok(())
}

fn validate_nm_host_name(name: &str) -> Result<(), ValidationError> {
    if name.is_empty() || name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return Err(ValidationError::InvalidIdentifier {
            field: "native_messaging.host_name",
            reason: format!("invalid native messaging host name `{name}`"),
        });
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_'))
    {
        return Err(ValidationError::InvalidIdentifier {
            field: "native_messaging.host_name",
            reason: format!("native messaging host name `{name}` must contain only [a-z0-9_.]"),
        });
    }
    Ok(())
}

fn validate_url_scheme(scheme: &str) -> Result<(), ValidationError> {
    let bytes = scheme.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_lowercase() {
        return Err(ValidationError::InvalidIdentifier {
            field: "url_schemes.scheme",
            reason: format!("URL scheme `{scheme}` must start with [a-z]"),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-'))
    {
        return Err(ValidationError::InvalidIdentifier {
            field: "url_schemes.scheme",
            reason: format!("URL scheme `{scheme}` contains invalid characters"),
        });
    }
    Ok(())
}

pub(crate) fn normalize_unit_token(name: &str) -> String {
    name.strip_suffix(".service").unwrap_or(name).to_owned()
}
