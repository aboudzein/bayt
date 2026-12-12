//! Pure desired-vs-actual planner and reconciliation engine (`reconcile`, `apply_plan`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::adapters::{self, RenderedArtifactKind};
use crate::error::{HostError, PlanError};
use crate::hash::ContentHash;
use crate::host::{HostExecutor, HostView, ServiceStatus};
use crate::platform::{Browser, FileMode, HostPath};
use crate::receipt::{
    InstallReceipt, ManagedEntry, ManagedEntryKind, ManagedNativeMessagingRecord,
    ManagedServiceRecord, ManagedTarget, RECEIPT_SCHEMA_VERSION, StateDirsRecord,
};
use crate::spec::{AppSpec, FileContent, LegacyPathKind, Plane, normalize_unit_token};

/// Declarative lifecycle action emitted by [`reconcile`], [`plan_migration`](crate::migrate::plan_migration),
/// and [`plan_uninstall`](crate::uninstall::plan_uninstall).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    /// Ensure a directory exists with the specified permission profile.
    EnsureDir {
        /// Target directory path.
        path: HostPath,
        /// Directory permission profile.
        mode: FileMode,
    },
    /// Materialize a file atomically and apply `mode`.
    WriteFile {
        /// Destination file path.
        path: HostPath,
        /// Inline bytes or verified copy source.
        content: FileContent,
        /// Target permission profile.
        mode: FileMode,
        /// Expected SHA-256 digest of the written file.
        sha256: ContentHash,
        /// Human-readable description of the file's role.
        description: String,
    },
    /// Remove a regular file.
    RemoveFile {
        /// File path to delete.
        path: HostPath,
        /// Human-readable description.
        description: String,
    },
    /// Remove an empty or recursive directory tree.
    RemoveDir {
        /// Directory path to delete.
        path: HostPath,
        /// Whether to remove contained files and subdirectories recursively.
        recursive: bool,
        /// Human-readable description.
        description: String,
    },
    /// Create or replace a symbolic link pointing from `link_path` to `target`.
    CreateSymlink {
        /// Symlink location on the host.
        link_path: HostPath,
        /// Target path referenced by the symlink.
        target: HostPath,
        /// Human-readable description.
        description: String,
    },
    /// Remove a symbolic link.
    RemoveSymlink {
        /// Symlink location to delete.
        link_path: HostPath,
        /// Human-readable description.
        description: String,
    },
    /// Enable and start the supervisor service unit.
    EnableService {
        /// Service/unit identifier.
        unit_name: String,
        /// Path to the service definition file.
        unit_path: HostPath,
    },
    /// Disable automatic startup of a service unit without deleting its unit file.
    DisableService {
        /// Service/unit identifier.
        unit_name: String,
    },
    /// Stop a running service unit.
    StopService {
        /// Service/unit identifier.
        unit_name: String,
    },
    /// Write and register a browser Native Messaging host manifest.
    RegisterNativeMessaging {
        /// Target browser.
        browser: Browser,
        /// Native messaging host name.
        host_name: String,
        /// Path to `<host_name>.json`.
        manifest_path: HostPath,
        /// JSON manifest bytes.
        content: FileContent,
        /// SHA-256 digest of the JSON manifest.
        sha256: ContentHash,
    },
    /// Unregister and delete a browser Native Messaging host manifest.
    UnregisterNativeMessaging {
        /// Target browser.
        browser: Browser,
        /// Native messaging host name.
        host_name: String,
        /// Path to `<host_name>.json`.
        manifest_path: HostPath,
    },
    /// Stop, disable, and delete an obsolete legacy unit.
    RetireLegacyUnit {
        /// Legacy service/unit name.
        unit_name: String,
        /// Optional unit file path to remove.
        unit_path: Option<HostPath>,
    },
}

/// How [`reconcile_with_options`] responds when an existing unmanaged file or symlink occupies
/// a target path absent from the prior receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    /// Fail cleanly without mutating the unmanaged path.
    #[default]
    FailOnConflict,
    /// Adopt and overwrite the conflicting path.
    Overwrite,
}

/// Options controlling [`reconcile_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ReconcileOptions {
    /// Conflict handling policy for unmanaged target paths.
    pub conflict_policy: ConflictPolicy,
}

/// Output of [`reconcile`]: ordered actions to transition the host to `spec`, plus the exact
/// resulting [`InstallReceipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcilePlan {
    /// Ordered lifecycle actions. Empty when the host already matches `spec`.
    pub actions: Vec<Action>,
    /// Canonical receipt representing the desired state after `actions` complete.
    pub receipt: InstallReceipt,
}

impl ReconcilePlan {
    /// Returns `true` when zero actions are required (the host already matches `spec`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    /// Number of planned actions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.actions.len()
    }
}

/// Summary of applying a plan through [`apply_plan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ApplyReport {
    /// Number of actions applied.
    pub actions_applied: usize,
}

/// Desired internal representation built from a validated [`AppSpec`].
pub(crate) struct DesiredModel {
    pub(crate) dirs: Vec<(HostPath, FileMode)>,
    pub(crate) files: Vec<DesiredFile>,
    pub(crate) symlinks: Vec<DesiredSymlink>,
    pub(crate) native_messaging: Vec<DesiredNativeMessaging>,
    pub(crate) service: Option<DesiredService>,
    pub(crate) receipt: InstallReceipt,
}

pub(crate) struct DesiredFile {
    pub(crate) path: HostPath,
    pub(crate) kind: ManagedEntryKind,
    pub(crate) plane: Plane,
    pub(crate) content: FileContent,
    pub(crate) sha256: ContentHash,
    pub(crate) mode: FileMode,
    pub(crate) description: String,
}

pub(crate) struct DesiredSymlink {
    pub(crate) link_path: HostPath,
    pub(crate) target: HostPath,
    pub(crate) description: String,
}

pub(crate) struct DesiredNativeMessaging {
    pub(crate) browser: Browser,
    pub(crate) host_name: String,
    pub(crate) manifest_path: HostPath,
    pub(crate) content: FileContent,
    pub(crate) sha256: ContentHash,
}

pub(crate) struct DesiredService {
    pub(crate) unit_name: String,
    pub(crate) unit_path: HostPath,
}

#[derive(Default)]
struct ModelBuilder {
    dirs: Vec<(HostPath, FileMode)>,
    seen_dirs: BTreeSet<HostPath>,
    files: Vec<DesiredFile>,
    symlinks: Vec<DesiredSymlink>,
    native_messaging: Vec<DesiredNativeMessaging>,
    services: Vec<ManagedServiceRecord>,
    nm_records: Vec<ManagedNativeMessagingRecord>,
    entries: Vec<ManagedEntry>,
    desired_service: Option<DesiredService>,
}

impl ModelBuilder {
    fn push_dir(&mut self, path: HostPath, mode: FileMode) {
        if self.seen_dirs.insert(path.clone()) {
            self.dirs.push((path, mode));
        }
    }

    fn collect_binaries(&mut self, spec: &AppSpec) -> Result<(), PlanError> {
        for exe in &spec.binaries.executables {
            let path = exe.target_path(&spec.binaries.bin_dir)?;
            let sha256 = exe.content.content_hash();
            self.files.push(DesiredFile {
                path: path.clone(),
                kind: ManagedEntryKind::Binary,
                plane: Plane::Binaries,
                content: exe.content.clone(),
                sha256,
                mode: exe.mode,
                description: format!("binary `{}`", exe.name),
            });
            self.entries.push(ManagedEntry {
                path,
                kind: ManagedEntryKind::Binary,
                plane: Plane::Binaries,
                target: ManagedTarget::File {
                    sha256,
                    mode: exe.mode,
                },
            });
        }
        Ok(())
    }

    fn collect_shims(&mut self, spec: &AppSpec) {
        for shim in &spec.hooks.cli_shims {
            if let Some(parent) = shim.link_path.parent() {
                self.push_dir(parent, FileMode::Regular);
            }
            self.symlinks.push(DesiredSymlink {
                link_path: shim.link_path.clone(),
                target: shim.target.clone(),
                description: format!("CLI shim `{}` -> `{}`", shim.link_path, shim.target),
            });
            self.entries.push(ManagedEntry {
                path: shim.link_path.clone(),
                kind: ManagedEntryKind::CliShim,
                plane: Plane::Hooks,
                target: ManagedTarget::Symlink {
                    destination: shim.target.clone(),
                },
            });
        }
    }

    fn collect_service(&mut self, spec: &AppSpec) {
        let Some(svc) = &spec.hooks.service else {
            return;
        };
        self.push_dir(svc.unit_dir.clone(), FileMode::Regular);
        if let Some(log) = &svc.stdout_log
            && let Some(parent) = log.parent()
        {
            self.push_dir(parent, FileMode::Regular);
        }
        if let Some(log) = &svc.stderr_log
            && let Some(parent) = log.parent()
        {
            self.push_dir(parent, FileMode::Regular);
        }

        let mut unit_path: Option<HostPath> = None;
        let mut slice_path: Option<HostPath> = None;
        for artifact in adapters::render_service_artifacts(spec.platform, svc) {
            if let Some(parent) = artifact.path.parent() {
                self.push_dir(parent, FileMode::Regular);
            }
            let kind = match artifact.kind {
                RenderedArtifactKind::ServiceUnit => {
                    unit_path = Some(artifact.path.clone());
                    ManagedEntryKind::ServiceUnit
                }
                RenderedArtifactKind::ServiceSlice => {
                    slice_path = Some(artifact.path.clone());
                    ManagedEntryKind::ServiceSlice
                }
                RenderedArtifactKind::UrlSchemeHandler => ManagedEntryKind::UrlSchemeHandler,
            };
            let bytes = artifact.content.into_bytes();
            let sha256 = ContentHash::of(&bytes);
            self.files.push(DesiredFile {
                path: artifact.path.clone(),
                kind,
                plane: Plane::Hooks,
                content: FileContent::inline(bytes),
                sha256,
                mode: artifact.mode,
                description: format!("service artifact `{}`", artifact.path),
            });
            self.entries.push(ManagedEntry {
                path: artifact.path,
                kind,
                plane: Plane::Hooks,
                target: ManagedTarget::File {
                    sha256,
                    mode: artifact.mode,
                },
            });
        }

        if let Some(resolved_unit_path) = unit_path {
            self.services.push(ManagedServiceRecord {
                unit_name: svc.unit_name.clone(),
                label: svc.label.clone(),
                unit_path: resolved_unit_path.clone(),
                slice_name: svc.slice.as_ref().map(|s| s.name.clone()),
                slice_path,
            });
            self.desired_service = Some(DesiredService {
                unit_name: svc.unit_name.clone(),
                unit_path: resolved_unit_path,
            });
        }
    }

    fn collect_native_messaging(&mut self, spec: &AppSpec) -> Result<(), PlanError> {
        for nm in &spec.hooks.native_messaging {
            for target in &nm.browsers {
                self.push_dir(target.manifest_dir.clone(), FileMode::Regular);
                let manifest_path =
                    adapters::native_messaging::manifest_path(&target.manifest_dir, &nm.host_name)
                        .map_err(crate::error::ValidationError::from)?;
                let rendered = adapters::native_messaging::render_manifest(target.browser, nm);
                let bytes = rendered.into_bytes();
                let sha256 = ContentHash::of(&bytes);
                self.native_messaging.push(DesiredNativeMessaging {
                    browser: target.browser,
                    host_name: nm.host_name.clone(),
                    manifest_path: manifest_path.clone(),
                    content: FileContent::inline(bytes),
                    sha256,
                });
                self.nm_records.push(ManagedNativeMessagingRecord {
                    browser: target.browser,
                    host_name: nm.host_name.clone(),
                    manifest_path: manifest_path.clone(),
                    sha256,
                });
                self.entries.push(ManagedEntry {
                    path: manifest_path,
                    kind: ManagedEntryKind::NativeMessagingManifest,
                    plane: Plane::Hooks,
                    target: ManagedTarget::File {
                        sha256,
                        mode: FileMode::Regular,
                    },
                });
            }
        }
        Ok(())
    }

    fn collect_url_schemes(&mut self, spec: &AppSpec) -> Result<(), PlanError> {
        for url in &spec.hooks.url_schemes {
            let artifact = adapters::render_url_scheme_artifact(spec.platform, &spec.app_id, url)?;
            if let Some(parent) = artifact.path.parent() {
                self.push_dir(parent, FileMode::Regular);
            }
            let bytes = artifact.content.into_bytes();
            let sha256 = ContentHash::of(&bytes);
            self.files.push(DesiredFile {
                path: artifact.path.clone(),
                kind: ManagedEntryKind::UrlSchemeHandler,
                plane: Plane::Hooks,
                content: FileContent::inline(bytes),
                sha256,
                mode: artifact.mode,
                description: format!("URL scheme handler `{}://`", url.scheme),
            });
            self.entries.push(ManagedEntry {
                path: artifact.path,
                kind: ManagedEntryKind::UrlSchemeHandler,
                plane: Plane::Hooks,
                target: ManagedTarget::File {
                    sha256,
                    mode: artifact.mode,
                },
            });
        }
        Ok(())
    }
}

/// Builds the complete deterministic desired state from a validated [`AppSpec`].
pub(crate) fn build_desired_model(
    spec: &AppSpec,
    now_unix_secs: u64,
) -> Result<DesiredModel, PlanError> {
    spec.validate()?;

    let mut builder = ModelBuilder::default();
    builder.push_dir(spec.binaries.bin_dir.clone(), FileMode::Regular);
    builder.push_dir(spec.state.data_dir.clone(), FileMode::Private);
    builder.push_dir(spec.state.config_dir.clone(), FileMode::Private);
    builder.push_dir(spec.state.state_dir.clone(), FileMode::Private);
    builder.push_dir(spec.state.cache_dir.clone(), FileMode::Regular);
    if let Some(parent) = spec.receipt_path.parent() {
        builder.push_dir(parent, FileMode::Regular);
    }

    builder.collect_binaries(spec)?;
    builder.collect_shims(spec);
    builder.collect_service(spec);
    builder.collect_native_messaging(spec)?;
    builder.collect_url_schemes(spec)?;

    builder.entries.sort_by(|a, b| a.path.cmp(&b.path));
    builder.services.sort();
    builder.nm_records.sort();

    let receipt = InstallReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION,
        app_id: spec.app_id.clone(),
        app_version: spec.version.clone(),
        state_schema_version: spec.state.schema_version,
        platform: spec.platform,
        installed_at_unix_secs: now_unix_secs,
        receipt_path: spec.receipt_path.clone(),
        bin_dir: spec.binaries.bin_dir.clone(),
        state_dirs: StateDirsRecord {
            data_dir: spec.state.data_dir.clone(),
            config_dir: spec.state.config_dir.clone(),
            state_dir: spec.state.state_dir.clone(),
            cache_dir: spec.state.cache_dir.clone(),
        },
        entries: builder.entries,
        services: builder.services,
        native_messaging: builder.nm_records,
    };

    Ok(DesiredModel {
        dirs: builder.dirs,
        files: builder.files,
        symlinks: builder.symlinks,
        native_messaging: builder.native_messaging,
        service: builder.desired_service,
        receipt,
    })
}

/// Computes a deterministic [`ReconcilePlan`] transitioning `host` from its observed state to
/// `spec` using [`ConflictPolicy::FailOnConflict`].
///
/// # Errors
///
/// Returns [`PlanError`] if `spec` is invalid, an existing receipt is corrupt, or an unmanaged
/// file/symlink already occupies a managed destination path.
pub fn reconcile(
    spec: &AppSpec,
    host: &impl HostView,
    now_unix_secs: u64,
) -> Result<ReconcilePlan, PlanError> {
    reconcile_with_options(spec, host, now_unix_secs, ReconcileOptions::default())
}

/// Computes a deterministic [`ReconcilePlan`] with explicit [`ReconcileOptions`].
///
/// # Errors
///
/// Returns [`PlanError`] if `spec` is invalid, an existing receipt is corrupt, or a conflict
/// triggers under [`ConflictPolicy::FailOnConflict`].
pub fn reconcile_with_options(
    spec: &AppSpec,
    host: &impl HostView,
    now_unix_secs: u64,
    options: ReconcileOptions,
) -> Result<ReconcilePlan, PlanError> {
    let desired = build_desired_model(spec, now_unix_secs)?;
    let prior_receipt = read_existing_receipt(&spec.receipt_path, host, options.conflict_policy)?;

    let desired_paths: BTreeSet<HostPath> = desired
        .receipt
        .entries
        .iter()
        .map(|entry| entry.path.clone())
        .collect();

    check_unmanaged_conflicts(
        &desired,
        prior_receipt.as_ref(),
        host,
        options.conflict_policy,
    )?;

    let mut actions = Vec::new();

    for (dir, mode) in &desired.dirs {
        if !host.is_dir(dir) {
            actions.push(Action::EnsureDir {
                path: dir.clone(),
                mode: *mode,
            });
        }
    }

    emit_legacy_retirements(spec, host, &mut actions);
    emit_stale_entry_removals(
        prior_receipt.as_ref(),
        &desired_paths,
        &desired,
        host,
        &mut actions,
    );

    let mut unit_changed = false;
    for file in &desired.files {
        if file_needs_write(file, host)? {
            if matches!(
                file.kind,
                ManagedEntryKind::ServiceUnit | ManagedEntryKind::ServiceSlice
            ) {
                unit_changed = true;
            }
            actions.push(Action::WriteFile {
                path: file.path.clone(),
                content: file.content.clone(),
                mode: file.mode,
                sha256: file.sha256,
                description: file.description.clone(),
            });
        }
    }

    for shim in &desired.symlinks {
        if symlink_needs_create(shim, host)? {
            actions.push(Action::CreateSymlink {
                link_path: shim.link_path.clone(),
                target: shim.target.clone(),
                description: shim.description.clone(),
            });
        }
    }

    for nm in &desired.native_messaging {
        if native_messaging_needs_register(nm, host)? {
            actions.push(Action::RegisterNativeMessaging {
                browser: nm.browser,
                host_name: nm.host_name.clone(),
                manifest_path: nm.manifest_path.clone(),
                content: nm.content.clone(),
                sha256: nm.sha256,
            });
        }
    }

    if let Some(svc) = &desired.service {
        let enabled = host.is_service_enabled(&svc.unit_name);
        let running = host.service_status(&svc.unit_name) == ServiceStatus::Running;
        if unit_changed || !enabled || !running {
            actions.push(Action::EnableService {
                unit_name: svc.unit_name.clone(),
                unit_path: svc.unit_path.clone(),
            });
        }
    }

    let receipt_matches = prior_receipt
        .as_ref()
        .is_some_and(|existing| existing.matches_desired(&desired.receipt));

    if !receipt_matches || !host.exists(&spec.receipt_path) {
        let json = desired.receipt.to_json_pretty()?;
        let bytes = json.into_bytes();
        let sha256 = ContentHash::of(&bytes);
        actions.push(Action::WriteFile {
            path: spec.receipt_path.clone(),
            content: FileContent::inline(bytes),
            mode: FileMode::Regular,
            sha256,
            description: "installation receipt".to_owned(),
        });
    }

    Ok(ReconcilePlan {
        actions,
        receipt: desired.receipt,
    })
}

/// Applies all actions in `actions` sequentially against `host`.
///
/// # Errors
///
/// Returns the first [`HostError`] encountered while executing an action.
pub fn apply_plan(
    host: &mut impl HostExecutor,
    actions: &[Action],
) -> Result<ApplyReport, HostError> {
    let mut actions_applied = 0;
    for action in actions {
        host.apply_action(action)?;
        actions_applied += 1;
    }
    Ok(ApplyReport { actions_applied })
}

fn read_existing_receipt(
    receipt_path: &HostPath,
    host: &impl HostView,
    policy: ConflictPolicy,
) -> Result<Option<InstallReceipt>, PlanError> {
    match host.read_file(receipt_path)? {
        Some(bytes) => {
            let text =
                std::str::from_utf8(&bytes).map_err(|err| crate::error::ReceiptError::Json {
                    message: err.to_string(),
                });
            match text.and_then(InstallReceipt::from_json) {
                Ok(receipt) => Ok(Some(receipt)),
                Err(err) => match policy {
                    ConflictPolicy::FailOnConflict => Err(PlanError::Receipt(err)),
                    ConflictPolicy::Overwrite => Ok(None),
                },
            }
        }
        None => Ok(None),
    }
}

fn check_unmanaged_conflicts(
    desired: &DesiredModel,
    prior_receipt: Option<&InstallReceipt>,
    host: &impl HostView,
    policy: ConflictPolicy,
) -> Result<(), PlanError> {
    if policy == ConflictPolicy::Overwrite {
        return Ok(());
    }

    for entry in &desired.receipt.entries {
        if prior_receipt.is_some_and(|r| r.contains_path(&entry.path)) {
            continue;
        }
        if host.exists(&entry.path) {
            return Err(PlanError::UnmanagedConflict {
                path: entry.path.clone(),
                reason: "path already exists on host and is not recorded in install receipt"
                    .to_owned(),
            });
        }
    }

    Ok(())
}

fn emit_legacy_retirements(spec: &AppSpec, host: &impl HostView, actions: &mut Vec<Action>) {
    let installed_services: BTreeSet<String> = host
        .list_installed_services()
        .unwrap_or_default()
        .into_iter()
        .map(|s| normalize_unit_token(&s))
        .collect();

    for legacy in &spec.hooks.legacy_units {
        let unit_id = normalize_unit_token(&legacy.name);
        let unit_exists_in_mgr = installed_services.contains(&unit_id)
            || host.service_status(&legacy.name) != ServiceStatus::NotInstalled
            || host.is_service_enabled(&legacy.name);
        let file_exists = legacy
            .unit_path
            .as_ref()
            .is_some_and(|path| host.exists(path));
        if unit_exists_in_mgr || file_exists {
            actions.push(Action::RetireLegacyUnit {
                unit_name: legacy.name.clone(),
                unit_path: legacy.unit_path.clone(),
            });
        }
    }

    for legacy in &spec.hooks.legacy_paths {
        if !host.exists(&legacy.path) {
            continue;
        }
        match legacy.kind {
            LegacyPathKind::File => {
                actions.push(Action::RemoveFile {
                    path: legacy.path.clone(),
                    description: format!("retire legacy file: {}", legacy.description),
                });
            }
            LegacyPathKind::Symlink => {
                if host.read_symlink(&legacy.path).ok().flatten().is_some() {
                    actions.push(Action::RemoveSymlink {
                        link_path: legacy.path.clone(),
                        description: format!("retire legacy symlink: {}", legacy.description),
                    });
                } else {
                    actions.push(Action::RemoveFile {
                        path: legacy.path.clone(),
                        description: format!("retire legacy path: {}", legacy.description),
                    });
                }
            }
        }
    }
}

fn emit_stale_entry_removals(
    prior_receipt: Option<&InstallReceipt>,
    desired_paths: &BTreeSet<HostPath>,
    desired: &DesiredModel,
    host: &impl HostView,
    actions: &mut Vec<Action>,
) {
    let Some(prior) = prior_receipt else {
        return;
    };

    let desired_service_unit = desired
        .service
        .as_ref()
        .map(|svc| normalize_unit_token(&svc.unit_name));

    for old_svc in &prior.services {
        let old_token = normalize_unit_token(&old_svc.unit_name);
        if desired_service_unit.as_ref() != Some(&old_token)
            && (host.service_status(&old_svc.unit_name) != ServiceStatus::NotInstalled
                || host.is_service_enabled(&old_svc.unit_name))
        {
            actions.push(Action::StopService {
                unit_name: old_svc.unit_name.clone(),
            });
            actions.push(Action::DisableService {
                unit_name: old_svc.unit_name.clone(),
            });
        }
    }

    let mut unregistered_paths: BTreeSet<HostPath> = BTreeSet::new();
    for old_nm in &prior.native_messaging {
        let still_desired = desired.native_messaging.iter().any(|nm| {
            nm.browser == old_nm.browser
                && nm.host_name == old_nm.host_name
                && nm.manifest_path == old_nm.manifest_path
        });
        if !still_desired
            && (host.native_messaging_registered(old_nm.browser, &old_nm.host_name)
                || host.exists(&old_nm.manifest_path))
        {
            unregistered_paths.insert(old_nm.manifest_path.clone());
            actions.push(Action::UnregisterNativeMessaging {
                browser: old_nm.browser,
                host_name: old_nm.host_name.clone(),
                manifest_path: old_nm.manifest_path.clone(),
            });
        }
    }

    for old_entry in &prior.entries {
        if desired_paths.contains(&old_entry.path)
            || unregistered_paths.contains(&old_entry.path)
            || !host.exists(&old_entry.path)
        {
            continue;
        }
        match old_entry.kind {
            ManagedEntryKind::NativeMessagingManifest => {
                actions.push(Action::RemoveFile {
                    path: old_entry.path.clone(),
                    description: "prune obsolete native messaging manifest".to_owned(),
                });
            }
            ManagedEntryKind::CliShim => {
                if host.read_symlink(&old_entry.path).ok().flatten().is_some() {
                    actions.push(Action::RemoveSymlink {
                        link_path: old_entry.path.clone(),
                        description: "prune obsolete CLI shim".to_owned(),
                    });
                } else {
                    actions.push(Action::RemoveFile {
                        path: old_entry.path.clone(),
                        description: "prune obsolete CLI shim file".to_owned(),
                    });
                }
            }
            ManagedEntryKind::Binary
            | ManagedEntryKind::ServiceUnit
            | ManagedEntryKind::ServiceSlice
            | ManagedEntryKind::UrlSchemeHandler => {
                actions.push(Action::RemoveFile {
                    path: old_entry.path.clone(),
                    description: format!("prune obsolete managed artifact `{}`", old_entry.path),
                });
            }
        }
    }
}

fn file_needs_write(file: &DesiredFile, host: &impl HostView) -> Result<bool, PlanError> {
    if host.read_symlink(&file.path)?.is_some() {
        return Ok(true);
    }
    let Some(actual_hash) = host.file_hash(&file.path)? else {
        return Ok(true);
    };
    if actual_hash != file.sha256 {
        return Ok(true);
    }
    if host.file_mode(&file.path)? != Some(file.mode) {
        return Ok(true);
    }
    Ok(false)
}

fn symlink_needs_create(shim: &DesiredSymlink, host: &impl HostView) -> Result<bool, PlanError> {
    match host.read_symlink(&shim.link_path)? {
        Some(existing_target) => Ok(existing_target != shim.target),
        None => Ok(true),
    }
}

fn native_messaging_needs_register(
    nm: &DesiredNativeMessaging,
    host: &impl HostView,
) -> Result<bool, PlanError> {
    if !host.native_messaging_registered(nm.browser, &nm.host_name) {
        return Ok(true);
    }
    let Some(actual_hash) = host.file_hash(&nm.manifest_path)? else {
        return Ok(true);
    };
    Ok(actual_hash != nm.sha256)
}
