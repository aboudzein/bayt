//! Versioned migration planner with atomic snapshot and rollback contract (`migrate`).
//!
//! Supports safe in-place schema upgrades and application rebrands (such as moving from
//! `legacy-app` to `opensecond`) without losing user data or secrets.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{HostError, MigrateError};
use crate::hash::ContentHash;
use crate::host::{HostExecutor, HostView, ServiceStatus};
use crate::plan::{Action, ConflictPolicy, ReconcileOptions, apply_plan, reconcile_with_options};
use crate::platform::{AppId, Browser, FileMode, HostPath};
use crate::spec::{AppSpec, FileContent, LegacyUnitSpec, normalize_unit_token};

/// Schema version for [`MigrationMarker`] and [`SnapshotManifest`] JSON files.
pub const MIGRATION_METADATA_VERSION: u32 = 1;

/// Kind of data payload moved during migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferKind {
    /// Single file copy.
    File,
    /// Recursive directory copy (preserving nested regular files and symlinks).
    Directory,
}

/// One user data or configuration transfer executed by copying from `source` to `destination`
/// without deleting `source`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DataTransfer {
    /// Existing source file or directory path.
    pub source: HostPath,
    /// Destination file or directory path under the new application's directories.
    pub destination: HostPath,
    /// Single-file or recursive-directory transfer.
    pub kind: TransferKind,
    /// Whether migration must fail pre-flight if `source` does not exist.
    pub required: bool,
}

/// Declarative specification for upgrading or rebranding an existing installation to `to_spec`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MigrationSpec {
    /// Unique identifier for this migration (for example, `legacy-app-to-opensecond-v1`).
    pub migration_id: String,
    /// Previous application identifier.
    pub from_app_id: AppId,
    /// Previous user-state schema version.
    pub from_schema_version: u32,
    /// Desired target application specification.
    pub to_spec: AppSpec,
    /// Directory receiving pre-migration snapshot blobs and `snapshot.json`.
    pub snapshot_dir: HostPath,
    /// Path to the idempotent migration phase marker JSON file.
    pub marker_path: HostPath,
    /// User data, configuration, or secret transfers to copy before activating `to_spec`.
    pub data_transfers: Vec<DataTransfer>,
    /// Legacy supervisor units to stop and disable before snapshotting and cutover.
    pub legacy_units_to_stop: Vec<LegacyUnitSpec>,
    /// Service unit name verified after installing `to_spec` (defaults to
    /// `to_spec.hooks.service.unit_name` when present).
    pub health_check_unit: Option<String>,
}

/// Kind of host entry recorded in a [`SnapshotItem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotEntryKind {
    /// Regular file.
    File,
    /// Symbolic link.
    Symlink,
}

/// Pre-migration state of a single file or symlink captured in [`SnapshotPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnapshotItem {
    /// Original host path prior to migration.
    pub original_path: HostPath,
    /// Snapshot blob path under `snapshot_dir`.
    pub backup_path: HostPath,
    /// Entry type.
    pub kind: SnapshotEntryKind,
    /// SHA-256 digest if `kind == SnapshotEntryKind::File`.
    pub sha256: Option<ContentHash>,
    /// File mode if `kind == SnapshotEntryKind::File`.
    pub mode: Option<FileMode>,
    /// Symlink destination if `kind == SnapshotEntryKind::Symlink`.
    pub symlink_target: Option<HostPath>,
}

/// Pre-migration service state captured for rollback fidelity.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PreviousServiceState {
    /// Normalized service unit name.
    pub unit_name: String,
    /// Path to the service unit file, when known.
    pub unit_path: Option<HostPath>,
    /// Whether the service was enabled before migration.
    pub was_enabled: bool,
    /// Observed service status before migration.
    pub status: ServiceStatus,
}

/// Deterministic snapshot plan constructed before any host mutation occurs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPlan {
    /// Location of `snapshot.json`.
    pub snapshot_manifest_path: HostPath,
    /// Captured files and symlinks.
    pub items: Vec<SnapshotItem>,
    /// Captured service states.
    pub services: Vec<PreviousServiceState>,
}

/// JSON manifest written to `<snapshot_dir>/snapshot.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    /// Metadata schema version ([`MIGRATION_METADATA_VERSION`]).
    pub schema_version: u32,
    /// Migration identifier.
    pub migration_id: String,
    /// Unix timestamp in seconds when snapshot was planned.
    pub created_at_unix_secs: u64,
    /// Captured entries.
    pub items: Vec<SnapshotItem>,
    /// Captured service states.
    pub services: Vec<PreviousServiceState>,
}

/// Persistent idempotence and rollback phase recorded in [`MigrationMarker`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum MigrationPhase {
    /// Migration planned; no mutation applied yet.
    Planned,
    /// Legacy units stopped.
    LegacyStopped,
    /// Pre-migration snapshot materialized.
    Snapshotted,
    /// Data transfers copied.
    DataTransferred,
    /// Target specification reconciled.
    Installed,
    /// Post-install health check succeeded and migration is complete.
    Completed,
    /// Health check or apply failed; rollback actions executed.
    RolledBack {
        /// Diagnostic reason for rollback.
        reason: String,
    },
}

/// Idempotent step marker persisted at [`MigrationSpec::marker_path`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MigrationMarker {
    /// Metadata schema version ([`MIGRATION_METADATA_VERSION`]).
    pub schema_version: u32,
    /// Migration identifier.
    pub migration_id: String,
    /// Previous application identifier.
    pub from_app_id: AppId,
    /// Target application identifier.
    pub to_app_id: AppId,
    /// Previous state schema version.
    pub from_schema_version: u32,
    /// Target state schema version.
    pub to_schema_version: u32,
    /// Current lifecycle phase.
    pub phase: MigrationPhase,
    /// Caller-supplied Unix timestamp in seconds.
    pub updated_at_unix_secs: u64,
}

/// Pure forward and rollback action plan produced by [`plan_migration`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationPlan {
    /// `true` when `marker_path` already records [`MigrationPhase::Completed`] for this
    /// `migration_id` and target `schema_version`.
    pub already_completed: bool,
    /// Pre-mutation snapshot description.
    pub snapshot: SnapshotPlan,
    /// Actions stopping and disabling legacy units prior to snapshot/transfer.
    pub stop_legacy_actions: Vec<Action>,
    /// Actions materializing the snapshot manifest and blobs in `snapshot_dir`.
    pub snapshot_actions: Vec<Action>,
    /// Actions copying user data and secrets from legacy paths without deleting sources.
    pub transfer_actions: Vec<Action>,
    /// Actions reconciling `to_spec` onto the post-transfer host state.
    pub install_actions: Vec<Action>,
    /// Final action persisting the `Completed` migration marker.
    pub commit_actions: Vec<Action>,
    /// Self-contained actions restoring every modified or removed file, symlink, and service
    /// state while deleting newly created migration artifacts.
    pub rollback_actions: Vec<Action>,
}

impl MigrationPlan {
    /// Returns all forward actions in execution order.
    #[must_use]
    pub fn all_forward_actions(&self) -> Vec<Action> {
        let mut all = Vec::with_capacity(
            self.stop_legacy_actions.len()
                + self.snapshot_actions.len()
                + self.transfer_actions.len()
                + self.install_actions.len()
                + self.commit_actions.len(),
        );
        all.extend(self.stop_legacy_actions.iter().cloned());
        all.extend(self.snapshot_actions.iter().cloned());
        all.extend(self.transfer_actions.iter().cloned());
        all.extend(self.install_actions.iter().cloned());
        all.extend(self.commit_actions.iter().cloned());
        all
    }
}

/// Outcome returned by [`execute_migration`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationOutcome {
    /// Migration marker was already [`MigrationPhase::Completed`]; zero host mutations occurred.
    AlreadyCompleted,
    /// Migration succeeded and passed the post-install health check.
    Completed {
        /// Number of host paths captured in the pre-migration snapshot.
        snapshot_items: usize,
        /// Total forward actions executed.
        actions_applied: usize,
    },
    /// Health check or post-snapshot apply failed and rollback restored prior state.
    RolledBack {
        /// Reason rollback was triggered.
        reason: String,
        /// Number of rollback actions executed.
        actions_reverted: usize,
    },
}

/// Plans a deterministic forward migration and its corresponding atomic rollback contract without
/// mutating `host`.
///
/// # Errors
///
/// Returns [`MigrateError`] if `spec` is invalid, a required transfer source does not exist,
/// target reconciliation fails, or reading `host` fails.
pub fn plan_migration(
    spec: &MigrationSpec,
    host: &impl HostView,
    now_unix_secs: u64,
) -> Result<MigrationPlan, MigrateError> {
    validate_migration_spec(spec)?;

    let snapshot_manifest_path =
        spec.snapshot_dir
            .join("snapshot.json")
            .map_err(|err| MigrateError::InvalidSpec {
                message: err.to_string(),
            })?;

    if is_already_completed(spec, host)? {
        return Ok(MigrationPlan {
            already_completed: true,
            snapshot: SnapshotPlan {
                snapshot_manifest_path,
                items: Vec::new(),
                services: Vec::new(),
            },
            stop_legacy_actions: Vec::new(),
            snapshot_actions: Vec::new(),
            transfer_actions: Vec::new(),
            install_actions: Vec::new(),
            commit_actions: Vec::new(),
            rollback_actions: Vec::new(),
        });
    }

    // Verify required sources before capturing snapshots or building actions.
    for transfer in &spec.data_transfers {
        if transfer.required && !host.exists(&transfer.source) {
            return Err(MigrateError::MissingSource {
                path: transfer.source.clone(),
            });
        }
    }

    let stop_legacy_actions = build_stop_legacy_actions(spec, host);
    let transfer_actions = build_transfer_actions(spec, host)?;

    // Capture all paths that exist prior to migration and might be modified, copied, or removed.
    let candidate_paths = collect_snapshot_candidates(spec, &transfer_actions, host)?;
    let originals = capture_original_states(&candidate_paths, host)?;
    let previous_services = capture_service_states(spec, host);

    let (snapshot, snapshot_actions) = build_snapshot_plan(
        spec,
        &snapshot_manifest_path,
        &originals,
        &previous_services,
        now_unix_secs,
    )?;

    // Simulate post-stop and post-transfer state so `reconcile_with_options` plans cleanly.
    let mut overlay = OverlayHost::new(host);
    for action in &stop_legacy_actions {
        overlay.apply_action(action)?;
    }
    for action in &transfer_actions {
        overlay.apply_action(action)?;
    }

    let reconcile_plan = reconcile_with_options(
        &spec.to_spec,
        &overlay,
        now_unix_secs,
        ReconcileOptions {
            conflict_policy: ConflictPolicy::Overwrite,
        },
    )?;
    let install_actions = reconcile_plan.actions;
    for action in &install_actions {
        overlay.apply_action(action)?;
    }

    let rollback_actions =
        build_rollback_actions(spec, host, &overlay, &originals, &previous_services)?;

    let completed_marker = build_marker(spec, MigrationPhase::Completed, now_unix_secs);
    let commit_actions = build_marker_write_actions(spec, &completed_marker);

    Ok(MigrationPlan {
        already_completed: false,
        snapshot,
        stop_legacy_actions,
        snapshot_actions,
        transfer_actions,
        install_actions,
        commit_actions,
        rollback_actions,
    })
}

/// Executes a migration plan against `host`, running [`MigrationPlan::rollback_actions`]
/// automatically if applying `transfer_actions`/`install_actions` fails or the post-install
/// health check fails.
///
/// # Errors
///
/// Returns [`MigrateError`] if pre-flight planning fails before any mutation, or if rollback
/// itself fails.
pub fn execute_migration(
    spec: &MigrationSpec,
    host: &mut impl HostExecutor,
    now_unix_secs: u64,
) -> Result<MigrationOutcome, MigrateError> {
    let plan = plan_migration(spec, host, now_unix_secs)?;
    if plan.already_completed {
        return Ok(MigrationOutcome::AlreadyCompleted);
    }

    let snapshot_items = plan.snapshot.items.len();
    let mut applied = 0_usize;

    applied += apply_plan(host, &plan.stop_legacy_actions)?.actions_applied;

    let forward_result = apply_plan(host, &plan.snapshot_actions)
        .and_then(|rep| {
            applied += rep.actions_applied;
            apply_plan(host, &plan.transfer_actions)
        })
        .and_then(|rep| {
            applied += rep.actions_applied;
            apply_plan(host, &plan.install_actions)
        })
        .map(|rep| {
            applied += rep.actions_applied;
        });

    if let Err(err) = forward_result {
        let reason = format!("migration step failed: {err}");
        return perform_rollback(spec, host, &plan.rollback_actions, reason, now_unix_secs);
    }

    if let Some(unit) = health_check_target(spec) {
        match host.health_check(unit) {
            Ok(true) => {}
            Ok(false) => {
                let reason = format!("health check returned unhealthy for `{unit}`");
                return perform_rollback(spec, host, &plan.rollback_actions, reason, now_unix_secs);
            }
            Err(err) => {
                let reason = format!("health check error for `{unit}`: {err}");
                return perform_rollback(spec, host, &plan.rollback_actions, reason, now_unix_secs);
            }
        }
    }

    applied += apply_plan(host, &plan.commit_actions)?.actions_applied;

    Ok(MigrationOutcome::Completed {
        snapshot_items,
        actions_applied: applied,
    })
}

fn perform_rollback(
    spec: &MigrationSpec,
    host: &mut impl HostExecutor,
    rollback_actions: &[Action],
    reason: String,
    now_unix_secs: u64,
) -> Result<MigrationOutcome, MigrateError> {
    let report = apply_plan(host, rollback_actions)?;
    let marker = build_marker(
        spec,
        MigrationPhase::RolledBack {
            reason: reason.clone(),
        },
        now_unix_secs,
    );
    let marker_actions = build_marker_write_actions(spec, &marker);
    let marker_report = apply_plan(host, &marker_actions)?;
    Ok(MigrationOutcome::RolledBack {
        reason,
        actions_reverted: report.actions_applied + marker_report.actions_applied,
    })
}

fn health_check_target(spec: &MigrationSpec) -> Option<&str> {
    spec.health_check_unit.as_deref().or_else(|| {
        spec.to_spec
            .hooks
            .service
            .as_ref()
            .map(|svc| svc.unit_name.as_str())
    })
}

fn validate_migration_spec(spec: &MigrationSpec) -> Result<(), MigrateError> {
    if spec.migration_id.trim().is_empty() || spec.migration_id.chars().any(char::is_control) {
        return Err(MigrateError::InvalidSpec {
            message: "migration_id must be non-empty and contain no control characters".to_owned(),
        });
    }
    if spec.from_schema_version == 0 {
        return Err(MigrateError::InvalidSpec {
            message: "from_schema_version must be at least 1".to_owned(),
        });
    }
    spec.to_spec.validate()?;

    let mut seen_dests = BTreeSet::new();
    for transfer in &spec.data_transfers {
        if transfer.source == transfer.destination {
            return Err(MigrateError::InvalidSpec {
                message: format!(
                    "transfer source and destination are identical: `{}`",
                    transfer.source
                ),
            });
        }
        if !seen_dests.insert(&transfer.destination) {
            return Err(MigrateError::InvalidSpec {
                message: format!("duplicate transfer destination `{}`", transfer.destination),
            });
        }
    }

    if spec.snapshot_dir == spec.marker_path || spec.marker_path.starts_with_dir(&spec.snapshot_dir)
    {
        return Err(MigrateError::InvalidSpec {
            message: "marker_path must not reside inside snapshot_dir".to_owned(),
        });
    }
    if spec
        .snapshot_dir
        .starts_with_dir(&spec.to_spec.binaries.bin_dir)
        || spec
            .to_spec
            .binaries
            .bin_dir
            .starts_with_dir(&spec.snapshot_dir)
    {
        return Err(MigrateError::InvalidSpec {
            message: "snapshot_dir must not overlap bin_dir".to_owned(),
        });
    }

    Ok(())
}

fn is_already_completed(spec: &MigrationSpec, host: &impl HostView) -> Result<bool, MigrateError> {
    let Some(bytes) = host.read_file(&spec.marker_path)? else {
        return Ok(false);
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Ok(false);
    };
    let Ok(marker) = serde_json::from_str::<MigrationMarker>(text) else {
        return Ok(false);
    };
    Ok(marker.schema_version == MIGRATION_METADATA_VERSION
        && marker.migration_id == spec.migration_id
        && marker.to_app_id == spec.to_spec.app_id
        && marker.to_schema_version == spec.to_spec.state.schema_version
        && marker.phase == MigrationPhase::Completed)
}

fn build_stop_legacy_actions(spec: &MigrationSpec, host: &impl HostView) -> Vec<Action> {
    let mut actions = Vec::new();
    let mut stopped_units = BTreeSet::new();
    for legacy in spec
        .legacy_units_to_stop
        .iter()
        .chain(spec.to_spec.hooks.legacy_units.iter())
    {
        let unit_id = normalize_unit_token(&legacy.name);
        if !stopped_units.insert(unit_id) {
            continue;
        }
        if host.service_status(&legacy.name) == ServiceStatus::Running {
            actions.push(Action::StopService {
                unit_name: legacy.name.clone(),
            });
        }
        if host.is_service_enabled(&legacy.name) {
            actions.push(Action::DisableService {
                unit_name: legacy.name.clone(),
            });
        }
    }
    actions
}

fn build_transfer_actions(
    spec: &MigrationSpec,
    host: &impl HostView,
) -> Result<Vec<Action>, MigrateError> {
    let mut actions = Vec::new();
    let mut ensured_dirs: BTreeSet<HostPath> = BTreeSet::new();

    for transfer in &spec.data_transfers {
        if !host.exists(&transfer.source) {
            continue;
        }
        match transfer.kind {
            TransferKind::File => {
                if let Some(parent) = transfer.destination.parent()
                    && !host.is_dir(&parent)
                    && ensured_dirs.insert(parent.clone())
                {
                    actions.push(Action::EnsureDir {
                        path: parent,
                        mode: FileMode::Private,
                    });
                }
                emit_copy_entry(&transfer.source, &transfer.destination, host, &mut actions)?;
            }
            TransferKind::Directory => {
                if !host.is_dir(&transfer.destination)
                    && ensured_dirs.insert(transfer.destination.clone())
                {
                    actions.push(Action::EnsureDir {
                        path: transfer.destination.clone(),
                        mode: FileMode::Private,
                    });
                }
                copy_directory_recursive(
                    &transfer.source,
                    &transfer.destination,
                    host,
                    &mut ensured_dirs,
                    &mut actions,
                )?;
            }
        }
    }
    Ok(actions)
}

fn copy_directory_recursive(
    src_dir: &HostPath,
    dst_dir: &HostPath,
    host: &impl HostView,
    ensured_dirs: &mut BTreeSet<HostPath>,
    actions: &mut Vec<Action>,
) -> Result<(), MigrateError> {
    let children = host.list_dir(src_dir)?;
    for child in children {
        let Some(name) = child.file_name() else {
            continue;
        };
        let dst_child = dst_dir
            .join(name)
            .map_err(|err| MigrateError::InvalidSpec {
                message: err.to_string(),
            })?;
        if host.is_dir(&child) {
            if !host.is_dir(&dst_child) && ensured_dirs.insert(dst_child.clone()) {
                actions.push(Action::EnsureDir {
                    path: dst_child.clone(),
                    mode: FileMode::Private,
                });
            }
            copy_directory_recursive(&child, &dst_child, host, ensured_dirs, actions)?;
        } else {
            emit_copy_entry(&child, &dst_child, host, actions)?;
        }
    }
    Ok(())
}

fn emit_copy_entry(
    src: &HostPath,
    dst: &HostPath,
    host: &impl HostView,
    actions: &mut Vec<Action>,
) -> Result<(), MigrateError> {
    if let Some(target) = host.read_symlink(src)? {
        actions.push(Action::CreateSymlink {
            link_path: dst.clone(),
            target,
            description: format!("copy symlink `{src}` -> `{dst}`"),
        });
        return Ok(());
    }
    if let Some(bytes) = host.read_file(src)? {
        let sha256 = ContentHash::of(&bytes);
        let mode = host.file_mode(src)?.unwrap_or(FileMode::Private);
        actions.push(Action::WriteFile {
            path: dst.clone(),
            content: FileContent::CopyFrom {
                source: src.clone(),
                sha256,
            },
            mode,
            sha256,
            description: format!("copy user state `{src}` -> `{dst}`"),
        });
    }
    Ok(())
}

fn collect_snapshot_candidates(
    spec: &MigrationSpec,
    transfer_actions: &[Action],
    host: &impl HostView,
) -> Result<BTreeSet<HostPath>, MigrateError> {
    let mut paths = BTreeSet::new();

    for transfer in &spec.data_transfers {
        if host.exists(&transfer.source) {
            collect_path_and_tree(&transfer.source, host, &mut paths)?;
        }
        if host.exists(&transfer.destination) {
            collect_path_and_tree(&transfer.destination, host, &mut paths)?;
        }
    }

    for action in transfer_actions {
        if let Action::WriteFile { path, .. } = action {
            paths.insert(path.clone());
        } else if let Action::CreateSymlink { link_path, .. } = action {
            paths.insert(link_path.clone());
        }
    }

    let desired_preview = crate::plan::build_desired_model(&spec.to_spec, 0)?;
    for entry in &desired_preview.receipt.entries {
        paths.insert(entry.path.clone());
    }
    paths.insert(spec.to_spec.receipt_path.clone());

    for legacy in spec
        .legacy_units_to_stop
        .iter()
        .chain(spec.to_spec.hooks.legacy_units.iter())
    {
        if let Some(path) = &legacy.unit_path {
            paths.insert(path.clone());
        }
    }
    for legacy in &spec.to_spec.hooks.legacy_paths {
        paths.insert(legacy.path.clone());
    }
    paths.insert(spec.marker_path.clone());

    Ok(paths)
}

fn collect_path_and_tree(
    path: &HostPath,
    host: &impl HostView,
    out: &mut BTreeSet<HostPath>,
) -> Result<(), MigrateError> {
    if host.is_dir(path) {
        for child in host.list_dir(path)? {
            collect_path_and_tree(&child, host, out)?;
        }
    } else if host.exists(path) {
        out.insert(path.clone());
    }
    Ok(())
}

#[derive(Clone)]
enum OriginalEntry {
    File {
        bytes: Vec<u8>,
        sha256: ContentHash,
        mode: FileMode,
    },
    Symlink {
        target: HostPath,
    },
}

fn capture_original_states(
    paths: &BTreeSet<HostPath>,
    host: &impl HostView,
) -> Result<BTreeMap<HostPath, OriginalEntry>, MigrateError> {
    let mut map = BTreeMap::new();
    for path in paths {
        if !host.exists(path) || host.is_dir(path) {
            continue;
        }
        if let Some(target) = host.read_symlink(path)? {
            map.insert(path.clone(), OriginalEntry::Symlink { target });
        } else if let Some(bytes) = host.read_file(path)? {
            let sha256 = ContentHash::of(&bytes);
            let mode = host.file_mode(path)?.unwrap_or(FileMode::Regular);
            map.insert(
                path.clone(),
                OriginalEntry::File {
                    bytes,
                    sha256,
                    mode,
                },
            );
        }
    }
    Ok(map)
}

fn capture_service_states(spec: &MigrationSpec, host: &impl HostView) -> Vec<PreviousServiceState> {
    let mut captured = Vec::new();
    let mut seen = BTreeSet::new();

    for legacy in spec
        .legacy_units_to_stop
        .iter()
        .chain(spec.to_spec.hooks.legacy_units.iter())
    {
        let unit_id = normalize_unit_token(&legacy.name);
        if !seen.insert(unit_id.clone()) {
            continue;
        }
        let status = host.service_status(&legacy.name);
        let was_enabled = host.is_service_enabled(&legacy.name);
        if status != ServiceStatus::NotInstalled || was_enabled || legacy.unit_path.is_some() {
            captured.push(PreviousServiceState {
                unit_name: legacy.name.clone(),
                unit_path: legacy.unit_path.clone(),
                was_enabled,
                status,
            });
        }
    }

    if let Some(svc) = &spec.to_spec.hooks.service {
        let unit_id = normalize_unit_token(&svc.unit_name);
        if seen.insert(unit_id) {
            let status = host.service_status(&svc.unit_name);
            let was_enabled = host.is_service_enabled(&svc.unit_name);
            let unit_path = crate::adapters::render_service_artifacts(spec.to_spec.platform, svc)
                .into_iter()
                .find(|art| art.kind == crate::adapters::RenderedArtifactKind::ServiceUnit)
                .map(|art| art.path);
            if status != ServiceStatus::NotInstalled || was_enabled {
                captured.push(PreviousServiceState {
                    unit_name: svc.unit_name.clone(),
                    unit_path,
                    was_enabled,
                    status,
                });
            }
        }
    }

    captured
}

fn build_snapshot_plan(
    spec: &MigrationSpec,
    snapshot_manifest_path: &HostPath,
    originals: &BTreeMap<HostPath, OriginalEntry>,
    services: &[PreviousServiceState],
    now_unix_secs: u64,
) -> Result<(SnapshotPlan, Vec<Action>), MigrateError> {
    let blobs_dir = spec
        .snapshot_dir
        .join("blobs")
        .map_err(|err| MigrateError::InvalidSpec {
            message: err.to_string(),
        })?;
    let mut actions = vec![
        Action::EnsureDir {
            path: spec.snapshot_dir.clone(),
            mode: FileMode::Private,
        },
        Action::EnsureDir {
            path: blobs_dir.clone(),
            mode: FileMode::Private,
        },
    ];

    let mut items = Vec::with_capacity(originals.len());
    for (idx, (path, entry)) in originals.iter().enumerate() {
        let backup_path =
            blobs_dir
                .join(&format!("item-{idx:04}"))
                .map_err(|err| MigrateError::InvalidSpec {
                    message: err.to_string(),
                })?;
        match entry {
            OriginalEntry::File { sha256, mode, .. } => {
                actions.push(Action::WriteFile {
                    path: backup_path.clone(),
                    content: FileContent::CopyFrom {
                        source: path.clone(),
                        sha256: *sha256,
                    },
                    mode: FileMode::Private,
                    sha256: *sha256,
                    description: format!("snapshot `{path}`"),
                });
                items.push(SnapshotItem {
                    original_path: path.clone(),
                    backup_path,
                    kind: SnapshotEntryKind::File,
                    sha256: Some(*sha256),
                    mode: Some(*mode),
                    symlink_target: None,
                });
            }
            OriginalEntry::Symlink { target } => {
                items.push(SnapshotItem {
                    original_path: path.clone(),
                    backup_path,
                    kind: SnapshotEntryKind::Symlink,
                    sha256: None,
                    mode: None,
                    symlink_target: Some(target.clone()),
                });
            }
        }
    }

    let manifest = SnapshotManifest {
        schema_version: MIGRATION_METADATA_VERSION,
        migration_id: spec.migration_id.clone(),
        created_at_unix_secs: now_unix_secs,
        items: items.clone(),
        services: services.to_vec(),
    };
    let mut manifest_json =
        serde_json::to_string_pretty(&manifest).map_err(|err| MigrateError::Metadata {
            message: err.to_string(),
        })?;
    manifest_json.push('\n');
    let manifest_bytes = manifest_json.into_bytes();
    let manifest_hash = ContentHash::of(&manifest_bytes);
    actions.push(Action::WriteFile {
        path: snapshot_manifest_path.clone(),
        content: FileContent::inline(manifest_bytes),
        mode: FileMode::Private,
        sha256: manifest_hash,
        description: "snapshot manifest".to_owned(),
    });

    let plan = SnapshotPlan {
        snapshot_manifest_path: snapshot_manifest_path.clone(),
        items,
        services: services.to_vec(),
    };
    Ok((plan, actions))
}

fn build_rollback_actions(
    spec: &MigrationSpec,
    base: &impl HostView,
    overlay: &OverlayHost<'_, impl HostView>,
    originals: &BTreeMap<HostPath, OriginalEntry>,
    previous_services: &[PreviousServiceState],
) -> Result<Vec<Action>, MigrateError> {
    let mut actions = Vec::new();

    // 1. Stop and disable the target service before restoring prior files and service state.
    if let Some(svc) = &spec.to_spec.hooks.service {
        if overlay.service_status(&svc.unit_name) == ServiceStatus::Running {
            actions.push(Action::StopService {
                unit_name: svc.unit_name.clone(),
            });
        }
        if overlay.is_service_enabled(&svc.unit_name) {
            actions.push(Action::DisableService {
                unit_name: svc.unit_name.clone(),
            });
        }
    }

    // 2. Unregister any newly created native messaging registrations.
    for nm in &spec.to_spec.hooks.native_messaging {
        for target in &nm.browsers {
            let manifest_path = crate::adapters::native_messaging::manifest_path(
                &target.manifest_dir,
                &nm.host_name,
            )
            .map_err(|err| MigrateError::InvalidSpec {
                message: err.to_string(),
            })?;
            if !originals.contains_key(&manifest_path) && overlay.exists(&manifest_path) {
                actions.push(Action::UnregisterNativeMessaging {
                    browser: target.browser,
                    host_name: nm.host_name.clone(),
                    manifest_path,
                });
            }
        }
    }

    // 3. Revert modified/deleted paths and delete newly created files/symlinks.
    append_path_reverts(spec, base, overlay, originals, &mut actions)?;

    // 4. Remove newly created empty directories (deepest first), preserving ancestors of
    //    `snapshot_dir` and `marker_path` so snapshot forensics and rollback markers stay intact.
    let mut dirs_to_remove: Vec<HostPath> = overlay
        .created_dirs
        .iter()
        .filter(|dir| {
            !base.is_dir(dir)
                && !dir.starts_with_dir(&spec.snapshot_dir)
                && !spec.snapshot_dir.starts_with_dir(dir)
                && !spec.marker_path.starts_with_dir(dir)
        })
        .cloned()
        .collect();
    dirs_to_remove.sort_by(|a, b| {
        b.as_str()
            .len()
            .cmp(&a.as_str().len())
            .then_with(|| a.cmp(b))
    });
    for dir in dirs_to_remove {
        actions.push(Action::RemoveDir {
            path: dir.clone(),
            recursive: false,
            description: format!("remove newly created directory `{dir}`"),
        });
    }

    // 5. Restore prior active service states.
    for prev in previous_services {
        if (prev.was_enabled || prev.status == ServiceStatus::Running)
            && let Some(unit_path) = &prev.unit_path
        {
            actions.push(Action::EnableService {
                unit_name: prev.unit_name.clone(),
                unit_path: unit_path.clone(),
            });
        }
    }

    Ok(actions)
}

fn append_path_reverts(
    spec: &MigrationSpec,
    base: &impl HostView,
    overlay: &OverlayHost<'_, impl HostView>,
    originals: &BTreeMap<HostPath, OriginalEntry>,
    actions: &mut Vec<Action>,
) -> Result<(), MigrateError> {
    for path in &overlay.touched_paths {
        if path == &spec.marker_path {
            continue;
        }
        if let Some(orig) = originals.get(path) {
            match orig {
                OriginalEntry::File {
                    bytes,
                    sha256,
                    mode,
                } => actions.push(Action::WriteFile {
                    path: path.clone(),
                    content: FileContent::inline(bytes.clone()),
                    mode: *mode,
                    sha256: *sha256,
                    description: format!("restore `{path}`"),
                }),
                OriginalEntry::Symlink { target } => actions.push(Action::CreateSymlink {
                    link_path: path.clone(),
                    target: target.clone(),
                    description: format!("restore symlink `{path}`"),
                }),
            }
        } else if !base.exists(path) && overlay.exists(path) {
            if overlay.read_symlink(path)?.is_some() {
                actions.push(Action::RemoveSymlink {
                    link_path: path.clone(),
                    description: format!("revert created symlink `{path}`"),
                });
            } else if !overlay.is_dir(path) {
                actions.push(Action::RemoveFile {
                    path: path.clone(),
                    description: format!("revert created file `{path}`"),
                });
            }
        }
    }
    Ok(())
}

fn build_marker(
    spec: &MigrationSpec,
    phase: MigrationPhase,
    now_unix_secs: u64,
) -> MigrationMarker {
    MigrationMarker {
        schema_version: MIGRATION_METADATA_VERSION,
        migration_id: spec.migration_id.clone(),
        from_app_id: spec.from_app_id.clone(),
        to_app_id: spec.to_spec.app_id.clone(),
        from_schema_version: spec.from_schema_version,
        to_schema_version: spec.to_spec.state.schema_version,
        phase,
        updated_at_unix_secs: now_unix_secs,
    }
}

fn build_marker_write_actions(spec: &MigrationSpec, marker: &MigrationMarker) -> Vec<Action> {
    let mut actions = Vec::new();
    if let Some(parent) = spec.marker_path.parent() {
        actions.push(Action::EnsureDir {
            path: parent,
            mode: FileMode::Private,
        });
    }
    if let Ok(mut json) = serde_json::to_string_pretty(marker) {
        json.push('\n');
        let bytes = json.into_bytes();
        let sha256 = ContentHash::of(&bytes);
        actions.push(Action::WriteFile {
            path: spec.marker_path.clone(),
            content: FileContent::inline(bytes),
            mode: FileMode::Private,
            sha256,
            description: "migration marker".to_owned(),
        });
    }
    actions
}

#[derive(Clone)]
struct OverlayService {
    enabled: bool,
    status: ServiceStatus,
}

/// Pure in-memory overlay over a read-only `&impl HostView` used to preview post-transfer and
/// post-install state without mutating the caller's host.
struct OverlayHost<'a, H: HostView> {
    base: &'a H,
    files: BTreeMap<HostPath, (Vec<u8>, FileMode)>,
    symlinks: BTreeMap<HostPath, HostPath>,
    dirs: BTreeMap<HostPath, FileMode>,
    removed_paths: BTreeSet<HostPath>,
    services: BTreeMap<String, OverlayService>,
    native_messaging: BTreeMap<(Browser, String), bool>,
    touched_paths: BTreeSet<HostPath>,
    created_dirs: BTreeSet<HostPath>,
}

impl<'a, H: HostView> OverlayHost<'a, H> {
    fn new(base: &'a H) -> Self {
        Self {
            base,
            files: BTreeMap::new(),
            symlinks: BTreeMap::new(),
            dirs: BTreeMap::new(),
            removed_paths: BTreeSet::new(),
            services: BTreeMap::new(),
            native_messaging: BTreeMap::new(),
            touched_paths: BTreeSet::new(),
            created_dirs: BTreeSet::new(),
        }
    }

    fn ensure_dir_with_ancestors(&mut self, dir: &HostPath, mode: FileMode) {
        let mut stack = Vec::new();
        let mut cur = Some(dir.clone());
        while let Some(d) = cur {
            stack.push(d.clone());
            cur = d.parent();
        }
        for d in stack.into_iter().rev() {
            if !self.is_dir(&d) {
                self.dirs.insert(d.clone(), mode);
                self.removed_paths.remove(&d);
                if !self.base.is_dir(&d) {
                    self.created_dirs.insert(d);
                }
            }
        }
    }

    fn resolve_overlay_content(
        &self,
        content: &FileContent,
        expected: ContentHash,
    ) -> Result<Vec<u8>, HostError> {
        match content {
            FileContent::Inline { bytes } => Ok(bytes.clone()),
            FileContent::CopyFrom { source, sha256 } => {
                let Some(bytes) = self.read_file(source)? else {
                    return Err(HostError::MissingSource {
                        path: source.clone(),
                    });
                };
                let actual = ContentHash::of(&bytes);
                if actual != *sha256 || actual != expected {
                    return Err(HostError::HashMismatch {
                        path: source.clone(),
                        expected: expected.to_hex(),
                        actual: actual.to_hex(),
                    });
                }
                Ok(bytes)
            }
        }
    }
}

impl<H: HostView> HostView for OverlayHost<'_, H> {
    fn read_file(&self, path: &HostPath) -> Result<Option<Vec<u8>>, HostError> {
        if self.removed_paths.contains(path) {
            return Ok(None);
        }
        if let Some((bytes, _)) = self.files.get(path) {
            return Ok(Some(bytes.clone()));
        }
        if self.symlinks.contains_key(path) || self.dirs.contains_key(path) {
            return Ok(None);
        }
        self.base.read_file(path)
    }

    fn file_mode(&self, path: &HostPath) -> Result<Option<FileMode>, HostError> {
        if self.removed_paths.contains(path) {
            return Ok(None);
        }
        if let Some((_, mode)) = self.files.get(path) {
            return Ok(Some(*mode));
        }
        if self.symlinks.contains_key(path) || self.dirs.contains_key(path) {
            return Ok(None);
        }
        self.base.file_mode(path)
    }

    fn read_symlink(&self, path: &HostPath) -> Result<Option<HostPath>, HostError> {
        if self.removed_paths.contains(path) {
            return Ok(None);
        }
        if let Some(target) = self.symlinks.get(path) {
            return Ok(Some(target.clone()));
        }
        if self.files.contains_key(path) || self.dirs.contains_key(path) {
            return Ok(None);
        }
        self.base.read_symlink(path)
    }

    fn exists(&self, path: &HostPath) -> bool {
        if self.files.contains_key(path)
            || self.symlinks.contains_key(path)
            || self.dirs.contains_key(path)
        {
            return true;
        }
        if self.removed_paths.contains(path) {
            return false;
        }
        self.base.exists(path)
    }

    fn is_dir(&self, path: &HostPath) -> bool {
        if self.dirs.contains_key(path) {
            return true;
        }
        if self.removed_paths.contains(path)
            || self.files.contains_key(path)
            || self.symlinks.contains_key(path)
        {
            return false;
        }
        self.base.is_dir(path)
    }

    fn list_dir(&self, dir: &HostPath) -> Result<Vec<HostPath>, HostError> {
        let mut children = BTreeSet::new();
        if self.base.is_dir(dir) {
            for child in self.base.list_dir(dir)? {
                if !self.removed_paths.contains(&child) {
                    children.insert(child);
                }
            }
        }
        for path in self
            .files
            .keys()
            .chain(self.symlinks.keys())
            .chain(self.dirs.keys())
        {
            if path != dir && path.parent().as_ref() == Some(dir) {
                children.insert(path.clone());
            }
        }
        Ok(children.into_iter().collect())
    }

    fn service_status(&self, unit_name: &str) -> ServiceStatus {
        let key = normalize_unit_token(unit_name);
        if let Some(svc) = self.services.get(&key) {
            return svc.status.clone();
        }
        self.base.service_status(unit_name)
    }

    fn is_service_enabled(&self, unit_name: &str) -> bool {
        let key = normalize_unit_token(unit_name);
        if let Some(svc) = self.services.get(&key) {
            return svc.enabled;
        }
        self.base.is_service_enabled(unit_name)
    }

    fn list_installed_services(&self) -> Result<Vec<String>, HostError> {
        let mut set: BTreeSet<String> = self
            .base
            .list_installed_services()?
            .into_iter()
            .map(|s| normalize_unit_token(&s))
            .collect();
        for (key, svc) in &self.services {
            if svc.status == ServiceStatus::NotInstalled && !svc.enabled {
                set.remove(key);
            } else {
                set.insert(key.clone());
            }
        }
        Ok(set.into_iter().collect())
    }

    fn native_messaging_registered(&self, browser: Browser, host_name: &str) -> bool {
        if let Some(registered) = self.native_messaging.get(&(browser, host_name.to_owned())) {
            return *registered;
        }
        self.base.native_messaging_registered(browser, host_name)
    }

    fn health_check(&self, unit_name: &str) -> Result<bool, HostError> {
        Ok(self.service_status(unit_name) == ServiceStatus::Running)
    }
}

impl<H: HostView> HostExecutor for OverlayHost<'_, H> {
    fn apply_action(&mut self, action: &Action) -> Result<(), HostError> {
        match action {
            Action::EnsureDir { path, mode } => {
                self.ensure_dir_with_ancestors(path, *mode);
            }
            Action::WriteFile {
                path,
                content,
                mode,
                sha256,
                ..
            } => self.apply_write_file(path, content, *mode, *sha256)?,
            Action::RemoveFile { path, .. } => self.record_removed_path(path, true),
            Action::RemoveDir { path, .. } => {
                self.dirs.remove(path);
                self.removed_paths.insert(path.clone());
                self.created_dirs.remove(path);
            }
            Action::CreateSymlink {
                link_path, target, ..
            } => self.apply_create_symlink(link_path, target),
            Action::RemoveSymlink { link_path, .. } => self.record_removed_path(link_path, false),
            Action::EnableService { unit_name, .. } => {
                let key = normalize_unit_token(unit_name);
                self.services.insert(
                    key,
                    OverlayService {
                        enabled: true,
                        status: ServiceStatus::Running,
                    },
                );
            }
            Action::DisableService { unit_name } => self.apply_disable_service(unit_name),
            Action::StopService { unit_name } => self.apply_stop_service(unit_name),
            Action::RegisterNativeMessaging {
                browser,
                host_name,
                manifest_path,
                content,
                sha256,
            } => self.apply_register_nm(*browser, host_name, manifest_path, content, *sha256)?,
            Action::UnregisterNativeMessaging {
                browser,
                host_name,
                manifest_path,
            } => {
                self.native_messaging
                    .insert((*browser, host_name.clone()), false);
                self.record_removed_path(manifest_path, true);
            }
            Action::RetireLegacyUnit {
                unit_name,
                unit_path,
            } => {
                let key = normalize_unit_token(unit_name);
                self.services.insert(
                    key,
                    OverlayService {
                        enabled: false,
                        status: ServiceStatus::NotInstalled,
                    },
                );
                if let Some(path) = unit_path {
                    self.files.remove(path);
                    self.symlinks.remove(path);
                    self.removed_paths.insert(path.clone());
                    self.touched_paths.insert(path.clone());
                }
            }
        }
        Ok(())
    }
}

impl<H: HostView> OverlayHost<'_, H> {
    fn apply_write_file(
        &mut self,
        path: &HostPath,
        content: &FileContent,
        mode: FileMode,
        sha256: ContentHash,
    ) -> Result<(), HostError> {
        let bytes = self.resolve_overlay_content(content, sha256)?;
        if let Some(parent) = path.parent() {
            self.ensure_dir_with_ancestors(&parent, FileMode::Regular);
        }
        self.removed_paths.remove(path);
        self.symlinks.remove(path);
        self.files.insert(path.clone(), (bytes, mode));
        self.touched_paths.insert(path.clone());
        Ok(())
    }

    fn apply_create_symlink(&mut self, link_path: &HostPath, target: &HostPath) {
        if let Some(parent) = link_path.parent() {
            self.ensure_dir_with_ancestors(&parent, FileMode::Regular);
        }
        self.removed_paths.remove(link_path);
        self.files.remove(link_path);
        self.symlinks.insert(link_path.clone(), target.clone());
        self.touched_paths.insert(link_path.clone());
    }

    fn record_removed_path(&mut self, path: &HostPath, is_file: bool) {
        if is_file {
            self.files.remove(path);
        } else {
            self.symlinks.remove(path);
        }
        self.removed_paths.insert(path.clone());
        self.touched_paths.insert(path.clone());
    }

    fn apply_disable_service(&mut self, unit_name: &str) {
        let key = normalize_unit_token(unit_name);
        let current_status = self.service_status(&key);
        self.services.insert(
            key,
            OverlayService {
                enabled: false,
                status: current_status,
            },
        );
    }

    fn apply_stop_service(&mut self, unit_name: &str) {
        let key = normalize_unit_token(unit_name);
        let current_enabled = self.is_service_enabled(&key);
        let current_status = match self.service_status(&key) {
            ServiceStatus::NotInstalled => ServiceStatus::NotInstalled,
            _ => ServiceStatus::InstalledStopped,
        };
        self.services.insert(
            key,
            OverlayService {
                enabled: current_enabled,
                status: current_status,
            },
        );
    }

    fn apply_register_nm(
        &mut self,
        browser: Browser,
        host_name: &str,
        manifest_path: &HostPath,
        content: &FileContent,
        sha256: ContentHash,
    ) -> Result<(), HostError> {
        let bytes = self.resolve_overlay_content(content, sha256)?;
        if let Some(parent) = manifest_path.parent() {
            self.ensure_dir_with_ancestors(&parent, FileMode::Regular);
        }
        self.removed_paths.remove(manifest_path);
        self.symlinks.remove(manifest_path);
        self.files
            .insert(manifest_path.clone(), (bytes, FileMode::Regular));
        self.native_messaging
            .insert((browser, host_name.to_owned()), true);
        self.touched_paths.insert(manifest_path.clone());
        Ok(())
    }
}
