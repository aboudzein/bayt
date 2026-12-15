//! Receipt-driven reverse uninstallation preserving user data and secrets by default.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::UninstallError;
use crate::host::{HostView, ServiceStatus};
use crate::plan::Action;
use crate::platform::HostPath;
use crate::receipt::{InstallReceipt, ManagedEntryKind};

/// Controls whether Plane 3 user data, configuration, state, and cache directories survive
/// uninstallation.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum UninstallMode {
    /// Remove all managed binaries, OS hooks, and the install receipt while keeping user data
    /// and secrets untouched (default).
    #[default]
    KeepData,
    /// Remove managed binaries, OS hooks, the install receipt, AND all Plane 3 user state
    /// directories recursively.
    PurgeAll,
}

/// Deterministic uninstall plan derived from an [`InstallReceipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallPlan {
    /// Selected uninstall mode.
    pub mode: UninstallMode,
    /// Ordered reverse teardown actions.
    pub actions: Vec<Action>,
    /// Plane 3 directories intentionally preserved (empty when [`UninstallMode::PurgeAll`]).
    pub preserved_dirs: Vec<HostPath>,
    /// Plane 3 directories scheduled for recursive deletion (empty when [`UninstallMode::KeepData`]).
    pub purged_dirs: Vec<HostPath>,
}

impl UninstallPlan {
    /// Returns `true` when zero actions are required.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    /// Number of actions in the plan.
    #[must_use]
    pub fn len(&self) -> usize {
        self.actions.len()
    }
}

/// Reads an [`InstallReceipt`] from `receipt_path` on `host` and builds an [`UninstallPlan`].
///
/// # Errors
///
/// Returns [`UninstallError::MissingReceipt`] when no receipt exists at `receipt_path`,
/// [`UninstallError::Receipt`] when the receipt is corrupt or unsupported, or
/// [`UninstallError::Host`] when inspecting the host fails.
pub fn plan_uninstall_from_path(
    receipt_path: &HostPath,
    host: &impl HostView,
    mode: UninstallMode,
) -> Result<UninstallPlan, UninstallError> {
    let Some(bytes) = host.read_file(receipt_path)? else {
        return Err(UninstallError::MissingReceipt {
            path: receipt_path.clone(),
        });
    };
    let text = std::str::from_utf8(&bytes).map_err(|err| crate::error::ReceiptError::Json {
        message: err.to_string(),
    })?;
    let receipt = InstallReceipt::from_json(text)?;
    plan_uninstall(&receipt, host, mode)
}

/// Builds a reverse teardown [`UninstallPlan`] strictly from `receipt`.
///
/// Under [`UninstallMode::KeepData`] (the default), every managed binary, service unit, slice,
/// native messaging manifest, CLI shim, URL handler, and `receipt.receipt_path` is removed while
/// Plane 3 user data, config, state, and cache directories remain untouched.
///
/// # Errors
///
/// Returns [`UninstallError::Host`] if inspecting `host` fails.
pub fn plan_uninstall(
    receipt: &InstallReceipt,
    host: &impl HostView,
    mode: UninstallMode,
) -> Result<UninstallPlan, UninstallError> {
    let mut actions = Vec::new();
    let mut removed_paths: BTreeSet<HostPath> = BTreeSet::new();

    collect_service_teardown(receipt, host, &mut actions);
    collect_nm_teardown(receipt, host, &mut removed_paths, &mut actions);
    collect_entry_teardown(receipt, host, &mut removed_paths, &mut actions)?;

    if host.exists(&receipt.receipt_path) {
        actions.push(Action::RemoveFile {
            path: receipt.receipt_path.clone(),
            description: "remove installation receipt".to_owned(),
        });
    }

    let (preserved_dirs, purged_dirs) = collect_state_dir_plan(receipt, host, mode, &mut actions);

    Ok(UninstallPlan {
        mode,
        actions,
        preserved_dirs,
        purged_dirs,
    })
}

fn collect_service_teardown(
    receipt: &InstallReceipt,
    host: &impl HostView,
    actions: &mut Vec<Action>,
) {
    for svc in receipt.services.iter().rev() {
        if host.service_status(&svc.unit_name) == ServiceStatus::Running {
            actions.push(Action::StopService {
                unit_name: svc.unit_name.clone(),
            });
        }
        if host.is_service_enabled(&svc.unit_name) {
            actions.push(Action::DisableService {
                unit_name: svc.unit_name.clone(),
            });
        }
    }
}

fn collect_nm_teardown(
    receipt: &InstallReceipt,
    host: &impl HostView,
    removed_paths: &mut BTreeSet<HostPath>,
    actions: &mut Vec<Action>,
) {
    for nm in receipt.native_messaging.iter().rev() {
        if host.native_messaging_registered(nm.browser, &nm.host_name)
            || host.exists(&nm.manifest_path)
        {
            removed_paths.insert(nm.manifest_path.clone());
            actions.push(Action::UnregisterNativeMessaging {
                browser: nm.browser,
                host_name: nm.host_name.clone(),
                manifest_path: nm.manifest_path.clone(),
            });
        }
    }
}

fn collect_entry_teardown(
    receipt: &InstallReceipt,
    host: &impl HostView,
    removed_paths: &mut BTreeSet<HostPath>,
    actions: &mut Vec<Action>,
) -> Result<(), UninstallError> {
    // Remove Plane 2 OS hooks before Plane 1 binaries.
    let hook_entries = receipt
        .entries
        .iter()
        .filter(|entry| entry.kind != ManagedEntryKind::Binary)
        .rev();
    let binary_entries = receipt
        .entries
        .iter()
        .filter(|entry| entry.kind == ManagedEntryKind::Binary)
        .rev();

    for entry in hook_entries.chain(binary_entries) {
        if removed_paths.contains(&entry.path) || !host.exists(&entry.path) {
            continue;
        }
        removed_paths.insert(entry.path.clone());
        match entry.kind {
            ManagedEntryKind::CliShim => {
                if host.read_symlink(&entry.path)?.is_some() {
                    actions.push(Action::RemoveSymlink {
                        link_path: entry.path.clone(),
                        description: format!("remove managed CLI shim `{}`", entry.path),
                    });
                } else {
                    actions.push(Action::RemoveFile {
                        path: entry.path.clone(),
                        description: format!("remove managed CLI shim path `{}`", entry.path),
                    });
                }
            }
            ManagedEntryKind::Binary
            | ManagedEntryKind::ServiceUnit
            | ManagedEntryKind::ServiceSlice
            | ManagedEntryKind::NativeMessagingManifest
            | ManagedEntryKind::UrlSchemeHandler => {
                actions.push(Action::RemoveFile {
                    path: entry.path.clone(),
                    description: format!("remove managed `{}`", entry.path),
                });
            }
        }
    }
    Ok(())
}

fn collect_state_dir_plan(
    receipt: &InstallReceipt,
    host: &impl HostView,
    mode: UninstallMode,
    actions: &mut Vec<Action>,
) -> (Vec<HostPath>, Vec<HostPath>) {
    let mut preserved_dirs = Vec::new();
    let mut purged_dirs = Vec::new();

    match mode {
        UninstallMode::KeepData => {
            for dir in [
                &receipt.state_dirs.data_dir,
                &receipt.state_dirs.config_dir,
                &receipt.state_dirs.state_dir,
                &receipt.state_dirs.cache_dir,
            ] {
                if !preserved_dirs.contains(dir) {
                    preserved_dirs.push(dir.clone());
                }
            }
        }
        UninstallMode::PurgeAll => {
            let state_dirs = [
                &receipt.state_dirs.cache_dir,
                &receipt.state_dirs.state_dir,
                &receipt.state_dirs.config_dir,
                &receipt.state_dirs.data_dir,
            ];
            let mut candidates: Vec<HostPath> = Vec::new();
            for dir in state_dirs {
                if !candidates.contains(dir) {
                    candidates.push(dir.clone());
                }
            }
            candidates.sort_by(|a, b| {
                b.as_str()
                    .len()
                    .cmp(&a.as_str().len())
                    .then_with(|| a.cmp(b))
            });

            for dir in candidates {
                if host.exists(&dir) {
                    purged_dirs.push(dir.clone());
                    actions.push(Action::RemoveDir {
                        path: dir.clone(),
                        recursive: true,
                        description: format!("purge user state directory `{dir}`"),
                    });
                }
            }
        }
    }

    (preserved_dirs, purged_dirs)
}
