//! Read-only host diagnostics (`doctor`) checking drift, missing units, broken symlinks,
//! orphaned legacy hooks, and unmanaged path conflicts.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::PlanError;
use crate::hash::ContentHash;
use crate::host::{HostView, ServiceStatus};
use crate::plan::{DesiredFile, DesiredModel, build_desired_model};
use crate::platform::{Browser, FileMode, HostPath};
use crate::receipt::{InstallReceipt, ManagedEntryKind};
use crate::spec::{AppSpec, Plane, normalize_unit_token};

/// Diagnostic severity classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Fatal drift or missing required artifact; [`DoctorReport::is_healthy`] is `false`.
    Error,
    /// Non-fatal clutter such as orphaned legacy units or paths.
    Warning,
    /// Informational note.
    Info,
}

/// Specific defect detected for a managed symbolic link.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum BrokenSymlinkReason {
    /// Symlink exists and points to the expected destination, but that target does not exist.
    MissingTarget,
    /// Symlink points to a different target than specified.
    WrongTarget {
        /// Expected destination path.
        expected: HostPath,
    },
    /// Path exists as a regular file or directory instead of a symlink.
    NotASymlink,
}

/// Typed diagnostic emitted by [`doctor`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DiagnosticKind {
    /// `install-receipt.json` is absent.
    MissingReceipt {
        /// Expected receipt path.
        path: HostPath,
    },
    /// `install-receipt.json` exists but cannot be parsed or has an unsupported schema version.
    CorruptReceipt {
        /// Receipt path.
        path: HostPath,
        /// Parse or validation error message.
        message: String,
    },
    /// A managed binary, manifest, slice, symlink, or URL handler is absent.
    MissingFile {
        /// Missing artifact path.
        path: HostPath,
        /// Architectural plane owning the artifact.
        plane: Plane,
        /// Entry kind.
        entry_kind: ManagedEntryKind,
    },
    /// A managed file's SHA-256 content differs from the desired specification.
    DriftedFile {
        /// Drifted file path.
        path: HostPath,
        /// Expected SHA-256 digest.
        expected: ContentHash,
        /// Observed SHA-256 digest.
        actual: ContentHash,
    },
    /// A managed file's permission mode differs from the desired specification.
    DriftedMode {
        /// File path.
        path: HostPath,
        /// Expected permission profile.
        expected: FileMode,
        /// Observed permission profile.
        actual: FileMode,
    },
    /// The supervisor service definition file is absent.
    MissingUnit {
        /// Service unit identifier.
        unit_name: String,
        /// Expected unit definition path.
        unit_path: HostPath,
    },
    /// Supervisor service is not enabled for automatic startup.
    ServiceNotEnabled {
        /// Service unit identifier.
        unit_name: String,
    },
    /// Supervisor service is not currently running.
    ServiceNotRunning {
        /// Service unit identifier.
        unit_name: String,
        /// Observed service status.
        status: ServiceStatus,
    },
    /// A declared legacy unit is still present or enabled on the host.
    OrphanedLegacyUnit {
        /// Legacy unit name.
        unit_name: String,
        /// Optional legacy unit file path.
        unit_path: Option<HostPath>,
    },
    /// A declared legacy file or symlink still exists on the host.
    OrphanedLegacyPath {
        /// Legacy path still present.
        path: HostPath,
    },
    /// A managed target path exists on the host without being tracked by the receipt.
    UnmanagedPathConflict {
        /// Conflicting path.
        path: HostPath,
    },
    /// A managed symlink is broken, misdirected, or replaced by a non-symlink.
    BrokenSymlink {
        /// Symlink location.
        link_path: HostPath,
        /// Specific defect.
        reason: BrokenSymlinkReason,
    },
    /// A browser Native Messaging host registration is missing or unreadable.
    MissingNativeMessaging {
        /// Target browser.
        browser: Browser,
        /// Native messaging host identifier.
        host_name: String,
        /// Expected manifest path.
        manifest_path: HostPath,
    },
    /// A required Plane 3 directory does not exist.
    MissingStateDir {
        /// Missing directory path.
        path: HostPath,
    },
}

/// One diagnostic finding produced by [`doctor`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Severity level.
    pub severity: Severity,
    /// Structured finding variant.
    pub kind: DiagnosticKind,
    /// Human-readable diagnostic summary.
    pub message: String,
}

/// Complete report produced by [`doctor`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Ordered findings detected on the host.
    pub diagnostics: Vec<Diagnostic>,
}

impl DoctorReport {
    /// Returns `true` when there are zero [`Severity::Error`] findings.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        !self
            .diagnostics
            .iter()
            .any(|diag| diag.severity == Severity::Error)
    }

    /// Returns `true` when there are zero diagnostics of any severity.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.diagnostics.is_empty()
    }

    /// Returns all error-severity diagnostics.
    #[must_use]
    pub fn errors(&self) -> Vec<&Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|diag| diag.severity == Severity::Error)
            .collect()
    }

    /// Returns all warning-severity diagnostics.
    #[must_use]
    pub fn warnings(&self) -> Vec<&Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|diag| diag.severity == Severity::Warning)
            .collect()
    }
}

/// Inspects `host` against `spec` without making any changes and returns a [`DoctorReport`].
///
/// # Errors
///
/// Returns [`PlanError`] if `spec` fails validation or inspecting the host fails.
pub fn doctor(spec: &AppSpec, host: &impl HostView) -> Result<DoctorReport, PlanError> {
    let desired = build_desired_model(spec, 0)?;
    let mut diagnostics = Vec::new();

    let receipt = inspect_receipt(&spec.receipt_path, host, &mut diagnostics)?;
    inspect_files(&desired, receipt.as_ref(), host, &mut diagnostics)?;
    inspect_symlinks(&desired, receipt.as_ref(), host, &mut diagnostics)?;
    inspect_service(&desired, host, &mut diagnostics);
    inspect_native_messaging(&desired, host, &mut diagnostics);
    inspect_state_dirs(spec, host, &mut diagnostics);
    inspect_legacy(spec, host, &mut diagnostics);

    Ok(DoctorReport { diagnostics })
}

fn inspect_receipt(
    receipt_path: &HostPath,
    host: &impl HostView,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Option<InstallReceipt>, PlanError> {
    let Some(bytes) = host.read_file(receipt_path)? else {
        diagnostics.push(Diagnostic {
            severity: Severity::Error,
            kind: DiagnosticKind::MissingReceipt {
                path: receipt_path.clone(),
            },
            message: format!("install receipt is missing at `{receipt_path}`"),
        });
        return Ok(None);
    };
    let text = match std::str::from_utf8(&bytes) {
        Ok(text) => text,
        Err(err) => {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                kind: DiagnosticKind::CorruptReceipt {
                    path: receipt_path.clone(),
                    message: err.to_string(),
                },
                message: format!("install receipt `{receipt_path}` is not UTF-8: {err}"),
            });
            return Ok(None);
        }
    };
    match InstallReceipt::from_json(text) {
        Ok(receipt) => Ok(Some(receipt)),
        Err(err) => {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                kind: DiagnosticKind::CorruptReceipt {
                    path: receipt_path.clone(),
                    message: err.to_string(),
                },
                message: format!("install receipt `{receipt_path}` is invalid: {err}"),
            });
            Ok(None)
        }
    }
}

fn inspect_files(
    desired: &DesiredModel,
    receipt: Option<&InstallReceipt>,
    host: &impl HostView,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), PlanError> {
    for file in &desired.files {
        if !host.exists(&file.path) {
            if file.kind == ManagedEntryKind::ServiceUnit
                && let Some(svc) = &desired.service
            {
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    kind: DiagnosticKind::MissingUnit {
                        unit_name: svc.unit_name.clone(),
                        unit_path: file.path.clone(),
                    },
                    message: format!("service unit file missing at `{}`", file.path),
                });
            } else {
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    kind: DiagnosticKind::MissingFile {
                        path: file.path.clone(),
                        plane: file.plane,
                        entry_kind: file.kind,
                    },
                    message: format!("managed file missing at `{}`", file.path),
                });
            }
            continue;
        }

        check_unmanaged_conflict(&file.path, receipt, diagnostics);
        check_file_hash_and_mode(file, host, diagnostics)?;
    }

    for nm in &desired.native_messaging {
        if !host.exists(&nm.manifest_path) {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                kind: DiagnosticKind::MissingFile {
                    path: nm.manifest_path.clone(),
                    plane: Plane::Hooks,
                    entry_kind: ManagedEntryKind::NativeMessagingManifest,
                },
                message: format!(
                    "native messaging manifest missing at `{}`",
                    nm.manifest_path
                ),
            });
            continue;
        }
        check_unmanaged_conflict(&nm.manifest_path, receipt, diagnostics);
        if let Some(actual_hash) = host.file_hash(&nm.manifest_path)?
            && actual_hash != nm.sha256
        {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                kind: DiagnosticKind::DriftedFile {
                    path: nm.manifest_path.clone(),
                    expected: nm.sha256,
                    actual: actual_hash,
                },
                message: format!(
                    "native messaging manifest `{}` drifted from desired hash",
                    nm.manifest_path
                ),
            });
        }
    }

    Ok(())
}

fn check_file_hash_and_mode(
    file: &DesiredFile,
    host: &impl HostView,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), PlanError> {
    if host.read_symlink(&file.path)?.is_some() || host.is_dir(&file.path) {
        diagnostics.push(Diagnostic {
            severity: Severity::Error,
            kind: DiagnosticKind::UnmanagedPathConflict {
                path: file.path.clone(),
            },
            message: format!(
                "expected regular file at `{}` but found symlink or directory",
                file.path
            ),
        });
        return Ok(());
    }
    if let Some(actual_hash) = host.file_hash(&file.path)?
        && actual_hash != file.sha256
    {
        diagnostics.push(Diagnostic {
            severity: Severity::Error,
            kind: DiagnosticKind::DriftedFile {
                path: file.path.clone(),
                expected: file.sha256,
                actual: actual_hash,
            },
            message: format!(
                "file `{}` content hash {} differs from expected {}",
                file.path, actual_hash, file.sha256
            ),
        });
    }
    if let Some(actual_mode) = host.file_mode(&file.path)?
        && actual_mode != file.mode
    {
        diagnostics.push(Diagnostic {
            severity: Severity::Error,
            kind: DiagnosticKind::DriftedMode {
                path: file.path.clone(),
                expected: file.mode,
                actual: actual_mode,
            },
            message: format!(
                "file `{}` mode {} differs from expected {}",
                file.path, actual_mode, file.mode
            ),
        });
    }
    Ok(())
}

fn inspect_symlinks(
    desired: &DesiredModel,
    receipt: Option<&InstallReceipt>,
    host: &impl HostView,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), PlanError> {
    for shim in &desired.symlinks {
        if !host.exists(&shim.link_path) {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                kind: DiagnosticKind::MissingFile {
                    path: shim.link_path.clone(),
                    plane: Plane::Hooks,
                    entry_kind: ManagedEntryKind::CliShim,
                },
                message: format!("CLI shim symlink missing at `{}`", shim.link_path),
            });
            continue;
        }
        check_unmanaged_conflict(&shim.link_path, receipt, diagnostics);

        match host.read_symlink(&shim.link_path)? {
            None => {
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    kind: DiagnosticKind::BrokenSymlink {
                        link_path: shim.link_path.clone(),
                        reason: BrokenSymlinkReason::NotASymlink,
                    },
                    message: format!("path `{}` is not a symbolic link", shim.link_path),
                });
            }
            Some(actual_target) if actual_target != shim.target => {
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    kind: DiagnosticKind::BrokenSymlink {
                        link_path: shim.link_path.clone(),
                        reason: BrokenSymlinkReason::WrongTarget {
                            expected: shim.target.clone(),
                        },
                    },
                    message: format!(
                        "symlink `{}` points to `{actual_target}` instead of `{}`",
                        shim.link_path, shim.target
                    ),
                });
            }
            Some(actual_target) => {
                if !host.exists(&actual_target) {
                    diagnostics.push(Diagnostic {
                        severity: Severity::Error,
                        kind: DiagnosticKind::BrokenSymlink {
                            link_path: shim.link_path.clone(),
                            reason: BrokenSymlinkReason::MissingTarget,
                        },
                        message: format!(
                            "symlink `{}` points to missing target `{actual_target}`",
                            shim.link_path
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

fn inspect_service(
    desired: &DesiredModel,
    host: &impl HostView,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some(svc) = &desired.service else {
        return;
    };
    if !host.is_service_enabled(&svc.unit_name) {
        diagnostics.push(Diagnostic {
            severity: Severity::Error,
            kind: DiagnosticKind::ServiceNotEnabled {
                unit_name: svc.unit_name.clone(),
            },
            message: format!("service `{}` is not enabled", svc.unit_name),
        });
    }
    let status = host.service_status(&svc.unit_name);
    if status != ServiceStatus::Running {
        diagnostics.push(Diagnostic {
            severity: Severity::Error,
            kind: DiagnosticKind::ServiceNotRunning {
                unit_name: svc.unit_name.clone(),
                status,
            },
            message: format!("service `{}` is not running", svc.unit_name),
        });
    }
}

fn inspect_native_messaging(
    desired: &DesiredModel,
    host: &impl HostView,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for nm in &desired.native_messaging {
        if !host.native_messaging_registered(nm.browser, &nm.host_name) {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                kind: DiagnosticKind::MissingNativeMessaging {
                    browser: nm.browser,
                    host_name: nm.host_name.clone(),
                    manifest_path: nm.manifest_path.clone(),
                },
                message: format!(
                    "native messaging host `{}` is not registered for {}",
                    nm.host_name, nm.browser
                ),
            });
        }
    }
}

fn inspect_state_dirs(spec: &AppSpec, host: &impl HostView, diagnostics: &mut Vec<Diagnostic>) {
    for dir in spec.state.all_dirs() {
        if !host.is_dir(dir) {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                kind: DiagnosticKind::MissingStateDir { path: dir.clone() },
                message: format!("state directory `{dir}` is missing"),
            });
        }
    }
}

fn inspect_legacy(spec: &AppSpec, host: &impl HostView, diagnostics: &mut Vec<Diagnostic>) {
    let installed_services: BTreeSet<String> = host
        .list_installed_services()
        .unwrap_or_default()
        .into_iter()
        .map(|s| normalize_unit_token(&s))
        .collect();

    for unit in &spec.hooks.legacy_units {
        let unit_id = normalize_unit_token(&unit.name);
        let service_present = installed_services.contains(&unit_id)
            || host.service_status(&unit.name) != ServiceStatus::NotInstalled
            || host.is_service_enabled(&unit.name);
        let file_present = unit.unit_path.as_ref().is_some_and(|p| host.exists(p));
        if service_present || file_present {
            diagnostics.push(Diagnostic {
                severity: Severity::Warning,
                kind: DiagnosticKind::OrphanedLegacyUnit {
                    unit_name: unit.name.clone(),
                    unit_path: unit.unit_path.clone(),
                },
                message: format!("legacy service unit `{}` is still present", unit.name),
            });
        }
    }

    for legacy in &spec.hooks.legacy_paths {
        if host.exists(&legacy.path) {
            diagnostics.push(Diagnostic {
                severity: Severity::Warning,
                kind: DiagnosticKind::OrphanedLegacyPath {
                    path: legacy.path.clone(),
                },
                message: format!(
                    "legacy path `{}` ({}) is still present",
                    legacy.path, legacy.description
                ),
            });
        }
    }
}

fn check_unmanaged_conflict(
    path: &HostPath,
    receipt: Option<&InstallReceipt>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if let Some(receipt) = receipt
        && !receipt.contains_path(path)
    {
        diagnostics.push(Diagnostic {
            severity: Severity::Error,
            kind: DiagnosticKind::UnmanagedPathConflict { path: path.clone() },
            message: format!("path `{path}` exists on host outside install receipt"),
        });
    }
}
