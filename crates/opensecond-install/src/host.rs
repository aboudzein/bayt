//! Host abstraction (`HostView` and `HostExecutor`) plus deterministic in-memory `FakeHost`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::HostError;
use crate::hash::ContentHash;
use crate::plan::Action;
use crate::platform::{Browser, FileMode, HostPath};
use crate::spec::{FileContent, normalize_unit_token};

/// Observed lifecycle state of a supervisor service unit on the host.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ServiceStatus {
    /// No unit definition or registration exists.
    NotInstalled,
    /// Unit exists but is not currently running.
    InstalledStopped,
    /// Unit is active and running.
    Running,
    /// Unit exists in a failed state.
    Failed {
        /// Diagnostic failure detail.
        reason: String,
    },
}

/// Read-only view of a target host used by pure planners (`reconcile`, `doctor`, `migrate`,
/// `uninstall`).
pub trait HostView {
    /// Reads the raw bytes of a regular file, or `Ok(None)` if it does not exist as a regular
    /// file.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if reading fails.
    fn read_file(&self, path: &HostPath) -> Result<Option<Vec<u8>>, HostError>;

    /// Returns the SHA-256 digest of a regular file, or `Ok(None)` if absent.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if hashing fails.
    fn file_hash(&self, path: &HostPath) -> Result<Option<ContentHash>, HostError> {
        Ok(self.read_file(path)?.map(|bytes| ContentHash::of(&bytes)))
    }

    /// Returns the POSIX permission profile of a regular file, or `Ok(None)` if unavailable or
    /// absent.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if inspecting metadata fails.
    fn file_mode(&self, path: &HostPath) -> Result<Option<FileMode>, HostError>;

    /// Reads a symbolic link's raw destination string/path, or `Ok(None)` if `path` is not a
    /// symlink.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if reading the symlink fails.
    fn read_symlink(&self, path: &HostPath) -> Result<Option<HostPath>, HostError>;

    /// Returns whether an entry exists at `path` (without following broken symlinks, so a
    /// dangling symlink returns `true`).
    fn exists(&self, path: &HostPath) -> bool;

    /// Returns whether `path` exists as a directory.
    fn is_dir(&self, path: &HostPath) -> bool;

    /// Lists direct child paths inside directory `dir` in deterministic sorted order.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::NotADirectory`] if `dir` exists and is not a directory.
    fn list_dir(&self, dir: &HostPath) -> Result<Vec<HostPath>, HostError>;

    /// Returns the runtime status of `unit_name`.
    fn service_status(&self, unit_name: &str) -> ServiceStatus;

    /// Returns whether `unit_name` is configured to start automatically.
    fn is_service_enabled(&self, unit_name: &str) -> bool;

    /// Lists all service unit names currently known/installed on the host.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if querying the service manager fails.
    fn list_installed_services(&self) -> Result<Vec<String>, HostError>;

    /// Returns whether `host_name` is registered for `browser`.
    fn native_messaging_registered(&self, browser: Browser, host_name: &str) -> bool;

    /// Evaluates whether the installed service `unit_name` passes a post-install health check.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if probing service health fails catastrophically.
    fn health_check(&self, unit_name: &str) -> Result<bool, HostError>;
}

/// Mutable host executor capable of applying planned lifecycle [`Action`] values.
pub trait HostExecutor: HostView {
    /// Applies a single lifecycle action to the host.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if the action cannot be completed.
    fn apply_action(&mut self, action: &Action) -> Result<(), HostError>;
}

/// Stored regular file inside [`FakeHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeFile {
    /// File byte contents.
    pub bytes: Vec<u8>,
    /// File permission profile.
    pub mode: FileMode,
}

/// Stored service record inside [`FakeHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeService {
    /// Normalized service unit identifier.
    pub unit_name: String,
    /// Path to the service unit file, if recorded.
    pub unit_path: Option<HostPath>,
    /// Whether the service is enabled.
    pub enabled: bool,
    /// Current runtime status.
    pub status: ServiceStatus,
}

/// Deterministic in-memory [`HostView`] and [`HostExecutor`] for unit tests, property tests,
/// dry-run previews, and walkthroughs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FakeHost {
    files: BTreeMap<HostPath, FakeFile>,
    symlinks: BTreeMap<HostPath, HostPath>,
    dirs: BTreeMap<HostPath, FileMode>,
    services: BTreeMap<String, FakeService>,
    native_messaging: BTreeMap<(Browser, String), HostPath>,
    health_failures: BTreeMap<String, String>,
    applied_actions: Vec<Action>,
}

impl FakeHost {
    /// Creates an empty host with no files, directories, symlinks, or services.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds a regular file and its ancestor directories.
    pub fn seed_file(&mut self, path: HostPath, bytes: impl Into<Vec<u8>>, mode: FileMode) {
        self.ensure_ancestors(&path);
        self.symlinks.remove(&path);
        self.files.insert(
            path,
            FakeFile {
                bytes: bytes.into(),
                mode,
            },
        );
    }

    /// Seeds a symbolic link and its ancestor directories.
    pub fn seed_symlink(&mut self, link_path: HostPath, target: HostPath) {
        self.ensure_ancestors(&link_path);
        self.files.remove(&link_path);
        self.symlinks.insert(link_path, target);
    }

    /// Seeds a directory and its ancestor directories.
    pub fn seed_dir(&mut self, path: HostPath, mode: FileMode) {
        self.ensure_ancestors(&path);
        self.dirs.insert(path, mode);
    }

    /// Seeds a service unit record.
    pub fn seed_service(
        &mut self,
        unit_name: &str,
        unit_path: Option<HostPath>,
        enabled: bool,
        status: ServiceStatus,
    ) {
        let key = normalize_unit_token(unit_name);
        self.services.insert(
            key.clone(),
            FakeService {
                unit_name: key,
                unit_path,
                enabled,
                status,
            },
        );
    }

    /// Forces `health_check(unit_name)` to return `Ok(false)` until cleared.
    pub fn set_health_check_failure(&mut self, unit_name: &str, reason: impl Into<String>) {
        self.health_failures
            .insert(normalize_unit_token(unit_name), reason.into());
    }

    /// Clears any forced health-check failure for `unit_name`.
    pub fn clear_health_check_failure(&mut self, unit_name: &str) {
        self.health_failures
            .remove(&normalize_unit_token(unit_name));
    }

    /// Returns all regular files currently stored on the fake host.
    #[must_use]
    pub fn files(&self) -> &BTreeMap<HostPath, FakeFile> {
        &self.files
    }

    /// Returns all symlinks currently stored on the fake host.
    #[must_use]
    pub fn symlinks(&self) -> &BTreeMap<HostPath, HostPath> {
        &self.symlinks
    }

    /// Returns all directories currently stored on the fake host.
    #[must_use]
    pub fn dirs(&self) -> &BTreeMap<HostPath, FileMode> {
        &self.dirs
    }

    /// Returns all service records currently stored on the fake host.
    #[must_use]
    pub fn services(&self) -> &BTreeMap<String, FakeService> {
        &self.services
    }

    /// Returns all registered Native Messaging pairs.
    #[must_use]
    pub fn native_messaging(&self) -> &BTreeMap<(Browser, String), HostPath> {
        &self.native_messaging
    }

    /// Returns every action applied to this fake host in execution order.
    #[must_use]
    pub fn applied_actions(&self) -> &[Action] {
        &self.applied_actions
    }

    /// Clears the recorded action log without changing host state.
    pub fn clear_applied_actions(&mut self) {
        self.applied_actions.clear();
    }

    fn ensure_ancestors(&mut self, path: &HostPath) {
        let mut cur = path.parent();
        while let Some(dir) = cur {
            self.dirs.entry(dir.clone()).or_insert(FileMode::Regular);
            cur = dir.parent();
        }
    }

    fn resolve_content(
        &self,
        target: &HostPath,
        content: &FileContent,
        expected: ContentHash,
    ) -> Result<Vec<u8>, HostError> {
        match content {
            FileContent::Inline { bytes } => {
                let actual = ContentHash::of(bytes);
                if actual != expected {
                    return Err(HostError::HashMismatch {
                        path: target.clone(),
                        expected: expected.to_hex(),
                        actual: actual.to_hex(),
                    });
                }
                Ok(bytes.clone())
            }
            FileContent::CopyFrom { source, sha256 } => {
                let Some(file) = self.files.get(source) else {
                    return Err(HostError::MissingSource {
                        path: source.clone(),
                    });
                };
                let actual = ContentHash::of(&file.bytes);
                if actual != *sha256 || actual != expected {
                    return Err(HostError::HashMismatch {
                        path: source.clone(),
                        expected: expected.to_hex(),
                        actual: actual.to_hex(),
                    });
                }
                Ok(file.bytes.clone())
            }
        }
    }
}

impl HostView for FakeHost {
    fn read_file(&self, path: &HostPath) -> Result<Option<Vec<u8>>, HostError> {
        Ok(self.files.get(path).map(|file| file.bytes.clone()))
    }

    fn file_mode(&self, path: &HostPath) -> Result<Option<FileMode>, HostError> {
        Ok(self.files.get(path).map(|file| file.mode))
    }

    fn read_symlink(&self, path: &HostPath) -> Result<Option<HostPath>, HostError> {
        Ok(self.symlinks.get(path).cloned())
    }

    fn exists(&self, path: &HostPath) -> bool {
        self.files.contains_key(path)
            || self.symlinks.contains_key(path)
            || self.dirs.contains_key(path)
    }

    fn is_dir(&self, path: &HostPath) -> bool {
        self.dirs.contains_key(path)
    }

    fn list_dir(&self, dir: &HostPath) -> Result<Vec<HostPath>, HostError> {
        if self.files.contains_key(dir) || self.symlinks.contains_key(dir) {
            return Err(HostError::NotADirectory { path: dir.clone() });
        }
        if !self.dirs.contains_key(dir) {
            return Ok(Vec::new());
        }
        let mut children = BTreeSet::new();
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
        self.services
            .get(&key)
            .map_or(ServiceStatus::NotInstalled, |svc| svc.status.clone())
    }

    fn is_service_enabled(&self, unit_name: &str) -> bool {
        let key = normalize_unit_token(unit_name);
        self.services.get(&key).is_some_and(|svc| svc.enabled)
    }

    fn list_installed_services(&self) -> Result<Vec<String>, HostError> {
        Ok(self
            .services
            .values()
            .filter(|svc| {
                svc.status != ServiceStatus::NotInstalled || svc.enabled || svc.unit_path.is_some()
            })
            .map(|svc| svc.unit_name.clone())
            .collect())
    }

    fn native_messaging_registered(&self, browser: Browser, host_name: &str) -> bool {
        self.native_messaging
            .get(&(browser, host_name.to_owned()))
            .is_some_and(|path| self.files.contains_key(path))
    }

    fn health_check(&self, unit_name: &str) -> Result<bool, HostError> {
        let key = normalize_unit_token(unit_name);
        if self.health_failures.contains_key(&key) {
            return Ok(false);
        }
        Ok(self.service_status(&key) == ServiceStatus::Running)
    }
}

impl HostExecutor for FakeHost {
    fn apply_action(&mut self, action: &Action) -> Result<(), HostError> {
        self.execute_action(action)?;
        self.applied_actions.push(action.clone());
        Ok(())
    }
}

impl FakeHost {
    fn execute_action(&mut self, action: &Action) -> Result<(), HostError> {
        match action {
            Action::EnsureDir { path, mode } => {
                if self.files.contains_key(path) || self.symlinks.contains_key(path) {
                    return Err(HostError::NotADirectory { path: path.clone() });
                }
                self.ensure_ancestors(path);
                self.dirs.insert(path.clone(), *mode);
            }
            Action::WriteFile {
                path,
                content,
                mode,
                sha256,
                ..
            } => self.apply_write_file(path, content, *mode, *sha256)?,
            Action::RemoveFile { path, .. } => self.apply_remove_file(path),
            Action::RemoveDir {
                path, recursive, ..
            } => self.apply_remove_dir(path, *recursive)?,
            Action::CreateSymlink {
                link_path, target, ..
            } => self.apply_create_symlink(link_path, target)?,
            Action::RemoveSymlink { link_path, .. } => {
                self.symlinks.remove(link_path);
            }
            Action::EnableService {
                unit_name,
                unit_path,
            } => {
                let key = normalize_unit_token(unit_name);
                self.services.insert(
                    key.clone(),
                    FakeService {
                        unit_name: key,
                        unit_path: Some(unit_path.clone()),
                        enabled: true,
                        status: ServiceStatus::Running,
                    },
                );
            }
            Action::DisableService { unit_name } => {
                let key = normalize_unit_token(unit_name);
                if let Some(svc) = self.services.get_mut(&key) {
                    svc.enabled = false;
                }
            }
            Action::StopService { unit_name } => {
                let key = normalize_unit_token(unit_name);
                if let Some(svc) = self.services.get_mut(&key)
                    && svc.status != ServiceStatus::NotInstalled
                {
                    svc.status = ServiceStatus::InstalledStopped;
                }
            }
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
                self.native_messaging.remove(&(*browser, host_name.clone()));
                self.files.remove(manifest_path);
            }
            Action::RetireLegacyUnit {
                unit_name,
                unit_path,
            } => {
                let key = normalize_unit_token(unit_name);
                self.services.remove(&key);
                if let Some(path) = unit_path {
                    self.files.remove(path);
                    self.symlinks.remove(path);
                }
            }
        }
        Ok(())
    }

    fn apply_write_file(
        &mut self,
        path: &HostPath,
        content: &FileContent,
        mode: FileMode,
        sha256: ContentHash,
    ) -> Result<(), HostError> {
        if self.dirs.contains_key(path) {
            return Err(HostError::Io {
                operation: "write_file",
                target: path.to_string(),
                message: "target path is an existing directory".to_owned(),
            });
        }
        let bytes = self.resolve_content(path, content, sha256)?;
        self.ensure_ancestors(path);
        self.symlinks.remove(path);
        self.files.insert(path.clone(), FakeFile { bytes, mode });
        Ok(())
    }

    fn apply_create_symlink(
        &mut self,
        link_path: &HostPath,
        target: &HostPath,
    ) -> Result<(), HostError> {
        if self.dirs.contains_key(link_path) {
            return Err(HostError::Io {
                operation: "create_symlink",
                target: link_path.to_string(),
                message: "target path is an existing directory".to_owned(),
            });
        }
        self.ensure_ancestors(link_path);
        self.files.remove(link_path);
        self.symlinks.insert(link_path.clone(), target.clone());
        Ok(())
    }

    fn apply_register_nm(
        &mut self,
        browser: Browser,
        host_name: &str,
        manifest_path: &HostPath,
        content: &FileContent,
        sha256: ContentHash,
    ) -> Result<(), HostError> {
        let bytes = self.resolve_content(manifest_path, content, sha256)?;
        self.ensure_ancestors(manifest_path);
        self.symlinks.remove(manifest_path);
        self.files.insert(
            manifest_path.clone(),
            FakeFile {
                bytes,
                mode: FileMode::Regular,
            },
        );
        self.native_messaging
            .insert((browser, host_name.to_owned()), manifest_path.clone());
        Ok(())
    }

    fn apply_remove_file(&mut self, path: &HostPath) {
        self.files.remove(path);
        self.services.retain(|_, svc| {
            !(svc.unit_path.as_ref() == Some(path)
                && !svc.enabled
                && svc.status != ServiceStatus::Running)
        });
    }

    fn apply_remove_dir(&mut self, path: &HostPath, recursive: bool) -> Result<(), HostError> {
        if recursive {
            self.files.retain(|p, _| !p.starts_with_dir(path));
            self.symlinks.retain(|p, _| !p.starts_with_dir(path));
            self.dirs.retain(|p, _| !p.starts_with_dir(path));
            self.native_messaging
                .retain(|_, manifest| !manifest.starts_with_dir(path));
            return Ok(());
        }
        let has_children = self
            .files
            .keys()
            .chain(self.symlinks.keys())
            .chain(self.dirs.keys())
            .any(|p| p != path && p.starts_with_dir(path));
        if has_children {
            return Err(HostError::Io {
                operation: "remove_dir",
                target: path.to_string(),
                message: "directory is not empty".to_owned(),
            });
        }
        self.dirs.remove(path);
        Ok(())
    }
}
