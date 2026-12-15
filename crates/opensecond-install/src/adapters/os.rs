//! Live operating-system [`HostView`] and [`HostExecutor`] implementation (`os` feature).
//!
//! Uses `std::fs` for atomic file materialization, POSIX permission profiles, symbolic links,
//! and directory traversal, and `std::process::Command` for `systemd --user` (Linux),
//! `launchctl` (macOS), and `schtasks`/`sc`/`reg` (Windows) when `manage_services` is enabled.

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::adapters::{native_messaging, systemd, windows};
use crate::error::HostError;
use crate::hash::ContentHash;
use crate::host::{HostExecutor, HostView, ServiceStatus};
use crate::plan::Action;
use crate::platform::{Browser, FileMode, HostPath, Platform};
use crate::spec::{FileContent, normalize_unit_token};

/// Configuration for [`OsHost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsHostConfig {
    /// Target platform conventions used when invoking service managers.
    pub platform: Platform,
    /// When `true`, invoke live service-management commands (`systemctl --user`, `launchctl`,
    /// `schtasks`/`sc`/`reg`). When `false`, perform real filesystem I/O while tracking service
    /// registrations in memory without mutating the user's live init system.
    pub manage_services: bool,
}

impl Default for OsHostConfig {
    fn default() -> Self {
        Self {
            platform: Platform::current(),
            manage_services: true,
        }
    }
}

/// Real filesystem and OS service-manager adapter implementing [`HostView`] and
/// [`HostExecutor`].
#[derive(Debug, Clone)]
pub struct OsHost {
    config: OsHostConfig,
    simulated_services: BTreeMap<String, (bool, ServiceStatus, Option<HostPath>)>,
    registered_manifests: BTreeMap<(Browser, String), HostPath>,
}

impl Default for OsHost {
    fn default() -> Self {
        Self::new()
    }
}

impl OsHost {
    /// Creates a live [`OsHost`] configured for the current platform with service management
    /// enabled.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(OsHostConfig::default())
    }

    /// Creates an [`OsHost`] that executes real filesystem operations (`std::fs`) while keeping
    /// service-manager state isolated in memory (useful for integration tests and staging).
    #[must_use]
    pub fn filesystem_only() -> Self {
        Self::with_config(OsHostConfig {
            platform: Platform::current(),
            manage_services: false,
        })
    }

    /// Creates an [`OsHost`] with an explicit [`OsHostConfig`].
    #[must_use]
    pub fn with_config(config: OsHostConfig) -> Self {
        Self {
            config,
            simulated_services: BTreeMap::new(),
            registered_manifests: BTreeMap::new(),
        }
    }

    /// Returns the configuration active on this [`OsHost`].
    #[must_use]
    pub const fn config(&self) -> OsHostConfig {
        self.config
    }

    fn resolve_bytes(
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
                let bytes = match fs::read(Path::new(source.as_str())) {
                    Ok(bytes) => bytes,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        return Err(HostError::MissingSource {
                            path: source.clone(),
                        });
                    }
                    Err(err) => {
                        return Err(io_err("read_source", source.as_str(), &err));
                    }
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

impl HostView for OsHost {
    fn read_file(&self, path: &HostPath) -> Result<Option<Vec<u8>>, HostError> {
        let std_path = Path::new(path.as_str());
        let meta = match fs::symlink_metadata(std_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(io_err("symlink_metadata", path.as_str(), &err)),
        };
        if !meta.file_type().is_file() {
            return Ok(None);
        }
        match fs::read(std_path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(io_err("read_file", path.as_str(), &err)),
        }
    }

    fn file_mode(&self, path: &HostPath) -> Result<Option<FileMode>, HostError> {
        let std_path = Path::new(path.as_str());
        let meta = match fs::symlink_metadata(std_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(io_err("symlink_metadata", path.as_str(), &err)),
        };
        if !meta.file_type().is_file() {
            return Ok(None);
        }
        #[cfg(unix)]
        {
            Ok(Some(platform_file_mode(&meta)))
        }
        #[cfg(not(unix))]
        {
            Ok(None)
        }
    }

    fn read_symlink(&self, path: &HostPath) -> Result<Option<HostPath>, HostError> {
        let std_path = Path::new(path.as_str());
        let meta = match fs::symlink_metadata(std_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(io_err("symlink_metadata", path.as_str(), &err)),
        };
        if !meta.file_type().is_symlink() {
            return Ok(None);
        }
        let target =
            fs::read_link(std_path).map_err(|err| io_err("read_link", path.as_str(), &err))?;
        let normalized = HostPath::from_std_path(&target).map_err(|err| HostError::Io {
            operation: "read_symlink",
            target: path.to_string(),
            message: err.to_string(),
        })?;
        Ok(Some(normalized))
    }

    fn exists(&self, path: &HostPath) -> bool {
        fs::symlink_metadata(Path::new(path.as_str())).is_ok()
    }

    fn is_dir(&self, path: &HostPath) -> bool {
        fs::symlink_metadata(Path::new(path.as_str())).is_ok_and(|meta| meta.file_type().is_dir())
    }

    fn list_dir(&self, dir: &HostPath) -> Result<Vec<HostPath>, HostError> {
        let std_dir = Path::new(dir.as_str());
        let meta = match fs::symlink_metadata(std_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(io_err("list_dir", dir.as_str(), &err)),
        };
        if !meta.file_type().is_dir() {
            return Err(HostError::NotADirectory { path: dir.clone() });
        }
        let entries =
            fs::read_dir(std_dir).map_err(|err| io_err("read_dir", dir.as_str(), &err))?;
        let mut children = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|err| io_err("read_dir_entry", dir.as_str(), &err))?;
            let child = HostPath::from_std_path(&entry.path()).map_err(|err| HostError::Io {
                operation: "list_dir",
                target: dir.to_string(),
                message: err.to_string(),
            })?;
            children.push(child);
        }
        children.sort();
        Ok(children)
    }

    fn service_status(&self, unit_name: &str) -> ServiceStatus {
        let key = normalize_unit_token(unit_name);
        if !self.config.manage_services {
            return self
                .simulated_services
                .get(&key)
                .map_or(ServiceStatus::NotInstalled, |(_, status, _)| status.clone());
        }
        query_os_service_status(self.config.platform, unit_name)
    }

    fn is_service_enabled(&self, unit_name: &str) -> bool {
        let key = normalize_unit_token(unit_name);
        if !self.config.manage_services {
            return self
                .simulated_services
                .get(&key)
                .is_some_and(|(enabled, _, _)| *enabled);
        }
        query_os_service_enabled(self.config.platform, unit_name)
    }

    fn list_installed_services(&self) -> Result<Vec<String>, HostError> {
        if !self.config.manage_services {
            return Ok(self
                .simulated_services
                .iter()
                .filter(|(_, (enabled, status, path))| {
                    *enabled || *status != ServiceStatus::NotInstalled || path.is_some()
                })
                .map(|(name, _)| name.clone())
                .collect());
        }
        Ok(list_os_installed_services(self.config.platform))
    }

    fn native_messaging_registered(&self, browser: Browser, host_name: &str) -> bool {
        if let Some(manifest_path) = self
            .registered_manifests
            .get(&(browser, host_name.to_owned()))
        {
            return self.exists(manifest_path);
        }
        if !self.config.manage_services {
            return false;
        }
        if self.config.platform == Platform::Windows {
            let key = native_messaging::windows_registry_key(browser, host_name);
            return run_command("reg", &["query", &key]).is_ok();
        }
        if let Some(home) = std::env::var_os("HOME")
            .and_then(|val| val.into_string().ok())
            .and_then(|s| HostPath::new(&s).ok())
            && let Ok(dir) =
                native_messaging::default_manifest_dir(self.config.platform, browser, &home)
            && let Ok(manifest) = native_messaging::manifest_path(&dir, host_name)
        {
            return self.exists(&manifest);
        }
        false
    }

    fn health_check(&self, unit_name: &str) -> Result<bool, HostError> {
        Ok(self.service_status(unit_name) == ServiceStatus::Running)
    }
}

impl HostExecutor for OsHost {
    fn apply_action(&mut self, action: &Action) -> Result<(), HostError> {
        match action {
            Action::EnsureDir { path, mode } => ensure_dir_real(path, *mode),
            Action::WriteFile {
                path,
                content,
                mode,
                sha256,
                ..
            } => {
                let bytes = Self::resolve_bytes(path, content, *sha256)?;
                write_file_atomic(path, &bytes, *mode)
            }
            Action::RemoveFile { path, .. } => {
                remove_file_if_exists(path)?;
                if !self.config.manage_services {
                    self.simulated_services
                        .retain(|_, (enabled, status, unit_path)| {
                            !(unit_path.as_ref() == Some(path)
                                && !*enabled
                                && *status != ServiceStatus::Running)
                        });
                }
                Ok(())
            }
            Action::RemoveDir {
                path, recursive, ..
            } => remove_dir_real(path, *recursive),
            Action::CreateSymlink {
                link_path, target, ..
            } => create_symlink_real(link_path, target),
            Action::RemoveSymlink { link_path, .. } => remove_symlink_if_exists(link_path),
            Action::EnableService {
                unit_name,
                unit_path,
            } => self.handle_enable_service(unit_name, unit_path),
            Action::DisableService { unit_name } => self.handle_disable_service(unit_name),
            Action::StopService { unit_name } => self.handle_stop_service(unit_name),
            Action::RegisterNativeMessaging {
                browser,
                host_name,
                manifest_path,
                content,
                sha256,
            } => self.handle_register_nm(*browser, host_name, manifest_path, content, *sha256),
            Action::UnregisterNativeMessaging {
                browser,
                host_name,
                manifest_path,
            } => self.handle_unregister_nm(*browser, host_name, manifest_path),
            Action::RetireLegacyUnit {
                unit_name,
                unit_path,
            } => self.handle_retire_legacy(unit_name, unit_path.as_ref()),
        }
    }
}

impl OsHost {
    fn handle_enable_service(
        &mut self,
        unit_name: &str,
        unit_path: &HostPath,
    ) -> Result<(), HostError> {
        if !self.config.manage_services {
            let key = normalize_unit_token(unit_name);
            self.simulated_services
                .insert(key, (true, ServiceStatus::Running, Some(unit_path.clone())));
            return Ok(());
        }
        enable_os_service(self.config.platform, unit_name, unit_path)
    }

    fn handle_disable_service(&mut self, unit_name: &str) -> Result<(), HostError> {
        if !self.config.manage_services {
            let key = normalize_unit_token(unit_name);
            if let Some((enabled, _, _)) = self.simulated_services.get_mut(&key) {
                *enabled = false;
            }
            return Ok(());
        }
        disable_os_service(self.config.platform, unit_name)
    }

    fn handle_stop_service(&mut self, unit_name: &str) -> Result<(), HostError> {
        if !self.config.manage_services {
            let key = normalize_unit_token(unit_name);
            if let Some((_, status, _)) = self.simulated_services.get_mut(&key)
                && *status != ServiceStatus::NotInstalled
            {
                *status = ServiceStatus::InstalledStopped;
            }
            return Ok(());
        }
        stop_os_service(self.config.platform, unit_name)
    }

    fn handle_register_nm(
        &mut self,
        browser: Browser,
        host_name: &str,
        manifest_path: &HostPath,
        content: &FileContent,
        sha256: ContentHash,
    ) -> Result<(), HostError> {
        let bytes = Self::resolve_bytes(manifest_path, content, sha256)?;
        write_file_atomic(manifest_path, &bytes, FileMode::Regular)?;
        if self.config.manage_services && self.config.platform == Platform::Windows {
            let reg_key = native_messaging::windows_registry_key(browser, host_name);
            run_command(
                "reg",
                &[
                    "add",
                    &reg_key,
                    "/ve",
                    "/t",
                    "REG_SZ",
                    "/d",
                    manifest_path.as_str(),
                    "/f",
                ],
            )?;
        }
        self.registered_manifests
            .insert((browser, host_name.to_owned()), manifest_path.clone());
        Ok(())
    }

    fn handle_unregister_nm(
        &mut self,
        browser: Browser,
        host_name: &str,
        manifest_path: &HostPath,
    ) -> Result<(), HostError> {
        self.registered_manifests
            .remove(&(browser, host_name.to_owned()));
        if self.config.manage_services && self.config.platform == Platform::Windows {
            let reg_key = native_messaging::windows_registry_key(browser, host_name);
            let _ = run_command("reg", &["delete", &reg_key, "/f"]);
        }
        remove_file_if_exists(manifest_path)
    }

    fn handle_retire_legacy(
        &mut self,
        unit_name: &str,
        unit_path: Option<&HostPath>,
    ) -> Result<(), HostError> {
        if self.config.manage_services {
            let _ = stop_os_service(self.config.platform, unit_name);
            let _ = disable_os_service(self.config.platform, unit_name);
        } else {
            self.simulated_services
                .remove(&normalize_unit_token(unit_name));
        }
        if let Some(path) = unit_path {
            remove_file_or_symlink_if_exists(path)?;
        }
        Ok(())
    }
}

fn ensure_dir_real(path: &HostPath, mode: FileMode) -> Result<(), HostError> {
    let std_path = Path::new(path.as_str());
    if let Ok(meta) = fs::symlink_metadata(std_path)
        && !meta.file_type().is_dir()
    {
        return Err(HostError::NotADirectory { path: path.clone() });
    }
    fs::create_dir_all(std_path).map_err(|err| io_err("ensure_dir", path.as_str(), &err))?;
    apply_dir_permissions(std_path, mode, path.as_str())
}

fn write_file_atomic(path: &HostPath, bytes: &[u8], mode: FileMode) -> Result<(), HostError> {
    let std_path = Path::new(path.as_str());
    if let Ok(meta) = fs::symlink_metadata(std_path) {
        if meta.file_type().is_dir() {
            return Err(HostError::Io {
                operation: "write_file",
                target: path.to_string(),
                message: "destination is an existing directory".to_owned(),
            });
        }
        if meta.file_type().is_symlink() {
            fs::remove_file(std_path)
                .map_err(|err| io_err("remove_symlink", path.as_str(), &err))?;
        }
    }
    let parent = std_path.parent().ok_or_else(|| HostError::Io {
        operation: "write_file",
        target: path.to_string(),
        message: "target path has no parent directory".to_owned(),
    })?;
    fs::create_dir_all(parent).map_err(|err| io_err("create_parent_dir", path.as_str(), &err))?;

    let file_name = std_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    if let Err(err) = fs::write(&tmp_path, bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err("write_temp_file", path.as_str(), &err));
    }
    if let Err(err) = apply_file_permissions(&tmp_path, mode, path.as_str()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, std_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err("rename_temp_file", path.as_str(), &err));
    }
    Ok(())
}

fn remove_file_if_exists(path: &HostPath) -> Result<(), HostError> {
    let std_path = Path::new(path.as_str());
    match fs::symlink_metadata(std_path) {
        Ok(meta) if meta.file_type().is_file() => {
            fs::remove_file(std_path).map_err(|err| io_err("remove_file", path.as_str(), &err))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err("remove_file", path.as_str(), &err)),
    }
}

fn remove_symlink_if_exists(link_path: &HostPath) -> Result<(), HostError> {
    let std_path = Path::new(link_path.as_str());
    match fs::symlink_metadata(std_path) {
        Ok(meta) if meta.file_type().is_symlink() => fs::remove_file(std_path)
            .map_err(|err| io_err("remove_symlink", link_path.as_str(), &err)),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err("remove_symlink", link_path.as_str(), &err)),
    }
}

fn remove_file_or_symlink_if_exists(path: &HostPath) -> Result<(), HostError> {
    let std_path = Path::new(path.as_str());
    match fs::symlink_metadata(std_path) {
        Ok(meta) if !meta.file_type().is_dir() => {
            fs::remove_file(std_path).map_err(|err| io_err("remove_entry", path.as_str(), &err))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err("remove_entry", path.as_str(), &err)),
    }
}

fn remove_dir_real(path: &HostPath, recursive: bool) -> Result<(), HostError> {
    let std_path = Path::new(path.as_str());
    match fs::symlink_metadata(std_path) {
        Ok(meta) if meta.file_type().is_dir() => {
            if recursive {
                fs::remove_dir_all(std_path)
                    .map_err(|err| io_err("remove_dir_all", path.as_str(), &err))
            } else {
                fs::remove_dir(std_path).map_err(|err| io_err("remove_dir", path.as_str(), &err))
            }
        }
        Ok(_) => Err(HostError::NotADirectory { path: path.clone() }),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err("remove_dir", path.as_str(), &err)),
    }
}

fn create_symlink_real(link_path: &HostPath, target: &HostPath) -> Result<(), HostError> {
    let std_link = Path::new(link_path.as_str());
    if let Ok(meta) = fs::symlink_metadata(std_link) {
        if meta.file_type().is_dir() {
            return Err(HostError::Io {
                operation: "create_symlink",
                target: link_path.to_string(),
                message: "destination is an existing directory".to_owned(),
            });
        }
        fs::remove_file(std_link)
            .map_err(|err| io_err("replace_symlink", link_path.as_str(), &err))?;
    }
    if let Some(parent) = std_link.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| io_err("create_symlink_parent", link_path.as_str(), &err))?;
    }
    let std_target = PathBuf::from(target.as_str());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(std_target, std_link)
            .map_err(|err| io_err("create_symlink", link_path.as_str(), &err))
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(std_target, std_link)
            .map_err(|err| io_err("create_symlink", link_path.as_str(), &err))
    }
}

#[cfg(unix)]
fn apply_file_permissions(path: &Path, mode: FileMode, target: &str) -> Result<(), HostError> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, Permissions::from_mode(mode.unix_mode()))
        .map_err(|err| io_err("set_permissions", target, &err))
}

#[cfg(not(unix))]
fn apply_file_permissions(_path: &Path, _mode: FileMode, _target: &str) -> Result<(), HostError> {
    Ok(())
}

#[cfg(unix)]
fn apply_dir_permissions(path: &Path, mode: FileMode, target: &str) -> Result<(), HostError> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, Permissions::from_mode(mode.unix_dir_mode()))
        .map_err(|err| io_err("set_dir_permissions", target, &err))
}

#[cfg(not(unix))]
fn apply_dir_permissions(_path: &Path, _mode: FileMode, _target: &str) -> Result<(), HostError> {
    Ok(())
}

#[cfg(unix)]
fn platform_file_mode(meta: &fs::Metadata) -> FileMode {
    use std::os::unix::fs::PermissionsExt as _;
    let bits = meta.permissions().mode() & 0o777;
    if bits == 0o600 {
        FileMode::Private
    } else if (bits & 0o100) != 0 {
        FileMode::Executable
    } else {
        FileMode::Regular
    }
}

fn enable_os_service(
    platform: Platform,
    unit_name: &str,
    unit_path: &HostPath,
) -> Result<(), HostError> {
    match platform {
        Platform::Linux => {
            let unit = systemd::normalize_service_unit_name(unit_name);
            run_command("systemctl", &["--user", "daemon-reload"])?;
            run_command("systemctl", &["--user", "enable", "--now", &unit])?;
            Ok(())
        }
        Platform::MacOs => {
            let _ = run_command("launchctl", &["unload", unit_path.as_str()]);
            run_command("launchctl", &["load", "-w", unit_path.as_str()])?;
            Ok(())
        }
        Platform::Windows => {
            let task = normalize_unit_token(unit_name);
            let is_xml = Path::new(unit_path.as_str())
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("xml"));
            if is_xml {
                run_command(
                    "schtasks",
                    &["/Create", "/TN", &task, "/XML", unit_path.as_str(), "/F"],
                )?;
                run_command("schtasks", &["/Run", "/TN", &task])?;
            } else {
                let _ = run_command("sc", &["start", &task]);
            }
            Ok(())
        }
    }
}

fn disable_os_service(platform: Platform, unit_name: &str) -> Result<(), HostError> {
    match platform {
        Platform::Linux => {
            let unit = systemd::normalize_service_unit_name(unit_name);
            run_command("systemctl", &["--user", "disable", &unit])?;
            Ok(())
        }
        Platform::MacOs => {
            // `launchctl disable` targets `gui/<uid>/<label>`; callers remove plist as well.
            let _ = unit_name;
            Ok(())
        }
        Platform::Windows => {
            let task = normalize_unit_token(unit_name);
            let _ = run_command("schtasks", &["/Delete", "/TN", &task, "/F"]);
            let _ = run_command("sc", &["config", &task, "start=", "disabled"]);
            Ok(())
        }
    }
}

fn stop_os_service(platform: Platform, unit_name: &str) -> Result<(), HostError> {
    match platform {
        Platform::Linux => {
            let unit = systemd::normalize_service_unit_name(unit_name);
            run_command("systemctl", &["--user", "stop", &unit])?;
            Ok(())
        }
        Platform::MacOs => {
            let _ = run_command("launchctl", &["stop", unit_name]);
            Ok(())
        }
        Platform::Windows => {
            let task = normalize_unit_token(unit_name);
            let _ = run_command("schtasks", &["/End", "/TN", &task]);
            let _ = run_command("sc", &["stop", &task]);
            Ok(())
        }
    }
}

fn query_os_service_status(platform: Platform, unit_name: &str) -> ServiceStatus {
    match platform {
        Platform::Linux => {
            let unit = systemd::normalize_service_unit_name(unit_name);
            match run_command("systemctl", &["--user", "is-active", &unit]) {
                Ok(out) => match out.trim() {
                    "active" | "activating" => ServiceStatus::Running,
                    "failed" => ServiceStatus::Failed {
                        reason: "systemd unit in failed state".to_owned(),
                    },
                    _ => ServiceStatus::InstalledStopped,
                },
                Err(_) => {
                    match run_command(
                        "systemctl",
                        &["--user", "show", &unit, "--property=LoadState", "--value"],
                    ) {
                        Ok(load) if load.trim() == "loaded" => ServiceStatus::InstalledStopped,
                        _ => ServiceStatus::NotInstalled,
                    }
                }
            }
        }
        Platform::MacOs => match run_command("launchctl", &["list", unit_name]) {
            Ok(_) => ServiceStatus::Running,
            Err(_) => ServiceStatus::NotInstalled,
        },
        Platform::Windows => {
            let task = normalize_unit_token(unit_name);
            match run_command("schtasks", &["/Query", "/TN", &task]) {
                Ok(out) if out.contains("Running") => ServiceStatus::Running,
                Ok(_) => ServiceStatus::InstalledStopped,
                Err(_) => ServiceStatus::NotInstalled,
            }
        }
    }
}

fn query_os_service_enabled(platform: Platform, unit_name: &str) -> bool {
    match platform {
        Platform::Linux => {
            let unit = systemd::normalize_service_unit_name(unit_name);
            run_command("systemctl", &["--user", "is-enabled", &unit])
                .is_ok_and(|out| out.trim() == "enabled")
        }
        Platform::MacOs => run_command("launchctl", &["list", unit_name]).is_ok(),
        Platform::Windows => {
            let task = normalize_unit_token(unit_name);
            run_command("schtasks", &["/Query", "/TN", &task]).is_ok()
        }
    }
}

fn list_os_installed_services(platform: Platform) -> Vec<String> {
    match platform {
        Platform::Linux => {
            let Ok(out) = run_command(
                "systemctl",
                &[
                    "--user",
                    "list-unit-files",
                    "--type=service",
                    "--no-legend",
                    "--no-pager",
                ],
            ) else {
                return Vec::new();
            };
            let mut units = out
                .lines()
                .filter_map(|line| line.split_whitespace().next())
                .map(normalize_unit_token)
                .collect::<Vec<_>>();
            units.sort();
            units.dedup();
            units
        }
        Platform::MacOs | Platform::Windows => {
            let _ = (
                systemd::normalize_service_unit_name,
                windows::sc_create_args,
            );
            Vec::new()
        }
    }
}

fn run_command(program: &str, args: &[&str]) -> Result<String, HostError> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|err| HostError::Io {
            operation: "exec",
            target: program.to_owned(),
            message: err.to_string(),
        })?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        Err(HostError::Io {
            operation: "exec",
            target: format!("{program} {}", args.join(" ")),
            message: format!("exit {:?}: {stderr} {stdout}", output.status.code()),
        })
    }
}

fn io_err(operation: &'static str, target: &str, err: &io::Error) -> HostError {
    HostError::Io {
        operation,
        target: target.to_owned(),
        message: err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::doctor::doctor;
    use crate::migrate::{
        DataTransfer, MigrationOutcome, MigrationSpec, TransferKind, execute_migration,
    };
    use crate::plan::{apply_plan, reconcile};
    use crate::platform::{AppId, Browser};
    use crate::spec::{
        AppSpec, BinaryPlane, BrowserTarget, CliShimSpec, FileContent, HooksPlane,
        ManagedExecutable, NativeMessagingSpec, RestartPolicy, ServiceSpec, StatePlane,
        WindowsServiceMode,
    };
    use crate::uninstall::{UninstallMode, plan_uninstall_from_path};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "opensecond-install-os-test-{prefix}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> HostPath {
            HostPath::from_std_path(&self.0).unwrap()
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample_spec(root: &HostPath) -> AppSpec {
        AppSpec {
            app_id: AppId::new("opensecond").unwrap(),
            display_name: "OpenSecond".to_owned(),
            version: "0.2.0".to_owned(),
            platform: Platform::Linux,
            receipt_path: root.join("state/install-receipt.json").unwrap(),
            binaries: BinaryPlane {
                bin_dir: root.join("bin").unwrap(),
                executables: vec![ManagedExecutable {
                    name: "opensecond".to_owned(),
                    content: FileContent::inline(b"#!/bin/sh\necho ok\n"),
                    mode: FileMode::Executable,
                }],
            },
            hooks: HooksPlane {
                service: Some(ServiceSpec {
                    unit_name: "opensecond".to_owned(),
                    label: "dev.opensecond.daemon".to_owned(),
                    description: "OpenSecond daemon".to_owned(),
                    program: root.join("bin/opensecond").unwrap(),
                    args: vec!["daemon".to_owned()],
                    working_dir: None,
                    env: BTreeMap::new(),
                    restart: RestartPolicy::OnFailure,
                    restart_delay_secs: 5,
                    stdout_log: Some(root.join("state/daemon.log").unwrap()),
                    stderr_log: None,
                    unit_dir: root.join("systemd/user").unwrap(),
                    slice: None,
                    windows_mode: WindowsServiceMode::TaskScheduler,
                }),
                native_messaging: vec![NativeMessagingSpec {
                    host_name: "dev.opensecond.host".to_owned(),
                    description: "OpenSecond native host".to_owned(),
                    executable: root.join("bin/opensecond").unwrap(),
                    browsers: vec![BrowserTarget {
                        browser: Browser::Chrome,
                        manifest_dir: root.join("chrome/NativeMessagingHosts").unwrap(),
                    }],
                    allowed_origins: vec![
                        "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".to_owned(),
                    ],
                    allowed_extensions: Vec::new(),
                }],
                cli_shims: vec![CliShimSpec {
                    link_path: root.join("shims/op2").unwrap(),
                    target: root.join("bin/opensecond").unwrap(),
                }],
                url_schemes: Vec::new(),
                legacy_units: Vec::new(),
                legacy_paths: Vec::new(),
            },
            state: StatePlane {
                data_dir: root.join("data").unwrap(),
                config_dir: root.join("config").unwrap(),
                state_dir: root.join("state").unwrap(),
                cache_dir: root.join("cache").unwrap(),
                schema_version: 2,
            },
        }
    }

    #[test]
    fn os_host_filesystem_round_trip_install_migrate_and_uninstall() {
        let tmp = TempDirGuard::new("roundtrip");
        let root = tmp.path();

        let legacy_data = root.join("legacy-app/data").unwrap();
        fs::create_dir_all(legacy_data.as_str()).unwrap();
        let secret_file = legacy_data.join("identity.key").unwrap();
        fs::write(secret_file.as_str(), b"secret-ed25519-seed").unwrap();

        let spec = sample_spec(&root);

        let mut host = OsHost::filesystem_only();
        let migration = MigrationSpec {
            migration_id: "legacy-app-to-opensecond-v2".to_owned(),
            from_app_id: AppId::new("legacy-app").unwrap(),
            from_schema_version: 1,
            to_spec: spec.clone(),
            snapshot_dir: root.join("snapshots/m1").unwrap(),
            marker_path: root.join("state/migration-marker.json").unwrap(),
            data_transfers: vec![DataTransfer {
                source: legacy_data.clone(),
                destination: spec.state.data_dir.clone(),
                kind: TransferKind::Directory,
                required: true,
            }],
            legacy_units_to_stop: Vec::new(),
            health_check_unit: None,
        };

        let outcome = execute_migration(&migration, &mut host, 1_800_000_000).unwrap();
        assert!(matches!(outcome, MigrationOutcome::Completed { .. }));
        assert_eq!(
            fs::read(spec.state.data_dir.join("identity.key").unwrap().as_str()).unwrap(),
            b"secret-ed25519-seed"
        );

        let report = doctor(&spec, &host).unwrap();
        assert!(report.is_clean(), "{report:?}");

        let second = reconcile(&spec, &host, 1_800_000_100).unwrap();
        assert!(second.is_empty());

        let uninstall =
            plan_uninstall_from_path(&spec.receipt_path, &host, UninstallMode::KeepData).unwrap();
        apply_plan(&mut host, &uninstall.actions).unwrap();

        assert!(!host.exists(&root.join("bin/opensecond").unwrap()));
        assert!(!host.exists(&root.join("shims/op2").unwrap()));
        assert!(!host.exists(&spec.receipt_path));
        assert_eq!(
            fs::read(spec.state.data_dir.join("identity.key").unwrap().as_str()).unwrap(),
            b"secret-ed25519-seed"
        );
    }
}
