//! Target platforms, supported browsers, file permissions, validated identifiers, and
//! deterministic normalized host paths.

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{AppIdError, BrowserParseError, PathError, PlatformParseError};

/// Target operating system for adapter selection and path conventions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Platform {
    /// Linux desktop or server user session (`systemd --user`).
    #[serde(rename = "linux")]
    Linux,
    /// Apple macOS user session (`LaunchAgent` plist).
    #[serde(rename = "macos")]
    MacOs,
    /// Microsoft Windows user or machine session (Task Scheduler or Windows Service).
    #[serde(rename = "windows")]
    Windows,
}

impl Platform {
    /// Returns the compile-time host platform.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Linux
        }
    }

    /// Returns the canonical lowercase slug for this platform.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::Windows => "windows",
        }
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Platform {
    type Err = PlatformParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "linux" => Ok(Self::Linux),
            "macos" => Ok(Self::MacOs),
            "windows" => Ok(Self::Windows),
            _ => Err(PlatformParseError {
                value: text.to_owned(),
            }),
        }
    }
}

/// Supported browsers for Native Messaging manifest registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Browser {
    /// Google Chrome.
    Chrome,
    /// Chromium.
    Chromium,
    /// Brave Browser.
    Brave,
    /// Microsoft Edge.
    Edge,
    /// Mozilla Firefox.
    Firefox,
}

impl Browser {
    /// All five supported browsers in canonical order.
    pub const ALL: [Self; 5] = [
        Self::Chrome,
        Self::Chromium,
        Self::Brave,
        Self::Edge,
        Self::Firefox,
    ];

    /// Whether this browser uses the Chromium `allowed_origins` manifest schema.
    #[must_use]
    pub const fn is_chromium_family(self) -> bool {
        matches!(
            self,
            Self::Chrome | Self::Chromium | Self::Brave | Self::Edge
        )
    }

    /// Whether this browser uses the Firefox `allowed_extensions` manifest schema.
    #[must_use]
    pub const fn is_firefox(self) -> bool {
        matches!(self, Self::Firefox)
    }

    /// Canonical lowercase slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Chromium => "chromium",
            Self::Brave => "brave",
            Self::Edge => "edge",
            Self::Firefox => "firefox",
        }
    }

    /// Human-readable display name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Chrome => "Google Chrome",
            Self::Chromium => "Chromium",
            Self::Brave => "Brave",
            Self::Edge => "Microsoft Edge",
            Self::Firefox => "Mozilla Firefox",
        }
    }
}

impl fmt::Display for Browser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

impl FromStr for Browser {
    type Err = BrowserParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "chrome" => Ok(Self::Chrome),
            "chromium" => Ok(Self::Chromium),
            "brave" => Ok(Self::Brave),
            "edge" => Ok(Self::Edge),
            "firefox" => Ok(Self::Firefox),
            _ => Err(BrowserParseError {
                value: text.to_owned(),
            }),
        }
    }
}

/// Abstract Unix permission profile stored on managed files and recorded in receipts.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum FileMode {
    /// Standard readable file (`0o644`).
    #[default]
    Regular,
    /// Executable binary or script (`0o755`).
    Executable,
    /// Owner-only file or directory (`0o600` for files, `0o700` for directories).
    Private,
}

impl FileMode {
    /// POSIX mode bits for a regular file.
    #[must_use]
    pub const fn unix_mode(self) -> u32 {
        match self {
            Self::Regular => 0o644,
            Self::Executable => 0o755,
            Self::Private => 0o600,
        }
    }

    /// POSIX mode bits for a directory.
    #[must_use]
    pub const fn unix_dir_mode(self) -> u32 {
        match self {
            Self::Private => 0o700,
            Self::Regular | Self::Executable => 0o755,
        }
    }
}

impl fmt::Display for FileMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0{:03o}", self.unix_mode())
    }
}

/// Validated application identifier (`[a-z0-9][a-z0-9._-]{0,127}`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppId(String);

impl AppId {
    /// Maximum length in ASCII characters.
    pub const MAX_LEN: usize = 128;

    /// Validates and wraps an application identifier.
    ///
    /// # Errors
    ///
    /// Returns [`AppIdError::Length`] when empty or over 128 characters, or
    /// [`AppIdError::Format`] when disallowed characters appear.
    pub fn new(id: impl Into<String>) -> Result<Self, AppIdError> {
        let id = id.into();
        if id.is_empty() || id.len() > Self::MAX_LEN {
            return Err(AppIdError::Length);
        }
        let bytes = id.as_bytes();
        if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
            return Err(AppIdError::Format);
        }
        if !bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) {
            return Err(AppIdError::Format);
        }
        Ok(Self(id))
    }

    /// Returns the identifier slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for AppId {
    type Err = AppIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::new(text)
    }
}

impl fmt::Display for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AppId({:?})", self.0)
    }
}

impl Serialize for AppId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for AppId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Validated, normalized absolute UTF-8 host path supporting both POSIX and Windows syntax
/// deterministically on any host operating system.
///
/// Paths never contain control characters, NUL bytes, or `..` traversal segments. Redundant
/// separators and `.` segments are collapsed so equal target locations compare equal.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostPath(String);

impl HostPath {
    /// Validates and normalizes an absolute path string (POSIX `/...`, Windows `C:\...`, or UNC
    /// `\\server\share\...`).
    ///
    /// # Errors
    ///
    /// Returns [`PathError`] when the input is empty, relative, contains control characters or
    /// `..`, or is a malformed Windows UNC path.
    pub fn new(raw: &str) -> Result<Self, PathError> {
        check_path_chars(raw)?;
        if raw.starts_with(r"\\") || raw.starts_with("//") && is_unc_candidate(raw) {
            return normalize_unc(raw).map(Self);
        }
        if is_windows_drive_abs(raw) {
            return normalize_windows_drive(raw).map(Self);
        }
        if raw.starts_with('/') {
            return normalize_posix(raw).map(Self);
        }
        Err(PathError::NotAbsolute {
            path: raw.to_owned(),
        })
    }

    /// Converts a standard library [`Path`] into a [`HostPath`].
    ///
    /// # Errors
    ///
    /// Returns [`PathError::NonUtf8`] when `path` is not valid UTF-8, or any [`PathError`] from
    /// [`HostPath::new`].
    pub fn from_std_path(path: &Path) -> Result<Self, PathError> {
        let text = path.to_str().ok_or(PathError::NonUtf8)?;
        Self::new(text)
    }

    /// Returns the normalized path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this path uses Windows drive or UNC syntax.
    #[must_use]
    pub fn is_windows(&self) -> bool {
        is_windows_drive_abs(&self.0) || self.0.starts_with(r"\\")
    }

    /// Joins a relative path segment list (`"a"` or `"a/b"`) onto `self` without allowing
    /// root escapes or `..` traversal.
    ///
    /// # Errors
    ///
    /// Returns [`PathError::InvalidRelativeSegment`] or [`PathError::ParentTraversal`] when `rel`
    /// is empty, absolute, or invalid.
    pub fn join(&self, rel: &str) -> Result<Self, PathError> {
        check_path_chars(rel)?;
        if rel.is_empty()
            || rel.starts_with('/')
            || rel.starts_with('\\')
            || is_windows_drive_prefix(rel)
        {
            return Err(PathError::InvalidRelativeSegment {
                segment: rel.to_owned(),
            });
        }
        let mut parts: Vec<&str> = Vec::new();
        for seg in rel.split(['/', '\\']) {
            if seg == ".." {
                return Err(PathError::ParentTraversal {
                    path: rel.to_owned(),
                });
            }
            if !seg.is_empty() && seg != "." {
                parts.push(seg);
            }
        }
        if parts.is_empty() {
            return Err(PathError::InvalidRelativeSegment {
                segment: rel.to_owned(),
            });
        }
        let sep = if self.is_windows() { '\\' } else { '/' };
        let mut joined = self.0.clone();
        if !joined.ends_with(sep) {
            joined.push(sep);
        }
        joined.push_str(&parts.join(&sep.to_string()));
        Self::new(&joined)
    }

    /// Returns the parent directory, or `None` when `self` is a filesystem root (`/`, `C:\`, or
    /// `\\server\share`).
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        let sep = if self.is_windows() { '\\' } else { '/' };
        let idx = self.0.rfind(sep)?;
        let prefix = if self.is_windows() {
            if is_windows_drive_abs(&self.0) && idx == 2 {
                &self.0[..=2]
            } else {
                &self.0[..idx]
            }
        } else if idx == 0 {
            "/"
        } else {
            &self.0[..idx]
        };
        Some(Self(prefix.to_owned()))
    }

    /// Returns the final path component, or `None` for a root path.
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        if self.is_root() {
            return None;
        }
        let sep = if self.is_windows() { '\\' } else { '/' };
        self.0.rsplit(sep).next().filter(|seg| !seg.is_empty())
    }

    /// Returns whether `self` equals `prefix` or is nested strictly inside `prefix` on a
    /// segment boundary (`/var/app2` does **not** match `/var/app`).
    #[must_use]
    pub fn starts_with_dir(&self, prefix: &Self) -> bool {
        if self.is_windows() != prefix.is_windows() {
            return false;
        }
        if self.0 == prefix.0 {
            return true;
        }
        if prefix.is_root() {
            return self.root_prefix() == prefix.root_prefix();
        }
        let sep = if self.is_windows() { b'\\' } else { b'/' };
        self.0.starts_with(&prefix.0) && self.0.as_bytes().get(prefix.0.len()) == Some(&sep)
    }

    /// Returns `true` when `self` is `/` (POSIX), `X:\` (drive root), or `\\server\share` (UNC root).
    #[must_use]
    pub fn is_root(&self) -> bool {
        if self.0 == "/" {
            return true;
        }
        if is_windows_drive_abs(&self.0) && self.0.len() == 3 {
            return true;
        }
        if let Some(rest) = self.0.strip_prefix(r"\\") {
            return rest.split('\\').count() == 2;
        }
        false
    }

    fn root_prefix(&self) -> &str {
        if self.0.starts_with('/') {
            return "/";
        }
        if is_windows_drive_abs(&self.0) {
            return &self.0[..3];
        }
        if let Some(rest) = self.0.strip_prefix(r"\\") {
            let mut slashes = 0;
            for (idx, byte) in rest.bytes().enumerate() {
                if byte == b'\\' {
                    slashes += 1;
                    if slashes == 2 {
                        return &self.0[..2 + idx];
                    }
                }
            }
        }
        &self.0
    }
}

fn check_path_chars(raw: &str) -> Result<(), PathError> {
    if raw.is_empty() {
        return Err(PathError::Empty);
    }
    for ch in raw.chars() {
        if ch == '\0' {
            return Err(PathError::NulByte);
        }
        if ch.is_control() {
            return Err(PathError::ControlChar);
        }
    }
    Ok(())
}

fn is_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_windows_drive_abs(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn is_unc_candidate(raw: &str) -> bool {
    // Only treat `\\server\share` as UNC; POSIX `//foo` collapses to `/foo`.
    raw.starts_with(r"\\")
}

fn collect_segments<'a>(rest: &'a str, raw: &str) -> Result<Vec<&'a str>, PathError> {
    let mut segments = Vec::new();
    for seg in rest.split(['/', '\\']) {
        if seg == ".." {
            return Err(PathError::ParentTraversal {
                path: raw.to_owned(),
            });
        }
        if !seg.is_empty() && seg != "." {
            segments.push(seg);
        }
    }
    Ok(segments)
}

fn normalize_posix(raw: &str) -> Result<String, PathError> {
    let mut segments = Vec::new();
    for seg in raw.split('/') {
        if seg == ".." {
            return Err(PathError::ParentTraversal {
                path: raw.to_owned(),
            });
        }
        if !seg.is_empty() && seg != "." {
            segments.push(seg);
        }
    }
    if segments.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

fn normalize_windows_drive(raw: &str) -> Result<String, PathError> {
    let drive = raw.as_bytes()[0].to_ascii_uppercase() as char;
    let segments = collect_segments(&raw[3..], raw)?;
    if segments.is_empty() {
        Ok(format!("{drive}:\\"))
    } else {
        Ok(format!("{drive}:\\{}", segments.join(r"\")))
    }
}

fn normalize_unc(raw: &str) -> Result<String, PathError> {
    let segments = collect_segments(&raw[2..], raw)?;
    if segments.len() < 2 {
        return Err(PathError::InvalidUnc {
            path: raw.to_owned(),
        });
    }
    Ok(format!(r"\\{}", segments.join(r"\")))
}

impl FromStr for HostPath {
    type Err = PathError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::new(text)
    }
}

impl fmt::Display for HostPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for HostPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HostPath({:?})", self.0)
    }
}

impl Serialize for HostPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for HostPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        Self::new(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_path_normalizes_posix_and_windows_separators() {
        let posix = HostPath::new("/usr/local//bin/./opensecond/").unwrap();
        assert_eq!(posix.as_str(), "/usr/local/bin/opensecond");
        assert!(!posix.is_windows());
        assert_eq!(posix.file_name(), Some("opensecond"));
        assert_eq!(
            posix.parent(),
            Some(HostPath::new("/usr/local/bin").unwrap())
        );

        let win = HostPath::new("c:/AppData/Example/./AppData/Local/").unwrap();
        assert_eq!(win.as_str(), r"C:\AppData\Example\AppData\Local");
        assert!(win.is_windows());
        assert_eq!(
            win.join("OpenSecond/bin").unwrap().as_str(),
            r"C:\AppData\Example\AppData\Local\OpenSecond\bin"
        );

        let unc = HostPath::new(r"\\fileserver\share\apps\").unwrap();
        assert_eq!(unc.as_str(), r"\\fileserver\share\apps");
        assert_eq!(
            unc.parent(),
            Some(HostPath::new(r"\\fileserver\share").unwrap())
        );
        assert!(unc.parent().unwrap().is_root());
    }

    #[test]
    fn starts_with_dir_respects_segment_boundaries() {
        let base = HostPath::new("/var/lib/opensecond").unwrap();
        let child = HostPath::new("/var/lib/opensecond/data").unwrap();
        let sibling = HostPath::new("/var/lib/opensecond2").unwrap();
        assert!(child.starts_with_dir(&base));
        assert!(base.starts_with_dir(&base));
        assert!(!sibling.starts_with_dir(&base));
        assert!(child.starts_with_dir(&HostPath::new("/").unwrap()));
    }

    #[test]
    fn host_path_rejects_traversal_and_relative_paths() {
        assert!(matches!(HostPath::new(""), Err(PathError::Empty)));
        assert!(matches!(
            HostPath::new("relative/path"),
            Err(PathError::NotAbsolute { .. })
        ));
        assert!(matches!(
            HostPath::new("/usr/../etc/passwd"),
            Err(PathError::ParentTraversal { .. })
        ));
        assert!(matches!(
            HostPath::new(r"\\onlyserver"),
            Err(PathError::InvalidUnc { .. })
        ));
        assert!(matches!(
            HostPath::new("/tmp/\0bad"),
            Err(PathError::NulByte)
        ));
        let root = HostPath::new("/opt/app").unwrap();
        assert!(matches!(
            root.join("../escape"),
            Err(PathError::ParentTraversal { .. })
        ));
        assert!(matches!(
            root.join("/etc/passwd"),
            Err(PathError::InvalidRelativeSegment { .. })
        ));
    }
}
