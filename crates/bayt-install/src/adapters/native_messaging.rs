//! Cross-platform browser Native Messaging host JSON manifest generator and path lookup.
//!
//! Chromium-family browsers (`Chrome`, `Chromium`, `Brave`, `Edge`) emit `allowed_origins` and
//! reject `allowed_extensions`, whereas `Firefox` emits `allowed_extensions` and rejects
//! `allowed_origins`. [`render_manifest`] keeps those schemas strictly separated.

use serde::Serialize;

use crate::error::PathError;
use crate::platform::{Browser, HostPath, Platform};
use crate::spec::NativeMessagingSpec;

#[derive(Serialize)]
struct ChromiumManifest<'a> {
    name: &'a str,
    description: &'a str,
    path: &'a str,
    #[serde(rename = "type")]
    host_type: &'static str,
    allowed_origins: &'a [String],
}

#[derive(Serialize)]
struct FirefoxManifest<'a> {
    name: &'a str,
    description: &'a str,
    path: &'a str,
    #[serde(rename = "type")]
    host_type: &'static str,
    allowed_extensions: &'a [String],
}

/// Computes `<manifest_dir>/<host_name>.json`.
///
/// # Errors
///
/// Returns [`PathError`] if joining `<host_name>.json` fails.
pub fn manifest_path(manifest_dir: &HostPath, host_name: &str) -> Result<HostPath, PathError> {
    manifest_dir.join(&format!("{host_name}.json"))
}

/// Renders the canonical Native Messaging JSON manifest for `browser` with a trailing newline.
#[must_use]
pub fn render_manifest(browser: Browser, spec: &NativeMessagingSpec) -> String {
    let mut json = if browser.is_firefox() {
        serde_json::to_string_pretty(&FirefoxManifest {
            name: &spec.host_name,
            description: &spec.description,
            path: spec.executable.as_str(),
            host_type: "stdio",
            allowed_extensions: &spec.allowed_extensions,
        })
    } else {
        serde_json::to_string_pretty(&ChromiumManifest {
            name: &spec.host_name,
            description: &spec.description,
            path: spec.executable.as_str(),
            host_type: "stdio",
            allowed_origins: &spec.allowed_origins,
        })
    }
    .unwrap_or_else(|_| "{}".to_owned());
    json.push('\n');
    json
}

/// Computes the standard per-user Native Messaging manifest directory relative to `base_dir`
/// (`$HOME` on Linux/macOS, or `%USERPROFILE%` on Windows).
///
/// # Errors
///
/// Returns [`PathError`] if joining the vendor subdirectory fails.
pub fn default_manifest_dir(
    platform: Platform,
    browser: Browser,
    base_dir: &HostPath,
) -> Result<HostPath, PathError> {
    let rel = match (platform, browser) {
        (Platform::Linux, Browser::Chrome) => ".config/google-chrome/NativeMessagingHosts",
        (Platform::Linux, Browser::Chromium) => ".config/chromium/NativeMessagingHosts",
        (Platform::Linux, Browser::Brave) => {
            ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
        }
        (Platform::Linux, Browser::Edge) => ".config/microsoft-edge/NativeMessagingHosts",
        (Platform::Linux, Browser::Firefox) => ".mozilla/native-messaging-hosts",
        (Platform::MacOs, Browser::Chrome) => {
            "Library/Application Support/Google/Chrome/NativeMessagingHosts"
        }
        (Platform::MacOs, Browser::Chromium) => {
            "Library/Application Support/Chromium/NativeMessagingHosts"
        }
        (Platform::MacOs, Browser::Brave) => {
            "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
        }
        (Platform::MacOs, Browser::Edge) => {
            "Library/Application Support/Microsoft Edge/NativeMessagingHosts"
        }
        (Platform::MacOs, Browser::Firefox) => {
            "Library/Application Support/Mozilla/NativeMessagingHosts"
        }
        (Platform::Windows, Browser::Chrome) => {
            "AppData/Local/Google/Chrome/User Data/NativeMessagingHosts"
        }
        (Platform::Windows, Browser::Chromium) => {
            "AppData/Local/Chromium/User Data/NativeMessagingHosts"
        }
        (Platform::Windows, Browser::Brave) => {
            "AppData/Local/BraveSoftware/Brave-Browser/User Data/NativeMessagingHosts"
        }
        (Platform::Windows, Browser::Edge) => {
            "AppData/Local/Microsoft/Edge/User Data/NativeMessagingHosts"
        }
        (Platform::Windows, Browser::Firefox) => "AppData/Roaming/Mozilla/NativeMessagingHosts",
    };
    base_dir.join(rel)
}

/// Returns the Windows `HKCU` registry key under which `host_name` is registered for `browser`.
#[must_use]
pub fn windows_registry_key(browser: Browser, host_name: &str) -> String {
    let vendor_prefix = match browser {
        Browser::Chrome => r"HKCU\Software\Google\Chrome\NativeMessagingHosts",
        Browser::Chromium => r"HKCU\Software\Chromium\NativeMessagingHosts",
        Browser::Brave => r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
        Browser::Edge => r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts",
        Browser::Firefox => r"HKCU\Software\Mozilla\NativeMessagingHosts",
    };
    format!(r"{vendor_prefix}\{host_name}")
}
