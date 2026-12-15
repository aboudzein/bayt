//! Platform service unit generators, URL scheme handlers, browser Native Messaging manifest
//! generators, and the feature-gated live OS executor (`os` feature).

pub mod launchd;
pub mod native_messaging;
#[cfg(feature = "os")]
pub mod os;
pub mod systemd;
pub mod windows;

use crate::error::ValidationError;
use crate::platform::{AppId, FileMode, HostPath, Platform};
use crate::spec::{ServiceSpec, UrlSchemeSpec};

/// Kind of platform artifact produced by an adapter generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RenderedArtifactKind {
    /// Service unit, `LaunchAgent` plist, Scheduled Task XML, or Windows Service JSON.
    ServiceUnit,
    /// Optional systemd slice unit.
    ServiceSlice,
    /// Platform URL scheme descriptor file.
    UrlSchemeHandler,
}

/// Deterministic rendered platform artifact ready to hash or write.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RenderedArtifact {
    /// Target normalized path on the host.
    pub path: HostPath,
    /// Rendered UTF-8 file contents.
    pub content: String,
    /// Target file permission profile.
    pub mode: FileMode,
    /// Artifact role.
    pub kind: RenderedArtifactKind,
}

/// Renders all platform service definition artifacts for `platform` and `spec`.
///
/// On [`Platform::Linux`], this emits the `.service` unit and (when configured) its `.slice`
/// unit. On [`Platform::MacOs`], it emits the `.plist` `LaunchAgent`. On [`Platform::Windows`],
/// it emits either a Task Scheduler `.xml` definition or a Windows Service `.service.json`
/// specification.
#[must_use]
pub fn render_service_artifacts(platform: Platform, spec: &ServiceSpec) -> Vec<RenderedArtifact> {
    match platform {
        Platform::Linux => {
            let mut out = Vec::new();
            if let Some(slice) = &spec.slice
                && let Ok(path) = systemd::slice_unit_path(&spec.unit_dir, &slice.name)
            {
                out.push(RenderedArtifact {
                    path,
                    content: systemd::render_slice_unit(slice),
                    mode: FileMode::Regular,
                    kind: RenderedArtifactKind::ServiceSlice,
                });
            }
            if let Ok(path) = systemd::service_unit_path(&spec.unit_dir, &spec.unit_name) {
                out.push(RenderedArtifact {
                    path,
                    content: systemd::render_service_unit(spec),
                    mode: FileMode::Regular,
                    kind: RenderedArtifactKind::ServiceUnit,
                });
            }
            out
        }
        Platform::MacOs => {
            let mut out = Vec::new();
            if let Ok(path) = launchd::plist_path(&spec.unit_dir, &spec.label) {
                out.push(RenderedArtifact {
                    path,
                    content: launchd::render_launch_agent_plist(spec),
                    mode: FileMode::Regular,
                    kind: RenderedArtifactKind::ServiceUnit,
                });
            }
            out
        }
        Platform::Windows => {
            let mut out = Vec::new();
            if let Ok(path) = windows::definition_path(&spec.unit_dir, spec) {
                let content = match spec.windows_mode {
                    crate::spec::WindowsServiceMode::TaskScheduler => {
                        windows::render_task_scheduler_xml(spec)
                    }
                    crate::spec::WindowsServiceMode::WindowsService => {
                        windows::render_windows_service_spec(spec)
                    }
                };
                out.push(RenderedArtifact {
                    path,
                    content,
                    mode: FileMode::Regular,
                    kind: RenderedArtifactKind::ServiceUnit,
                });
            }
            out
        }
    }
}

/// Renders the declarative custom URL scheme handler file for `platform`.
///
/// # Errors
///
/// Returns [`ValidationError::Path`] if constructing the handler file path fails.
pub fn render_url_scheme_artifact(
    platform: Platform,
    app_id: &AppId,
    spec: &UrlSchemeSpec,
) -> Result<RenderedArtifact, ValidationError> {
    let filename = match platform {
        Platform::Linux => format!("{}-url-{}.desktop", app_id, spec.scheme),
        Platform::MacOs => format!("{}-url-{}.plist", app_id, spec.scheme),
        Platform::Windows => format!("{}-url-{}.json", app_id, spec.scheme),
    };
    let path = spec.handler_dir.join(&filename)?;
    let content = match platform {
        Platform::Linux => render_linux_desktop_url_handler(app_id, spec),
        Platform::MacOs => launchd::render_url_scheme_plist(app_id, spec),
        Platform::Windows => windows::render_url_scheme_spec(app_id, spec),
    };
    Ok(RenderedArtifact {
        path,
        content,
        mode: FileMode::Regular,
        kind: RenderedArtifactKind::UrlSchemeHandler,
    })
}

fn render_linux_desktop_url_handler(app_id: &AppId, spec: &UrlSchemeSpec) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name={app_id} ({})\n\
         Comment={}\n\
         Exec={} %u\n\
         Terminal=false\n\
         NoDisplay=true\n\
         MimeType=x-scheme-handler/{};\n",
        spec.scheme,
        sanitize_desktop_value(&spec.description),
        systemd::escape_exec_arg(spec.executable.as_str()),
        spec.scheme,
    )
}

fn sanitize_desktop_value(value: &str) -> String {
    value.replace(['\r', '\n'], " ")
}
