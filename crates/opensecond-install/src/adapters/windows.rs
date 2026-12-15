//! Windows Task Scheduler XML and native Windows Service specification generators.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::error::PathError;
use crate::platform::{AppId, HostPath};
use crate::spec::{RestartPolicy, ServiceSpec, UrlSchemeSpec, WindowsServiceMode};

/// Canonical descriptor emitted when [`WindowsServiceMode::WindowsService`] is selected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsServiceDescriptor {
    /// Service name registered with the Windows Service Control Manager (`sc.exe`).
    pub service_name: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Executable path.
    pub binary_path: HostPath,
    /// Command-line arguments.
    pub args: Vec<String>,
    /// Optional working directory.
    pub working_dir: Option<HostPath>,
    /// Environment variables configured for the service.
    pub env: BTreeMap<String, String>,
    /// Restart policy.
    pub restart: RestartPolicy,
    /// Restart delay in seconds.
    pub restart_delay_secs: u32,
    /// Start type passed to `sc.exe` (`auto` or `demand`).
    pub start_type: String,
}

/// Computes the Windows service definition file path inside `unit_dir`.
///
/// # Errors
///
/// Returns [`PathError`] if joining the definition filename fails.
pub fn definition_path(unit_dir: &HostPath, spec: &ServiceSpec) -> Result<HostPath, PathError> {
    let stem = spec
        .unit_name
        .strip_suffix(".service")
        .unwrap_or(&spec.unit_name);
    let filename = match spec.windows_mode {
        WindowsServiceMode::TaskScheduler => format!("{stem}.xml"),
        WindowsServiceMode::WindowsService => format!("{stem}.service.json"),
    };
    unit_dir.join(&filename)
}

/// Renders a Windows Task Scheduler 1.2 XML definition suitable for `schtasks /Create /XML`.
#[must_use]
pub fn render_task_scheduler_xml(spec: &ServiceSpec) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let _ = writeln!(
        out,
        "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
    );
    let _ = writeln!(out, "  <RegistrationInfo>");
    let _ = writeln!(
        out,
        "    <Description>{}</Description>",
        escape_xml(&spec.description)
    );
    let _ = writeln!(out, "  </RegistrationInfo>");
    let _ = writeln!(out, "  <Triggers>");
    let _ = writeln!(out, "    <LogonTrigger>");
    let _ = writeln!(out, "      <Enabled>true</Enabled>");
    let _ = writeln!(out, "    </LogonTrigger>");
    let _ = writeln!(out, "  </Triggers>");
    let _ = writeln!(out, "  <Settings>");
    let _ = writeln!(
        out,
        "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
    );
    let _ = writeln!(
        out,
        "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"
    );
    let _ = writeln!(
        out,
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"
    );
    let _ = writeln!(out, "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>");
    if spec.restart != RestartPolicy::Never {
        let interval_secs = spec.restart_delay_secs.max(1);
        let _ = writeln!(out, "    <RestartOnFailure>");
        let _ = writeln!(out, "      <Interval>PT{interval_secs}S</Interval>");
        let _ = writeln!(out, "      <Count>999</Count>");
        let _ = writeln!(out, "    </RestartOnFailure>");
    }
    let _ = writeln!(out, "  </Settings>");
    let _ = writeln!(out, "  <Actions Context=\"Author\">");
    let _ = writeln!(out, "    <Exec>");
    let _ = writeln!(
        out,
        "      <Command>{}</Command>",
        escape_xml(spec.program.as_str())
    );
    if !spec.args.is_empty() {
        let joined = spec
            .args
            .iter()
            .map(|a| quote_windows_arg(a))
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(out, "      <Arguments>{}</Arguments>", escape_xml(&joined));
    }
    if let Some(dir) = &spec.working_dir {
        let _ = writeln!(
            out,
            "      <WorkingDirectory>{}</WorkingDirectory>",
            escape_xml(dir.as_str())
        );
    }
    let _ = writeln!(out, "    </Exec>");
    let _ = writeln!(out, "  </Actions>");
    let _ = writeln!(out, "</Task>");
    out
}

/// Renders a canonical JSON descriptor for [`WindowsServiceMode::WindowsService`].
#[must_use]
pub fn render_windows_service_spec(spec: &ServiceSpec) -> String {
    let service_name = spec
        .unit_name
        .strip_suffix(".service")
        .unwrap_or(&spec.unit_name)
        .to_owned();
    let descriptor = WindowsServiceDescriptor {
        service_name,
        display_name: spec.description.clone(),
        binary_path: spec.program.clone(),
        args: spec.args.clone(),
        working_dir: spec.working_dir.clone(),
        env: spec.env.clone(),
        restart: spec.restart,
        restart_delay_secs: spec.restart_delay_secs,
        start_type: match spec.restart {
            RestartPolicy::Never => "demand".to_owned(),
            RestartPolicy::Always | RestartPolicy::OnFailure => "auto".to_owned(),
        },
    };
    let mut json = serde_json::to_string_pretty(&descriptor).unwrap_or_else(|_| "{}".to_owned());
    json.push('\n');
    json
}

/// Renders a Windows URL protocol registration descriptor JSON (`HKCU\Software\Classes\<scheme>`).
#[must_use]
pub fn render_url_scheme_spec(app_id: &AppId, spec: &UrlSchemeSpec) -> String {
    #[derive(Serialize)]
    struct WindowsUrlHandler<'a> {
        app_id: &'a str,
        scheme: &'a str,
        description: &'a str,
        registry_root: String,
        command: String,
    }
    let payload = WindowsUrlHandler {
        app_id: app_id.as_str(),
        scheme: &spec.scheme,
        description: &spec.description,
        registry_root: format!(r"HKCU\Software\Classes\{}", spec.scheme),
        command: format!("{} \"%1\"", quote_windows_arg(spec.executable.as_str())),
    };
    let mut json = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned());
    json.push('\n');
    json
}

/// Returns argument vector for `schtasks.exe /Create /TN <name> /XML <path> /F`.
#[must_use]
pub fn schtasks_create_args(spec: &ServiceSpec, xml_path: &HostPath) -> Vec<String> {
    let task_name = spec
        .unit_name
        .strip_suffix(".service")
        .unwrap_or(&spec.unit_name)
        .to_owned();
    vec![
        "/Create".to_owned(),
        "/TN".to_owned(),
        task_name,
        "/XML".to_owned(),
        xml_path.as_str().to_owned(),
        "/F".to_owned(),
    ]
}

/// Returns argument vector for `sc.exe create <name> binPath= "..." start= auto`.
#[must_use]
pub fn sc_create_args(spec: &ServiceSpec) -> Vec<String> {
    let service_name = spec
        .unit_name
        .strip_suffix(".service")
        .unwrap_or(&spec.unit_name)
        .to_owned();
    let mut bin_parts = vec![quote_windows_arg(spec.program.as_str())];
    for arg in &spec.args {
        bin_parts.push(quote_windows_arg(arg));
    }
    let start = match spec.restart {
        RestartPolicy::Never => "demand",
        RestartPolicy::Always | RestartPolicy::OnFailure => "auto",
    };
    vec![
        "create".to_owned(),
        service_name,
        format!("binPath= {}", bin_parts.join(" ")),
        format!("start= {start}"),
        format!("DisplayName= {}", spec.description),
    ]
}

fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        return arg.to_owned();
    }
    let escaped = arg.replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn escape_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}
