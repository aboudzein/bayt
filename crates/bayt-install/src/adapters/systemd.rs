//! Linux `systemd --user` unit and slice generators and retirement command helpers.

use std::fmt::Write as _;

use crate::error::PathError;
use crate::platform::HostPath;
use crate::spec::{RestartPolicy, ServiceSpec, SliceSpec};

/// Returns `name` normalized with a `.service` suffix.
#[must_use]
pub fn normalize_service_unit_name(name: &str) -> String {
    let has_ext = std::path::Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("service"));
    if has_ext {
        name.to_owned()
    } else {
        format!("{name}.service")
    }
}

/// Returns `name` normalized with a `.slice` suffix.
#[must_use]
pub fn normalize_slice_unit_name(name: &str) -> String {
    let has_ext = std::path::Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("slice"));
    if has_ext {
        name.to_owned()
    } else {
        format!("{name}.slice")
    }
}

/// Computes the `.service` unit path inside `unit_dir`.
///
/// # Errors
///
/// Returns [`PathError`] if joining the normalized unit file name fails.
pub fn service_unit_path(unit_dir: &HostPath, unit_name: &str) -> Result<HostPath, PathError> {
    unit_dir.join(&normalize_service_unit_name(unit_name))
}

/// Computes the `.slice` unit path inside `unit_dir`.
///
/// # Errors
///
/// Returns [`PathError`] if joining the normalized slice file name fails.
pub fn slice_unit_path(unit_dir: &HostPath, slice_name: &str) -> Result<HostPath, PathError> {
    unit_dir.join(&normalize_slice_unit_name(slice_name))
}

/// Renders a deterministic `systemd --user` `[Service]` unit file.
#[must_use]
pub fn render_service_unit(spec: &ServiceSpec) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "[Unit]");
    let _ = writeln!(out, "Description={}", sanitize_line(&spec.description));
    let _ = writeln!(out, "After=network-online.target");
    let _ = writeln!(out, "Wants=network-online.target");
    let _ = writeln!(out);
    let _ = writeln!(out, "[Service]");
    let _ = writeln!(out, "Type=simple");

    let mut exec_parts = Vec::with_capacity(1 + spec.args.len());
    exec_parts.push(escape_exec_arg(spec.program.as_str()));
    for arg in &spec.args {
        exec_parts.push(escape_exec_arg(arg));
    }
    let _ = writeln!(out, "ExecStart={}", exec_parts.join(" "));

    if let Some(dir) = &spec.working_dir {
        let _ = writeln!(out, "WorkingDirectory={}", escape_exec_arg(dir.as_str()));
    }

    for (key, value) in &spec.env {
        let assignment = format!("{key}={value}");
        let _ = writeln!(out, "Environment={}", quote_systemd_value(&assignment));
    }

    if let Some(slice) = &spec.slice {
        let _ = writeln!(out, "Slice={}", normalize_slice_unit_name(&slice.name));
    }

    let restart = match spec.restart {
        RestartPolicy::Always => "always",
        RestartPolicy::OnFailure => "on-failure",
        RestartPolicy::Never => "no",
    };
    let _ = writeln!(out, "Restart={restart}");
    if spec.restart != RestartPolicy::Never {
        let _ = writeln!(out, "RestartSec={}", spec.restart_delay_secs);
    }

    if let Some(stdout) = &spec.stdout_log {
        let _ = writeln!(out, "StandardOutput=append:{}", stdout.as_str());
    }
    if let Some(stderr) = &spec.stderr_log {
        let _ = writeln!(out, "StandardError=append:{}", stderr.as_str());
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "[Install]");
    let _ = writeln!(out, "WantedBy=default.target");
    out
}

/// Renders a deterministic `systemd --user` `[Slice]` unit file for resource isolation.
#[must_use]
pub fn render_slice_unit(slice: &SliceSpec) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "[Unit]");
    let _ = writeln!(out, "Description={}", sanitize_line(&slice.description));
    let _ = writeln!(out);
    let _ = writeln!(out, "[Slice]");
    if let Some(mem) = &slice.memory_max {
        let _ = writeln!(out, "MemoryMax={}", sanitize_line(mem));
    }
    if let Some(cpu) = &slice.cpu_quota {
        let _ = writeln!(out, "CPUQuota={}", sanitize_line(cpu));
    }
    out
}

/// Returns the ordered `systemctl --user` argument vectors used to stop and disable a legacy
/// unit.
#[must_use]
pub fn systemd_retire_commands(unit_name: &str) -> Vec<Vec<String>> {
    let unit = normalize_service_unit_name(unit_name);
    vec![
        vec![
            "systemctl".to_owned(),
            "--user".to_owned(),
            "stop".to_owned(),
            unit.clone(),
        ],
        vec![
            "systemctl".to_owned(),
            "--user".to_owned(),
            "disable".to_owned(),
            unit,
        ],
    ]
}

/// Escapes a command argument for systemd `ExecStart=` and XDG desktop `Exec=` lines.
#[must_use]
pub fn escape_exec_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '"' | '\'' | '\\' | '$' | '%'));
    if !needs_quotes {
        return arg.to_owned();
    }
    quote_systemd_value(arg)
}

fn quote_systemd_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' => out.push(' '),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn sanitize_line(value: &str) -> String {
    value.replace(['\r', '\n'], " ")
}
