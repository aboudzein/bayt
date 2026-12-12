//! macOS `launchd` `LaunchAgent` property list (`.plist`) and URL scheme generators.

use std::fmt::Write as _;

use crate::error::PathError;
use crate::platform::{AppId, HostPath};
use crate::spec::{RestartPolicy, ServiceSpec, UrlSchemeSpec};

/// Computes `<unit_dir>/<label>.plist`.
///
/// # Errors
///
/// Returns [`PathError`] if joining `<label>.plist` fails.
pub fn plist_path(unit_dir: &HostPath, label: &str) -> Result<HostPath, PathError> {
    let has_plist_ext = std::path::Path::new(label)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("plist"));
    let name = if has_plist_ext {
        label.to_owned()
    } else {
        format!("{label}.plist")
    };
    unit_dir.join(&name)
}

/// Renders a canonical Apple XML 1.0 `LaunchAgent` `.plist` for `spec`.
#[must_use]
pub fn render_launch_agent_plist(spec: &ServiceSpec) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let _ = writeln!(
        out,
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
    );
    let _ = writeln!(out, "<plist version=\"1.0\">");
    let _ = writeln!(out, "<dict>");

    write_key_string(&mut out, 1, "Label", &spec.label);

    indent(&mut out, 1);
    let _ = writeln!(out, "<key>ProgramArguments</key>");
    indent(&mut out, 1);
    let _ = writeln!(out, "<array>");
    write_string(&mut out, 2, spec.program.as_str());
    for arg in &spec.args {
        write_string(&mut out, 2, arg);
    }
    indent(&mut out, 1);
    let _ = writeln!(out, "</array>");

    if let Some(dir) = &spec.working_dir {
        write_key_string(&mut out, 1, "WorkingDirectory", dir.as_str());
    }

    if !spec.env.is_empty() {
        indent(&mut out, 1);
        let _ = writeln!(out, "<key>EnvironmentVariables</key>");
        indent(&mut out, 1);
        let _ = writeln!(out, "<dict>");
        for (k, v) in &spec.env {
            write_key_string(&mut out, 2, k, v);
        }
        indent(&mut out, 1);
        let _ = writeln!(out, "</dict>");
    }

    let run_at_load = spec.restart != RestartPolicy::Never;
    write_key_bool(&mut out, 1, "RunAtLoad", run_at_load);

    indent(&mut out, 1);
    let _ = writeln!(out, "<key>KeepAlive</key>");
    match spec.restart {
        RestartPolicy::Always => {
            indent(&mut out, 1);
            let _ = writeln!(out, "<true/>");
        }
        RestartPolicy::OnFailure => {
            indent(&mut out, 1);
            let _ = writeln!(out, "<dict>");
            write_key_bool(&mut out, 2, "SuccessfulExit", false);
            indent(&mut out, 1);
            let _ = writeln!(out, "</dict>");
        }
        RestartPolicy::Never => {
            indent(&mut out, 1);
            let _ = writeln!(out, "<false/>");
        }
    }

    if spec.restart != RestartPolicy::Never {
        indent(&mut out, 1);
        let _ = writeln!(out, "<key>ThrottleInterval</key>");
        indent(&mut out, 1);
        let _ = writeln!(out, "<integer>{}</integer>", spec.restart_delay_secs);
    }

    if let Some(stdout) = &spec.stdout_log {
        write_key_string(&mut out, 1, "StandardOutPath", stdout.as_str());
    }
    if let Some(stderr) = &spec.stderr_log {
        write_key_string(&mut out, 1, "StandardErrorPath", stderr.as_str());
    }

    let _ = writeln!(out, "</dict>");
    let _ = writeln!(out, "</plist>");
    out
}

/// Renders a macOS `CFBundleURLTypes` plist snippet describing a URL scheme registration.
#[must_use]
pub fn render_url_scheme_plist(app_id: &AppId, spec: &UrlSchemeSpec) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let _ = writeln!(
        out,
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
    );
    let _ = writeln!(out, "<plist version=\"1.0\">");
    let _ = writeln!(out, "<dict>");
    write_key_string(&mut out, 1, "CFBundleIdentifier", app_id.as_str());
    write_key_string(&mut out, 1, "CFBundleExecutable", spec.executable.as_str());
    indent(&mut out, 1);
    let _ = writeln!(out, "<key>CFBundleURLTypes</key>");
    indent(&mut out, 1);
    let _ = writeln!(out, "<array>");
    indent(&mut out, 2);
    let _ = writeln!(out, "<dict>");
    write_key_string(&mut out, 3, "CFBundleURLName", &spec.description);
    indent(&mut out, 3);
    let _ = writeln!(out, "<key>CFBundleURLSchemes</key>");
    indent(&mut out, 3);
    let _ = writeln!(out, "<array>");
    write_string(&mut out, 4, &spec.scheme);
    indent(&mut out, 3);
    let _ = writeln!(out, "</array>");
    indent(&mut out, 2);
    let _ = writeln!(out, "</dict>");
    indent(&mut out, 1);
    let _ = writeln!(out, "</array>");
    let _ = writeln!(out, "</dict>");
    let _ = writeln!(out, "</plist>");
    out
}

fn indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn write_string(out: &mut String, level: usize, value: &str) {
    indent(out, level);
    let _ = writeln!(out, "<string>{}</string>", escape_xml(value));
}

fn write_key_string(out: &mut String, level: usize, key: &str, value: &str) {
    indent(out, level);
    let _ = writeln!(out, "<key>{}</key>", escape_xml(key));
    write_string(out, level, value);
}

fn write_key_bool(out: &mut String, level: usize, key: &str, value: bool) {
    indent(out, level);
    let _ = writeln!(out, "<key>{}</key>", escape_xml(key));
    indent(out, level);
    if value {
        let _ = writeln!(out, "<true/>");
    } else {
        let _ = writeln!(out, "<false/>");
    }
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
