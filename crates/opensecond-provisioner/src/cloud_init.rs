//! Pure renderers: the hardened cloud-init document for a new cloud server
//! ([`render_cloud_init`]) and the one-line command for a machine the operator already has
//! ([`render_generic_linux_command`]).
//!
//! Both are deterministic: the same input gives the same bytes, with no timestamps or random
//! values, so a golden test pins the whole output. The three shell scripts they install are fixed
//! text ([`INSTALL_SERVER_SH`], [`SETUP_DATA_VOLUME_SH`], [`BOOTSTRAP_SH`]); user values never
//! enter a script body. They reach the host only as
//!
//! - double-quoted YAML scalars (hostname, SSH keys), after an allow-list check, and
//! - single-quoted shell words in a root-only settings file (version, join code), after an
//!   allow-list that excludes every quote, `$`, backslash, and whitespace.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::error::{ProvisionError, ValidationError};
use crate::http::BaseUrl;
use crate::spec::{ProvisionSpec, validate_join_code, validate_version};

/// The server installer: downloads a release build, checks it against `SHA256SUMS`, installs the
/// systemd unit (Linux) or launchd daemon (macOS), joins a primary when given a code, and starts
/// the service. Publish it as the `install-server.sh` release asset.
pub const INSTALL_SERVER_SH: &str = include_str!("assets/install-server.sh");
/// Sets up the LUKS2-encrypted data volume at `/var/lib/opensecond`.
pub const SETUP_DATA_VOLUME_SH: &str = include_str!("assets/setup-data-volume.sh");
/// Runs once from cloud-init: data volume, then install, then deletes the settings file.
pub const BOOTSTRAP_SH: &str = include_str!("assets/bootstrap.sh");

/// The largest user data every supported provider accepts (Hetzner: 32 KiB).
pub const MAX_USER_DATA_BYTES: usize = 32 * 1024;

/// Where the installer for the newest release is published.
pub const LATEST_INSTALLER_URL: &str =
    "https://github.com/opensecond/opensecond/releases/latest/download/install-server.sh";

/// The TCP ports the firewall leaves open: SSH, and HTTP and HTTPS for Caddy (HTTP answers the
/// ACME challenge and redirects to HTTPS).
pub const OPEN_TCP_PORTS: [u16; 3] = [22, 80, 443];

const LIB_DIR: &str = "/usr/local/lib/opensecond";
/// Where `opensecond-server serve` listens by default; only the TLS front end reaches it.
const SERVER_LISTEN: &str = "127.0.0.1:18990";
const SETTINGS_FILE: &str = "/etc/opensecond/bootstrap.env";

/// Renders the cloud-init user data for `spec`.
///
/// The document:
///
/// - sets the hostname and authorizes `spec.ssh_public_keys` for root;
/// - turns off SSH password and keyboard-interactive login and locks the root password;
/// - lets the firewall (UFW) accept only TCP 22, 80, and 443;
/// - upgrades packages and turns on unattended security upgrades;
/// - when `enable_encrypted_data_volume` is set, puts `/var/lib/opensecond` on a LUKS2 volume;
/// - installs `opensecond-server` (the pinned `opensecond_version`, or the newest) as a systemd
///   service listening on `127.0.0.1:18990`, after `opensecond-server --join-primary <code>`
///   when a join code is set;
/// - when the hostname is a full domain name (`opensecond.example.com`), installs Caddy in front
///   of it on 443, which gets a certificate for that name once DNS points at the server, and
///   sets the server's `OPENSECOND_PUBLIC_URL` to `https://<hostname>`. A single-label hostname
///   gets no TLS front end: reach the server over SSH (`ssh -L 18990:127.0.0.1:18990`).
///
/// # Errors
///
/// [`ProvisionError::Invalid`] when the spec fails [`ProvisionSpec::validate`] or the document
/// would exceed [`MAX_USER_DATA_BYTES`].
///
/// # Examples
///
/// ```
/// use opensecond_provisioner::{ProviderKind, ProvisionSpec, render_cloud_init};
///
/// let spec = ProvisionSpec {
///     provider: ProviderKind::DigitalOcean,
///     region: "nyc3".to_owned(),
///     size: "s-2vcpu-4gb".to_owned(),
///     hostname: "opensecond-nyc".to_owned(),
///     ssh_public_keys: vec![
///         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKksNuZqJe6Z/4Yvqo6HmHvmx80Tw+5mHEAKRbDx47Ey ops@example.com".to_owned(),
///     ],
///     join_primary_code: None,
///     enable_encrypted_data_volume: false,
///     enable_backups: true,
///     opensecond_version: Some("0.1.0-alpha.19".to_owned()),
/// };
/// let yaml = render_cloud_init(&spec)?;
/// assert!(yaml.starts_with("#cloud-config\n"));
/// assert!(yaml.contains("ssh_pwauth: false"));
/// assert_eq!(yaml, render_cloud_init(&spec)?);
///
/// let mut hostile = spec.clone();
/// hostile.hostname = "box\nruncmd: [rm, -rf, /]".to_owned();
/// assert!(render_cloud_init(&hostile).is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn render_cloud_init(spec: &ProvisionSpec) -> Result<String, ProvisionError> {
    spec.validate()?;
    let fqdn = spec.hostname.contains('.');
    let mut doc = Doc::default();
    write_header(&mut doc, spec, fqdn);
    write_files(&mut doc, spec, fqdn);
    write_commands(&mut doc, fqdn);
    let rendered = doc.finish();
    if rendered.len() > MAX_USER_DATA_BYTES {
        return Err(ValidationError::UserDataTooLarge {
            size: rendered.len(),
            max: MAX_USER_DATA_BYTES,
        }
        .into());
    }
    Ok(rendered)
}

/// Hostname, SSH, and packages.
fn write_header(doc: &mut Doc, spec: &ProvisionSpec, fqdn: bool) {
    doc.line("#cloud-config");
    doc.line("# Rendered by opensecond-provisioner. Keys only, firewall on, security upgrades on.");
    match spec.hostname.split_once('.') {
        Some((short, _)) => {
            doc.line(format!("hostname: {}", quote(short)));
            doc.line(format!("fqdn: {}", quote(&spec.hostname)));
        }
        None => doc.line(format!("hostname: {}", quote(&spec.hostname))),
    }
    doc.line("preserve_hostname: false");
    doc.line("ssh_pwauth: false");
    doc.line("disable_root: false");
    doc.line("ssh_authorized_keys:");
    for key in &spec.ssh_public_keys {
        doc.line(format!("  - {}", quote(key)));
    }
    doc.line("package_update: true");
    doc.line("package_upgrade: true");
    doc.line("packages:");
    let mut packages = vec!["ca-certificates", "curl", "ufw", "unattended-upgrades"];
    if spec.enable_encrypted_data_volume {
        packages.push("cryptsetup");
    }
    if fqdn {
        packages.push("caddy");
    }
    packages.sort_unstable();
    for package in packages {
        doc.line(format!("  - {}", quote(package)));
    }
}

/// Configuration files, the three scripts, the settings file, and the TLS front end.
fn write_files(doc: &mut Doc, spec: &ProvisionSpec, fqdn: bool) {
    doc.line("write_files:");
    doc.file(
        "/etc/ssh/sshd_config.d/00-opensecond-hardening.conf",
        "0644",
        "# Written by opensecond-provisioner: keys only, no passwords.\n\
         PasswordAuthentication no\n\
         KbdInteractiveAuthentication no\n\
         PermitEmptyPasswords no\n\
         PermitRootLogin prohibit-password\n",
    );
    doc.file(
        "/etc/apt/apt.conf.d/20auto-upgrades",
        "0644",
        "APT::Periodic::Update-Package-Lists \"1\";\n\
         APT::Periodic::Unattended-Upgrade \"1\";\n",
    );
    doc.file(
        &format!("{LIB_DIR}/install-server.sh"),
        "0755",
        INSTALL_SERVER_SH,
    );
    if spec.enable_encrypted_data_volume {
        doc.file(
            &format!("{LIB_DIR}/setup-data-volume.sh"),
            "0700",
            SETUP_DATA_VOLUME_SH,
        );
    }
    doc.file(&format!("{LIB_DIR}/bootstrap.sh"), "0700", BOOTSTRAP_SH);
    doc.file(SETTINGS_FILE, "0600", &settings(spec));
    if fqdn {
        let host = &spec.hostname;
        doc.file(
            "/etc/opensecond/Caddyfile",
            "0644",
            &format!(
                "# Written by opensecond-provisioner: TLS for {host}, with a certificate Caddy\n\
                 # gets and renews by itself once DNS points here, in front of the local server.\n\
                 {host} {{\n    reverse_proxy {SERVER_LISTEN}\n}}\n"
            ),
        );
        doc.file(
            "/etc/systemd/system/opensecond-server.service.d/10-public-url.conf",
            "0644",
            &format!("[Service]\nEnvironment=OPENSECOND_PUBLIC_URL=https://{host}\n"),
        );
    }
}

/// Firewall, SSH restart, root password lock, Caddy, then the bootstrap.
fn write_commands(doc: &mut Doc, fqdn: bool) {
    doc.line("runcmd:");
    doc.command(&["ufw", "default", "deny", "incoming"]);
    doc.command(&["ufw", "default", "allow", "outgoing"]);
    for port in OPEN_TCP_PORTS {
        doc.command(&["ufw", "allow", &format!("{port}/tcp")]);
    }
    doc.command(&["ufw", "--force", "enable"]);
    doc.command(&[
        "sh",
        "-c",
        "systemctl restart ssh || systemctl restart sshd",
    ]);
    doc.command(&["passwd", "--lock", "root"]);
    if fqdn {
        doc.command(&[
            "install",
            "-m",
            "0644",
            "/etc/opensecond/Caddyfile",
            "/etc/caddy/Caddyfile",
        ]);
        doc.command(&["systemctl", "reload-or-restart", "caddy"]);
    }
    doc.command(&[&format!("{LIB_DIR}/bootstrap.sh")]);
}

/// The root-only settings file `bootstrap.sh` reads once and deletes.
fn settings(spec: &ProvisionSpec) -> String {
    let mut out = String::from("# Read once by bootstrap.sh, then deleted.\n");
    let mut export = |name: &str, value: &str| {
        for part in ["export ", name, "='", value, "'\n"] {
            out.push_str(part);
        }
    };
    let encrypt = if spec.enable_encrypted_data_volume {
        "1"
    } else {
        "0"
    };
    export("OPENSECOND_ENCRYPT_DATA", encrypt);
    if let Some(version) = &spec.opensecond_version {
        export("OPENSECOND_VERSION", version);
    }
    if let Some(code) = &spec.join_primary_code {
        export("OPENSECOND_JOIN_PRIMARY", code);
    }
    out
}

/// Settings for [`render_generic_linux_command`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GenericLinuxSpec {
    /// The OpenSecond release to install (`0.1.0-alpha.19`); `None` installs the newest.
    pub opensecond_version: Option<String>,
    /// A one-time code from an existing primary server to join.
    pub join_primary_code: Option<String>,
    /// Where to download `install-server.sh` from (a mirror). `None` uses the release's own copy:
    /// the pinned version's, or [`LATEST_INSTALLER_URL`].
    pub installer_url: Option<String>,
}

/// Renders the single command that installs (and optionally joins) `opensecond-server` on a Linux
/// or macOS machine the operator already has. It runs the same installer the cloud-init uses.
///
/// Every value is checked against an allow-list and single-quoted, so the command is safe to show
/// in a UI for copy and paste.
///
/// # Errors
///
/// [`ProvisionError::Invalid`] when the version, join code, or installer URL is malformed.
///
/// # Examples
///
/// ```
/// use opensecond_provisioner::{GenericLinuxSpec, render_generic_linux_command};
///
/// let command = render_generic_linux_command(&GenericLinuxSpec {
///     opensecond_version: Some("0.1.0-alpha.19".to_owned()),
///     join_primary_code: Some("JOIN-7f3a9c2e41".to_owned()),
///     installer_url: None,
/// })?;
/// assert_eq!(
///     command,
///     "curl -fsSL --proto '=https' --tlsv1.2 \
///      'https://github.com/opensecond/opensecond/releases/download/v0.1.0-alpha.19/install-server.sh' \
///      | sudo sh -s -- --version '0.1.0-alpha.19' --join-primary 'JOIN-7f3a9c2e41'",
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn render_generic_linux_command(spec: &GenericLinuxSpec) -> Result<String, ProvisionError> {
    if let Some(version) = &spec.opensecond_version {
        validate_version(version)?;
    }
    if let Some(code) = &spec.join_primary_code {
        validate_join_code(code)?;
    }
    let url = match (&spec.installer_url, &spec.opensecond_version) {
        (Some(url), _) => {
            // The same rules as an API base URL: no quotes, no credentials, HTTPS (or loopback).
            BaseUrl::new(url)?;
            url.clone()
        }
        (None, Some(version)) => format!(
            "https://github.com/opensecond/opensecond/releases/download/v{}/install-server.sh",
            version.strip_prefix('v').unwrap_or(version)
        ),
        (None, None) => LATEST_INSTALLER_URL.to_owned(),
    };
    let curl_proto = if url.starts_with("https://") {
        "--proto '=https' --tlsv1.2 "
    } else {
        ""
    };
    let mut command = format!("curl -fsSL {curl_proto}'{url}' | sudo sh");
    let mut args = Vec::new();
    if let Some(version) = &spec.opensecond_version {
        args.push(format!(
            "--version '{}'",
            version.strip_prefix('v').unwrap_or(version)
        ));
    }
    if let Some(code) = &spec.join_primary_code {
        args.push(format!("--join-primary '{code}'"));
    }
    if !args.is_empty() {
        command.push_str(" -s -- ");
        command.push_str(&args.join(" "));
    }
    Ok(command)
}

/// A YAML double-quoted scalar. Inputs are allow-listed before they get here; escaping `\`, `"`,
/// and control characters anyway keeps the renderer safe on its own.
fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            // Writing to a String cannot fail.
            c if c.is_control() => drop(write!(out, "\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A line-oriented YAML writer for the handful of shapes cloud-init needs.
#[derive(Debug, Default)]
struct Doc(String);

impl Doc {
    fn line(&mut self, line: impl AsRef<str>) {
        self.0.push_str(line.as_ref());
        self.0.push('\n');
    }

    /// One `write_files` entry with `content` as a literal block.
    fn file(&mut self, path: &str, permissions: &str, content: &str) {
        self.line(format!("  - path: {}", quote(path)));
        self.line("    owner: \"root:root\"");
        self.line(format!("    permissions: {}", quote(permissions)));
        self.line("    content: |");
        for line in content.lines() {
            if line.is_empty() {
                self.line("");
            } else {
                self.line(format!("      {line}"));
            }
        }
    }

    /// One `runcmd` entry in exec form (no shell parses it).
    fn command(&mut self, argv: &[&str]) {
        let words: Vec<String> = argv.iter().map(|word| quote(word)).collect();
        self.line(format!("  - [{}]", words.join(", ")));
    }

    fn finish(self) -> String {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::quote;

    #[test]
    fn quote_escapes_everything_yaml_could_read_as_syntax() {
        assert_eq!(quote("plain"), "\"plain\"");
        assert_eq!(quote("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote("a\\b"), "\"a\\\\b\"");
        assert_eq!(quote("a\nb"), "\"a\\u000Ab\"");
    }

    #[test]
    fn embedded_scripts_start_with_a_shebang_and_use_no_tabs() {
        for script in [
            super::INSTALL_SERVER_SH,
            super::SETUP_DATA_VOLUME_SH,
            super::BOOTSTRAP_SH,
        ] {
            assert!(script.starts_with("#!/bin/sh\n"));
            assert!(
                !script.contains('\t'),
                "YAML literal blocks may not hold tabs"
            );
        }
    }
}
