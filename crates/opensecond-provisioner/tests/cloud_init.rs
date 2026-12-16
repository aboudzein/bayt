//! Cloud-init and generic command tests: a byte-exact golden document, the hardening each
//! option adds, and rejection of every shell or YAML injection attempt.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use opensecond_provisioner::cloud_init::{BOOTSTRAP_SH, INSTALL_SERVER_SH, SETUP_DATA_VOLUME_SH};
use opensecond_provisioner::{
    GenericLinuxSpec, LATEST_INSTALLER_URL, ProviderKind, ProvisionError, ProvisionSpec,
    ValidationError, render_cloud_init, render_generic_linux_command,
};

const OPS_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKksNuZqJe6Z/4Yvqo6HmHvmx80Tw+5mHEAKRbDx47Ey ops@example.com";
const DEV_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO8mDpqjxnOvJA0XomYEgDYajggdH/7KKl7Q4yGfwYVn";

fn full_spec() -> ProvisionSpec {
    ProvisionSpec {
        provider: ProviderKind::DigitalOcean,
        region: "sfo3".to_owned(),
        size: "s-2vcpu-4gb".to_owned(),
        hostname: "opensecond.example.com".to_owned(),
        ssh_public_keys: vec![OPS_KEY.to_owned(), DEV_KEY.to_owned()],
        join_primary_code: Some("JOIN-7f3a9c2e41b8".to_owned()),
        enable_encrypted_data_volume: true,
        enable_backups: true,
        opensecond_version: Some("0.1.0-alpha.19".to_owned()),
    }
}

fn minimal_spec() -> ProvisionSpec {
    ProvisionSpec {
        hostname: "opensecond-1".to_owned(),
        ssh_public_keys: vec![OPS_KEY.to_owned()],
        join_primary_code: None,
        enable_encrypted_data_volume: false,
        enable_backups: false,
        opensecond_version: None,
        ..full_spec()
    }
}

#[allow(clippy::panic, reason = "a failed check is a failed test")]
fn invalid(spec: &ProvisionSpec) -> ValidationError {
    match render_cloud_init(spec) {
        Err(ProvisionError::Invalid(error)) => error,
        other => panic!("expected a validation error, got {other:?}"),
    }
}

#[test]
fn full_document_matches_the_golden_file() {
    let rendered = render_cloud_init(&full_spec()).unwrap();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/cloud-init-full.yaml"
    );
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(path, &rendered).unwrap();
    }
    let golden = std::fs::read_to_string(path).unwrap();
    assert_eq!(
        rendered, golden,
        "rerun with UPDATE_GOLDEN=1 and review the diff"
    );
    assert_eq!(rendered, render_cloud_init(&full_spec()).unwrap());
}

#[test]
fn the_document_hardens_ssh_firewall_and_upgrades() {
    let yaml = render_cloud_init(&minimal_spec()).unwrap();
    assert!(yaml.starts_with("#cloud-config\n"));
    for needle in [
        "hostname: \"opensecond-1\"\n",
        "ssh_pwauth: false\n",
        "      PasswordAuthentication no\n",
        "      KbdInteractiveAuthentication no\n",
        "      PermitRootLogin prohibit-password\n",
        "      APT::Periodic::Unattended-Upgrade \"1\";\n",
        "  - \"unattended-upgrades\"\n",
        "  - [\"ufw\", \"default\", \"deny\", \"incoming\"]\n",
        "  - [\"ufw\", \"--force\", \"enable\"]\n",
        "  - [\"passwd\", \"--lock\", \"root\"]\n",
        "  - [\"/usr/local/lib/opensecond/bootstrap.sh\"]\n",
        "      export OPENSECOND_ENCRYPT_DATA='0'\n",
    ] {
        assert!(yaml.contains(needle), "missing {needle:?}");
    }
    let allowed: Vec<&str> = yaml
        .lines()
        .filter(|line| line.starts_with("  - [\"ufw\", \"allow\""))
        .collect();
    assert_eq!(
        allowed,
        [
            "  - [\"ufw\", \"allow\", \"22/tcp\"]",
            "  - [\"ufw\", \"allow\", \"80/tcp\"]",
            "  - [\"ufw\", \"allow\", \"443/tcp\"]",
        ]
    );
    // Without the options, nothing about them is written.
    assert!(!yaml.contains("fqdn:"));
    assert!(!yaml.contains("cryptsetup"));
    assert!(!yaml.contains("caddy"));
    assert!(!yaml.contains("OPENSECOND_PUBLIC_URL"));
    assert!(!yaml.contains("path: \"/usr/local/lib/opensecond/setup-data-volume.sh\""));
    assert!(!yaml.contains("OPENSECOND_JOIN_PRIMARY="));
    assert!(!yaml.contains("OPENSECOND_VERSION="));
}

#[test]
fn options_add_exactly_their_pieces() {
    let yaml = render_cloud_init(&full_spec()).unwrap();
    assert!(yaml.contains("hostname: \"opensecond\"\nfqdn: \"opensecond.example.com\"\n"));
    assert!(yaml.contains("  - \"cryptsetup\"\n"));
    assert!(yaml.contains("/usr/local/lib/opensecond/setup-data-volume.sh"));
    assert!(yaml.contains("      export OPENSECOND_ENCRYPT_DATA='1'\n"));
    assert!(yaml.contains("      export OPENSECOND_VERSION='0.1.0-alpha.19'\n"));
    assert!(yaml.contains("      export OPENSECOND_JOIN_PRIMARY='JOIN-7f3a9c2e41b8'\n"));
    assert!(yaml.contains(&format!("  - \"{OPS_KEY}\"\n  - \"{DEV_KEY}\"\n")));
    // A full domain name gets Caddy in front, with the server's public URL to match.
    assert!(yaml.contains("  - \"caddy\"\n"));
    assert!(yaml.contains(
        "      opensecond.example.com {\n          reverse_proxy 127.0.0.1:18990\n      }\n"
    ));
    assert!(
        yaml.contains("      Environment=OPENSECOND_PUBLIC_URL=https://opensecond.example.com\n")
    );
    assert!(yaml.contains("  - [\"systemctl\", \"reload-or-restart\", \"caddy\"]\n"));
    // The join code is written once, to the root-only settings file, never into a command.
    assert_eq!(yaml.matches("JOIN-7f3a9c2e41b8").count(), 1);
    let settings = yaml
        .find("path: \"/etc/opensecond/bootstrap.env\"")
        .unwrap();
    assert!(yaml[settings..].starts_with(
        "path: \"/etc/opensecond/bootstrap.env\"\n    owner: \"root:root\"\n    permissions: \"0600\"\n"
    ));
}

#[test]
fn scripts_are_embedded_verbatim() {
    let yaml = render_cloud_init(&full_spec()).unwrap();
    for script in [INSTALL_SERVER_SH, SETUP_DATA_VOLUME_SH, BOOTSTRAP_SH] {
        let indented: String = script
            .lines()
            .map(|line| {
                if line.is_empty() {
                    "\n".to_owned()
                } else {
                    format!("      {line}\n")
                }
            })
            .collect();
        assert!(yaml.contains(&indented));
    }
    // The installer checks the release checksum and runs the documented service shape.
    assert!(INSTALL_SERVER_SH.contains("SHA256SUMS"));
    assert!(INSTALL_SERVER_SH.contains("ExecStart=/usr/local/bin/opensecond-server serve"));
    assert!(INSTALL_SERVER_SH.contains("KillMode=mixed"));
    assert!(INSTALL_SERVER_SH.contains("--join-primary \"$code\""));
    assert!(INSTALL_SERVER_SH.contains("cannot join a primary server"));
    assert!(SETUP_DATA_VOLUME_SH.contains("luksFormat --type luks2"));
}

#[test]
fn hostnames_must_be_lowercase_rfc_1123() {
    for good in ["a", "opensecond-1", "box.example.com", "x1.y2.z3"] {
        let mut spec = minimal_spec();
        spec.hostname = good.to_owned();
        render_cloud_init(&spec).unwrap();
    }
    for bad in [
        "",
        "Box",
        "-box",
        "box-",
        "box..example",
        ".box",
        "box.",
        "box_1",
        "192.168.1.10",
        "box\nruncmd: [reboot]",
        "box\"; reboot; \"",
        "box$(reboot)",
        "box`reboot`",
        "box name",
        &"a".repeat(64),
        &format!("{}.com", vec!["a".repeat(63); 4].join(".")),
    ] {
        let mut spec = minimal_spec();
        spec.hostname = bad.to_owned();
        assert!(
            render_cloud_init(&spec).is_err(),
            "{bad:?} should be rejected"
        );
    }
}

#[test]
fn ssh_keys_must_be_real_single_line_keys_without_options() {
    let mut none = minimal_spec();
    none.ssh_public_keys.clear();
    assert_eq!(invalid(&none), ValidationError::NoSshKeys);

    let mut twice = minimal_spec();
    twice.ssh_public_keys = vec![OPS_KEY.to_owned(), DEV_KEY.to_owned(), OPS_KEY.to_owned()];
    assert_eq!(
        invalid(&twice),
        ValidationError::DuplicateSshKey { index: 2 }
    );

    let mut many = minimal_spec();
    many.ssh_public_keys = vec![OPS_KEY.to_owned(); 17];
    assert_eq!(invalid(&many), ValidationError::TooManySshKeys { max: 16 });

    let body = OPS_KEY.split(' ').nth(1).unwrap();
    for bad in [
        format!("command=\"reboot\" ssh-ed25519 {body}"),
        format!("ssh-ed25519 {body} ops@example.com\nssh-ed25519 {body}"),
        format!("ssh-ed25519 {body} \"; reboot"),
        format!("ssh-ed25519 {body} $(reboot)"),
        format!("ssh-dss {body}"),
        format!("ssh-rsa {body}"),
        "ssh-ed25519".to_owned(),
        "ssh-ed25519 not-base64!".to_owned(),
        format!("ssh-ed25519  {body}"),
        format!("ssh-ed25519 {body} caf\u{e9}"),
    ] {
        let mut spec = minimal_spec();
        spec.ssh_public_keys = vec![bad.clone()];
        assert!(
            matches!(
                invalid(&spec),
                ValidationError::InvalidSshKey { index: 0, .. }
            ),
            "{bad:?} should be rejected"
        );
    }

    let mut commented = minimal_spec();
    commented.ssh_public_keys = vec![format!("ssh-ed25519 {body} Ops Laptop, Portland OR")];
    render_cloud_init(&commented).unwrap();
}

#[test]
fn join_codes_versions_regions_and_sizes_are_allow_listed() {
    for (field, value) in [
        ("join", "short"),
        ("join", "JOIN-abc'; reboot; '"),
        ("join", "JOIN abcdefgh"),
        ("join", "JOIN-$(reboot)"),
        ("version", "latest"),
        ("version", "1.0;reboot"),
        ("version", "1.0'"),
        ("version", "v"),
        ("region", "NYC3"),
        ("region", "nyc3\n"),
        ("size", "s-1vcpu-1gb\"x"),
        ("size", ""),
    ] {
        let mut spec = minimal_spec();
        match field {
            "join" => spec.join_primary_code = Some(value.to_owned()),
            "version" => spec.opensecond_version = Some(value.to_owned()),
            "region" => spec.region = value.to_owned(),
            _ => spec.size = value.to_owned(),
        }
        assert!(
            render_cloud_init(&spec).is_err(),
            "{field} {value:?} should be rejected"
        );
    }
    let mut spec = minimal_spec();
    spec.join_primary_code = Some("abc".to_owned());
    assert_eq!(
        invalid(&spec),
        ValidationError::TooShort {
            field: "join_primary_code",
            min: 8
        }
    );
    spec.join_primary_code = None;
    spec.opensecond_version = Some("v1.2.3+build.7".to_owned());
    render_cloud_init(&spec).unwrap();
}

#[test]
fn errors_never_echo_the_join_code() {
    let mut spec = minimal_spec();
    spec.join_primary_code = Some("SECRET-code-with'quote".to_owned());
    let message = render_cloud_init(&spec).unwrap_err().to_string();
    assert!(!message.contains("SECRET"), "{message}");
    assert!(message.contains("join_primary_code"));
}

#[test]
fn generic_command_pins_quotes_and_validates() {
    assert_eq!(
        render_generic_linux_command(&GenericLinuxSpec::default()).unwrap(),
        format!("curl -fsSL --proto '=https' --tlsv1.2 '{LATEST_INSTALLER_URL}' | sudo sh")
    );
    assert_eq!(
        render_generic_linux_command(&GenericLinuxSpec {
            opensecond_version: Some("v0.1.0-alpha.19".to_owned()),
            join_primary_code: None,
            installer_url: None,
        })
        .unwrap(),
        "curl -fsSL --proto '=https' --tlsv1.2 \
         'https://github.com/opensecond/opensecond/releases/download/v0.1.0-alpha.19/install-server.sh' \
         | sudo sh -s -- --version '0.1.0-alpha.19'"
    );
    assert_eq!(
        render_generic_linux_command(&GenericLinuxSpec {
            opensecond_version: None,
            join_primary_code: Some("JOIN-7f3a9c2e41b8".to_owned()),
            installer_url: Some(
                "https://mirror.example.com/opensecond/install-server.sh".to_owned()
            ),
        })
        .unwrap(),
        "curl -fsSL --proto '=https' --tlsv1.2 'https://mirror.example.com/opensecond/install-server.sh' \
         | sudo sh -s -- --join-primary 'JOIN-7f3a9c2e41b8'"
    );
    assert_eq!(
        render_generic_linux_command(&GenericLinuxSpec {
            installer_url: Some("http://127.0.0.1:8000/install-server.sh".to_owned()),
            ..GenericLinuxSpec::default()
        })
        .unwrap(),
        "curl -fsSL 'http://127.0.0.1:8000/install-server.sh' | sudo sh"
    );
    for spec in [
        GenericLinuxSpec {
            join_primary_code: Some("x'; rm -rf / #".to_owned()),
            ..GenericLinuxSpec::default()
        },
        GenericLinuxSpec {
            opensecond_version: Some("1.0 --join-primary evil".to_owned()),
            ..GenericLinuxSpec::default()
        },
        GenericLinuxSpec {
            installer_url: Some("https://example.com/x.sh' | sh; echo '".to_owned()),
            ..GenericLinuxSpec::default()
        },
        GenericLinuxSpec {
            installer_url: Some("http://example.com/install-server.sh".to_owned()),
            ..GenericLinuxSpec::default()
        },
    ] {
        assert!(
            render_generic_linux_command(&spec).is_err(),
            "{spec:?} should be rejected"
        );
    }
}
