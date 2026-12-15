//! OS privilege-separation boundary specifications and honest host security posture auditing
//! (`Provos et al. 2003` `OpenSSH` Privilege Separation; `Saltzer & Schroeder 1975` Separation of
//! Privilege).
//!
//! Client-side cryptography protects secrets at rest and on untrusted cloud servers, **not**
//! against a compromised sibling process (such as a coding assistant) executing under the same OS
//! UID after the vault is unlocked or while plaintext `.env` / credential files sit on disk. This
//! module models platform privilege-separation boundaries and lets hosts audit whether sibling
//! agents are genuinely isolated behind an OS boundary.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::IsolationError;

/// Platform-specific OS privilege-separation boundary enclosing the vault daemon and broker.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum IsolationBoundary {
    /// Dedicated unprivileged Linux service user reading `systemd-creds` encrypted credentials
    /// (`LoadCredentialEncrypted=`) and serving only a narrow Unix domain socket to the agent.
    LinuxSystemdCreds {
        /// Dedicated OS user account running the vault/broker daemon (distinct from agent UIDs).
        service_user: String,
        /// Unix domain socket path where the agent submits [`BrokerRequest`](crate::broker::BrokerRequest) calls.
        socket_path: String,
        /// Directory holding `systemd-creds`-sealed host material readable only by root/`systemd`.
        creds_dir: String,
    },
    /// `macOS` Keychain ACL restricting item access to signed binaries in `access_group`,
    /// optionally gated by Secure Enclave keys (`kSecAccessControlPrivateKeyUsage`).
    MacOsKeychainAcl {
        /// Apple Developer Team identifier binding code-signature ACLs.
        team_id: String,
        /// Keychain access group identifier shared only with the broker helper.
        access_group: String,
        /// Whether non-exportable Secure Enclave hardware backing is required.
        require_secure_enclave: bool,
    },
    /// Windows `DPAPI` machine/user encryption paired with an isolated `AppContainer` capability
    /// SID separating the broker process from sibling assistants.
    WindowsDpapiAppContainer {
        /// `AppContainer` package or moniker name.
        container_name: String,
    },
    /// Plaintext (or unlocked) secret files readable by any process running as the same OS UID.
    ///
    /// Flagged as [`RiskLevel::Critical`] by [`audit_posture`].
    SameUidPlaintextFiles {
        /// Directory holding credential files readable by same-UID processes.
        dir: String,
    },
}

impl IsolationBoundary {
    /// Validates structural fields on this boundary specification without performing filesystem
    /// I/O.
    ///
    /// # Errors
    ///
    /// Returns [`IsolationError::EmptyField`] or [`IsolationError::InvalidPath`] if required fields
    /// are blank, contain `..` traversal or control characters, or use relative Linux paths.
    pub fn validate(&self) -> Result<(), IsolationError> {
        match self {
            Self::LinuxSystemdCreds {
                service_user,
                socket_path,
                creds_dir,
            } => {
                check_non_empty("service_user", service_user)?;
                check_unix_abs_path("socket_path", socket_path)?;
                check_unix_abs_path("creds_dir", creds_dir)?;
            }
            Self::MacOsKeychainAcl {
                team_id,
                access_group,
                ..
            } => {
                check_non_empty("team_id", team_id)?;
                check_non_empty("access_group", access_group)?;
            }
            Self::WindowsDpapiAppContainer { container_name } => {
                check_non_empty("container_name", container_name)?;
            }
            Self::SameUidPlaintextFiles { dir } => {
                check_non_empty("dir", dir)?;
                check_safe_path("dir", dir)?;
            }
        }
        Ok(())
    }
}

fn check_non_empty(field: &str, value: &str) -> Result<(), IsolationError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(IsolationError::EmptyField {
            field: field.to_owned(),
        });
    }
    if value.contains("..") {
        return Err(IsolationError::InvalidPath {
            field: field.to_owned(),
            path: value.to_owned(),
        });
    }
    Ok(())
}

fn check_safe_path(field: &str, path: &str) -> Result<(), IsolationError> {
    if path.trim().is_empty() || path.chars().any(char::is_control) || path.contains("..") {
        return Err(IsolationError::InvalidPath {
            field: field.to_owned(),
            path: path.to_owned(),
        });
    }
    Ok(())
}

fn check_unix_abs_path(field: &str, path: &str) -> Result<(), IsolationError> {
    check_safe_path(field, path)?;
    if !path.starts_with('/') {
        return Err(IsolationError::InvalidPath {
            field: field.to_owned(),
            path: path.to_owned(),
        });
    }
    Ok(())
}

/// Caller-supplied snapshot of the host runtime posture around the vault and sibling coding
/// assistants.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostPosture {
    /// Declared OS privilege-separation boundary enclosing vault material.
    pub boundary: IsolationBoundary,
    /// OS UID under which the vault / credential broker runs.
    pub vault_uid: u32,
    /// OS UIDs assigned to sibling coding assistants or tool runners.
    pub sibling_agent_uids: BTreeSet<u32>,
    /// `true` if raw secret values are exported into child process environment variables.
    pub secrets_in_env: bool,
    /// `true` if assistants only receive `os_cap_...` placeholders routed via the credential broker.
    pub broker_enforced: bool,
    /// `true` if process core dumps (`RLIMIT_CORE = 0` / `PR_SET_DUMPABLE = 0`) are disabled.
    pub core_dumps_disabled: bool,
}

/// Ordered security severity level assigned to posture findings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskLevel {
    /// Posture enforces OS privilege separation, non-exportable brokering, and dump hygiene.
    Low,
    /// Hardening gap (for example core dumps enabled or missing Secure Enclave gate).
    Medium,
    /// Significant bypass risk (for example secrets exposed via environment variables or broker
    /// bypassed).
    High,
    /// Sibling processes share the OS UID of plaintext files or unlocked vault memory and can read
    /// secrets directly regardless of cryptography.
    Critical,
}

/// Machine-readable identifier for an individual [`PostureFinding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum FindingCode {
    /// Vault boundary stores plaintext credential files under a same-UID directory.
    SameUidPlaintextExposure,
    /// A sibling coding assistant runs under the same OS UID as the vault daemon.
    SiblingAgentSharesVaultUid,
    /// Boundary configuration failed structural path/field validation.
    InvalidBoundarySpec,
    /// Raw secrets are injected into process environment variables (`/proc/<pid>/environ`).
    SecretsInEnvironment,
    /// Non-exportable broker proxy enforcement is disabled.
    BrokerNotEnforced,
    /// `macOS` Keychain ACL does not require Secure Enclave hardware backing.
    SecureEnclaveNotRequired,
    /// Process core dumps are not disabled for the vault process.
    CoreDumpsEnabled,
}

/// One concrete risk finding with remediation guidance emitted by [`audit_posture`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PostureFinding {
    /// Machine-readable finding code.
    pub code: FindingCode,
    /// Severity level.
    pub risk: RiskLevel,
    /// Concise factual description of what breaks at this layer.
    pub summary: String,
    /// Concrete OS/architecture remediation guidance.
    pub remediation: String,
}

/// Aggregated posture audit result returned by [`audit_posture`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PostureReport {
    /// Highest severity across all findings (or [`RiskLevel::Low`] when clean).
    pub overall_risk: RiskLevel,
    /// `true` iff a valid OS isolation boundary separates `vault_uid` from `sibling_agent_uids`,
    /// secrets are kept out of environment variables, and the broker is enforced.
    pub privilege_separated: bool,
    /// Ordered list of diagnostic findings (empty when clean).
    pub findings: Vec<PostureFinding>,
}

/// Evaluates [`HostPosture`] deterministically without performing OS calls, explaining plainly
/// where cryptography alone stops protecting against same-UID sibling assistants.
#[must_use]
pub fn audit_posture(posture: &HostPosture) -> PostureReport {
    let mut findings = Vec::new();
    let valid_boundary = match posture.boundary.validate() {
        Ok(()) => true,
        Err(err) => {
            findings.push(PostureFinding {
                code: FindingCode::InvalidBoundarySpec,
                risk: RiskLevel::High,
                summary: format!("invalid OS isolation boundary specification: {err}"),
                remediation: "provide valid non-empty absolute paths and identifiers for the OS isolation boundary".to_owned(),
            });
            false
        }
    };

    let same_uid_files = matches!(
        posture.boundary,
        IsolationBoundary::SameUidPlaintextFiles { .. }
    );
    if let IsolationBoundary::SameUidPlaintextFiles { dir } = &posture.boundary {
        findings.push(PostureFinding {
            code: FindingCode::SameUidPlaintextExposure,
            risk: RiskLevel::Critical,
            summary: format!(
                "plaintext credential files under `{dir}` share OS UID {} with sibling processes; cryptography at rest does not stop a same-UID coding assistant from reading `{dir}` directly or inspecting unlocked vault memory via ptrace",
                posture.vault_uid
            ),
            remediation: "move the vault/broker into a separate OS user with `systemd-creds` (`LinuxSystemdCreds`), Keychain code-signature ACL (`MacOsKeychainAcl`), or `AppContainer` + `DPAPI` (`WindowsDpapiAppContainer`) and issue only `os_cap_...` placeholders to agents".to_owned(),
        });
    } else if posture.sibling_agent_uids.contains(&posture.vault_uid) {
        findings.push(PostureFinding {
            code: FindingCode::SiblingAgentSharesVaultUid,
            risk: RiskLevel::Critical,
            summary: format!(
                "sibling coding assistant shares OS UID {} with the vault process; same-UID processes can attach via ptrace or read unlocked `/proc/<pid>/mem` regardless of AEAD ciphertexts",
                posture.vault_uid
            ),
            remediation: "assign a dedicated service UID (`vault_uid`) distinct from all `sibling_agent_uids` and communicate strictly over a narrow broker Unix socket or IPC pipe".to_owned(),
        });
    }

    if posture.secrets_in_env {
        findings.push(PostureFinding {
            code: FindingCode::SecretsInEnvironment,
            risk: RiskLevel::High,
            summary: "raw secrets are exported into process environment variables, exposing them to `/proc/<pid>/environ`, child processes, and crash logs".to_owned(),
            remediation: "remove secrets from environment variables and pass `os_cap_...` broker tokens instead".to_owned(),
        });
    }

    if !posture.broker_enforced {
        findings.push(PostureFinding {
            code: FindingCode::BrokerNotEnforced,
            risk: RiskLevel::High,
            summary: "non-exportable credential brokering is disabled; assistants hold or can extract raw secret material directly".to_owned(),
            remediation: "route all authenticated outbound calls through `prepare_outbound` with `allow_export: false` and `redact_response` enabled".to_owned(),
        });
    }

    if let IsolationBoundary::MacOsKeychainAcl {
        require_secure_enclave: false,
        ..
    } = posture.boundary
    {
        findings.push(PostureFinding {
            code: FindingCode::SecureEnclaveNotRequired,
            risk: RiskLevel::Medium,
            summary: "`macOS` Keychain ACL does not require Secure Enclave hardware backing".to_owned(),
            remediation: "set `require_secure_enclave: true` so device-wrapping keys cannot be extracted off-chip".to_owned(),
        });
    }

    if !posture.core_dumps_disabled {
        findings.push(PostureFinding {
            code: FindingCode::CoreDumpsEnabled,
            risk: RiskLevel::Medium,
            summary: "process core dumps are enabled, risking persistence of unlocked KEK/DEK pages onto disk during a crash".to_owned(),
            remediation: "disable core dumps (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`) in the host vault launcher".to_owned(),
        });
    }

    let overall_risk = findings
        .iter()
        .map(|f| f.risk)
        .max()
        .unwrap_or(RiskLevel::Low);
    let privilege_separated = valid_boundary
        && !same_uid_files
        && !posture.sibling_agent_uids.contains(&posture.vault_uid)
        && !posture.secrets_in_env
        && posture.broker_enforced;

    PostureReport {
        overall_risk,
        privilege_separated,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_uid_plaintext_and_shared_uid_are_flagged_critical() {
        let insecure = HostPosture {
            boundary: IsolationBoundary::SameUidPlaintextFiles {
                dir: "/var/lib/dev-secrets".to_owned(),
            },
            vault_uid: 1000,
            sibling_agent_uids: BTreeSet::from([1000]),
            secrets_in_env: true,
            broker_enforced: false,
            core_dumps_disabled: false,
        };
        let report = audit_posture(&insecure);
        assert_eq!(report.overall_risk, RiskLevel::Critical);
        assert!(!report.privilege_separated);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == FindingCode::SameUidPlaintextExposure)
        );

        let shared_uid = HostPosture {
            boundary: IsolationBoundary::LinuxSystemdCreds {
                service_user: "opensecond-vault".to_owned(),
                socket_path: "/run/opensecond-vault/broker.sock".to_owned(),
                creds_dir: "/etc/credstore.encrypted".to_owned(),
            },
            vault_uid: 1000,
            sibling_agent_uids: BTreeSet::from([1000]),
            secrets_in_env: false,
            broker_enforced: true,
            core_dumps_disabled: true,
        };
        let shared_report = audit_posture(&shared_uid);
        assert_eq!(shared_report.overall_risk, RiskLevel::Critical);
        assert!(!shared_report.privilege_separated);
        assert!(
            shared_report
                .findings
                .iter()
                .any(|f| f.code == FindingCode::SiblingAgentSharesVaultUid)
        );
    }

    #[test]
    fn separated_systemd_creds_posture_is_low_risk() {
        let secure = HostPosture {
            boundary: IsolationBoundary::LinuxSystemdCreds {
                service_user: "opensecond-vault".to_owned(),
                socket_path: "/run/opensecond-vault/broker.sock".to_owned(),
                creds_dir: "/etc/credstore.encrypted".to_owned(),
            },
            vault_uid: 991,
            sibling_agent_uids: BTreeSet::from([1000, 1001]),
            secrets_in_env: false,
            broker_enforced: true,
            core_dumps_disabled: true,
        };
        let report = audit_posture(&secure);
        assert_eq!(report.overall_risk, RiskLevel::Low);
        assert!(report.privilege_separated);
        assert_eq!(report.findings, []);
    }
}
