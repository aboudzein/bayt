//! Property tests: no input string survives validation carrying a quote, `$`, backslash, or
//! line break, and for any scripted mix of provider and probe answers the orchestrator either
//! ends `Ready` with nothing destroyed or ends `Failed` with the created server destroyed (or
//! reported as still running).
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::net::Ipv4Addr;
use std::time::Duration;

use opensecond_provisioner::fake::{FakeClock, FakeProvider, ScriptedProbe, block_on};
use opensecond_provisioner::{
    GenericLinuxSpec, OrchestratorConfig, ProbeError, ProbeStatus, ProgressEvent, ProviderError,
    ProviderKind, ProvisionOrchestrator, ProvisionSpec, ProvisionStage, RollbackOutcome,
    ServerInfo, ServerStatus, TransportError, render_cloud_init, render_generic_linux_command,
};
use proptest::prelude::*;

const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKksNuZqJe6Z/4Yvqo6HmHvmx80Tw+5mHEAKRbDx47Ey ops@example.com";
const DANGEROUS: [char; 9] = ['"', '\'', '\\', '$', '`', '\n', '\r', ';', '|'];

fn spec() -> ProvisionSpec {
    ProvisionSpec {
        provider: ProviderKind::Hetzner,
        region: "hil".to_owned(),
        size: "cpx11".to_owned(),
        hostname: "opensecond-hil".to_owned(),
        ssh_public_keys: vec![KEY.to_owned()],
        join_primary_code: None,
        enable_encrypted_data_volume: false,
        enable_backups: true,
        opensecond_version: None,
    }
}

fn text() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        "[a-z0-9.$'\"`;| \\-]{0,24}",
        "[A-Za-z0-9_-]{0,40}",
    ]
}

proptest! {
    #[test]
    fn accepted_values_never_carry_shell_or_yaml_syntax(
        hostname in text(),
        code in text(),
        version in text(),
        region in text(),
    ) {
        let mut candidate = spec();
        candidate.hostname = hostname.clone();
        candidate.join_primary_code = Some(code.clone());
        candidate.opensecond_version = Some(version.clone());
        candidate.region = region.clone();
        if let Ok(yaml) = render_cloud_init(&candidate) {
            for value in [&hostname, &code, &version, &region] {
                prop_assert!(!value.contains(DANGEROUS), "{value:?} was accepted");
            }
            for value in [&hostname, &code, &version] {
                prop_assert!(yaml.contains(value.as_str()));
            }
        }
        let generic = GenericLinuxSpec {
            opensecond_version: Some(version.clone()),
            join_primary_code: Some(code.clone()),
            installer_url: None,
        };
        if let Ok(command) = render_generic_linux_command(&generic) {
            prop_assert!(!code.contains(DANGEROUS) && !version.contains(DANGEROUS));
            // Exactly the quotes the template adds: two for --proto, two each for the URL,
            // the version, and the code.
            prop_assert_eq!(command.matches('\'').count(), 8);
        }
    }

    #[test]
    fn arbitrary_ssh_key_lines_never_reach_the_document_unless_well_formed(line in text()) {
        let mut candidate = spec();
        candidate.ssh_public_keys = vec![line.clone()];
        if render_cloud_init(&candidate).is_ok() {
            prop_assert!(line.starts_with("ssh-") || line.starts_with("ecdsa-") || line.starts_with("sk-"));
            prop_assert!(!line.contains(DANGEROUS));
        }
    }
}

#[derive(Debug, Clone)]
enum Get {
    Booting,
    Running,
    Stopped,
    Transient,
    Fatal,
}

#[derive(Debug, Clone)]
enum Probe {
    Unreachable,
    Starting,
    Healthy,
    Failed,
    Error,
}

fn get_strategy() -> impl Strategy<Value = Get> {
    prop_oneof![
        4 => Just(Get::Booting),
        4 => Just(Get::Running),
        1 => Just(Get::Stopped),
        2 => Just(Get::Transient),
        1 => Just(Get::Fatal),
    ]
}

fn probe_strategy() -> impl Strategy<Value = Probe> {
    prop_oneof![
        3 => Just(Probe::Unreachable),
        3 => Just(Probe::Starting),
        3 => Just(Probe::Healthy),
        1 => Just(Probe::Failed),
        2 => Just(Probe::Error),
    ]
}

fn api(status: u16) -> ProviderError {
    ProviderError::Api {
        status,
        code: None,
        message: "scripted".to_owned(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_created_server_is_destroyed_on_every_failure(
        gets in prop::collection::vec(get_strategy(), 1..8),
        probes in prop::collection::vec(probe_strategy(), 1..8),
        destroys in prop::collection::vec(prop_oneof![Just(0u16), Just(503u16), Just(403u16)], 1..4),
        backups_fail in any::<bool>(),
        auto_delete in any::<bool>(),
        poll_secs in 1u64..120,
    ) {
        let id = FakeProvider::default_id();
        let info = |status, ipv4| Ok(ServerInfo { id: id.clone(), status, ipv4 });
        let ip = Some(Ipv4Addr::new(203, 0, 113, 10));
        let provider = FakeProvider::new(ProviderKind::Hetzner)
            .with_gets(gets.iter().map(|get| match get {
                Get::Booting => info(ServerStatus::Provisioning, None),
                Get::Running => info(ServerStatus::Running, ip),
                Get::Stopped => info(ServerStatus::Stopped, ip),
                Get::Transient => Err(TransportError::new("reset").into()),
                Get::Fatal => Err(api(401)),
            }))
            .with_destroys(destroys.iter().map(|status| match status {
                0 => Ok(()),
                status => Err(api(*status)),
            }))
            .with_backups([if backups_fail { Err(api(422)) } else { Ok(()) }]);
        let probe = ScriptedProbe::new(probes.iter().map(|probe| match probe {
            Probe::Unreachable => Ok(ProbeStatus::Unreachable),
            Probe::Starting => Ok(ProbeStatus::Starting),
            Probe::Healthy => Ok(ProbeStatus::Healthy),
            Probe::Failed => Ok(ProbeStatus::Failed { reason: "scripted".to_owned() }),
            Probe::Error => Err(ProbeError::new("refused")),
        }));
        let config = OrchestratorConfig {
            auto_delete_on_failure: auto_delete,
            poll_interval: Duration::from_secs(poll_secs),
            ..OrchestratorConfig::default()
        };
        let orchestrator = ProvisionOrchestrator::with_config(provider, probe, FakeClock::new(), config);
        let mut events = Vec::new();
        let outcome = block_on(orchestrator.provision(&spec(), |p| events.push(p.clone())));
        let destroyed = orchestrator.provider().destroy_calls();

        for pair in events.windows(2) {
            if pair[0].stage != pair[1].stage {
                prop_assert!(pair[0].stage.can_advance_to(pair[1].stage));
            }
        }
        let rolled_back = events.iter().any(|e| e.stage == ProvisionStage::RollingBack);
        match outcome {
            Ok(server) => {
                prop_assert!(destroyed.is_empty());
                prop_assert!(!rolled_back);
                prop_assert_eq!(server.server_id, id);
            }
            Err(failure) => {
                prop_assert!(destroyed.iter().all(|d| *d == id));
                match &failure.rollback {
                    RollbackOutcome::Destroyed { server_id } => {
                        prop_assert!(auto_delete && rolled_back);
                        prop_assert_eq!(server_id, &id);
                        prop_assert!(!destroyed.is_empty());
                    }
                    RollbackOutcome::DestroyFailed { server_id, .. } => {
                        prop_assert!(auto_delete && rolled_back);
                        prop_assert_eq!(server_id, &id);
                        prop_assert!(!destroyed.is_empty() && destroyed.len() <= 5);
                    }
                    RollbackOutcome::KeptByRequest { server_id } => {
                        prop_assert!(!auto_delete && !rolled_back);
                        prop_assert_eq!(server_id, &id);
                        prop_assert!(destroyed.is_empty());
                    }
                    other => prop_assert!(false, "a created server cannot end as {other:?}"),
                }
                let last = events.last().unwrap();
                let is_failed_event = matches!(last.event, ProgressEvent::Failed { .. });
                prop_assert!(is_failed_event);
            }
        }
    }
}
