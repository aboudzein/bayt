//! Orchestrator tests: the happy path, and the rollback invariant on every failure after a
//! server exists (IP timeout, dead server, bootstrap failure and timeout, health timeout and
//! failure, backup errors), including destroy retries and a destroy that never succeeds.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::net::Ipv4Addr;
use std::time::Duration;

use opensecond_provisioner::fake::{
    FAKE_IPV4, FakeClock, FakeProvider, ProviderCall, ScriptedProbe, block_on,
};
use opensecond_provisioner::{
    Clock as _, OrchestratorConfig, ProbeError, ProbeStatus, ProgressEvent, ProviderError,
    ProviderKind, ProvisionError, ProvisionFailure, ProvisionOrchestrator, ProvisionProgress,
    ProvisionSpec, ProvisionStage, ProvisionedServer, RollbackOutcome, ServerId, ServerInfo,
    ServerStatus, TransportError, ValidationError,
};

const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKksNuZqJe6Z/4Yvqo6HmHvmx80Tw+5mHEAKRbDx47Ey ops@example.com";

fn spec(provider: ProviderKind) -> ProvisionSpec {
    let (region, size) = match provider {
        ProviderKind::Hetzner => ("ash", "cpx21"),
        _ => ("nyc3", "s-2vcpu-4gb"),
    };
    ProvisionSpec {
        provider,
        region: region.to_owned(),
        size: size.to_owned(),
        hostname: "opensecond-1".to_owned(),
        ssh_public_keys: vec![KEY.to_owned()],
        join_primary_code: None,
        enable_encrypted_data_volume: false,
        enable_backups: false,
        opensecond_version: Some("0.1.0-alpha.19".to_owned()),
    }
}

fn id() -> ServerId {
    FakeProvider::default_id()
}

#[allow(clippy::unnecessary_wraps, reason = "provider scripts take results")]
fn server(status: ServerStatus, ipv4: Option<Ipv4Addr>) -> Result<ServerInfo, ProviderError> {
    Ok(ServerInfo {
        id: id(),
        status,
        ipv4,
    })
}

fn api(status: u16) -> ProviderError {
    ProviderError::Api {
        status,
        code: Some("example".to_owned()),
        message: "scripted".to_owned(),
    }
}

type Outcome = Result<ProvisionedServer, ProvisionFailure>;

fn run_with(
    provider: FakeProvider,
    probe: ScriptedProbe,
    config: OrchestratorConfig,
    spec: &ProvisionSpec,
) -> (
    Outcome,
    Vec<ProvisionProgress>,
    ProvisionOrchestrator<FakeProvider, ScriptedProbe, FakeClock>,
) {
    let orchestrator =
        ProvisionOrchestrator::with_config(provider, probe, FakeClock::new(), config);
    let mut events = Vec::new();
    let outcome = block_on(orchestrator.provision(spec, |p| events.push(p.clone())));
    assert_progress_is_well_formed(&events, &outcome);
    (outcome, events, orchestrator)
}

fn run(
    provider: FakeProvider,
    probe: ScriptedProbe,
) -> (
    Outcome,
    Vec<ProvisionProgress>,
    ProvisionOrchestrator<FakeProvider, ScriptedProbe, FakeClock>,
) {
    let spec = spec(provider_kind(&provider));
    run_with(provider, probe, OrchestratorConfig::default(), &spec)
}

fn provider_kind(provider: &FakeProvider) -> ProviderKind {
    use opensecond_provisioner::CloudProvider as _;
    provider.kind()
}

#[allow(clippy::panic, reason = "a failed check is a failed test")]
/// Every event sequence must follow the stage machine, number events from zero, never move
/// time backwards, and end with exactly one terminal event matching the outcome.
fn assert_progress_is_well_formed(events: &[ProvisionProgress], outcome: &Outcome) {
    assert_ne!(events.len(), 0);
    assert_eq!(events[0].stage, ProvisionStage::Validating);
    assert_eq!(events[0].event, ProgressEvent::Entered);
    for (index, pair) in events.windows(2).enumerate() {
        let (a, b) = (&pair[0], &pair[1]);
        assert_eq!(b.sequence as usize, index + 1);
        assert!(b.elapsed_ms >= a.elapsed_ms);
        if a.stage != b.stage {
            assert!(
                a.stage.can_advance_to(b.stage),
                "illegal transition {} -> {}",
                a.stage,
                b.stage
            );
        }
        assert!(!a.stage.is_terminal(), "event after a terminal stage");
    }
    let last = events.last().unwrap();
    match outcome {
        Ok(server) => {
            assert_eq!(last.stage, ProvisionStage::Ready);
            assert_eq!(last.server_id.as_ref(), Some(&server.server_id));
            assert_eq!(last.ipv4, Some(server.ipv4));
        }
        Err(failure) => {
            assert_eq!(last.stage, ProvisionStage::Failed);
            let ProgressEvent::Failed {
                failed_stage,
                error,
                rollback,
            } = &last.event
            else {
                panic!("the last event must report the failure");
            };
            assert_eq!(*failed_stage, failure.stage);
            assert_eq!(*error, failure.error.to_string());
            assert_eq!(*rollback, failure.rollback);
            assert_ne!(failure.stage, ProvisionStage::RollingBack);
        }
    }
}

fn stages(events: &[ProvisionProgress]) -> Vec<ProvisionStage> {
    let mut out: Vec<ProvisionStage> = Vec::new();
    for event in events {
        if out.last() != Some(&event.stage) {
            out.push(event.stage);
        }
    }
    out
}

const HAPPY: [ProvisionStage; 6] = [
    ProvisionStage::Validating,
    ProvisionStage::CreatingServer,
    ProvisionStage::WaitingForIp,
    ProvisionStage::Bootstrapping,
    ProvisionStage::WaitingForHealth,
    ProvisionStage::Ready,
];

fn rolled_back_from(failed: ProvisionStage) -> Vec<ProvisionStage> {
    let mut out: Vec<ProvisionStage> = HAPPY
        .iter()
        .copied()
        .take_while(|stage| *stage != failed)
        .collect();
    out.extend([failed, ProvisionStage::RollingBack, ProvisionStage::Failed]);
    out
}

#[test]
fn happy_path_walks_every_stage_and_destroys_nothing() {
    for kind in [ProviderKind::DigitalOcean, ProviderKind::Hetzner] {
        let provider = FakeProvider::new(kind).with_gets([
            server(ServerStatus::Provisioning, None),
            server(ServerStatus::Provisioning, Some(FAKE_IPV4)),
            server(ServerStatus::Running, Some(FAKE_IPV4)),
        ]);
        let probe = ScriptedProbe::new([
            Ok(ProbeStatus::Unreachable),
            Ok(ProbeStatus::Bootstrapping),
            Ok(ProbeStatus::Starting),
            Ok(ProbeStatus::Starting),
            Ok(ProbeStatus::Healthy),
        ]);
        let (outcome, events, orchestrator) = run(provider, probe);
        let server = outcome.unwrap();
        assert_eq!(server.provider, kind);
        assert_eq!(server.server_id, id());
        assert_eq!(server.ipv4, FAKE_IPV4);
        assert_eq!(server.hostname, "opensecond-1");
        assert_eq!(stages(&events), HAPPY);
        assert_eq!(
            orchestrator.provider().destroy_calls(),
            Vec::<ServerId>::new()
        );
        assert_eq!(orchestrator.probe().calls(), 5);
        // Two IP polls, two bootstrap polls, and one health poll waited 5 s each.
        assert_eq!(server.elapsed_ms, 5 * 5_000);
        let user_data = orchestrator.provider().user_data();
        assert_eq!(user_data.len(), 1);
        assert!(user_data[0].starts_with("#cloud-config\n"));
    }
}

#[test]
fn a_healthy_first_probe_skips_the_health_wait_but_still_reports_the_stage() {
    let (outcome, events, orchestrator) = run(
        FakeProvider::new(ProviderKind::DigitalOcean),
        ScriptedProbe::default(),
    );
    outcome.unwrap();
    assert_eq!(stages(&events), HAPPY);
    assert_eq!(orchestrator.probe().calls(), 1);
}

#[test]
fn progress_events_carry_the_server_id_from_creation_and_serialize_to_json() {
    let (_, events, _) = run(
        FakeProvider::new(ProviderKind::Hetzner),
        ScriptedProbe::default(),
    );
    for event in &events {
        assert_eq!(event.server_id.is_some(), event.stage.holds_server());
    }
    let json = serde_json::to_string(&events[2]).unwrap();
    assert_eq!(
        json,
        r#"{"sequence":2,"stage":"waiting_for_ip","elapsed_ms":0,"server_id":"1001","ipv4":null,"event":{"kind":"entered"}}"#
    );
}

#[test]
fn health_timeout_rolls_back_and_destroys_the_server() {
    let probe = ScriptedProbe::new([Ok(ProbeStatus::Starting)]);
    let (outcome, events, orchestrator) = run(FakeProvider::new(ProviderKind::DigitalOcean), probe);
    let failure = outcome.unwrap_err();
    assert_eq!(failure.stage, ProvisionStage::WaitingForHealth);
    let ProvisionError::Timeout {
        stage,
        waited_secs,
        last_observation,
    } = &failure.error
    else {
        panic!("expected a timeout, got {:?}", failure.error);
    };
    assert_eq!(*stage, ProvisionStage::WaitingForHealth);
    assert_eq!(*waited_secs, 300);
    assert_eq!(last_observation, "starting");
    assert_eq!(
        failure.rollback,
        RollbackOutcome::Destroyed { server_id: id() }
    );
    assert_eq!(orchestrator.provider().destroy_calls(), vec![id()]);
    assert_eq!(
        stages(&events),
        rolled_back_from(ProvisionStage::WaitingForHealth)
    );
    // One probe in Bootstrapping, then one at 0 s, 5 s, ..., 300 s in WaitingForHealth.
    assert_eq!(orchestrator.probe().calls(), 1 + 61);
}

#[test]
fn bootstrap_timeout_rolls_back() {
    let probe = ScriptedProbe::new([Ok(ProbeStatus::Unreachable)]);
    let (outcome, events, orchestrator) = run(FakeProvider::new(ProviderKind::Hetzner), probe);
    let failure = outcome.unwrap_err();
    assert_eq!(failure.stage, ProvisionStage::Bootstrapping);
    assert!(matches!(
        failure.error,
        ProvisionError::Timeout {
            waited_secs: 1200,
            ..
        }
    ));
    assert_eq!(
        failure.rollback,
        RollbackOutcome::Destroyed { server_id: id() }
    );
    assert_eq!(orchestrator.provider().destroy_calls(), vec![id()]);
    assert_eq!(
        stages(&events),
        rolled_back_from(ProvisionStage::Bootstrapping)
    );
}

#[test]
fn bootstrap_failure_reported_by_the_probe_rolls_back_at_once() {
    let probe = ScriptedProbe::new([
        Ok(ProbeStatus::Unreachable),
        Ok(ProbeStatus::Failed {
            reason: "SHA-256 mismatch".to_owned(),
        }),
    ]);
    let (outcome, events, orchestrator) = run(FakeProvider::new(ProviderKind::DigitalOcean), probe);
    let failure = outcome.unwrap_err();
    assert_eq!(failure.stage, ProvisionStage::Bootstrapping);
    assert_eq!(
        failure.error,
        ProvisionError::BootstrapFailed {
            reason: "SHA-256 mismatch".to_owned()
        }
    );
    assert_eq!(
        failure.rollback,
        RollbackOutcome::Destroyed { server_id: id() }
    );
    assert_eq!(orchestrator.provider().destroy_calls(), vec![id()]);
    assert_eq!(orchestrator.probe().calls(), 2);
    assert_eq!(
        stages(&events),
        rolled_back_from(ProvisionStage::Bootstrapping)
    );
}

#[test]
fn an_unhealthy_server_rolls_back() {
    let probe = ScriptedProbe::new([
        Ok(ProbeStatus::Starting),
        Ok(ProbeStatus::Failed {
            reason: "crash loop".to_owned(),
        }),
    ]);
    let (outcome, _, orchestrator) = run(FakeProvider::new(ProviderKind::Hetzner), probe);
    let failure = outcome.unwrap_err();
    assert_eq!(failure.stage, ProvisionStage::WaitingForHealth);
    assert!(matches!(failure.error, ProvisionError::Unhealthy { .. }));
    assert_eq!(orchestrator.provider().destroy_calls(), vec![id()]);
}

#[test]
fn ip_timeout_rolls_back() {
    let provider = FakeProvider::new(ProviderKind::DigitalOcean)
        .with_gets([server(ServerStatus::Provisioning, None)]);
    let (outcome, events, orchestrator) = run(provider, ScriptedProbe::default());
    let failure = outcome.unwrap_err();
    assert_eq!(failure.stage, ProvisionStage::WaitingForIp);
    assert_eq!(
        failure.error,
        ProvisionError::Timeout {
            stage: ProvisionStage::WaitingForIp,
            waited_secs: 300,
            last_observation: "status provisioning, no address yet".to_owned(),
        }
    );
    assert_eq!(orchestrator.provider().destroy_calls(), vec![id()]);
    assert_eq!(orchestrator.probe().calls(), 0);
    assert_eq!(
        stages(&events),
        rolled_back_from(ProvisionStage::WaitingForIp)
    );
}

#[test]
fn a_server_that_stops_while_booting_rolls_back() {
    let provider = FakeProvider::new(ProviderKind::Hetzner).with_gets([
        server(ServerStatus::Provisioning, None),
        server(ServerStatus::Stopped, Some(FAKE_IPV4)),
    ]);
    let (outcome, _, orchestrator) = run(provider, ScriptedProbe::default());
    let failure = outcome.unwrap_err();
    assert_eq!(
        failure.error,
        ProvisionError::ServerFailed {
            status: "stopped".to_owned()
        }
    );
    assert_eq!(orchestrator.provider().destroy_calls(), vec![id()]);
}

#[test]
fn a_fatal_get_server_error_rolls_back_but_transient_ones_are_retried() {
    let provider = FakeProvider::new(ProviderKind::DigitalOcean).with_gets([
        Err(api(503)),
        Err(TransportError::new("connection reset").into()),
        Err(api(429)),
        server(ServerStatus::Running, Some(FAKE_IPV4)),
    ]);
    let (outcome, _, orchestrator) = run(provider, ScriptedProbe::default());
    outcome.unwrap();
    assert_eq!(
        orchestrator.provider().destroy_calls(),
        Vec::<ServerId>::new()
    );

    let provider = FakeProvider::new(ProviderKind::DigitalOcean).with_gets([Err(api(403))]);
    let (outcome, _, orchestrator) = run(provider, ScriptedProbe::default());
    let failure = outcome.unwrap_err();
    assert_eq!(failure.stage, ProvisionStage::WaitingForIp);
    assert_eq!(failure.error, ProvisionError::Provider(api(403)));
    assert_eq!(orchestrator.provider().destroy_calls(), vec![id()]);
}

#[test]
fn probe_errors_count_as_not_yet() {
    let probe = ScriptedProbe::new([
        Err(ProbeError::new("connection refused")),
        Err(ProbeError::new("TLS handshake failed")),
        Ok(ProbeStatus::Healthy),
    ]);
    let (outcome, _, _) = run(FakeProvider::new(ProviderKind::Hetzner), probe);
    outcome.unwrap();

    let probe = ScriptedProbe::new([Err(ProbeError::new("connection refused"))]);
    let (outcome, _, orchestrator) = run(FakeProvider::new(ProviderKind::Hetzner), probe);
    let failure = outcome.unwrap_err();
    assert!(matches!(
        &failure.error,
        ProvisionError::Timeout { last_observation, .. } if last_observation.contains("connection refused")
    ));
    assert_eq!(orchestrator.provider().destroy_calls(), vec![id()]);
}

#[test]
fn backups_are_enabled_after_the_address_and_a_failure_rolls_back() {
    let mut with_backups = spec(ProviderKind::DigitalOcean);
    with_backups.enable_backups = true;

    let (outcome, _, orchestrator) = run_with(
        FakeProvider::new(ProviderKind::DigitalOcean),
        ScriptedProbe::default(),
        OrchestratorConfig::default(),
        &with_backups,
    );
    outcome.unwrap();
    assert_eq!(
        orchestrator.provider().calls(),
        vec![
            ProviderCall::ListOffers,
            ProviderCall::Create("opensecond-1".to_owned()),
            ProviderCall::Get(id()),
            ProviderCall::EnableBackups(id()),
        ]
    );

    let provider =
        FakeProvider::new(ProviderKind::DigitalOcean).with_backups([Err(api(500)), Err(api(422))]);
    let (outcome, events, orchestrator) = run_with(
        provider,
        ScriptedProbe::default(),
        OrchestratorConfig::default(),
        &with_backups,
    );
    let failure = outcome.unwrap_err();
    assert_eq!(failure.stage, ProvisionStage::Bootstrapping);
    assert_eq!(failure.error, ProvisionError::Provider(api(422)));
    assert_eq!(orchestrator.provider().destroy_calls(), vec![id()]);
    assert_eq!(
        stages(&events),
        rolled_back_from(ProvisionStage::Bootstrapping)
    );
}

#[test]
fn transient_destroy_errors_are_retried_with_backoff() {
    let provider = FakeProvider::new(ProviderKind::Hetzner).with_destroys([
        Err(api(503)),
        Err(TransportError::new("timed out").into()),
        Ok(()),
    ]);
    let probe = ScriptedProbe::new([Ok(ProbeStatus::Failed {
        reason: "disk full".to_owned(),
    })]);
    let (outcome, events, orchestrator) = run(provider, probe);
    let failure = outcome.unwrap_err();
    assert_eq!(
        failure.rollback,
        RollbackOutcome::Destroyed { server_id: id() }
    );
    assert_eq!(
        orchestrator.provider().destroy_calls(),
        vec![id(), id(), id()]
    );
    let retries: Vec<u32> = events
        .iter()
        .filter_map(|e| match e.event {
            ProgressEvent::RetryingDestroy { attempt, .. } => Some(attempt),
            _ => None,
        })
        .collect();
    assert_eq!(retries, vec![1, 2]);
    // Retry pauses of 2 s and then 4 s.
    assert_eq!(orchestrator.clock().now(), Duration::from_secs(6));
}

#[test]
fn a_destroy_that_keeps_failing_is_reported_with_the_leaked_server() {
    let provider = FakeProvider::new(ProviderKind::DigitalOcean).with_destroys([Err(api(503))]);
    let probe = ScriptedProbe::new([Ok(ProbeStatus::Starting)]);
    let (outcome, events, orchestrator) = run(provider, probe);
    let failure = outcome.unwrap_err();
    assert_eq!(failure.stage, ProvisionStage::WaitingForHealth);
    assert!(matches!(failure.error, ProvisionError::Timeout { .. }));
    let RollbackOutcome::DestroyFailed { server_id, error } = &failure.rollback else {
        panic!("expected DestroyFailed, got {:?}", failure.rollback);
    };
    assert_eq!(*server_id, id());
    assert!(error.contains("503"));
    assert_eq!(failure.rollback.leaked_server(), Some(&id()));
    assert!(failure.rollback.needs_operator());
    assert_eq!(orchestrator.provider().destroy_calls().len(), 5);
    assert!(
        failure
            .to_string()
            .contains("it is still billing, delete it by hand")
    );
    assert_eq!(
        stages(&events),
        rolled_back_from(ProvisionStage::WaitingForHealth)
    );
}

#[test]
fn a_permanent_destroy_error_is_not_retried() {
    let provider = FakeProvider::new(ProviderKind::Hetzner).with_destroys([Err(api(403))]);
    let probe = ScriptedProbe::new([Ok(ProbeStatus::Failed {
        reason: "boom".to_owned(),
    })]);
    let (outcome, _, orchestrator) = run(provider, probe);
    assert!(matches!(
        outcome.unwrap_err().rollback,
        RollbackOutcome::DestroyFailed { .. }
    ));
    assert_eq!(orchestrator.provider().destroy_calls().len(), 1);
}

#[test]
fn turning_off_auto_delete_keeps_the_server_and_says_so() {
    let config = OrchestratorConfig {
        auto_delete_on_failure: false,
        ..OrchestratorConfig::default()
    };
    let probe = ScriptedProbe::new([Ok(ProbeStatus::Unreachable)]);
    let (outcome, events, orchestrator) = run_with(
        FakeProvider::new(ProviderKind::DigitalOcean),
        probe,
        config,
        &spec(ProviderKind::DigitalOcean),
    );
    let failure = outcome.unwrap_err();
    assert_eq!(
        failure.rollback,
        RollbackOutcome::KeptByRequest { server_id: id() }
    );
    assert_eq!(failure.rollback.leaked_server(), Some(&id()));
    assert_eq!(
        orchestrator.provider().destroy_calls(),
        Vec::<ServerId>::new()
    );
    assert!(!stages(&events).contains(&ProvisionStage::RollingBack));
}

#[test]
fn failures_before_creation_never_create_or_destroy() {
    let mut bad = spec(ProviderKind::DigitalOcean);
    bad.hostname = "Bad Host".to_owned();
    let (outcome, events, orchestrator) = run_with(
        FakeProvider::new(ProviderKind::DigitalOcean),
        ScriptedProbe::default(),
        OrchestratorConfig::default(),
        &bad,
    );
    let failure = outcome.unwrap_err();
    assert_eq!(failure.stage, ProvisionStage::Validating);
    assert!(matches!(failure.error, ProvisionError::Invalid(_)));
    assert_eq!(failure.rollback, RollbackOutcome::NotNeeded);
    assert_eq!(orchestrator.provider().calls(), Vec::<ProviderCall>::new());
    assert_eq!(
        stages(&events),
        vec![ProvisionStage::Validating, ProvisionStage::Failed]
    );

    let mut elsewhere = spec(ProviderKind::DigitalOcean);
    elsewhere.region = "lon1".to_owned();
    let (outcome, _, orchestrator) = run_with(
        FakeProvider::new(ProviderKind::DigitalOcean),
        ScriptedProbe::default(),
        OrchestratorConfig::default(),
        &elsewhere,
    );
    assert_eq!(
        outcome.unwrap_err().error,
        ProvisionError::Invalid(ValidationError::UnknownRegion {
            region: "lon1".to_owned()
        })
    );
    assert_eq!(
        orchestrator.provider().calls(),
        vec![ProviderCall::ListOffers]
    );
}

#[test]
fn provider_mismatches_and_generic_linux_are_rejected_up_front() {
    let (outcome, _, orchestrator) = run_with(
        FakeProvider::new(ProviderKind::Hetzner),
        ScriptedProbe::default(),
        OrchestratorConfig::default(),
        &spec(ProviderKind::DigitalOcean),
    );
    assert_eq!(
        outcome.unwrap_err().error,
        ProvisionError::Invalid(ValidationError::ProviderMismatch {
            spec: ProviderKind::DigitalOcean,
            adapter: ProviderKind::Hetzner,
        })
    );
    assert_eq!(orchestrator.provider().calls(), Vec::<ProviderCall>::new());

    let (outcome, _, orchestrator) = run_with(
        FakeProvider::new(ProviderKind::GenericLinux),
        ScriptedProbe::default(),
        OrchestratorConfig::default(),
        &spec(ProviderKind::GenericLinux),
    );
    assert!(matches!(
        outcome.unwrap_err().error,
        ProvisionError::Invalid(ValidationError::UnsupportedProvider { .. })
    ));
    assert_eq!(orchestrator.provider().calls(), Vec::<ProviderCall>::new());
}

#[test]
fn create_errors_distinguish_refused_from_unknown() {
    let provider = FakeProvider::new(ProviderKind::DigitalOcean).with_create(Err(api(422)));
    let (outcome, _, orchestrator) = run(provider, ScriptedProbe::default());
    let failure = outcome.unwrap_err();
    assert_eq!(failure.stage, ProvisionStage::CreatingServer);
    assert_eq!(failure.rollback, RollbackOutcome::NotNeeded);
    assert_eq!(
        orchestrator.provider().destroy_calls(),
        Vec::<ServerId>::new()
    );

    let provider = FakeProvider::new(ProviderKind::Hetzner)
        .with_create(Err(
            TransportError::new("connection reset after send").into()
        ));
    let (outcome, _, _) = run(provider, ScriptedProbe::default());
    let failure = outcome.unwrap_err();
    assert_eq!(
        failure.rollback,
        RollbackOutcome::CreateOutcomeUnknown {
            name: "opensecond-1".to_owned()
        }
    );
    assert!(failure.rollback.needs_operator());
}

#[test]
fn offer_checks_can_be_skipped() {
    let config = OrchestratorConfig {
        check_offers: false,
        ..OrchestratorConfig::default()
    };
    let mut anywhere = spec(ProviderKind::Hetzner);
    anywhere.region = "hel1".to_owned();
    let (outcome, _, orchestrator) = run_with(
        FakeProvider::new(ProviderKind::Hetzner),
        ScriptedProbe::default(),
        config,
        &anywhere,
    );
    outcome.unwrap();
    assert!(
        !orchestrator
            .provider()
            .calls()
            .contains(&ProviderCall::ListOffers)
    );
}

#[test]
fn the_provision_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let orchestrator = ProvisionOrchestrator::new(
        FakeProvider::new(ProviderKind::Hetzner),
        ScriptedProbe::default(),
        FakeClock::new(),
    );
    let spec = spec(ProviderKind::Hetzner);
    let future = orchestrator.provision(&spec, |_| {});
    assert_send(&future);
    block_on(future).unwrap();
}
