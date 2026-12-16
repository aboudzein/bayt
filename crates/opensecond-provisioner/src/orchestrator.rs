//! [`ProvisionOrchestrator`]: drives one server from spec to healthy, streaming a
//! [`ProvisionProgress`] event at every stage change, and destroys the server again if anything
//! after its creation fails.
//!
//! # The rollback invariant
//!
//! Once `create_server` has returned a server id, every way out of the run other than
//! [`ProvisionStage::Ready`] passes through [`ProvisionStage::RollingBack`] and calls
//! `destroy_server` with that id (unless [`OrchestratorConfig::auto_delete_on_failure`] was turned
//! off). Transient destroy errors are retried; if destroying still fails, the failure says so
//! with [`RollbackOutcome::DestroyFailed`] and the server id, so a UI can tell the operator
//! exactly which server is still billing.
//!
//! The one case the orchestrator cannot cover is a `create_server` call whose connection drops
//! after the request was sent: the provider may have created a server whose id never arrived.
//! That ends with [`RollbackOutcome::CreateOutcomeUnknown`], naming the server so the operator
//! can look for it (every server carries the
//! [`MANAGED_BY_TAG`](crate::providers::MANAGED_BY_TAG) tag or label).

use std::fmt;
use std::future::Future;
use std::net::Ipv4Addr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::cloud_init::render_cloud_init;
use crate::error::{ProbeError, ProviderError, ProvisionError, ValidationError};
use crate::offer::ProviderKind;
use crate::providers::{CloudProvider, CreateServerRequest, ServerStatus};
use crate::spec::{ProvisionSpec, ServerId};

/// Where a provisioning run is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvisionStage {
    /// Checking the spec, rendering cloud-init, and checking the region and size are on sale.
    Validating,
    /// Asking the provider for a server.
    CreatingServer,
    /// Waiting for the server to run and get a public address.
    WaitingForIp,
    /// Turning on backups and waiting for cloud-init to bring the OpenSecond server up.
    Bootstrapping,
    /// Waiting for the OpenSecond server to report healthy.
    WaitingForHealth,
    /// Done: the server is healthy (terminal).
    Ready,
    /// Destroying the server after a failure.
    RollingBack,
    /// Done: the run failed (terminal).
    Failed,
}

impl ProvisionStage {
    /// The stable snake-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validating => "validating",
            Self::CreatingServer => "creating_server",
            Self::WaitingForIp => "waiting_for_ip",
            Self::Bootstrapping => "bootstrapping",
            Self::WaitingForHealth => "waiting_for_health",
            Self::Ready => "ready",
            Self::RollingBack => "rolling_back",
            Self::Failed => "failed",
        }
    }

    /// Whether the run has ended.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Ready | Self::Failed)
    }

    /// Whether a server exists (and is billing) while the run is in this stage.
    pub const fn holds_server(self) -> bool {
        matches!(
            self,
            Self::WaitingForIp
                | Self::Bootstrapping
                | Self::WaitingForHealth
                | Self::Ready
                | Self::RollingBack
        )
    }

    /// Whether the orchestrator may move from `self` to `next`. A stage that holds a server can
    /// only fail through [`ProvisionStage::RollingBack`], or straight to
    /// [`ProvisionStage::Failed`] when automatic deletion is off.
    pub const fn can_advance_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Validating, Self::CreatingServer | Self::Failed)
                | (Self::CreatingServer, Self::WaitingForIp | Self::Failed)
                | (Self::WaitingForIp, Self::Bootstrapping)
                | (Self::Bootstrapping, Self::WaitingForHealth)
                | (Self::WaitingForHealth, Self::Ready)
                | (
                    Self::WaitingForIp | Self::Bootstrapping | Self::WaitingForHealth,
                    Self::RollingBack | Self::Failed
                )
                | (Self::RollingBack, Self::Failed)
        )
    }
}

impl fmt::Display for ProvisionStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What happened to the server after a failure.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RollbackOutcome {
    /// The run failed before any server existed.
    NotNeeded,
    /// The server was destroyed.
    Destroyed {
        /// The destroyed server.
        server_id: ServerId,
    },
    /// The server was kept because [`OrchestratorConfig::auto_delete_on_failure`] is off. It is
    /// still billing.
    KeptByRequest {
        /// The kept server.
        server_id: ServerId,
    },
    /// Destroying the server failed. It is still billing and must be deleted by hand.
    DestroyFailed {
        /// The server still running.
        server_id: ServerId,
        /// The last destroy error.
        error: String,
    },
    /// `create_server` lost its connection, so a server may exist without the run knowing its
    /// id. Look for a server with this name and the `opensecond-provisioner` tag or label.
    CreateOutcomeUnknown {
        /// The requested server name.
        name: String,
    },
}

impl RollbackOutcome {
    /// The server left running, if any: kept on request or failed to destroy.
    pub fn leaked_server(&self) -> Option<&ServerId> {
        match self {
            Self::KeptByRequest { server_id } | Self::DestroyFailed { server_id, .. } => {
                Some(server_id)
            }
            Self::NotNeeded | Self::Destroyed { .. } | Self::CreateOutcomeUnknown { .. } => None,
        }
    }

    /// Whether the operator must check the provider's console by hand.
    pub fn needs_operator(&self) -> bool {
        matches!(
            self,
            Self::DestroyFailed { .. } | Self::CreateOutcomeUnknown { .. }
        )
    }
}

impl fmt::Display for RollbackOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotNeeded => f.write_str("no server was created"),
            Self::Destroyed { server_id } => write!(f, "server {server_id} was destroyed"),
            Self::KeptByRequest { server_id } => {
                write!(
                    f,
                    "server {server_id} was kept on request and is still billing"
                )
            }
            Self::DestroyFailed { server_id, error } => write!(
                f,
                "destroying server {server_id} failed ({error}); it is still billing, delete it by hand"
            ),
            Self::CreateOutcomeUnknown { name } => write!(
                f,
                "the create request may have succeeded; look for a server named {name} tagged opensecond-provisioner"
            ),
        }
    }
}

/// What a progress event reports.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProgressEvent {
    /// The run entered [`ProvisionProgress::stage`].
    Entered,
    /// A poll in the current stage did not finish it yet.
    Waiting {
        /// One-based poll count within the stage.
        attempt: u32,
        /// What the poll saw (`status provisioning, no address yet`, `unreachable`).
        observed: String,
    },
    /// A destroy call failed with a transient error and will be retried.
    RetryingDestroy {
        /// One-based attempt that failed.
        attempt: u32,
        /// The error.
        error: String,
    },
    /// The run ended in [`ProvisionStage::Failed`].
    Failed {
        /// The stage that failed.
        failed_stage: ProvisionStage,
        /// What went wrong.
        error: String,
        /// What happened to the server.
        rollback: RollbackOutcome,
    },
}

/// One progress event, ready to stream to a UI (it serializes to JSON).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProvisionProgress {
    /// Zero-based event number within the run.
    pub sequence: u32,
    /// The stage the run is in after this event.
    pub stage: ProvisionStage,
    /// Milliseconds since the run started, by the orchestrator's clock.
    pub elapsed_ms: u64,
    /// The server, once created. A caller that abandons the run must destroy this server itself.
    pub server_id: Option<ServerId>,
    /// The public address, once known.
    pub ipv4: Option<Ipv4Addr>,
    /// What happened.
    pub event: ProgressEvent,
}

/// A source of time. The orchestrator never reads the wall clock itself.
pub trait Clock: Send + Sync {
    /// Time since an arbitrary fixed origin; must never go backwards.
    fn now(&self) -> Duration;

    /// Waits for `duration`.
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send;
}

/// Where to probe a new server.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProbeTarget {
    /// The server.
    pub server_id: ServerId,
    /// Its hostname.
    pub hostname: String,
    /// Its public address.
    pub ipv4: Ipv4Addr,
}

/// What a health probe saw.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProbeStatus {
    /// Nothing answers yet (booting, or cloud-init still running).
    Unreachable,
    /// The host answers and reports cloud-init still running.
    Bootstrapping,
    /// The OpenSecond server answers but is not healthy yet.
    Starting,
    /// The OpenSecond server is healthy.
    Healthy,
    /// The host reports the bootstrap or the server failed; the run stops at once.
    Failed {
        /// What the host reported.
        reason: String,
    },
}

/// Checks a new server. A typical probe requests `GET https://<hostname>/health` (connecting to
/// `ipv4`, so it works before DNS has spread), answering [`ProbeStatus::Unreachable`] until
/// something listens and [`ProbeStatus::Healthy`] on `{"ok": true}`. A probe with SSH access can
/// also read `/var/lib/opensecond-bootstrap.status` to report [`ProbeStatus::Failed`] early.
pub trait HealthProbe: Send + Sync {
    /// Probes once. Errors count as "not yet": the orchestrator keeps polling until its deadline.
    fn probe(
        &self,
        target: &ProbeTarget,
    ) -> impl Future<Output = Result<ProbeStatus, ProbeError>> + Send;
}

/// Timeouts and safety switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OrchestratorConfig {
    /// Destroy the server when any step after its creation fails (default `true`).
    pub auto_delete_on_failure: bool,
    /// Check the region and size against [`CloudProvider::list_offers`] before creating
    /// (default `true`).
    pub check_offers: bool,
    /// Pause between polls (default 5 s).
    pub poll_interval: Duration,
    /// Longest wait for a running server with an address (default 5 min).
    pub ip_timeout: Duration,
    /// Longest wait for cloud-init to bring the OpenSecond server up (default 20 min).
    pub bootstrap_timeout: Duration,
    /// Longest wait for the OpenSecond server to report healthy (default 5 min).
    pub health_timeout: Duration,
    /// Destroy attempts before giving up on transient errors (default 5; at least 1 is made).
    pub destroy_attempts: u32,
    /// Pause before the first destroy retry, doubled after each (default 2 s).
    pub destroy_retry_delay: Duration,
}

impl Default for OrchestratorConfig {
    fn default() -> Self {
        Self {
            auto_delete_on_failure: true,
            check_offers: true,
            poll_interval: Duration::from_secs(5),
            ip_timeout: Duration::from_secs(5 * 60),
            bootstrap_timeout: Duration::from_secs(20 * 60),
            health_timeout: Duration::from_secs(5 * 60),
            destroy_attempts: 5,
            destroy_retry_delay: Duration::from_secs(2),
        }
    }
}

/// A healthy server, the result of a successful run.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProvisionedServer {
    /// Where it runs.
    pub provider: ProviderKind,
    /// The provider's id.
    pub server_id: ServerId,
    /// Its hostname.
    pub hostname: String,
    /// Its public address.
    pub ipv4: Ipv4Addr,
    /// How long the run took, by the orchestrator's clock.
    pub elapsed_ms: u64,
}

/// A failed run: which stage failed, why, and what happened to the server.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[error("provisioning failed in {stage}: {error}; {rollback}")]
pub struct ProvisionFailure {
    /// The stage that failed (never [`ProvisionStage::RollingBack`]).
    pub stage: ProvisionStage,
    /// Why.
    pub error: ProvisionError,
    /// What happened to the server.
    pub rollback: RollbackOutcome,
}

/// Runs provisioning against one provider, with one health probe and one clock.
///
/// See the [module documentation](self) for the rollback invariant, and
/// [`fake`](crate::fake) for test doubles of all three.
#[derive(Debug)]
pub struct ProvisionOrchestrator<P, H, C> {
    provider: P,
    probe: H,
    clock: C,
    config: OrchestratorConfig,
}

impl<P: CloudProvider, H: HealthProbe, C: Clock> ProvisionOrchestrator<P, H, C> {
    /// An orchestrator with the default [`OrchestratorConfig`].
    pub fn new(provider: P, probe: H, clock: C) -> Self {
        Self::with_config(provider, probe, clock, OrchestratorConfig::default())
    }

    /// An orchestrator with an explicit configuration.
    pub fn with_config(provider: P, probe: H, clock: C, config: OrchestratorConfig) -> Self {
        Self {
            provider,
            probe,
            clock,
            config,
        }
    }

    /// The provider, for inspecting a fake after a run.
    pub fn provider(&self) -> &P {
        &self.provider
    }

    /// The health probe.
    pub fn probe(&self) -> &H {
        &self.probe
    }

    /// The clock.
    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// The configuration.
    pub fn config(&self) -> &OrchestratorConfig {
        &self.config
    }

    /// Provisions one server, calling `on_progress` at every stage change and poll.
    ///
    /// # Errors
    ///
    /// A [`ProvisionFailure`] naming the failed stage, the cause, and the [`RollbackOutcome`].
    pub async fn provision<F>(
        &self,
        spec: &ProvisionSpec,
        on_progress: F,
    ) -> Result<ProvisionedServer, ProvisionFailure>
    where
        F: FnMut(&ProvisionProgress) + Send,
    {
        let mut run = Run {
            clock: &self.clock,
            started: self.clock.now(),
            sequence: 0,
            stage: ProvisionStage::Validating,
            server_id: None,
            ipv4: None,
            on_progress,
        };
        run.emit(ProgressEvent::Entered);

        let user_data = match self.validate(spec).await {
            Ok(user_data) => user_data,
            Err(error) => return Err(run.fail(error, RollbackOutcome::NotNeeded)),
        };

        run.enter(ProvisionStage::CreatingServer);
        let request = CreateServerRequest::from_spec(spec, user_data);
        let created = match self.provider.create_server(&request).await {
            Ok(created) => created,
            Err(error) => {
                let rollback = if matches!(error, ProviderError::Transport(_)) {
                    RollbackOutcome::CreateOutcomeUnknown {
                        name: request.name.clone(),
                    }
                } else {
                    RollbackOutcome::NotNeeded
                };
                return Err(run.fail(error.into(), rollback));
            }
        };
        let server_id = created.id;
        run.server_id = Some(server_id.clone());

        match self.bring_up(spec, &server_id, &mut run).await {
            Ok(ipv4) => {
                run.enter(ProvisionStage::Ready);
                Ok(ProvisionedServer {
                    provider: self.provider.kind(),
                    server_id,
                    hostname: spec.hostname.clone(),
                    ipv4,
                    elapsed_ms: run.elapsed_ms(),
                })
            }
            Err(error) => Err(self.roll_back(&server_id, error, &mut run).await),
        }
    }

    async fn validate(&self, spec: &ProvisionSpec) -> Result<String, ProvisionError> {
        if !spec.provider.has_api() {
            return Err(ValidationError::UnsupportedProvider {
                provider: spec.provider,
            }
            .into());
        }
        if spec.provider != self.provider.kind() {
            return Err(ValidationError::ProviderMismatch {
                spec: spec.provider,
                adapter: self.provider.kind(),
            }
            .into());
        }
        let user_data = render_cloud_init(spec)?;
        if self.config.check_offers {
            let catalog = self.provider.list_offers().await?;
            catalog.check(&spec.region, &spec.size)?;
        }
        Ok(user_data)
    }

    /// Everything between creation and health. Any error here triggers rollback.
    async fn bring_up<F: FnMut(&ProvisionProgress) + Send>(
        &self,
        spec: &ProvisionSpec,
        server_id: &ServerId,
        run: &mut Run<'_, C, F>,
    ) -> Result<Ipv4Addr, ProvisionError> {
        run.enter(ProvisionStage::WaitingForIp);
        let ipv4 = self.wait_for_ip(server_id, run).await?;
        run.ipv4 = Some(ipv4);

        run.enter(ProvisionStage::Bootstrapping);
        let target = ProbeTarget {
            server_id: server_id.clone(),
            hostname: spec.hostname.clone(),
            ipv4,
        };
        let started = self.clock.now();
        if spec.enable_backups {
            self.enable_backups(server_id, started, run).await?;
        }
        let healthy = self.wait_for_bootstrap(&target, started, run).await?;

        run.enter(ProvisionStage::WaitingForHealth);
        if !healthy {
            self.wait_for_health(&target, run).await?;
        }
        Ok(ipv4)
    }

    async fn wait_for_ip<F: FnMut(&ProvisionProgress) + Send>(
        &self,
        server_id: &ServerId,
        run: &mut Run<'_, C, F>,
    ) -> Result<Ipv4Addr, ProvisionError> {
        let started = self.clock.now();
        let mut attempt = 0;
        loop {
            attempt += 1;
            let observed = match self.provider.get_server(server_id).await {
                Ok(info) => {
                    if let (ServerStatus::Running, Some(ipv4)) = (&info.status, info.ipv4) {
                        return Ok(ipv4);
                    }
                    if info.status.is_dead() {
                        return Err(ProvisionError::ServerFailed {
                            status: info.status.as_str().to_owned(),
                        });
                    }
                    let address = if info.ipv4.is_some() {
                        "address assigned"
                    } else {
                        "no address yet"
                    };
                    format!("status {}, {address}", info.status.as_str())
                }
                Err(error) if error.is_transient() => error.to_string(),
                Err(error) => return Err(error.into()),
            };
            run.waiting(attempt, &observed);
            self.pause(
                started,
                self.config.ip_timeout,
                ProvisionStage::WaitingForIp,
                observed,
            )
            .await?;
        }
    }

    async fn enable_backups<F: FnMut(&ProvisionProgress) + Send>(
        &self,
        server_id: &ServerId,
        started: Duration,
        run: &mut Run<'_, C, F>,
    ) -> Result<(), ProvisionError> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match self.provider.enable_backups(server_id).await {
                Ok(()) => return Ok(()),
                Err(error) if error.is_transient() => {
                    let observed = format!("enabling backups: {error}");
                    run.waiting(attempt, &observed);
                    self.pause(
                        started,
                        self.config.bootstrap_timeout,
                        ProvisionStage::Bootstrapping,
                        observed,
                    )
                    .await?;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Waits until the OpenSecond server answers; returns whether it is already healthy.
    async fn wait_for_bootstrap<F: FnMut(&ProvisionProgress) + Send>(
        &self,
        target: &ProbeTarget,
        started: Duration,
        run: &mut Run<'_, C, F>,
    ) -> Result<bool, ProvisionError> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let observed = match self.probe.probe(target).await {
                Ok(ProbeStatus::Healthy) => return Ok(true),
                Ok(ProbeStatus::Starting) => return Ok(false),
                Ok(ProbeStatus::Failed { reason }) => {
                    return Err(ProvisionError::BootstrapFailed { reason });
                }
                Ok(ProbeStatus::Unreachable) => "unreachable".to_owned(),
                Ok(ProbeStatus::Bootstrapping) => "cloud-init running".to_owned(),
                Err(error) => error.to_string(),
            };
            run.waiting(attempt, &observed);
            self.pause(
                started,
                self.config.bootstrap_timeout,
                ProvisionStage::Bootstrapping,
                observed,
            )
            .await?;
        }
    }

    async fn wait_for_health<F: FnMut(&ProvisionProgress) + Send>(
        &self,
        target: &ProbeTarget,
        run: &mut Run<'_, C, F>,
    ) -> Result<(), ProvisionError> {
        let started = self.clock.now();
        let mut attempt = 0;
        loop {
            attempt += 1;
            let observed = match self.probe.probe(target).await {
                Ok(ProbeStatus::Healthy) => return Ok(()),
                Ok(ProbeStatus::Failed { reason }) => {
                    return Err(ProvisionError::Unhealthy { reason });
                }
                Ok(ProbeStatus::Starting) => "starting".to_owned(),
                Ok(ProbeStatus::Unreachable) => "unreachable".to_owned(),
                Ok(ProbeStatus::Bootstrapping) => "cloud-init running".to_owned(),
                Err(error) => error.to_string(),
            };
            run.waiting(attempt, &observed);
            self.pause(
                started,
                self.config.health_timeout,
                ProvisionStage::WaitingForHealth,
                observed,
            )
            .await?;
        }
    }

    /// Sleeps one poll interval, cut short at the deadline; past the deadline, times out. The
    /// caller always polls once more after the last sleep, so the deadline itself gets a check.
    async fn pause(
        &self,
        started: Duration,
        timeout: Duration,
        stage: ProvisionStage,
        last_observation: String,
    ) -> Result<(), ProvisionError> {
        let waited = self.clock.now().saturating_sub(started);
        if waited >= timeout {
            return Err(ProvisionError::Timeout {
                stage,
                waited_secs: waited.as_secs(),
                last_observation,
            });
        }
        let step = self
            .config
            .poll_interval
            .min(timeout.saturating_sub(waited));
        self.clock.sleep(step.max(Duration::from_millis(1))).await;
        Ok(())
    }

    /// Destroys the server (or keeps it, when asked to) and builds the failure report.
    async fn roll_back<F: FnMut(&ProvisionProgress) + Send>(
        &self,
        server_id: &ServerId,
        error: ProvisionError,
        run: &mut Run<'_, C, F>,
    ) -> ProvisionFailure {
        let failed_stage = run.stage;
        if !self.config.auto_delete_on_failure {
            let rollback = RollbackOutcome::KeptByRequest {
                server_id: server_id.clone(),
            };
            return run.fail(error, rollback);
        }
        run.enter(ProvisionStage::RollingBack);
        let attempts = self.config.destroy_attempts.max(1);
        let mut delay = self.config.destroy_retry_delay;
        let mut attempt = 0;
        let rollback = loop {
            attempt += 1;
            match self.provider.destroy_server(server_id).await {
                Ok(()) => {
                    break RollbackOutcome::Destroyed {
                        server_id: server_id.clone(),
                    };
                }
                Err(destroy_error) if destroy_error.is_transient() && attempt < attempts => {
                    run.emit(ProgressEvent::RetryingDestroy {
                        attempt,
                        error: destroy_error.to_string(),
                    });
                    self.clock.sleep(delay).await;
                    delay = delay.saturating_mul(2);
                }
                Err(destroy_error) => {
                    break RollbackOutcome::DestroyFailed {
                        server_id: server_id.clone(),
                        error: destroy_error.to_string(),
                    };
                }
            }
        };
        run.fail_from(failed_stage, error, rollback)
    }
}

/// The per-run state that progress events report.
struct Run<'a, C, F> {
    clock: &'a C,
    started: Duration,
    sequence: u32,
    stage: ProvisionStage,
    server_id: Option<ServerId>,
    ipv4: Option<Ipv4Addr>,
    on_progress: F,
}

impl<C: Clock, F: FnMut(&ProvisionProgress) + Send> Run<'_, C, F> {
    fn elapsed_ms(&self) -> u64 {
        let elapsed = self.clock.now().saturating_sub(self.started);
        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
    }

    fn emit(&mut self, event: ProgressEvent) {
        let progress = ProvisionProgress {
            sequence: self.sequence,
            stage: self.stage,
            elapsed_ms: self.elapsed_ms(),
            server_id: self.server_id.clone(),
            ipv4: self.ipv4,
            event,
        };
        self.sequence = self.sequence.saturating_add(1);
        (self.on_progress)(&progress);
    }

    fn enter(&mut self, next: ProvisionStage) {
        debug_assert!(
            self.stage.can_advance_to(next),
            "illegal stage change {} -> {next}",
            self.stage
        );
        self.stage = next;
        self.emit(ProgressEvent::Entered);
    }

    fn waiting(&mut self, attempt: u32, observed: &str) {
        self.emit(ProgressEvent::Waiting {
            attempt,
            observed: observed.to_owned(),
        });
    }

    /// Fails in the current stage.
    fn fail(&mut self, error: ProvisionError, rollback: RollbackOutcome) -> ProvisionFailure {
        let failed_stage = self.stage;
        self.fail_from(failed_stage, error, rollback)
    }

    /// Ends the run in [`ProvisionStage::Failed`], blaming `failed_stage`.
    fn fail_from(
        &mut self,
        failed_stage: ProvisionStage,
        error: ProvisionError,
        rollback: RollbackOutcome,
    ) -> ProvisionFailure {
        debug_assert!(
            self.stage.can_advance_to(ProvisionStage::Failed),
            "illegal stage change {} -> failed",
            self.stage
        );
        self.stage = ProvisionStage::Failed;
        self.emit(ProgressEvent::Failed {
            failed_stage,
            error: error.to_string(),
            rollback: rollback.clone(),
        });
        ProvisionFailure {
            stage: failed_stage,
            error,
            rollback,
        }
    }
}
