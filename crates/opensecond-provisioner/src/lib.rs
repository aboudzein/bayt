//! # `opensecond-provisioner`
//!
//! **Zero-I/O self-host provisioning**: create a hardened OpenSecond server on DigitalOcean or
//! Hetzner, or print the one command that sets up a machine the operator already has, and never
//! leave a failed build running on the operator's bill.
//!
//! The crate has four parts:
//!
//! 1. **A validated spec** ([`ProvisionSpec`]): provider, region, size, hostname, SSH keys, an
//!    optional join code for an existing primary, encrypted data volume, backups, and version.
//!    Every value is checked against a narrow allow-list before it is used anywhere.
//! 2. **Deterministic renderers**: [`render_cloud_init`] writes cloud-init YAML that disables
//!    password SSH, opens only TCP 22, 80, and 443, turns on unattended security upgrades,
//!    optionally sets up a LUKS2 data volume, and installs `opensecond-server` as a systemd
//!    service; [`render_generic_linux_command`] writes the matching `curl ... | sudo sh` line.
//! 3. **Provider adapters** ([`DigitalOceanProvider`], [`HetznerProvider`]) that build requests
//!    for an [`HttpTransport`] the caller supplies, with a pluggable base URL for tests.
//! 4. **A rollback-first orchestrator** ([`ProvisionOrchestrator`]) that walks
//!    `Validating → CreatingServer → WaitingForIp → Bootstrapping → WaitingForHealth → Ready`,
//!    streams a [`ProvisionProgress`] event at every step, and destroys the server again if any
//!    step after its creation fails or times out.
//!
//! ```
//! use opensecond_provisioner::fake::{FakeClock, FakeProvider, ScriptedProbe, block_on};
//! use opensecond_provisioner::{
//!     ProbeStatus, ProviderKind, ProvisionOrchestrator, ProvisionSpec, ProvisionStage,
//!     RollbackOutcome,
//! };
//!
//! let spec = ProvisionSpec {
//!     provider: ProviderKind::Hetzner,
//!     region: "ash".to_owned(),
//!     size: "cpx21".to_owned(),
//!     hostname: "opensecond-ash".to_owned(),
//!     ssh_public_keys: vec![
//!         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKksNuZqJe6Z/4Yvqo6HmHvmx80Tw+5mHEAKRbDx47Ey ops@example.com".to_owned(),
//!     ],
//!     join_primary_code: None,
//!     enable_encrypted_data_volume: true,
//!     enable_backups: false,
//!     opensecond_version: None,
//! };
//!
//! // The server boots, but the OpenSecond server never answers.
//! let orchestrator = ProvisionOrchestrator::new(
//!     FakeProvider::new(ProviderKind::Hetzner),
//!     ScriptedProbe::new([Ok(ProbeStatus::Unreachable)]),
//!     FakeClock::new(),
//! );
//! let mut stages = Vec::new();
//! let failure = block_on(orchestrator.provision(&spec, |p| stages.push(p.stage)))
//!     .expect_err("bootstrap never finishes");
//!
//! // The run timed out in Bootstrapping, rolled back, and destroyed the server it created.
//! assert_eq!(failure.stage, ProvisionStage::Bootstrapping);
//! assert!(matches!(failure.rollback, RollbackOutcome::Destroyed { .. }));
//! assert_eq!(orchestrator.provider().destroy_calls(), vec![FakeProvider::default_id()]);
//! assert!(stages.contains(&ProvisionStage::RollingBack));
//! assert_eq!(stages.last(), Some(&ProvisionStage::Failed));
//! ```
//!
//! # Reading tour
//!
//! 1. [`error`]: [`ValidationError`], [`ProviderError`], [`ProvisionError`], and friends.
//! 2. [`offer`]: [`ProviderKind`], [`RegionOffer`], [`SizeOffer`], and [`OfferCatalog`].
//! 3. [`spec`]: [`ProvisionSpec`], [`ServerId`], and the allow-lists.
//! 4. [`cloud_init`]: [`render_cloud_init`], [`render_generic_linux_command`], and the three
//!    embedded scripts.
//! 5. [`http`]: [`HttpTransport`], [`HttpRequest`], [`ApiToken`], and [`BaseUrl`].
//! 6. [`providers`]: the [`CloudProvider`] trait, then [`providers::digitalocean`] and
//!    [`providers::hetzner`].
//! 7. [`orchestrator`]: [`ProvisionStage`], [`ProvisionProgress`], [`HealthProbe`], [`Clock`],
//!    and [`ProvisionOrchestrator`] with its rollback invariant.
//! 8. [`fake`]: [`fake::MockTransport`], [`fake::FakeProvider`], [`fake::ScriptedProbe`],
//!    [`fake::FakeClock`], and [`fake::block_on`].
//!
//! Then run `cargo run -p opensecond-provisioner --example walkthrough`.
//!
//! # What it doesn't do
//!
//! The crate performs no network, clock, filesystem, or process I/O and pulls in no async
//! runtime. The caller supplies an [`HttpTransport`], a [`HealthProbe`], and a [`Clock`]. It
//! does not register SSH keys with the provider (keys travel in cloud-init), manage DNS or TLS
//! certificates, or take payments: it drives the operator's own cloud account with the
//! operator's own token.

pub mod cloud_init;
pub mod error;
pub mod fake;
pub mod http;
pub mod offer;
pub mod orchestrator;
pub mod providers;
pub mod spec;

pub use cloud_init::{
    GenericLinuxSpec, LATEST_INSTALLER_URL, MAX_USER_DATA_BYTES, OPEN_TCP_PORTS, render_cloud_init,
    render_generic_linux_command,
};
pub use error::{ProbeError, ProviderError, ProvisionError, TransportError, ValidationError};
pub use http::{ApiToken, BaseUrl, HttpRequest, HttpResponse, HttpTransport, Method};
pub use offer::{
    Architecture, OfferCatalog, ProviderKind, ProviderParseError, RegionOffer, RegionPrice,
    SizeOffer,
};
pub use orchestrator::{
    Clock, HealthProbe, OrchestratorConfig, ProbeStatus, ProbeTarget, ProgressEvent,
    ProvisionFailure, ProvisionOrchestrator, ProvisionProgress, ProvisionStage, ProvisionedServer,
    RollbackOutcome,
};
pub use providers::digitalocean::DigitalOceanProvider;
pub use providers::hetzner::HetznerProvider;
pub use providers::{CloudProvider, CreateServerRequest, MANAGED_BY_TAG, ServerInfo, ServerStatus};
pub use spec::{ProvisionSpec, ServerId};

/// Compiles and runs the code examples inside `README.md`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
