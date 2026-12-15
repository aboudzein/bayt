//! # `opensecond-install`
//!
//! **Zero-I/O declarative host lifecycle**: three-plane application specs, deterministic install
//! receipts, drift diagnostics, atomic migrations with snapshot and rollback, receipt-driven
//! uninstallation, and cross-platform service and browser manifest adapters.
//!
//! Every installation separates three planes:
//!
//! 1. **Immutable binaries** (`BinaryPlane`): versioned executables hashed by SHA-256.
//! 2. **Declarative OS hooks** (`HooksPlane`): one root supervisor service (`ServiceSpec`),
//!    optional browser Native Messaging manifests (`NativeMessagingSpec`), CLI shims
//!    (`CliShimSpec`), URL scheme handlers (`UrlSchemeSpec`), and legacy units or paths to retire.
//! 3. **Portable versioned user state** (`StatePlane`): `data_dir`, `config_dir`, `state_dir`,
//!    and `cache_dir` guarded by an explicit `schema_version` and untouched by default on
//!    uninstall.
//!
//! ```
//! use std::collections::BTreeMap;
//! use opensecond_install::{
//!     AppId, AppSpec, BinaryPlane, FakeHost, FileContent, FileMode, HooksPlane, HostPath,
//!     HostView as _, ManagedExecutable, Platform, RestartPolicy, ServiceSpec, StatePlane,
//!     UninstallMode, WindowsServiceMode, apply_plan, doctor, plan_uninstall_from_path, reconcile,
//! };
//!
//! let spec = AppSpec {
//!     app_id: AppId::new("opensecond")?,
//!     display_name: "OpenSecond".to_owned(),
//!     version: "0.1.0".to_owned(),
//!     platform: Platform::Linux,
//!     receipt_path: HostPath::new("/srv/user/.local/state/opensecond/install-receipt.json")?,
//!     binaries: BinaryPlane {
//!         bin_dir: HostPath::new("/srv/user/.local/share/opensecond/bin")?,
//!         executables: vec![ManagedExecutable {
//!             name: "opensecond".to_owned(),
//!             content: FileContent::inline(b"binary-bytes"),
//!             mode: FileMode::Executable,
//!         }],
//!     },
//!     hooks: HooksPlane {
//!         service: Some(ServiceSpec {
//!             unit_name: "opensecond".to_owned(),
//!             label: "dev.opensecond.daemon".to_owned(),
//!             description: "OpenSecond supervisor daemon".to_owned(),
//!             program: HostPath::new("/srv/user/.local/share/opensecond/bin/opensecond")?,
//!             args: vec!["daemon".to_owned()],
//!             working_dir: None,
//!             env: BTreeMap::new(),
//!             restart: RestartPolicy::OnFailure,
//!             restart_delay_secs: 5,
//!             stdout_log: None,
//!             stderr_log: None,
//!             unit_dir: HostPath::new("/srv/user/.config/systemd/user")?,
//!             slice: None,
//!             windows_mode: WindowsServiceMode::TaskScheduler,
//!         }),
//!         ..HooksPlane::default()
//!     },
//!     state: StatePlane {
//!         data_dir: HostPath::new("/srv/user/.local/share/opensecond/data")?,
//!         config_dir: HostPath::new("/srv/user/.config/opensecond")?,
//!         state_dir: HostPath::new("/srv/user/.local/state/opensecond")?,
//!         cache_dir: HostPath::new("/srv/user/.cache/opensecond")?,
//!         schema_version: 1,
//!     },
//! };
//!
//! let mut host = FakeHost::new();
//! host.seed_file(
//!     HostPath::new("/srv/user/.local/share/opensecond/data/secret.key")?,
//!     b"user-secret",
//!     FileMode::Private,
//! );
//!
//! // First reconciliation materializes the binaries, systemd unit, and install receipt.
//! let plan = reconcile(&spec, &host, 1_800_000_000)?;
//! assert!(!plan.is_empty());
//! apply_plan(&mut host, &plan.actions)?;
//!
//! // Re-running reconciliation at a later timestamp emits zero actions (idempotence).
//! let second = reconcile(&spec, &host, 1_800_000_500)?;
//! assert!(second.is_empty());
//! assert!(doctor(&spec, &host)?.is_clean());
//!
//! // Default uninstall removes binaries and OS hooks while preserving Plane 3 user data.
//! let teardown = plan_uninstall_from_path(&spec.receipt_path, &host, UninstallMode::KeepData)?;
//! apply_plan(&mut host, &teardown.actions)?;
//! assert!(host.read_file(&HostPath::new("/srv/user/.local/share/opensecond/data/secret.key")?)?.is_some());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Reading tour
//!
//! Read the modules in this order, from foundational types up to lifecycle planners:
//!
//! 1. [`error`]: typed error enums for paths, validation, receipts, planning, migration, and
//!    uninstallation.
//! 2. [`hash`]: [`ContentHash`] — lowercase 64-character hex SHA-256 digests.
//! 3. [`platform`]: [`Platform`], [`Browser`], [`FileMode`], [`AppId`], and normalized
//!    [`HostPath`].
//! 4. [`spec`]: [`AppSpec`] and the three isolated planes ([`BinaryPlane`], [`HooksPlane`],
//!    [`StatePlane`]).
//! 5. [`receipt`]: [`InstallReceipt`] (`install-receipt.json`) with SHA-256 content hashes and
//!    timestamp-independent equivalence checking.
//! 6. [`adapters`]: pure unit and manifest generators for Linux `systemd --user`, macOS
//!    `launchd`, Windows Task Scheduler / Windows Service, and browser Native Messaging, plus
//!    the `os`-gated live host executor.
//! 7. [`host`]: [`HostView`], [`HostExecutor`], [`ServiceStatus`], and the deterministic
//!    in-memory [`FakeHost`].
//! 8. [`plan`]: [`Action`], [`reconcile`], [`reconcile_with_options`], and [`apply_plan`].
//! 9. [`mod@doctor`]: [`doctor()`], [`DoctorReport`], [`Diagnostic`], and [`DiagnosticKind`].
//! 10. [`migrate`]: [`MigrationSpec`], [`SnapshotPlan`], [`plan_migration`], and
//!     [`execute_migration`].
//! 11. [`uninstall`]: [`UninstallMode`], [`UninstallPlan`], [`plan_uninstall`], and
//!     [`plan_uninstall_from_path`].
//!
//! Then run `cargo run -p opensecond-install --example walkthrough`, and read `docs/CONCEPTS.md` and
//! `docs/ADR-0001-declarative-host-lifecycle.md`.
//!
//! # What it doesn't do
//!
//! By default, `opensecond-install` performs zero filesystem, network, clock, or process I/O. The
//! caller supplies timestamps (`u64` Unix seconds) and inspects or mutates hosts through
//! [`HostView`] and [`HostExecutor`]. Enabling the `os` feature adds `adapters::os::OsHost`
//! for real host execution.
//!
//! # Features
//!
//! - `os` (off by default): exposes `adapters::os::OsHost` backed by `std::fs` and platform
//!   service-manager commands.

pub mod adapters;
pub mod doctor;
pub mod error;
pub mod hash;
pub mod host;
pub mod migrate;
pub mod plan;
pub mod platform;
pub mod receipt;
pub mod spec;
pub mod uninstall;

pub use doctor::{BrokenSymlinkReason, Diagnostic, DiagnosticKind, DoctorReport, Severity, doctor};
pub use error::{
    AppIdError, BrowserParseError, HashError, HostError, MigrateError, PathError,
    PlatformParseError, ReceiptError, UninstallError, ValidationError,
};
pub use hash::ContentHash;
pub use host::{FakeFile, FakeHost, FakeService, HostExecutor, HostView, ServiceStatus};
pub use migrate::{
    DataTransfer, MIGRATION_METADATA_VERSION, MigrationMarker, MigrationOutcome, MigrationPhase,
    MigrationPlan, MigrationSpec, PreviousServiceState, SnapshotEntryKind, SnapshotItem,
    SnapshotManifest, SnapshotPlan, TransferKind, execute_migration, plan_migration,
};
pub use plan::{
    Action, ApplyReport, ConflictPolicy, ReconcileOptions, ReconcilePlan, apply_plan, reconcile,
    reconcile_with_options,
};
pub use platform::{AppId, Browser, FileMode, HostPath, Platform};
pub use receipt::{
    InstallReceipt, ManagedEntry, ManagedEntryKind, ManagedNativeMessagingRecord,
    ManagedServiceRecord, ManagedTarget, RECEIPT_SCHEMA_VERSION, StateDirsRecord,
};
pub use spec::{
    AppSpec, BinaryPlane, BrowserTarget, CliShimSpec, FileContent, HooksPlane, LegacyPathKind,
    LegacyPathSpec, LegacyUnitSpec, ManagedExecutable, NativeMessagingSpec, Plane, RestartPolicy,
    ServiceSpec, SliceSpec, StatePlane, UrlSchemeSpec, WindowsServiceMode,
};
pub use uninstall::{UninstallMode, UninstallPlan, plan_uninstall, plan_uninstall_from_path};

/// Compiles and runs the code examples inside `README.md`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
