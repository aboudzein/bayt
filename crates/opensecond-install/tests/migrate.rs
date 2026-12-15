//! Integration tests for versioned migrations, rebrands (`legacy-app` -> `opensecond`),
//! atomic snapshots, rollback on failed health checks, recovery, and completion idempotence.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::collections::BTreeMap;

use opensecond_install::error::MigrateError;
use opensecond_install::{
    AppId, AppSpec, BinaryPlane, Browser, BrowserTarget, DataTransfer, FakeHost, FileContent,
    FileMode, HooksPlane, HostPath, HostView as _, LegacyUnitSpec, ManagedExecutable,
    MigrationMarker, MigrationOutcome, MigrationPhase, MigrationSpec, NativeMessagingSpec,
    Platform, RestartPolicy, ServiceSpec, ServiceStatus, StatePlane, TransferKind,
    WindowsServiceMode, doctor, execute_migration, plan_migration, reconcile,
};

fn p(path: &str) -> HostPath {
    HostPath::new(path).unwrap()
}

fn opensecond_spec() -> AppSpec {
    let bin_dir = p("/srv/user/.local/share/opensecond/bin");
    let exe = bin_dir.join("opensecond").unwrap();
    AppSpec {
        app_id: AppId::new("opensecond").unwrap(),
        display_name: "OpenSecond".to_owned(),
        version: "0.2.0".to_owned(),
        platform: Platform::Linux,
        receipt_path: p("/srv/user/.local/state/opensecond/install-receipt.json"),
        binaries: BinaryPlane {
            bin_dir,
            executables: vec![ManagedExecutable {
                name: "opensecond".to_owned(),
                content: FileContent::inline(b"opensecond-binary-v0.2.0"),
                mode: FileMode::Executable,
            }],
        },
        hooks: HooksPlane {
            service: Some(ServiceSpec {
                unit_name: "opensecond".to_owned(),
                label: "dev.opensecond.daemon".to_owned(),
                description: "OpenSecond root supervisor".to_owned(),
                program: exe.clone(),
                args: vec!["daemon".to_owned()],
                working_dir: Some(p("/srv/user/.local/state/opensecond")),
                env: BTreeMap::new(),
                restart: RestartPolicy::OnFailure,
                restart_delay_secs: 5,
                stdout_log: None,
                stderr_log: None,
                unit_dir: p("/srv/user/.config/systemd/user"),
                slice: None,
                windows_mode: WindowsServiceMode::TaskScheduler,
            }),
            native_messaging: vec![NativeMessagingSpec {
                host_name: "dev.opensecond.host".to_owned(),
                description: "OpenSecond native host".to_owned(),
                executable: exe,
                browsers: vec![BrowserTarget {
                    browser: Browser::Chrome,
                    manifest_dir: p("/srv/user/.config/google-chrome/NativeMessagingHosts"),
                }],
                allowed_origins: vec![
                    "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".to_owned(),
                ],
                allowed_extensions: Vec::new(),
            }],
            cli_shims: Vec::new(),
            url_schemes: Vec::new(),
            legacy_units: vec![LegacyUnitSpec {
                name: "legacy-app.service".to_owned(),
                unit_path: Some(p("/srv/user/.config/systemd/user/legacy-app.service")),
            }],
            legacy_paths: Vec::new(),
        },
        state: StatePlane {
            data_dir: p("/srv/user/.local/share/opensecond/data"),
            config_dir: p("/srv/user/.config/opensecond"),
            state_dir: p("/srv/user/.local/state/opensecond"),
            cache_dir: p("/srv/user/.cache/opensecond"),
            schema_version: 2,
        },
    }
}

fn seed_legacy_app_host() -> (FakeHost, HostPath, HostPath) {
    let mut host = FakeHost::new();
    let legacy_data = p("/srv/user/.local/share/legacy-app/data");
    let secret = legacy_data.join("keys/machine.seed").unwrap();
    let db = legacy_data.join("sessions.sqlite").unwrap();
    host.seed_file(
        secret.clone(),
        b"secret-32-byte-seed-000000000000",
        FileMode::Private,
    );
    host.seed_file(db, b"sqlite-payload", FileMode::Private);

    let legacy_unit = p("/srv/user/.config/systemd/user/legacy-app.service");
    host.seed_file(
        legacy_unit.clone(),
        b"[Unit]\nDescription=Legacy App\n",
        FileMode::Regular,
    );
    host.seed_service(
        "legacy-app.service",
        Some(legacy_unit.clone()),
        true,
        ServiceStatus::Running,
    );
    (host, legacy_data, legacy_unit)
}

fn migration_spec(legacy_data: HostPath, legacy_unit: HostPath) -> MigrationSpec {
    let to_spec = opensecond_spec();
    let dst_data = to_spec.state.data_dir.clone();
    MigrationSpec {
        migration_id: "legacy-app-to-opensecond-v2".to_owned(),
        from_app_id: AppId::new("legacy-app").unwrap(),
        from_schema_version: 1,
        to_spec,
        snapshot_dir: p("/srv/user/.local/state/opensecond/snapshots/m1"),
        marker_path: p("/srv/user/.local/state/opensecond/migration-marker.json"),
        data_transfers: vec![DataTransfer {
            source: legacy_data,
            destination: dst_data,
            kind: TransferKind::Directory,
            required: true,
        }],
        legacy_units_to_stop: vec![LegacyUnitSpec {
            name: "legacy-app.service".to_owned(),
            unit_path: Some(legacy_unit),
        }],
        health_check_unit: Some("opensecond".to_owned()),
    }
}

#[test]
fn rebrand_migration_succeeds_and_is_idempotent() {
    let (mut host, legacy_data, legacy_unit) = seed_legacy_app_host();
    let mig = migration_spec(legacy_data.clone(), legacy_unit.clone());

    let outcome = execute_migration(&mig, &mut host, 1_800_000_000).unwrap();
    assert!(matches!(outcome, MigrationOutcome::Completed { .. }));

    // New state copied intact; legacy source NOT deleted.
    assert_eq!(
        host.read_file(
            &mig.to_spec
                .state
                .data_dir
                .join("keys/machine.seed")
                .unwrap()
        )
        .unwrap()
        .as_deref(),
        Some(b"secret-32-byte-seed-000000000000".as_slice())
    );
    assert_eq!(
        host.read_file(&legacy_data.join("keys/machine.seed").unwrap())
            .unwrap()
            .as_deref(),
        Some(b"secret-32-byte-seed-000000000000".as_slice())
    );
    assert!(!host.exists(&legacy_unit));
    assert_eq!(
        host.service_status("legacy-app.service"),
        ServiceStatus::NotInstalled
    );
    assert_eq!(host.service_status("opensecond"), ServiceStatus::Running);
    assert!(doctor(&mig.to_spec, &host).unwrap().is_clean());
    assert!(host.exists(&mig.snapshot_dir.join("snapshot.json").unwrap()));

    let marker_bytes = host.read_file(&mig.marker_path).unwrap().unwrap();
    let marker: MigrationMarker = serde_json::from_slice(&marker_bytes).unwrap();
    assert_eq!(marker.phase, MigrationPhase::Completed);

    // Re-running completed migration does zero work.
    let plan2 = plan_migration(&mig, &host, 1_800_000_500).unwrap();
    assert!(plan2.already_completed);
    assert_eq!(plan2.all_forward_actions(), []);

    let actions_before = host.applied_actions().len();
    assert_eq!(
        execute_migration(&mig, &mut host, 1_800_000_600).unwrap(),
        MigrationOutcome::AlreadyCompleted
    );
    assert_eq!(host.applied_actions().len(), actions_before);
}

#[test]
fn failed_health_check_triggers_automatic_rollback_and_recovers_on_retry() {
    let (mut host, legacy_data, legacy_unit) = seed_legacy_app_host();
    let mig = migration_spec(legacy_data.clone(), legacy_unit.clone());

    host.set_health_check_failure("opensecond", "port 18990 failed to bind");
    let rolled_back = execute_migration(&mig, &mut host, 1_800_000_100).unwrap();
    assert!(matches!(rolled_back, MigrationOutcome::RolledBack { .. }));

    // Legacy service, legacy unit file, and legacy secret remain intact and running.
    assert_eq!(
        host.service_status("legacy-app.service"),
        ServiceStatus::Running
    );
    assert!(host.is_service_enabled("legacy-app.service"));
    assert_eq!(
        host.read_file(&legacy_unit).unwrap().as_deref(),
        Some(b"[Unit]\nDescription=Legacy App\n".as_slice())
    );
    assert_eq!(
        host.read_file(&legacy_data.join("keys/machine.seed").unwrap())
            .unwrap()
            .as_deref(),
        Some(b"secret-32-byte-seed-000000000000".as_slice())
    );

    // Target binary, unit, native messaging, receipt, and transferred copy were reverted.
    assert!(!host.exists(&p("/srv/user/.local/share/opensecond/bin/opensecond")));
    assert!(!host.exists(&p("/srv/user/.config/systemd/user/opensecond.service")));
    assert!(!host.exists(&mig.to_spec.receipt_path));
    assert!(
        !host.exists(
            &mig.to_spec
                .state
                .data_dir
                .join("keys/machine.seed")
                .unwrap()
        )
    );
    assert!(!host.native_messaging_registered(Browser::Chrome, "dev.opensecond.host"));
    assert_eq!(
        host.service_status("opensecond"),
        ServiceStatus::NotInstalled
    );

    let marker_bytes = host.read_file(&mig.marker_path).unwrap().unwrap();
    let marker: MigrationMarker = serde_json::from_slice(&marker_bytes).unwrap();
    assert!(matches!(marker.phase, MigrationPhase::RolledBack { .. }));

    // Fixing the daemon allows re-running the migration cleanly to completion.
    host.clear_health_check_failure("opensecond");
    let retry = execute_migration(&mig, &mut host, 1_800_000_200).unwrap();
    assert!(matches!(retry, MigrationOutcome::Completed { .. }));
    assert!(doctor(&mig.to_spec, &host).unwrap().is_clean());
}

#[test]
fn in_place_upgrade_rollback_restores_previous_binary_and_unit() {
    let mut host = FakeHost::new();
    let mut spec_v1 = opensecond_spec();
    spec_v1.version = "0.1.0".to_owned();
    spec_v1.state.schema_version = 1;
    spec_v1.hooks.legacy_units.clear();
    spec_v1.binaries.executables[0].content = FileContent::inline(b"opensecond-binary-v0.1.0");
    let install_v1 = reconcile(&spec_v1, &host, 100).unwrap();
    opensecond_install::apply_plan(&mut host, &install_v1.actions).unwrap();

    let mut spec_v2 = spec_v1.clone();
    spec_v2.version = "0.2.0".to_owned();
    spec_v2.state.schema_version = 2;
    spec_v2.binaries.executables[0].content = FileContent::inline(b"opensecond-binary-v0.2.0");

    let upgrade = MigrationSpec {
        migration_id: "opensecond-v1-to-v2".to_owned(),
        from_app_id: AppId::new("opensecond").unwrap(),
        from_schema_version: 1,
        to_spec: spec_v2,
        snapshot_dir: p("/srv/user/.local/state/opensecond/snapshots/v2"),
        marker_path: p("/srv/user/.local/state/opensecond/migration-v2.json"),
        data_transfers: Vec::new(),
        legacy_units_to_stop: Vec::new(),
        health_check_unit: Some("opensecond".to_owned()),
    };

    host.set_health_check_failure("opensecond", "v2 migration check failed");
    let outcome = execute_migration(&upgrade, &mut host, 200).unwrap();
    assert!(matches!(outcome, MigrationOutcome::RolledBack { .. }));

    // Restored to v1 binary and v1 receipt!
    assert_eq!(
        host.read_file(&p("/srv/user/.local/share/opensecond/bin/opensecond"))
            .unwrap()
            .as_deref(),
        Some(b"opensecond-binary-v0.1.0".as_slice())
    );
    assert!(doctor(&spec_v1, &host).unwrap().is_clean());
}

#[test]
fn missing_required_source_aborts_before_mutating_host() {
    let mut host = FakeHost::new();
    let mig = migration_spec(
        p("/srv/user/.local/share/legacy-app/missing"),
        p("/srv/user/.config/systemd/user/legacy-app.service"),
    );

    let err = execute_migration(&mig, &mut host, 100).unwrap_err();
    assert!(matches!(err, MigrateError::MissingSource { .. }));
    assert_eq!(host.applied_actions(), []);
    assert!(host.files().is_empty());
}
