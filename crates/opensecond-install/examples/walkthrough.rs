//! End-to-end walkthrough of `opensecond-install` on an in-memory [`FakeHost`].
//!
//! Run with `cargo run -p opensecond-install --example walkthrough`.

use std::collections::BTreeMap;
use std::error::Error;

use opensecond_install::adapters::{launchd, native_messaging, systemd, windows};
use opensecond_install::{
    AppId, AppSpec, BinaryPlane, Browser, BrowserTarget, CliShimSpec, DataTransfer, FakeHost,
    FileContent, FileMode, HooksPlane, HostPath, HostView as _, LegacyPathKind, LegacyPathSpec,
    LegacyUnitSpec, ManagedExecutable, MigrationOutcome, MigrationSpec, NativeMessagingSpec,
    Platform, RestartPolicy, ServiceSpec, ServiceStatus, SliceSpec, StatePlane, TransferKind,
    UninstallMode, UrlSchemeSpec, WindowsServiceMode, apply_plan, doctor, execute_migration,
    plan_uninstall_from_path, reconcile,
};

const NOW_INSTALL: u64 = 1_800_000_000;
const NOW_RECHECK: u64 = 1_800_000_600;
const NOW_MIGRATE: u64 = 1_800_001_200;
const NOW_RECOVER: u64 = 1_800_001_800;

fn main() -> Result<(), Box<dyn Error>> {
    println!("=== opensecond-install walkthrough ===");
    let (mut host, legacy_data_dir, legacy_secret, secret_bytes, legacy_unit_path, legacy_shim) =
        seed_legacy_host()?;
    let spec = opensecond_linux_spec(&legacy_unit_path, &legacy_shim)?;

    demo_migration_and_rollback(
        &mut host,
        &spec,
        &legacy_data_dir,
        &legacy_secret,
        secret_bytes,
        &legacy_unit_path,
    )?;
    demo_reconcile_and_doctor(&mut host, &spec)?;
    demo_uninstall_modes(&mut host, &spec, secret_bytes)?;
    demo_adapters(&spec);

    println!("\nWalkthrough passed.");
    Ok(())
}

type LegacySeed = (
    FakeHost,
    HostPath,
    HostPath,
    &'static [u8],
    HostPath,
    HostPath,
);

fn seed_legacy_host() -> Result<LegacySeed, Box<dyn Error>> {
    let mut host = FakeHost::new();
    let legacy_data_dir = HostPath::new("/srv/user/.local/share/legacy-app/data")?;
    let legacy_secret = legacy_data_dir.join("identity.key")?;
    let secret_bytes: &[u8] = b"ed25519-seed-do-not-lose";
    host.seed_file(legacy_secret.clone(), secret_bytes, FileMode::Private);

    let legacy_unit_path = HostPath::new("/srv/user/.config/systemd/user/legacy-app.service")?;
    host.seed_file(
        legacy_unit_path.clone(),
        b"[Unit]\nDescription=Legacy App\n",
        FileMode::Regular,
    );
    host.seed_service(
        "legacy-app.service",
        Some(legacy_unit_path.clone()),
        true,
        ServiceStatus::Running,
    );

    let legacy_shim = HostPath::new("/srv/user/.local/bin/legacy-app")?;
    host.seed_file(legacy_shim.clone(), b"old-wrapper", FileMode::Regular);

    println!("\n1. Seeded legacy-app state and running unit");
    println!(
        "   legacy secret: {legacy_secret} ({} bytes)",
        secret_bytes.len()
    );
    Ok((
        host,
        legacy_data_dir,
        legacy_secret,
        secret_bytes,
        legacy_unit_path,
        legacy_shim,
    ))
}

fn demo_migration_and_rollback(
    host: &mut FakeHost,
    spec: &AppSpec,
    legacy_data_dir: &HostPath,
    legacy_secret: &HostPath,
    secret_bytes: &[u8],
    legacy_unit_path: &HostPath,
) -> Result<(), Box<dyn Error>> {
    let migration = MigrationSpec {
        migration_id: "legacy-app-to-opensecond-v2".to_owned(),
        from_app_id: AppId::new("legacy-app")?,
        from_schema_version: 1,
        to_spec: spec.clone(),
        snapshot_dir: HostPath::new("/srv/user/.local/state/opensecond/snapshots/m1")?,
        marker_path: HostPath::new("/srv/user/.local/state/opensecond/migration-marker.json")?,
        data_transfers: vec![DataTransfer {
            source: legacy_data_dir.clone(),
            destination: spec.state.data_dir.clone(),
            kind: TransferKind::Directory,
            required: true,
        }],
        legacy_units_to_stop: vec![LegacyUnitSpec {
            name: "legacy-app.service".to_owned(),
            unit_path: Some(legacy_unit_path.clone()),
        }],
        health_check_unit: Some("opensecond".to_owned()),
    };

    host.set_health_check_failure("opensecond", "simulated startup failure");
    let failed_outcome = execute_migration(&migration, host, NOW_MIGRATE)?;
    println!("\n2. Migration with failing health check -> {failed_outcome:?}");
    assert!(matches!(
        failed_outcome,
        MigrationOutcome::RolledBack { .. }
    ));
    assert_eq!(
        host.read_file(legacy_secret)?.as_deref(),
        Some(secret_bytes)
    );
    assert_eq!(
        host.service_status("legacy-app.service"),
        ServiceStatus::Running
    );
    assert!(!host.exists(&spec.receipt_path));
    println!("   legacy secret intact, legacy service restored running, target artifacts reverted");

    host.clear_health_check_failure("opensecond");
    let ok_outcome = execute_migration(&migration, host, NOW_RECOVER)?;
    println!("\n3. Recovery migration -> {ok_outcome:?}");
    assert!(matches!(ok_outcome, MigrationOutcome::Completed { .. }));
    assert_eq!(
        host.read_file(&spec.state.data_dir.join("identity.key")?)?
            .as_deref(),
        Some(secret_bytes)
    );
    let repeat_outcome = execute_migration(&migration, host, NOW_RECOVER + 60)?;
    assert_eq!(repeat_outcome, MigrationOutcome::AlreadyCompleted);
    println!("   re-running completed migration -> {repeat_outcome:?}");
    Ok(())
}

fn demo_reconcile_and_doctor(host: &mut FakeHost, spec: &AppSpec) -> Result<(), Box<dyn Error>> {
    let recheck = reconcile(spec, host, NOW_RECHECK)?;
    println!(
        "\n4. Re-running reconcile at later timestamp -> {} actions",
        recheck.len()
    );
    assert!(recheck.is_empty());
    let clean_report = doctor(spec, host)?;
    assert!(clean_report.is_clean());
    println!("   doctor status: clean (0 findings)");

    let bin_path = spec.binaries.bin_dir.join("opensecond")?;
    host.seed_file(bin_path, b"corrupted-binary", FileMode::Regular);
    let drift_report = doctor(spec, host)?;
    println!(
        "\n5. Simulated binary drift -> {} diagnostics",
        drift_report.diagnostics.len()
    );
    assert!(!drift_report.is_healthy());
    let heal_plan = reconcile(spec, host, NOW_RECHECK + 120)?;
    apply_plan(host, &heal_plan.actions)?;
    assert!(doctor(spec, host)?.is_clean());
    println!(
        "   healed drift in {} action(s); doctor clean again",
        heal_plan.len()
    );
    Ok(())
}

fn demo_uninstall_modes(
    host: &mut FakeHost,
    spec: &AppSpec,
    secret_bytes: &[u8],
) -> Result<(), Box<dyn Error>> {
    let bin_path = spec.binaries.bin_dir.join("opensecond")?;
    let keep_plan = plan_uninstall_from_path(&spec.receipt_path, host, UninstallMode::KeepData)?;
    println!(
        "\n6. Uninstall (KeepData): {} actions, {} preserved state dirs",
        keep_plan.len(),
        keep_plan.preserved_dirs.len()
    );
    apply_plan(host, &keep_plan.actions)?;
    assert!(!host.exists(&bin_path));
    assert!(!host.exists(&spec.receipt_path));
    assert_eq!(
        host.read_file(&spec.state.data_dir.join("identity.key")?)?
            .as_deref(),
        Some(secret_bytes)
    );
    println!("   binaries and hooks removed; secret preserved bit-for-bit");

    let reinstall = reconcile(spec, host, NOW_INSTALL)?;
    apply_plan(host, &reinstall.actions)?;
    let purge_plan = plan_uninstall_from_path(&spec.receipt_path, host, UninstallMode::PurgeAll)?;
    apply_plan(host, &purge_plan.actions)?;
    assert!(!host.exists(&spec.state.data_dir));
    println!(
        "   PurgeAll removed all {} Plane 3 directories",
        purge_plan.purged_dirs.len()
    );
    Ok(())
}

fn demo_adapters(spec: &AppSpec) {
    if let Some(svc) = &spec.hooks.service {
        println!("\n7. Cross-platform service & browser outputs (first lines)");
        let unit = systemd::render_service_unit(svc);
        let plist = launchd::render_launch_agent_plist(svc);
        let win_xml = windows::render_task_scheduler_xml(svc);
        println!("   systemd unit ({} bytes)", unit.len());
        println!("   launchd plist ({} bytes)", plist.len());
        println!("   windows task XML ({} bytes)", win_xml.len());
    }
    if let Some(nm) = spec.hooks.native_messaging.first() {
        let chrome = native_messaging::render_manifest(Browser::Chrome, nm);
        let firefox = native_messaging::render_manifest(Browser::Firefox, nm);
        assert!(chrome.contains("allowed_origins") && !chrome.contains("allowed_extensions"));
        assert!(firefox.contains("allowed_extensions") && !firefox.contains("allowed_origins"));
        println!(
            "   chrome manifest ({} bytes), firefox manifest ({} bytes)",
            chrome.len(),
            firefox.len()
        );
    }
}

fn opensecond_linux_spec(
    legacy_unit_path: &HostPath,
    legacy_shim: &HostPath,
) -> Result<AppSpec, Box<dyn Error>> {
    let bin_dir = HostPath::new("/srv/user/.local/share/opensecond/bin")?;
    let exe_path = bin_dir.join("opensecond")?;
    Ok(AppSpec {
        app_id: AppId::new("opensecond")?,
        display_name: "OpenSecond".to_owned(),
        version: "0.2.0".to_owned(),
        platform: Platform::Linux,
        receipt_path: HostPath::new("/srv/user/.local/state/opensecond/install-receipt.json")?,
        binaries: BinaryPlane {
            bin_dir,
            executables: vec![ManagedExecutable {
                name: "opensecond".to_owned(),
                content: FileContent::inline(b"#!/bin/sh\necho opensecond-v0.2.0\n"),
                mode: FileMode::Executable,
            }],
        },
        hooks: HooksPlane {
            service: Some(ServiceSpec {
                unit_name: "opensecond".to_owned(),
                label: "dev.opensecond.daemon".to_owned(),
                description: "OpenSecond root supervisor daemon".to_owned(),
                program: exe_path.clone(),
                args: vec!["daemon".to_owned(), "--supervised".to_owned()],
                working_dir: Some(HostPath::new("/srv/user/.local/state/opensecond")?),
                env: BTreeMap::from([("OPENSECOND_LOG".to_owned(), "info".to_owned())]),
                restart: RestartPolicy::OnFailure,
                restart_delay_secs: 5,
                stdout_log: Some(HostPath::new(
                    "/srv/user/.local/state/opensecond/stdout.log",
                )?),
                stderr_log: Some(HostPath::new(
                    "/srv/user/.local/state/opensecond/stderr.log",
                )?),
                unit_dir: HostPath::new("/srv/user/.config/systemd/user")?,
                slice: Some(SliceSpec {
                    name: "app-opensecond".to_owned(),
                    description: "OpenSecond resource slice".to_owned(),
                    memory_max: Some("2G".to_owned()),
                    cpu_quota: Some("200%".to_owned()),
                }),
                windows_mode: WindowsServiceMode::TaskScheduler,
            }),
            native_messaging: vec![NativeMessagingSpec {
                host_name: "dev.opensecond.host".to_owned(),
                description: "OpenSecond browser bridge".to_owned(),
                executable: exe_path.clone(),
                browsers: vec![
                    BrowserTarget {
                        browser: Browser::Chrome,
                        manifest_dir: HostPath::new(
                            "/srv/user/.config/google-chrome/NativeMessagingHosts",
                        )?,
                    },
                    BrowserTarget {
                        browser: Browser::Firefox,
                        manifest_dir: HostPath::new("/srv/user/.mozilla/native-messaging-hosts")?,
                    },
                ],
                allowed_origins: vec![
                    "chrome-extension://knldjmfmopnpolahpmmgbagdohdnhkik/".to_owned(),
                ],
                allowed_extensions: vec!["addon@example.com".to_owned()],
            }],
            cli_shims: vec![CliShimSpec {
                link_path: HostPath::new("/srv/user/.local/bin/opensecond")?,
                target: exe_path.clone(),
            }],
            url_schemes: vec![UrlSchemeSpec {
                scheme: "opensecond".to_owned(),
                description: "OpenSecond deep link".to_owned(),
                executable: exe_path,
                handler_dir: HostPath::new("/srv/user/.local/share/applications")?,
            }],
            legacy_units: vec![LegacyUnitSpec {
                name: "legacy-app.service".to_owned(),
                unit_path: Some(legacy_unit_path.clone()),
            }],
            legacy_paths: vec![LegacyPathSpec {
                path: legacy_shim.clone(),
                kind: LegacyPathKind::File,
                description: "legacy-app CLI wrapper".to_owned(),
            }],
        },
        state: StatePlane {
            data_dir: HostPath::new("/srv/user/.local/share/opensecond/data")?,
            config_dir: HostPath::new("/srv/user/.config/opensecond")?,
            state_dir: HostPath::new("/srv/user/.local/state/opensecond")?,
            cache_dir: HostPath::new("/srv/user/.cache/opensecond")?,
            schema_version: 2,
        },
    })
}
