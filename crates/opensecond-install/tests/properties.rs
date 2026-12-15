//! Property-based (`proptest`) verification of reconciler idempotence, `KeepData` / `PurgeAll`
//! uninstall round-trips, `doctor` drift detection, receipt JSON round-trips, and migration
//! rollback safety.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::collections::BTreeMap;

use opensecond_install::{
    AppId, AppSpec, BinaryPlane, Browser, BrowserTarget, CliShimSpec, ContentHash, DataTransfer,
    DiagnosticKind, FakeHost, FileContent, FileMode, HooksPlane, HostPath, HostView as _,
    InstallReceipt, LegacyPathKind, LegacyPathSpec, LegacyUnitSpec, ManagedExecutable,
    MigrationOutcome, MigrationSpec, NativeMessagingSpec, Platform, RestartPolicy, ServiceSpec,
    ServiceStatus, SliceSpec, StatePlane, TransferKind, UninstallMode, UrlSchemeSpec,
    WindowsServiceMode, apply_plan, doctor, execute_migration, plan_uninstall_from_path, reconcile,
};
use proptest::prelude::*;

fn p(path: &str) -> HostPath {
    HostPath::new(path).unwrap()
}

#[derive(Debug, Clone)]
struct GeneratedCase {
    spec: AppSpec,
    t1: u64,
    t2: u64,
    user_secrets: Vec<(String, Vec<u8>)>,
    mutate_byte_xor: u8,
}

fn arb_slug() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9]{1,8}"
}

#[derive(Clone, Debug)]
struct RawCaseInputs {
    slug: String,
    platform: Platform,
    restart: RestartPolicy,
    windows_mode: WindowsServiceMode,
    bin_payloads: Vec<Vec<u8>>,
    hook_toggles: [bool; 4],
    t1: u64,
    delta: u64,
    secrets: Vec<(String, Vec<u8>)>,
    mutate_xor: u8,
}

fn arb_case() -> impl Strategy<Value = GeneratedCase> {
    let platform_strat = prop_oneof![
        Just(Platform::Linux),
        Just(Platform::MacOs),
        Just(Platform::Windows),
    ];
    let restart_strat = prop_oneof![
        Just(RestartPolicy::Always),
        Just(RestartPolicy::OnFailure),
        Just(RestartPolicy::Never),
    ];
    let win_mode_strat = prop_oneof![
        Just(WindowsServiceMode::TaskScheduler),
        Just(WindowsServiceMode::WindowsService),
    ];

    (
        arb_slug(),
        platform_strat,
        restart_strat,
        win_mode_strat,
        prop::collection::vec(prop::collection::vec(any::<u8>(), 1..64), 1..=3),
        any::<[bool; 4]>(),
        (1_000_u64..1_000_000, 1_000_u64..1_000_000),
        prop::collection::vec(
            ("[a-z0-9]{2,8}", prop::collection::vec(any::<u8>(), 1..48)),
            1..=3,
        ),
        1_u8..=255,
    )
        .prop_map(
            |(
                slug,
                platform,
                restart,
                windows_mode,
                bin_payloads,
                hook_toggles,
                (t1, delta),
                secrets,
                mutate_xor,
            )| {
                build_generated_case(RawCaseInputs {
                    slug,
                    platform,
                    restart,
                    windows_mode,
                    bin_payloads,
                    hook_toggles,
                    t1,
                    delta,
                    secrets,
                    mutate_xor,
                })
            },
        )
}

fn build_hooks_plane(
    slug: &str,
    platform: Platform,
    restart: RestartPolicy,
    windows_mode: WindowsServiceMode,
    hook_toggles: [bool; 4],
    rp: &dyn Fn(&str) -> HostPath,
) -> HooksPlane {
    let [with_service, with_shim, with_nm, with_url] = hook_toggles;
    let main_program = rp("bin/bin0");
    let service = with_service.then(|| ServiceSpec {
        unit_name: format!("{slug}-svc"),
        label: format!("dev.opensecond.runtime.{slug}"),
        description: format!("Service for {slug}"),
        program: main_program.clone(),
        args: vec!["serve".to_owned()],
        working_dir: Some(rp("state")),
        env: BTreeMap::from([("APP_SLUG".to_owned(), slug.to_owned())]),
        restart,
        restart_delay_secs: 3,
        stdout_log: Some(rp("state/out.log")),
        stderr_log: None,
        unit_dir: rp("units"),
        slice: (platform == Platform::Linux).then(|| SliceSpec {
            name: format!("app-{slug}"),
            description: "Slice".to_owned(),
            memory_max: Some("512M".to_owned()),
            cpu_quota: None,
        }),
        windows_mode,
    });

    let cli_shims = if with_shim {
        vec![CliShimSpec {
            link_path: rp("shims/cli"),
            target: main_program.clone(),
        }]
    } else {
        Vec::new()
    };

    let native_messaging = if with_nm {
        vec![NativeMessagingSpec {
            host_name: format!("dev.opensecond.runtime.{slug}"),
            description: format!("Host for {slug}"),
            executable: main_program.clone(),
            browsers: vec![
                BrowserTarget {
                    browser: Browser::Chrome,
                    manifest_dir: rp("nm/chrome"),
                },
                BrowserTarget {
                    browser: Browser::Firefox,
                    manifest_dir: rp("nm/firefox"),
                },
            ],
            allowed_origins: vec![
                "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".to_owned(),
            ],
            allowed_extensions: vec![format!("{slug}@example.org")],
        }]
    } else {
        Vec::new()
    };

    let url_schemes = if with_url {
        vec![UrlSchemeSpec {
            scheme: format!("app{slug}"),
            description: format!("URL {slug}"),
            executable: main_program,
            handler_dir: rp("urls"),
        }]
    } else {
        Vec::new()
    };

    HooksPlane {
        service,
        native_messaging,
        cli_shims,
        url_schemes,
        legacy_units: vec![LegacyUnitSpec {
            name: format!("legacy-{slug}"),
            unit_path: Some(rp("units/legacy.unit")),
        }],
        legacy_paths: vec![LegacyPathSpec {
            path: rp("shims/legacy"),
            kind: LegacyPathKind::File,
            description: "legacy shim".to_owned(),
        }],
    }
}

fn build_generated_case(input: RawCaseInputs) -> GeneratedCase {
    let RawCaseInputs {
        slug,
        platform,
        restart,
        windows_mode,
        bin_payloads,
        hook_toggles,
        t1,
        delta,
        secrets,
        mutate_xor,
    } = input;

    let root = match platform {
        Platform::Linux => format!("/tmp/runtime-prop-{slug}"),
        Platform::MacOs => format!("/opt/macos-user/runtime-prop-{slug}"),
        Platform::Windows => format!(r"C:\AppData\Example\runtime-prop-{slug}"),
    };
    let rp = |rel: &str| HostPath::new(&root).unwrap().join(rel).unwrap();

    let executables: Vec<ManagedExecutable> = bin_payloads
        .into_iter()
        .enumerate()
        .map(|(idx, bytes)| ManagedExecutable {
            name: format!("bin{idx}"),
            content: FileContent::inline(bytes),
            mode: if idx == 0 {
                FileMode::Executable
            } else {
                FileMode::Regular
            },
        })
        .collect();

    let hooks = build_hooks_plane(&slug, platform, restart, windows_mode, hook_toggles, &rp);
    let spec = AppSpec {
        app_id: AppId::new(format!("app-{slug}")).unwrap(),
        display_name: format!("App {slug}"),
        version: "1.0.0".to_owned(),
        platform,
        receipt_path: rp("state/install-receipt.json"),
        binaries: BinaryPlane {
            bin_dir: rp("bin"),
            executables,
        },
        hooks,
        state: StatePlane {
            data_dir: rp("data"),
            config_dir: rp("config"),
            state_dir: rp("state"),
            cache_dir: rp("cache"),
            schema_version: 1,
        },
    };

    let mut dedup_secrets: Vec<(String, Vec<u8>)> = Vec::new();
    for (i, (name, bytes)) in secrets.into_iter().enumerate() {
        dedup_secrets.push((format!("{i}-{name}.key"), bytes));
    }

    GeneratedCase {
        spec,
        t1,
        t2: t1 + delta + 1,
        user_secrets: dedup_secrets,
        mutate_byte_xor: mutate_xor,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn prop_reconcile_is_idempotent_across_timestamps_and_platforms(case in arb_case()) {
        let mut host = FakeHost::new();
        let p1 = reconcile(&case.spec, &host, case.t1).unwrap();
        prop_assert!(!p1.is_empty());
        apply_plan(&mut host, &p1.actions).unwrap();

        let p2 = reconcile(&case.spec, &host, case.t2).unwrap();
        prop_assert!(p2.is_empty(), "expected 0 actions on second reconcile, got {:?}", p2.actions);
        prop_assert!(doctor(&case.spec, &host).unwrap().is_clean());
    }

    #[test]
    fn prop_uninstall_keep_data_vs_purge_all_round_trip(case in arb_case()) {
        let mut host = FakeHost::new();
        let mut seeded_secrets = Vec::new();
        for (idx, (name, bytes)) in case.user_secrets.iter().enumerate() {
            let dir = match idx % 4 {
                0 => &case.spec.state.data_dir,
                1 => &case.spec.state.config_dir,
                2 => &case.spec.state.state_dir,
                _ => &case.spec.state.cache_dir,
            };
            let secret_path = dir.join(name).unwrap();
            host.seed_file(secret_path.clone(), bytes.clone(), FileMode::Private);
            seeded_secrets.push((secret_path, bytes.clone()));
        }

        let install = reconcile(&case.spec, &host, case.t1).unwrap();
        apply_plan(&mut host, &install.actions).unwrap();

        // KeepData uninstall removes all managed artifacts & receipt, preserving all secrets.
        let keep = plan_uninstall_from_path(&case.spec.receipt_path, &host, UninstallMode::KeepData).unwrap();
        apply_plan(&mut host, &keep.actions).unwrap();

        for entry in &install.receipt.entries {
            prop_assert!(!host.exists(&entry.path), "managed entry {} survived KeepData", entry.path);
        }
        prop_assert!(!host.exists(&case.spec.receipt_path));
        if let Some(svc) = &case.spec.hooks.service {
            prop_assert_eq!(host.service_status(&svc.unit_name), ServiceStatus::NotInstalled);
        }
        for nm in &case.spec.hooks.native_messaging {
            for target in &nm.browsers {
                prop_assert!(!host.native_messaging_registered(target.browser, &nm.host_name));
            }
        }
        for (secret_path, original) in &seeded_secrets {
            let actual = host.read_file(secret_path).unwrap();
            prop_assert_eq!(actual.as_deref(), Some(original.as_slice()));
        }

        // Second KeepData uninstall is a no-op.
        let keep2 = opensecond_install::plan_uninstall(&install.receipt, &host, UninstallMode::KeepData).unwrap();
        prop_assert!(keep2.is_empty());

        // Reinstall and PurgeAll removes Plane 3 directories and secrets too.
        let reinstall = reconcile(&case.spec, &host, case.t2).unwrap();
        apply_plan(&mut host, &reinstall.actions).unwrap();
        let purge = plan_uninstall_from_path(&case.spec.receipt_path, &host, UninstallMode::PurgeAll).unwrap();
        apply_plan(&mut host, &purge.actions).unwrap();

        for (secret_path, _) in &seeded_secrets {
            prop_assert!(!host.exists(secret_path));
        }
        for dir in case.spec.state.all_dirs() {
            prop_assert!(!host.exists(dir));
        }
    }

    #[test]
    fn prop_doctor_detects_any_managed_file_drift_and_reconcile_heals(case in arb_case()) {
        let mut host = FakeHost::new();
        let install = reconcile(&case.spec, &host, case.t1).unwrap();
        apply_plan(&mut host, &install.actions).unwrap();

        let bin0 = case.spec.binaries.bin_dir.join("bin0").unwrap();
        let mut bytes = host.read_file(&bin0).unwrap().unwrap();
        let expected = ContentHash::of(&bytes);
        bytes[0] ^= case.mutate_byte_xor;
        let actual = ContentHash::of(&bytes);
        host.seed_file(bin0.clone(), bytes, FileMode::Executable);

        let report = doctor(&case.spec, &host).unwrap();
        prop_assert!(!report.is_healthy());
        let has_expected_drift = report.diagnostics.iter().any(|diag| {
            matches!(
                &diag.kind,
                DiagnosticKind::DriftedFile { path, expected: e, actual: a }
                    if path == &bin0 && *e == expected && *a == actual
            )
        });
        prop_assert!(has_expected_drift, "missing expected drift diagnostic: {report:?}");

        let heal = reconcile(&case.spec, &host, case.t2).unwrap();
        apply_plan(&mut host, &heal.actions).unwrap();
        prop_assert!(doctor(&case.spec, &host).unwrap().is_clean());
    }

    #[test]
    fn prop_migration_rollback_preserves_arbitrary_secrets_and_prior_service(
        slug in arb_slug(),
        secret_bytes in prop::collection::vec(any::<u8>(), 1..128),
        t in 1_000_u64..1_000_000,
    ) {
        let mut host = FakeHost::new();
        let legacy_dir = p(&format!("/tmp/runtime-mig-{slug}/old/data"));
        let legacy_secret = legacy_dir.join("identity.seed").unwrap();
        host.seed_file(legacy_secret.clone(), secret_bytes.clone(), FileMode::Private);

        let legacy_unit = p(&format!("/tmp/runtime-mig-{slug}/units/old.service"));
        host.seed_file(legacy_unit.clone(), b"[Unit]\nDescription=Old\n", FileMode::Regular);
        host.seed_service(&format!("old-{slug}"), Some(legacy_unit.clone()), true, ServiceStatus::Running);

        let bin_dir = p(&format!("/tmp/runtime-mig-{slug}/new/bin"));
        let exe = bin_dir.join("newd").unwrap();
        let to_spec = AppSpec {
            app_id: AppId::new(format!("new-{slug}")).unwrap(),
            display_name: "New".to_owned(),
            version: "2.0.0".to_owned(),
            platform: Platform::Linux,
            receipt_path: p(&format!("/tmp/runtime-mig-{slug}/new/state/install-receipt.json")),
            binaries: BinaryPlane {
                bin_dir,
                executables: vec![ManagedExecutable {
                    name: "newd".to_owned(),
                    content: FileContent::inline(b"new-daemon"),
                    mode: FileMode::Executable,
                }],
            },
            hooks: HooksPlane {
                service: Some(ServiceSpec {
                    unit_name: format!("new-{slug}"),
                    label: format!("dev.opensecond.runtime.new.{slug}"),
                    description: "New daemon".to_owned(),
                    program: exe,
                    args: Vec::new(),
                    working_dir: None,
                    env: BTreeMap::new(),
                    restart: RestartPolicy::OnFailure,
                    restart_delay_secs: 5,
                    stdout_log: None,
                    stderr_log: None,
                    unit_dir: p(&format!("/tmp/runtime-mig-{slug}/units")),
                    slice: None,
                    windows_mode: WindowsServiceMode::TaskScheduler,
                }),
                legacy_units: vec![LegacyUnitSpec {
                    name: format!("old-{slug}"),
                    unit_path: Some(legacy_unit.clone()),
                }],
                ..HooksPlane::default()
            },
            state: StatePlane {
                data_dir: p(&format!("/tmp/runtime-mig-{slug}/new/data")),
                config_dir: p(&format!("/tmp/runtime-mig-{slug}/new/config")),
                state_dir: p(&format!("/tmp/runtime-mig-{slug}/new/state")),
                cache_dir: p(&format!("/tmp/runtime-mig-{slug}/new/cache")),
                schema_version: 2,
            },
        };

        let mig = MigrationSpec {
            migration_id: format!("mig-{slug}"),
            from_app_id: AppId::new(format!("old-{slug}")).unwrap(),
            from_schema_version: 1,
            to_spec: to_spec.clone(),
            snapshot_dir: p(&format!("/tmp/runtime-mig-{slug}/snapshots/m1")),
            marker_path: p(&format!("/tmp/runtime-mig-{slug}/new/state/marker.json")),
            data_transfers: vec![DataTransfer {
                source: legacy_dir,
                destination: to_spec.state.data_dir.clone(),
                kind: TransferKind::Directory,
                required: true,
            }],
            legacy_units_to_stop: vec![LegacyUnitSpec {
                name: format!("old-{slug}"),
                unit_path: Some(legacy_unit.clone()),
            }],
            health_check_unit: Some(format!("new-{slug}")),
        };

        host.set_health_check_failure(&format!("new-{slug}"), "boom");
        let outcome = execute_migration(&mig, &mut host, t).unwrap();
        let rolled_back = matches!(outcome, MigrationOutcome::RolledBack { .. });
        prop_assert!(rolled_back, "expected rollback, got {outcome:?}");
        let restored = host.read_file(&legacy_secret).unwrap();
        prop_assert_eq!(restored.as_deref(), Some(secret_bytes.as_slice()));
        prop_assert_eq!(host.service_status(&format!("old-{slug}")), ServiceStatus::Running);
        prop_assert!(host.exists(&legacy_unit));
        prop_assert!(!host.exists(&to_spec.receipt_path));
        prop_assert!(!host.exists(&to_spec.binaries.bin_dir.join("newd").unwrap()));
    }

    #[test]
    fn prop_receipt_json_round_trips(case in arb_case()) {
        let host = FakeHost::new();
        let plan = reconcile(&case.spec, &host, case.t1).unwrap();
        let json = plan.receipt.to_json_pretty().unwrap();
        let parsed = InstallReceipt::from_json(&json).unwrap();
        prop_assert_eq!(parsed, plan.receipt);
    }
}
