//! Lifecycle integration tests covering 3-plane installs, idempotence, upgrade pruning,
//! conflict policies, every `doctor` diagnostic, validation rules, and OS/browser adapters.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::collections::BTreeMap;

use opensecond_install::adapters::{launchd, native_messaging, systemd, windows};
use opensecond_install::error::PlanError;
use opensecond_install::{
    Action, AppId, AppSpec, BinaryPlane, BrokenSymlinkReason, Browser, BrowserTarget, CliShimSpec,
    ConflictPolicy, DiagnosticKind, FakeHost, FileContent, FileMode, HooksPlane, HostExecutor as _,
    HostPath, HostView as _, InstallReceipt, LegacyPathKind, LegacyPathSpec, LegacyUnitSpec,
    ManagedEntryKind, ManagedExecutable, NativeMessagingSpec, Platform, RECEIPT_SCHEMA_VERSION,
    ReconcileOptions, RestartPolicy, ServiceSpec, ServiceStatus, Severity, SliceSpec, StatePlane,
    UninstallMode, UrlSchemeSpec, ValidationError, WindowsServiceMode, apply_plan, doctor,
    plan_uninstall, plan_uninstall_from_path, reconcile, reconcile_with_options,
};

fn p(path: &str) -> HostPath {
    HostPath::new(path).unwrap()
}

fn full_linux_spec() -> AppSpec {
    let bin_dir = p("/opt/opensecond/bin");
    let exe = bin_dir.join("opensecond").unwrap();
    let helper = bin_dir.join("opensecond-helper").unwrap();
    AppSpec {
        app_id: AppId::new("opensecond").unwrap(),
        display_name: "OpenSecond".to_owned(),
        version: "1.2.3".to_owned(),
        platform: Platform::Linux,
        receipt_path: p("/srv/user/.local/state/opensecond/install-receipt.json"),
        binaries: BinaryPlane {
            bin_dir,
            executables: vec![
                ManagedExecutable {
                    name: "opensecond".to_owned(),
                    content: FileContent::inline(b"#!/bin/sh\necho opensecond\n"),
                    mode: FileMode::Executable,
                },
                ManagedExecutable {
                    name: "opensecond-helper".to_owned(),
                    content: FileContent::inline(b"helper-payload"),
                    mode: FileMode::Regular,
                },
            ],
        },
        hooks: HooksPlane {
            service: Some(ServiceSpec {
                unit_name: "opensecond".to_owned(),
                label: "dev.opensecond.daemon".to_owned(),
                description: "OpenSecond single root supervisor".to_owned(),
                program: exe.clone(),
                args: vec!["--config".to_owned(), "/etc/open second.toml".to_owned()],
                working_dir: Some(p("/srv/user/.local/state/opensecond")),
                env: BTreeMap::from([("RUST_LOG".to_owned(), "info".to_owned())]),
                restart: RestartPolicy::OnFailure,
                restart_delay_secs: 5,
                stdout_log: Some(p("/srv/user/.local/state/opensecond/out.log")),
                stderr_log: Some(p("/srv/user/.local/state/opensecond/err.log")),
                unit_dir: p("/srv/user/.config/systemd/user"),
                slice: Some(SliceSpec {
                    name: "app-opensecond".to_owned(),
                    description: "OpenSecond daemon slice".to_owned(),
                    memory_max: Some("1G".to_owned()),
                    cpu_quota: Some("150%".to_owned()),
                }),
                windows_mode: WindowsServiceMode::TaskScheduler,
            }),
            native_messaging: vec![NativeMessagingSpec {
                host_name: "dev.opensecond.host".to_owned(),
                description: "OpenSecond browser bridge".to_owned(),
                executable: helper,
                browsers: vec![
                    BrowserTarget {
                        browser: Browser::Chrome,
                        manifest_dir: p("/srv/user/.config/google-chrome/NativeMessagingHosts"),
                    },
                    BrowserTarget {
                        browser: Browser::Firefox,
                        manifest_dir: p("/srv/user/.mozilla/native-messaging-hosts"),
                    },
                ],
                allowed_origins: vec![
                    "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".to_owned(),
                ],
                allowed_extensions: vec!["opensecond@example.org".to_owned()],
            }],
            cli_shims: vec![CliShimSpec {
                link_path: p("/srv/user/.local/bin/opensecond"),
                target: exe.clone(),
            }],
            url_schemes: vec![UrlSchemeSpec {
                scheme: "opensecond".to_owned(),
                description: "OpenSecond deep link".to_owned(),
                executable: exe,
                handler_dir: p("/srv/user/.local/share/applications"),
            }],
            legacy_units: vec![LegacyUnitSpec {
                name: "legacy-app.service".to_owned(),
                unit_path: Some(p("/srv/user/.config/systemd/user/legacy-app.service")),
            }],
            legacy_paths: vec![LegacyPathSpec {
                path: p("/srv/user/.local/bin/legacy-app"),
                kind: LegacyPathKind::Symlink,
                description: "obsolete CLI symlink".to_owned(),
            }],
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

#[test]
fn install_is_idempotent_across_timestamps_and_receipt_round_trips() {
    let mut host = FakeHost::new();
    let spec = full_linux_spec();

    // Seed legacy unit and symlink that reconcile must retire.
    host.seed_file(
        p("/srv/user/.config/systemd/user/legacy-app.service"),
        b"[Unit]\nDescription=Legacy\n",
        FileMode::Regular,
    );
    host.seed_service(
        "legacy-app.service",
        Some(p("/srv/user/.config/systemd/user/legacy-app.service")),
        true,
        ServiceStatus::Running,
    );
    host.seed_symlink(
        p("/srv/user/.local/bin/legacy-app"),
        p("/opt/old/legacy-app"),
    );

    let first = reconcile(&spec, &host, 1_800_000_000).unwrap();
    assert!(!first.is_empty());
    assert!(
        first
            .actions
            .iter()
            .any(|a| matches!(a, Action::RetireLegacyUnit { .. }))
    );
    assert!(
        first
            .actions
            .iter()
            .any(|a| matches!(a, Action::RemoveSymlink { .. }))
    );

    apply_plan(&mut host, &first.actions).unwrap();

    // Re-running with a different timestamp produces zero actions and clean diagnostics.
    let second = reconcile(&spec, &host, 1_800_999_999).unwrap();
    assert!(second.is_empty(), "expected 0 actions, got {second:?}");
    assert!(doctor(&spec, &host).unwrap().is_clean());

    // Receipt JSON parses back identically and supports timestamp-independent equality.
    let raw = host.read_file(&spec.receipt_path).unwrap().unwrap();
    let parsed = InstallReceipt::from_json(std::str::from_utf8(&raw).unwrap()).unwrap();
    assert_eq!(parsed.schema_version, RECEIPT_SCHEMA_VERSION);
    assert!(parsed.matches_desired(&second.receipt));
}

#[test]
fn upgrade_prunes_removed_hooks_and_binaries_without_touching_user_data() {
    let mut host = FakeHost::new();
    let spec_v1 = full_linux_spec();
    let user_secret = spec_v1.state.data_dir.join("master.key").unwrap();
    host.seed_file(
        user_secret.clone(),
        b"precious-user-secret",
        FileMode::Private,
    );

    let p1 = reconcile(&spec_v1, &host, 100).unwrap();
    apply_plan(&mut host, &p1.actions).unwrap();

    let mut spec_v2 = spec_v1.clone();
    spec_v2.version = "2.0.0".to_owned();
    spec_v2.binaries.executables.pop(); // drop `opensecond-helper`
    spec_v2.hooks.cli_shims.clear();
    spec_v2.hooks.url_schemes.clear();
    spec_v2.hooks.native_messaging[0].browsers.pop(); // drop Firefox

    let p2 = reconcile(&spec_v2, &host, 200).unwrap();
    apply_plan(&mut host, &p2.actions).unwrap();

    assert!(!host.exists(&p("/opt/opensecond/bin/opensecond-helper")));
    assert!(!host.exists(&p("/srv/user/.local/bin/opensecond")));
    assert!(!host.exists(&p(
        "/srv/user/.local/share/applications/opensecond-url-opensecond.desktop"
    )));
    assert!(!host.native_messaging_registered(Browser::Firefox, "dev.opensecond.host"));
    assert!(host.native_messaging_registered(Browser::Chrome, "dev.opensecond.host"));
    assert_eq!(
        host.read_file(&user_secret).unwrap().as_deref(),
        Some(b"precious-user-secret".as_slice())
    );
    assert!(doctor(&spec_v2, &host).unwrap().is_clean());
    assert!(reconcile(&spec_v2, &host, 300).unwrap().is_empty());
}

#[test]
fn unmanaged_path_conflict_respects_conflict_policy() {
    let mut host = FakeHost::new();
    let spec = full_linux_spec();
    let conflicting_bin = p("/opt/opensecond/bin/opensecond");
    host.seed_file(
        conflicting_bin.clone(),
        b"foreign-binary",
        FileMode::Executable,
    );

    let err = reconcile(&spec, &host, 100).unwrap_err();
    assert!(matches!(err, PlanError::UnmanagedConflict { .. }));
    assert_eq!(
        host.read_file(&conflicting_bin).unwrap().as_deref(),
        Some(b"foreign-binary".as_slice())
    );

    let overwrite = reconcile_with_options(
        &spec,
        &host,
        100,
        ReconcileOptions {
            conflict_policy: ConflictPolicy::Overwrite,
        },
    )
    .unwrap();
    apply_plan(&mut host, &overwrite.actions).unwrap();
    assert!(doctor(&spec, &host).unwrap().is_clean());
}

fn seed_drift_and_orphans(host: &mut FakeHost, spec: &AppSpec) {
    host.seed_file(
        p("/opt/opensecond/bin/opensecond"),
        b"tampered",
        FileMode::Executable,
    );
    host.seed_file(
        p("/opt/opensecond/bin/opensecond-helper"),
        b"helper-payload",
        FileMode::Executable,
    );
    host.apply_action(&Action::StopService {
        unit_name: "opensecond".to_owned(),
    })
    .unwrap();
    host.apply_action(&Action::DisableService {
        unit_name: "opensecond".to_owned(),
    })
    .unwrap();
    host.apply_action(&Action::RemoveFile {
        path: p("/srv/user/.config/systemd/user/opensecond.service"),
        description: "simulate deleted unit".to_owned(),
    })
    .unwrap();
    host.apply_action(&Action::UnregisterNativeMessaging {
        browser: Browser::Chrome,
        host_name: "dev.opensecond.host".to_owned(),
        manifest_path: p(
            "/srv/user/.config/google-chrome/NativeMessagingHosts/dev.opensecond.host.json",
        ),
    })
    .unwrap();
    host.seed_symlink(p("/srv/user/.local/bin/opensecond"), p("/wrong/target"));
    host.seed_service(
        "legacy-app.service",
        Some(p("/srv/user/.config/systemd/user/legacy-app.service")),
        true,
        ServiceStatus::Running,
    );
    host.seed_file(
        p("/srv/user/.local/bin/legacy-app"),
        b"leftover",
        FileMode::Regular,
    );
    host.apply_action(&Action::RemoveDir {
        path: spec.state.cache_dir.clone(),
        recursive: true,
        description: "delete cache dir".to_owned(),
    })
    .unwrap();
}

#[test]
fn doctor_detects_every_drift_and_orphan_diagnostic_kind() {
    let mut host = FakeHost::new();
    let mut spec = full_linux_spec();
    let legacy_units = std::mem::take(&mut spec.hooks.legacy_units);
    let legacy_paths = std::mem::take(&mut spec.hooks.legacy_paths);

    let install = reconcile(&spec, &host, 100).unwrap();
    apply_plan(&mut host, &install.actions).unwrap();
    assert!(doctor(&spec, &host).unwrap().is_clean());

    spec.hooks.legacy_units = legacy_units;
    spec.hooks.legacy_paths = legacy_paths;
    seed_drift_and_orphans(&mut host, &spec);

    let report = doctor(&spec, &host).unwrap();
    assert!(!report.is_healthy());
    assert_ne!(report.errors(), Vec::<&_>::new());
    assert_ne!(report.warnings(), Vec::<&_>::new());

    let has =
        |pred: &dyn Fn(&DiagnosticKind) -> bool| report.diagnostics.iter().any(|d| pred(&d.kind));
    assert!(has(&|k| matches!(k, DiagnosticKind::DriftedFile { .. })));
    assert!(has(&|k| matches!(k, DiagnosticKind::DriftedMode { .. })));
    assert!(has(&|k| matches!(k, DiagnosticKind::MissingUnit { .. })));
    assert!(has(&|k| matches!(
        k,
        DiagnosticKind::ServiceNotEnabled { .. }
    )));
    assert!(has(&|k| matches!(
        k,
        DiagnosticKind::ServiceNotRunning { .. }
    )));
    assert!(has(&|k| matches!(
        k,
        DiagnosticKind::MissingFile {
            entry_kind: ManagedEntryKind::NativeMessagingManifest,
            ..
        }
    )));
    assert!(has(&|k| matches!(
        k,
        DiagnosticKind::MissingNativeMessaging { .. }
    )));
    assert!(has(&|k| matches!(
        k,
        DiagnosticKind::BrokenSymlink {
            reason: BrokenSymlinkReason::WrongTarget { .. },
            ..
        }
    )));
    assert!(has(&|k| matches!(
        k,
        DiagnosticKind::MissingStateDir { .. }
    )));
    assert!(has(&|k| matches!(
        k,
        DiagnosticKind::OrphanedLegacyUnit { .. }
    )));
    assert!(has(&|k| matches!(
        k,
        DiagnosticKind::OrphanedLegacyPath { .. }
    )));
    assert!(
        report
            .warnings()
            .iter()
            .all(|d| d.severity == Severity::Warning)
    );
}

#[test]
fn doctor_detects_missing_target_non_symlink_and_corrupt_receipts() {
    let mut host = FakeHost::new();
    let mut spec = full_linux_spec();
    spec.hooks.legacy_units.clear();
    spec.hooks.legacy_paths.clear();
    let install = reconcile(&spec, &host, 100).unwrap();
    apply_plan(&mut host, &install.actions).unwrap();

    host.seed_symlink(
        p("/srv/user/.local/bin/opensecond"),
        p("/opt/opensecond/bin/opensecond"),
    );
    host.apply_action(&Action::RemoveFile {
        path: p("/opt/opensecond/bin/opensecond"),
        description: "simulate missing binary under symlink".to_owned(),
    })
    .unwrap();
    let r2 = doctor(&spec, &host).unwrap();
    assert!(r2.diagnostics.iter().any(|d| matches!(
        d.kind,
        DiagnosticKind::BrokenSymlink {
            reason: BrokenSymlinkReason::MissingTarget,
            ..
        }
    )));

    host.seed_file(
        p("/srv/user/.local/bin/opensecond"),
        b"regular-file-not-symlink",
        FileMode::Regular,
    );
    let r3 = doctor(&spec, &host).unwrap();
    assert!(r3.diagnostics.iter().any(|d| matches!(
        d.kind,
        DiagnosticKind::BrokenSymlink {
            reason: BrokenSymlinkReason::NotASymlink,
            ..
        }
    )));

    host.seed_file(spec.receipt_path.clone(), b"{not json", FileMode::Regular);
    let r4 = doctor(&spec, &host).unwrap();
    assert!(
        r4.diagnostics
            .iter()
            .any(|d| matches!(d.kind, DiagnosticKind::CorruptReceipt { .. }))
    );

    host.seed_file(
        spec.receipt_path.clone(),
        br#"{"schema_version":99}"#,
        FileMode::Regular,
    );
    assert!(matches!(
        reconcile(&spec, &host, 100),
        Err(PlanError::Receipt(_))
    ));
}

#[test]
fn doctor_flags_unmanaged_conflict_against_receipt() {
    let mut host = FakeHost::new();
    let mut spec = full_linux_spec();
    spec.hooks.cli_shims.clear();
    let plan = reconcile(&spec, &host, 100).unwrap();
    apply_plan(&mut host, &plan.actions).unwrap();

    // Add a new CLI shim in desired spec, and seed an untracked file at that path.
    spec.hooks.cli_shims.push(CliShimSpec {
        link_path: p("/srv/user/.local/bin/new-shim"),
        target: p("/opt/opensecond/bin/opensecond"),
    });
    host.seed_file(
        p("/srv/user/.local/bin/new-shim"),
        b"unrelated-tool",
        FileMode::Executable,
    );

    let report = doctor(&spec, &host).unwrap();
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| matches!(d.kind, DiagnosticKind::UnmanagedPathConflict { .. }))
    );
}

#[test]
fn spec_validation_enforces_three_plane_isolation_and_invariants() {
    let mut overlap = full_linux_spec();
    overlap.binaries.bin_dir = p("/srv/user/.local/share/opensecond/data/bin");
    assert!(matches!(
        overlap.validate(),
        Err(ValidationError::PlaneOverlap { .. })
    ));

    let mut dup_target = full_linux_spec();
    dup_target.hooks.cli_shims.push(CliShimSpec {
        link_path: p("/opt/opensecond/bin/opensecond"),
        target: p("/opt/opensecond/bin/opensecond-helper"),
    });
    assert!(matches!(
        dup_target.validate(),
        Err(ValidationError::DuplicateTargetPath { .. })
    ));

    let mut legacy_col = full_linux_spec();
    legacy_col.hooks.legacy_units.push(LegacyUnitSpec {
        name: "opensecond.service".to_owned(),
        unit_path: None,
    });
    assert!(matches!(
        legacy_col.validate(),
        Err(ValidationError::LegacyCollision { kind: "unit", .. })
    ));

    let mut no_origins = full_linux_spec();
    no_origins.hooks.native_messaging[0].allowed_origins.clear();
    assert!(matches!(
        no_origins.validate(),
        Err(ValidationError::MissingBrowserAllowlist { .. })
    ));

    let mut no_exts = full_linux_spec();
    no_exts.hooks.native_messaging[0].allowed_extensions.clear();
    assert!(matches!(
        no_exts.validate(),
        Err(ValidationError::MissingBrowserAllowlist { .. })
    ));

    let mut zero_schema = full_linux_spec();
    zero_schema.state.schema_version = 0;
    assert!(matches!(
        zero_schema.validate(),
        Err(ValidationError::ZeroSchemaVersion)
    ));
}

#[test]
fn uninstall_keep_data_vs_purge_all_round_trip() {
    let mut host = FakeHost::new();
    let mut spec = full_linux_spec();
    spec.hooks.legacy_units.clear();
    spec.hooks.legacy_paths.clear();

    let user_secret = spec.state.data_dir.join("keys/ed25519.seed").unwrap();
    let user_cfg = spec.state.config_dir.join("settings.toml").unwrap();
    host.seed_file(user_secret.clone(), b"secret-bytes", FileMode::Private);
    host.seed_file(user_cfg.clone(), b"theme = \"dark\"\n", FileMode::Regular);

    let install = reconcile(&spec, &host, 100).unwrap();
    apply_plan(&mut host, &install.actions).unwrap();

    // KeepData removes binaries, service unit, slice, shim, manifests, and receipt, keeping secrets.
    let keep =
        plan_uninstall_from_path(&spec.receipt_path, &host, UninstallMode::KeepData).unwrap();
    assert_eq!(keep.preserved_dirs.len(), 4);
    assert_eq!(keep.purged_dirs, []);
    apply_plan(&mut host, &keep.actions).unwrap();

    assert!(!host.exists(&p("/opt/opensecond/bin/opensecond")));
    assert!(!host.exists(&p("/srv/user/.config/systemd/user/opensecond.service")));
    assert!(!host.exists(&p("/srv/user/.config/systemd/user/app-opensecond.slice")));
    assert!(!host.exists(&p("/srv/user/.local/bin/opensecond")));
    assert!(!host.exists(&spec.receipt_path));
    assert!(!host.native_messaging_registered(Browser::Chrome, "dev.opensecond.host"));
    assert_eq!(
        host.service_status("opensecond"),
        ServiceStatus::NotInstalled
    );
    assert_eq!(
        host.read_file(&user_secret).unwrap().as_deref(),
        Some(b"secret-bytes".as_slice())
    );
    assert_eq!(
        host.read_file(&user_cfg).unwrap().as_deref(),
        Some(b"theme = \"dark\"\n".as_slice())
    );

    // Second uninstall against the same receipt produces zero actions.
    let repeat_keep = plan_uninstall(&install.receipt, &host, UninstallMode::KeepData).unwrap();
    assert!(repeat_keep.is_empty());

    // Reinstall, then PurgeAll removes Plane 3 state directories too.
    let reinstall = reconcile(&spec, &host, 200).unwrap();
    apply_plan(&mut host, &reinstall.actions).unwrap();
    let purge =
        plan_uninstall_from_path(&spec.receipt_path, &host, UninstallMode::PurgeAll).unwrap();
    assert_eq!(purge.purged_dirs.len(), 4);
    apply_plan(&mut host, &purge.actions).unwrap();
    assert!(!host.exists(&user_secret));
    assert!(!host.exists(&spec.state.data_dir));
    assert!(!host.exists(&spec.state.config_dir));
    assert!(!host.exists(&spec.state.cache_dir));
}

#[test]
fn cross_platform_service_and_native_messaging_adapters() {
    let spec = full_linux_spec();
    let svc = spec.hooks.service.as_ref().unwrap();

    // Linux systemd
    let unit = systemd::render_service_unit(svc);
    assert!(
        unit.contains(
            "ExecStart=/opt/opensecond/bin/opensecond --config \"/etc/open second.toml\""
        )
    );
    assert!(unit.contains("Slice=app-opensecond.slice"));
    assert!(unit.contains("Environment=\"RUST_LOG=info\""));
    let slice = systemd::render_slice_unit(svc.slice.as_ref().unwrap());
    assert!(slice.contains("MemoryMax=1G"));
    assert!(slice.contains("CPUQuota=150%"));
    assert_eq!(
        systemd::systemd_retire_commands("legacy-app"),
        vec![
            vec!["systemctl", "--user", "stop", "legacy-app.service"],
            vec!["systemctl", "--user", "disable", "legacy-app.service"],
        ]
    );

    // macOS launchd across RestartPolicy variants
    let mut mac_svc = svc.clone();
    mac_svc.unit_dir = p("/opt/macos-user/Library/LaunchAgents");
    mac_svc.program = p("/Applications/OpenSecond.app/Contents/MacOS/opensecond");
    mac_svc.args = vec!["a<b&c>".to_owned()];
    let plist_on_failure = launchd::render_launch_agent_plist(&mac_svc);
    assert!(plist_on_failure.contains("<key>SuccessfulExit</key>"));
    assert!(plist_on_failure.contains("<string>a&lt;b&amp;c&gt;</string>"));

    mac_svc.restart = RestartPolicy::Always;
    assert!(
        launchd::render_launch_agent_plist(&mac_svc).contains("<key>KeepAlive</key>\n  <true/>")
    );

    mac_svc.restart = RestartPolicy::Never;
    assert!(
        launchd::render_launch_agent_plist(&mac_svc).contains("<key>RunAtLoad</key>\n  <false/>")
    );

    // Windows Task Scheduler XML & Windows Service JSON
    let mut win_svc = svc.clone();
    win_svc.unit_dir = p(r"C:\AppData\Example\AppData\Local\OpenSecond\units");
    win_svc.program = p(r"C:\Program Files\OpenSecond\opensecond.exe");
    let xml = windows::render_task_scheduler_xml(&win_svc);
    assert!(xml.contains(r"<Command>C:\Program Files\OpenSecond\opensecond.exe</Command>"));
    assert!(xml.contains("<RestartOnFailure>"));
    let xml_path = windows::definition_path(&win_svc.unit_dir, &win_svc).unwrap();
    assert_eq!(
        xml_path.as_str(),
        r"C:\AppData\Example\AppData\Local\OpenSecond\units\opensecond.xml"
    );
    assert_eq!(
        windows::schtasks_create_args(&win_svc, &xml_path)[0],
        "/Create"
    );

    win_svc.windows_mode = WindowsServiceMode::WindowsService;
    let win_json = windows::render_windows_service_spec(&win_svc);
    assert!(win_json.contains("\"start_type\": \"auto\""));
    assert_eq!(windows::sc_create_args(&win_svc)[0], "create");

    // Native messaging across all 3 platforms × 5 browsers
    let nm = &spec.hooks.native_messaging[0];
    for browser in Browser::ALL {
        let manifest = native_messaging::render_manifest(browser, nm);
        let parsed: serde_json::Value = serde_json::from_str(&manifest).unwrap();
        assert_eq!(parsed["type"], "stdio");
        if browser.is_firefox() {
            assert!(parsed.get("allowed_extensions").is_some());
            assert!(parsed.get("allowed_origins").is_none());
        } else {
            assert!(parsed.get("allowed_origins").is_some());
            assert!(parsed.get("allowed_extensions").is_none());
        }
        assert_ne!(
            native_messaging::windows_registry_key(browser, &nm.host_name),
            ""
        );
        for platform in [Platform::Linux, Platform::MacOs, Platform::Windows] {
            let base = if platform == Platform::Windows {
                p(r"C:\AppData\Example")
            } else {
                p("/srv/user")
            };
            let dir = native_messaging::default_manifest_dir(platform, browser, &base).unwrap();
            assert_ne!(dir.as_str(), "");
        }
    }
}
