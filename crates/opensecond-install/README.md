# `opensecond-install`

**Zero-I/O declarative host lifecycle.** Three-plane application specs, SHA-256 install receipts, drift diagnostics, atomic migrations with snapshot and rollback, receipt-driven uninstallation, and cross-platform service and browser manifest adapters.

## Input → what happens → output

An application wants to install a daemon binary, register a single supervisor unit, expose a CLI shim and browser Native Messaging host, upgrade cleanly across schema versions or rebrands, and uninstall without touching user secrets.

- **Input.** A declarative [`AppSpec`](src/spec.rs) separating Plane 1 (`BinaryPlane`: immutable binaries), Plane 2 (`HooksPlane`: one root supervisor unit, Native Messaging manifests, CLI shims, URL scheme handlers, and legacy units/paths to retire), and Plane 3 (`StatePlane`: `data_dir`, `config_dir`, `state_dir`, `cache_dir` with `schema_version`), plus a read-only [`HostView`](src/host.rs).
- **What happens.** `reconcile` validates plane isolation and diffs desired state against the observed host and prior `install-receipt.json`, producing typed [`Action`](src/plan.rs) steps. `doctor` detects drifted hashes, wrong modes, missing units, broken symlinks, unmanaged conflicts, and orphaned legacy hooks. `migrate` snapshots pre-existing files and service states, copies user data without deleting sources, reconciles the target spec, checks service health, and rolls back atomically on failure.
- **Output.** An idempotent installation (`reconcile` after `apply_plan` emits zero actions even at a later timestamp), deterministic `install-receipt.json`, and safe `KeepData` uninstallation that removes 100% of binaries and OS hooks while preserving user data and secrets.

## Use it

```rust
use std::collections::BTreeMap;
use opensecond_install::{
    AppId, AppSpec, BinaryPlane, FakeHost, FileContent, FileMode, HooksPlane, HostPath,
    HostView as _, ManagedExecutable, Platform, RestartPolicy, ServiceSpec, StatePlane,
    UninstallMode, WindowsServiceMode, apply_plan, doctor, plan_uninstall_from_path, reconcile,
};

let spec = AppSpec {
    app_id: AppId::new("opensecond")?,
    display_name: "OpenSecond".to_owned(),
    version: "0.1.0".to_owned(),
    platform: Platform::Linux,
    receipt_path: HostPath::new("/srv/user/.local/state/opensecond/install-receipt.json")?,
    binaries: BinaryPlane {
        bin_dir: HostPath::new("/srv/user/.local/share/opensecond/bin")?,
        executables: vec![ManagedExecutable {
            name: "opensecond".to_owned(),
            content: FileContent::inline(b"#!/bin/sh\necho daemon\n"),
            mode: FileMode::Executable,
        }],
    },
    hooks: HooksPlane {
        service: Some(ServiceSpec {
            unit_name: "opensecond".to_owned(),
            label: "dev.opensecond.daemon".to_owned(),
            description: "OpenSecond supervisor daemon".to_owned(),
            program: HostPath::new("/srv/user/.local/share/opensecond/bin/opensecond")?,
            args: vec!["daemon".to_owned()],
            working_dir: None,
            env: BTreeMap::new(),
            restart: RestartPolicy::OnFailure,
            restart_delay_secs: 5,
            stdout_log: None,
            stderr_log: None,
            unit_dir: HostPath::new("/srv/user/.config/systemd/user")?,
            slice: None,
            windows_mode: WindowsServiceMode::TaskScheduler,
        }),
        ..HooksPlane::default()
    },
    state: StatePlane {
        data_dir: HostPath::new("/srv/user/.local/share/opensecond/data")?,
        config_dir: HostPath::new("/srv/user/.config/opensecond")?,
        state_dir: HostPath::new("/srv/user/.local/state/opensecond")?,
        cache_dir: HostPath::new("/srv/user/.cache/opensecond")?,
        schema_version: 1,
    },
};

let mut host = FakeHost::new();
host.seed_file(
    HostPath::new("/srv/user/.local/share/opensecond/data/identity.key")?,
    b"seed-bytes",
    FileMode::Private,
);

let plan = reconcile(&spec, &host, 1_800_000_000)?;
apply_plan(&mut host, &plan.actions)?;
assert!(reconcile(&spec, &host, 1_800_000_999)?.is_empty());
assert!(doctor(&spec, &host)?.is_clean());

let teardown = plan_uninstall_from_path(&spec.receipt_path, &host, UninstallMode::KeepData)?;
apply_plan(&mut host, &teardown.actions)?;
assert!(host.read_file(&HostPath::new("/srv/user/.local/share/opensecond/data/identity.key")?)?.is_some());
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Module map

| Step | File | What it holds |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | Typed error enums for paths, validation, receipts, planning, migration, and uninstallation |
| 2 | [`src/hash.rs`](src/hash.rs) | `ContentHash`: SHA-256 digests with one lowercase hexadecimal spelling |
| 3 | [`src/platform.rs`](src/platform.rs) | `Platform`, `Browser`, `FileMode`, `AppId`, and normalized `HostPath` |
| 4 | [`src/spec.rs`](src/spec.rs) | `AppSpec`, three-plane types (`BinaryPlane`, `HooksPlane`, `StatePlane`), and `validate` |
| 5 | [`src/receipt.rs`](src/receipt.rs) | Versioned `InstallReceipt` (`install-receipt.json`) and timestamp-independent matching |
| 6 | [`src/adapters/`](src/adapters/mod.rs) | Pure generators for `systemd --user`, `launchd`, Windows Task Scheduler / Service, and Native Messaging, plus `os`-gated `OsHost` |
| 7 | [`src/host.rs`](src/host.rs) | `HostView`, `HostExecutor`, `ServiceStatus`, and deterministic in-memory `FakeHost` |
| 8 | [`src/plan.rs`](src/plan.rs) | `Action`, `reconcile`, `reconcile_with_options`, and `apply_plan` |
| 9 | [`src/doctor.rs`](src/doctor.rs) | `doctor`, `DoctorReport`, `Diagnostic`, and `DiagnosticKind` |
| 10 | [`src/migrate.rs`](src/migrate.rs) | `MigrationSpec`, `SnapshotPlan`, `MigrationMarker`, `plan_migration`, and `execute_migration` |
| 11 | [`src/uninstall.rs`](src/uninstall.rs) | `UninstallMode` (`KeepData` default vs `PurgeAll`), `plan_uninstall`, and `plan_uninstall_from_path` |

Then [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for the invariants and their limits, [`docs/ADR-0001`](docs/ADR-0001-declarative-host-lifecycle.md) for the design decisions, and [`examples/walkthrough.rs`](examples/walkthrough.rs) to run every lifecycle flow end to end.

## What it doesn't do

- **No ambient I/O by default.** Core modules never read files, spawn processes, or query the wall clock. Callers pass timestamps (`u64` Unix seconds) and plug in either `FakeHost` or the feature-gated `OsHost`.
- **No package repository or archive extraction.** Callers supply raw executable bytes or verified `CopyFrom` source paths with expected SHA-256 digests.
- **No silent deletion of user secrets.** Migrations copy state without deleting sources, and default uninstallation (`UninstallMode::KeepData`) leaves every Plane 3 directory intact.

## Features

| Feature | Default | Adds |
| --- | --- | --- |
| `os` | off | `adapters::os::OsHost` implementing `HostView` and `HostExecutor` via `std::fs` and OS service managers |
