# ADR-0001: Declarative three-plane host lifecycle

- **Status:** Accepted
- **Date:** 2026-12-12
- **Context:** Installing and upgrading a local system daemon across Linux, macOS, and Windows regularly accumulates stale service units, mismatched wrapper scripts, broken symlinks, browser Native Messaging manifests pointing to deleted paths, and risky ad-hoc upgrade scripts that can destroy user keys or config. Following `opensecond-runtime-identity`, this crate isolates the lifecycle state machine from ambient I/O so every install, doctor, migration, and uninstall plan is pure, deterministic, and exhaustively testable in memory before touching a host.

## Decisions

### 1. Three strict architectural planes

`AppSpec` splits all host state into `BinaryPlane` (immutable executables), `HooksPlane` (declarative OS hooks and legacy retirements), and `StatePlane` (portable versioned user directories). Validation rejects overlapping binary/hook paths with `data_dir` and `config_dir`.

*Instead of flat manifest lists:* a flat list of paths cannot tell an installer which files belong to an upgradeable runtime versus irreplaceable user secrets. Making plane separation part of the schema lets `reconcile` prune removed binaries/hooks safely while guaranteeing `KeepData` uninstallation cannot touch user state.

### 2. Zero-I/O core with feature-gated `OsHost`

All planning, validation, drift inspection, receipt serialization, adapter rendering, migration planning, and uninstall planning live in pure functions operating over `&impl HostView`. Real filesystem and service-manager calls (`std::fs`, `systemctl --user`, `launchctl`, `schtasks`/`sc`/`reg`) compile only behind the opt-in `os` cargo feature.

*Instead of direct `std::fs` calls inside the planner:* direct I/O prevents property-based fuzzing across Linux, macOS, and Windows layouts on one build host and makes cross-platform dry runs impossible. Separating `HostView`/`HostExecutor` keeps `cargo test` fast, deterministic, and safe against mutating the developer machine.

### 3. Single root supervisor daemon (`Option<ServiceSpec>`)

`HooksPlane::service` permits at most one root supervisor daemon per application rather than an open list of competing background services, with optional systemd `[Slice]` resource limits on Linux, a `LaunchAgent` `.plist` on macOS, and Task Scheduler XML or Windows Service JSON on Windows. Legacy extra daemons belong in `legacy_units` to be retired.

*Instead of multi-daemon service graphs:* multiple self-restarting daemons per desktop app multiply lock contention, stale port conflicts, and partial-upgrade skew. One supervisor process per install keeps health checks, service retirement, and rollback atomic.

### 4. Versioned `install-receipt.json` with SHA-256 digests and ignored timestamp equality

Every successful reconciliation writes `install-receipt.json` (`RECEIPT_SCHEMA_VERSION = 1`) listing every managed entry with its `ContentHash`, `FileMode` or symlink target, and state directories. `InstallReceipt::matches_desired` compares every structural field while ignoring `installed_at_unix_secs`.

*Instead of scanning directories heuristically on uninstall or diffing receipts raw:* heuristic uninstallation misses files moved or renamed across versions and risks deleting unmanaged user files; comparing raw JSON timestamps would rewrite the receipt on every `reconcile` invocation and violate idempotence.

### 5. Self-contained rollback actions in `MigrationPlan`

`plan_migration` simulates post-stop and post-transfer state through a read-only overlay (`OverlayHost`), builds `<snapshot_dir>/snapshot.json` and file copies on disk for recovery auditing, and embeds pre-captured original bytes/modes/targets directly into `rollback_actions`. Failed post-install health checks or apply errors run `rollback_actions` automatically and record a `RolledBack` marker.

*Instead of deleting legacy files before verification or relying solely on disk backups:* copying state without deleting sources preserves user data if power fails mid-migration, and self-contained rollback actions recover cleanly even if `<snapshot_dir>` could not finish writing.

### 6. Mutually exclusive browser Native Messaging schemas

`adapters::native_messaging::render_manifest` emits `allowed_origins` for Chromium-family browsers (`Chrome`, `Chromium`, `Brave`, `Edge`) and `allowed_extensions` for `Firefox`, and `AppSpec::validate` requires the matching allowlist to be non-empty when targeting that browser family.

*Instead of emitting a single combined JSON object:* Chrome refuses manifests containing `allowed_extensions`, and Firefox refuses manifests containing `allowed_origins`. Generating browser-specific schemas prevents silent native-messaging load failures.

## What this costs

- **Reconcile requires an explicit spec for every managed file.** Ad-hoc files placed in `bin_dir` without updating `AppSpec` trigger `UnmanagedPathConflict` under `ConflictPolicy::FailOnConflict` rather than silent adoption.
- **No live rollback across OS package-manager boundaries.** `opensecond-install` manages user-space files, symlinks, and user services deterministically; system-level `.deb`/`.msi` package databases remain outside its scope.
- **In-memory rollback payloads for snapshotted files.** Storing original bytes in `rollback_actions` trades memory proportional to modified/overwritten files during migration planning for self-contained rollback safety.
