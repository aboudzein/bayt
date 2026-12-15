# Concepts

What `opensecond-install` promises, why those invariants hold, and where their guarantees stop.

## 1. Three-plane separation

An installed application mixes artifacts with fundamentally different lifetimes, ownership rules, and failure costs:

| Plane | Examples | Identity & verification | Lifetime |
| --- | --- | --- | --- |
| **Plane 1: Immutable binaries** | `bin_dir` executables | SHA-256 content hash + `FileMode` | Replaced cleanly on upgrade; removed on uninstall |
| **Plane 2: Declarative OS hooks** | Root supervisor unit, `.slice`, Native Messaging JSON manifests, CLI shims, URL handlers | Generated deterministically from `AppSpec` + recorded in receipt | Reconciled in place; obsolete hooks pruned on upgrade; removed on uninstall |
| **Plane 3: Portable user state** | `data_dir`, `config_dir`, `state_dir`, `cache_dir` | Versioned with integer `schema_version` | Preserved across upgrades, migrations, and default `KeepData` uninstall |

`AppSpec::validate` refuses any specification whose `bin_dir` or service `unit_dir` overlaps any Plane 3 directory (`data_dir`, `config_dir`, `state_dir`, `cache_dir`), or whose managed binaries, OS hooks, or legacy paths reside inside `data_dir` or `config_dir`. Only `install-receipt.json` itself (install metadata) and optional runtime log paths (`stdout_log`, `stderr_log`) may live inside Plane 3 directories, and `receipt_path` must remain distinct from every binary, hook, and legacy path.

## 2. Path normalization and boundary safety

`HostPath` validates and normalizes every path before planning begins:

- Relative paths, empty strings, NUL bytes, ASCII control characters, and `..` parent-traversal segments are rejected at construction time.
- Directory containment uses segment-boundary checks (`HostPath::starts_with_dir`): `/var/lib/app2` does not match `/var/lib/app`.
- Symbolic links are inspected without following dangling targets (`exists` checks link metadata, not target reachability), so broken symlinks are visible to both `reconcile` and `doctor`.

## 3. Reconciler idempotence

**Property.** For any valid `spec`, host `H` (without unresolvable unmanaged conflicts), and timestamps `t1`, `t2`:

```text
let p1 = reconcile(spec, H, t1)?;
apply_plan(&mut H, &p1.actions)?;
let p2 = reconcile(spec, H, t2)?;
assert!(p2.is_empty());
```

**Why it holds.**

1. Every directory action checks `!host.is_dir(dir)` before emitting `EnsureDir`.
2. Legacy retirements and stale prior-receipt removals check `host.exists` and active service status before emitting actions.
3. Every file action compares SHA-256 digest and `FileMode` (plus symlink absence); every symlink action compares `read_symlink(&link_path) == Some(target)`.
4. Every service action checks `is_service_enabled`, `service_status == ServiceStatus::Running`, and whether any unit/slice file changed.
5. `InstallReceipt::matches_desired` compares every structural field (`app_id`, `app_version`, `state_schema_version`, `platform`, `receipt_path`, `bin_dir`, `state_dirs`, sorted `entries`, `services`, `native_messaging`) while ignoring `installed_at_unix_secs`. Consequently, re-running `reconcile` at `t2 != t1` sees `receipt_matches == true` and skips rewriting `install-receipt.json`.

## 4. Receipt-driven uninstallation

`plan_uninstall` inspects only the recorded `InstallReceipt` and current host state:

- It tears down services first (`StopService`, `DisableService`), then unregisters Native Messaging hosts, then removes Plane 2 hook entries (URL handlers, CLI shims, service units, slices), then removes Plane 1 binaries, and finally removes `receipt_path`.
- Under `UninstallMode::KeepData` (the default), zero `RemoveDir` actions are emitted and zero files inside `data_dir`, `config_dir`, `state_dir`, or `cache_dir` (other than `receipt_path`) are touched.
- Under `UninstallMode::PurgeAll`, Plane 3 directories are removed deepest-first with `RemoveDir { recursive: true }` so nested layouts purge cleanly.
- Running `plan_uninstall` a second time after `apply_plan` returns zero actions.

## 5. Atomic migration and rollback contract

A migration moves an installation from `(from_app_id, from_schema_version)` to `to_spec` through six explicit phases (`Planned` → `LegacyStopped` → `Snapshotted` → `DataTransferred` → `Installed` → `Completed`, or `RolledBack { reason }`):

1. **Pre-flight checks.** `plan_migration` validates `MigrationSpec` and `to_spec`, checks `marker_path` for an already-completed marker matching `(migration_id, to_app_id, to_schema_version)`, and fails with `MigrateError::MissingSource` if any `required` transfer source is missing—before mutating anything.
2. **Legacy stop and full snapshot.** Legacy units are stopped and disabled. Every existing file and symlink across transfer sources, transfer destinations, target paths, legacy paths, and `marker_path` is captured along with its exact bytes, `ContentHash`, `FileMode`, and prior service state into `<snapshot_dir>/snapshot.json` and `<snapshot_dir>/blobs/*`.
3. **Copy-only data transfer.** User data and secrets are copied (`CopyFrom` with SHA-256 verification) without deleting `source`.
4. **Target cutover and health check.** `to_spec` is reconciled against an overlay of the post-transfer host state. If `health_check(unit)` returns `Ok(false)` or an error—or if any apply step fails—`execute_migration` executes self-contained `rollback_actions` (stopping/disabling the new service, deleting newly created files/symlinks/dirs, restoring every pre-existing file and symlink byte-for-byte, and re-enabling previously active legacy units) and writes a `RolledBack` marker.
5. **Retry and idempotence.** Because a `RolledBack` marker is not `Completed`, callers can fix the underlying failure and re-run `execute_migration`. Once `Completed` is persisted, re-runs return `MigrationOutcome::AlreadyCompleted` with zero actions.

## 6. Where guarantees stop holding

- **No cross-process OS transaction.** On a live filesystem (`OsHost`), `std::fs::rename` is atomic per file, not across multiple files simultaneously. Power loss mid-`apply_plan` leaves partial state on disk until the next `reconcile` or `execute_migration` rollback completes.
- **Service manager fidelity in `FakeHost` and `OsHost::filesystem_only`.** In-memory and filesystem-only modes simulate unit enablement and health probes without invoking `systemd`, `launchd`, or `schtasks`. Full service-manager validation requires live testing on the target OS with `OsHost::new()`.
- **External modifications to Plane 3.** `doctor` checks binaries, hooks, receipt integrity, and Plane 3 directory existence, not arbitrary user-created application databases or secret keys inside `data_dir`.
