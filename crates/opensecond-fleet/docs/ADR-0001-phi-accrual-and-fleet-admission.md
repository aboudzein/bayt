# ADR-0001: Phi Accrual Failure Detection, Hysteresis Admission, and Lifecycle Handoff

- **Status:** Accepted
- **Date:** 2026-12-13
- **Context:** Fleet coordinators frequently judge node health with fixed heartbeat deadlines (e.g., 60 s stale, 120 s offline), single-threshold resource gates (`cpu > 0.85 => low`), and ad-hoc booleans (`online: bool`). Fixed timeouts misclassify jittery Wi-Fi laptops as offline during momentary packet loss while waiting unnecessarily long to reclaim wired nodes. Single resource thresholds oscillate rapidly (`ok <-> low`) during bursts, and raw booleans mix operator drain intent with transient network or CPU pressure.

## Decisions

### 1. Pure-Rust Hayashibara Phi Accrual with Cody `erfc` and `erfcx` Tail Scaling

[`PhiDetector`](../src/phi.rs) computes continuous suspicion `phi(now_ms) = -log10(0.5 * erfc(z / sqrt(2)))` over a bounded `VecDeque<u64>` window of inter-arrival times, clamping empirical standard deviation from below by `min_std_dev_ms` and shifting by `acceptable_pause_ms`. Above `x = 4.0`, [`phi_from_stats`](../src/phi.rs) switches to Cody's scaled `erfcx(x) = exp(x^2) * erfc(x)` so extreme silence remains finite and ULP-monotonic without `f64` underflow.

*Instead of fixed millisecond deadlines or `libm` FFI dependencies:* fixed deadlines cannot adapt between zero-jitter LAN workstations and jittery Wi-Fi laptops, and pulling in external C math libraries adds unnecessary build surface when Cody (1969) achieves `< 1e-12` agreement with Python `math.erfc` in ~60 lines of pure safe Rust.

### 2. Two-Stage Admission: EWMA Smoothing Followed by Dual-Band Schmitt-Trigger Hysteresis

[`EwmaMetrics`](../src/telemetry.rs) smooths CPU, Linux PSI (`cpu_psi`, `mem_psi`, `io_psi`), available RAM, free disk, GPU utilization, free VRAM, and cgroup headroom before [`evaluate_admission`](../src/admission.rs) checks strictly separated `enter_*` and `recover_*` hysteresis bands.

*Instead of single-point thresholds on raw instantaneous samples:* instantaneous checks flap on every transient build spike or small free-memory fluctuation. Validating strict open deadbands (`recover < enter` for upper ratios, `enter < recover` for lower bounds) mathematically guarantees zero oscillation inside the deadband.

### 3. Orthogonal `AdminMode` + 7-State Lifecycle FSM with Explicit `NodeOffline` Handoff

[`NodeRecord`](../src/lifecycle.rs) tracks sticky administrative intent (`AdminMode::{Active, Draining, Cordoned}`) separately from live liveness (`Alive | Suspect | Offline`) and admission state (`Admit | Pressured`), deriving a 7-state `NodeState` where `accepts_new_work()` holds **exclusively** in `Ready`. Crossing `offline_threshold` emits [`FleetEvent::NodeOffline { node_id, phi, stranded_workloads }`](../src/lifecycle.rs) once per offline episode.

*Instead of conflating `Cordoned` with `Pressured` or mutating `opensecond-durable` state inside `opensecond-fleet`:* keeping `AdminMode` separate guarantees a cordoned node that momentarily drops offline and reconnects recovers into `Cordoned` rather than accidentally opening to traffic (`Ready`). Emitting `NodeOffline` as a pure value keeps `opensecond-fleet` decoupled from `opensecond-durable` storage schemas while delivering the exact sorted set of stranded `WorkloadId`s needed for lease reclamation.

### 4. Bounded $O(1)$ SHA-256 Reconnect Backoff Overflow-Safe Across All `u32`

[`reconnect_delay_ms`](../src/reconnect.rs) computes truncated exponential caps via early-break saturation (terminating in at most 64 loop steps even for `attempt == u32::MAX` and returning in 1 step for `multiplier == 1`) and derives equal jitter in `[ceil(cap / 2), cap]` via `SHA-256(RECONNECT_JITTER_TAG || node_id || attempt)`.

*Instead of `u64::pow` or RNG jitter:* naive exponentiation panics or wraps on large `attempt` values, and PRNG jitter destroys replay determinism across tests and multi-coordinator deployments.

### 5. Deterministic Capability-Aware Placement with Full Per-Node Rejection Diagnostics

[`place_workload`](../src/placement.rs) inspects every node, rejects duplicate `NodeId`s, records all hard constraint failures (`NotReady`, `MissingCapabilities`, `InsufficientRam`, `InsufficientVram`, `InsufficientDisk`) per rejected node sorted by `NodeId`, and ranks eligible `Ready` candidates deterministically using EWMA headroom + preferred-node bonus, breaking score ties by ascending `NodeId`.

*Instead of returning only `Option<NodeId>` or picking the first match:* callers need actionable operator diagnostics explaining *why* `macbook-m4` or `linux-pc` could not host a 24 GiB VRAM job, and input slice ordering must never change placement outcomes.

## What this costs

- **Gaussian inter-arrival assumption.** [`PhiDetector`](../src/phi.rs) models inter-arrivals using sample mean and standard deviation rather than a non-parametric empirical CDF or Weibull fit; extreme step changes in link latency take up to `window_size` heartbeats to flush from the sliding window.
- **Explicit clock & monotonic sampling required from host adapters.** Callers must supply monotonic `now_ms: u64` timestamps and execute transport probes, PSI/cgroup collection, and `opensecond-durable` lease reclamation transactions externally.
- **Strict missing-resource rejection.** Workloads declaring positive `min_ram_bytes`, `min_vram_bytes`, or `min_disk_bytes` require nodes to report those telemetry fields explicitly; missing fields produce deterministic rejection diagnostics rather than optimistic placement.
