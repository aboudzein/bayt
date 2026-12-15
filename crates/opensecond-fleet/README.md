# `opensecond-fleet`

**Zero-I/O cluster liveness, admission control, and capability-aware placement.** Hayashibara et al. (2004) Phi Accrual failure detector, EWMA + Schmitt-trigger hysteresis over OS resource pressure, a 7-state Kubernetes-style node lifecycle FSM with `opensecond-durable` lease-reclamation handoff events, deterministic placement scoring, and overflow-safe SHA-256 reconnect backoff.

## Input -> what happens -> output

Hardcoded heartbeat timeouts trigger false failovers on jittery Wi-Fi links while lagging behind dead LAN hosts; raw CPU or memory thresholds flap between `ok` and `low` on brief compile spikes; and unsynchronized node crashes leave durable work leases stranded without owner notifications.

- **Input.** Explicit node records ([`NodeRecord`](src/lifecycle.rs)), heartbeat timestamps `now_ms: u64`, optional [`TelemetrySample`](src/telemetry.rs) frames, [`PhiConfig`](src/phi.rs), [`HysteresisThresholds`](src/admission.rs), [`WorkloadRequirements`](src/placement.rs), and [`ReconnectConfig`](src/reconnect.rs).
- **What happens.** [`PhiDetector`](src/phi.rs) tracks a bounded window of heartbeat inter-arrivals and computes `phi(now_ms) = -log10(P_later(dt))` via pure-Rust IEEE-754 `erfc` / underflow-free `erfcx`. [`EwmaMetrics`](src/telemetry.rs) smooths CPU, Linux PSI stalls, RAM, disk, and GPU/VRAM before [`evaluate_admission`](src/admission.rs) applies dual-threshold Schmitt-trigger hysteresis bands. [`reconcile_node`](src/lifecycle.rs) drives the 7-state FSM (`Joining`, `Ready`, `Pressured`, `Draining`, `Cordoned`, `Suspect`, `Offline`), ensuring `accepts_new_work()` holds exclusively in `Ready`.
- **Output.** Deterministic [`FleetEvent`](src/lifecycle.rs) streams—emitting [`FleetEvent::NodeOffline`](src/lifecycle.rs) with `stranded_workloads` as the clean handoff into `opensecond-durable` lease reclamation—[`PlacementOutcome`](src/placement.rs) with per-node [`RejectionReason`](src/placement.rs) diagnostics, and bounded SHA-256 jittered [`reconnect_delay_ms`](src/reconnect.rs) values.

## Use it

```rust
use std::collections::BTreeSet;

use opensecond_fleet::{
    CapabilityTag, DEFAULT_EWMA_ALPHA, FleetEvent, HysteresisThresholds, NodeId, NodeRecord,
    NodeState, PhiConfig, ReconnectConfig, TelemetrySample, WorkloadId, WorkloadRequirements,
    place_workload, reconnect_delay_ms, reconcile_node,
};

let mut node = NodeRecord::new(
    NodeId::new("workstation-5090")?,
    BTreeSet::from([
        CapabilityTag::new("linux")?,
        CapabilityTag::new("gpu:rtx5090")?,
    ]),
    PhiConfig::default(),
    DEFAULT_EWMA_ALPHA,
    HysteresisThresholds::default(),
)?;

let sample = TelemetrySample {
    cpu_usage: Some(0.25),
    ram_available_bytes: Some(96 * 1024 * 1024 * 1024),
    ram_total_bytes: Some(128 * 1024 * 1024 * 1024),
    disk_free_bytes: Some(500 * 1024 * 1024 * 1024),
    disk_total_bytes: Some(1024 * 1024 * 1024 * 1024),
    vram_free_bytes: Some(30 * 1024 * 1024 * 1024),
    vram_total_bytes: Some(32 * 1024 * 1024 * 1024),
    ..TelemetrySample::default()
};

node.record_heartbeat(20_000, Some(sample.clone()))?;
node.record_heartbeat(40_000, Some(sample))?;
assert_eq!(node.state(), NodeState::Ready);

let req = WorkloadRequirements {
    required_tags: BTreeSet::from([CapabilityTag::new("gpu:rtx5090")?]),
    min_vram_bytes: 24 * 1024 * 1024 * 1024,
    ..WorkloadRequirements::default()
};
let outcome = place_workload(std::slice::from_ref(&node), &req)?;
assert_eq!(outcome.chosen.node_id.as_str(), "workstation-5090");

node.assign_workload(WorkloadId::new("job:render-1")?)?;

let events = reconcile_node(&mut node, 120_000)?;
assert!(matches!(
    events.last(),
    Some(FleetEvent::NodeOffline { stranded_workloads, .. })
        if stranded_workloads.len() == 1
));

let delay = reconnect_delay_ms(&ReconnectConfig::default(), node.node_id(), 3)?;
assert!((4_000..=8_000).contains(&delay));
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Module map

| Step | File | What it holds |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | Typed errors for IDs, configuration, lifecycle, placement, and fleet operations |
| 2 | [`src/id.rs`](src/id.rs) | Validated `NodeId`, `WorkloadId`, lowercase `CapabilityTag`, and constant-time `ContentDigest` |
| 3 | [`src/phi.rs`](src/phi.rs) | Pure-Rust IEEE-754 `erfc`, `erfcx` tail evaluator, `PhiConfig`, and sliding-window `PhiDetector` |
| 4 | [`src/telemetry.rs`](src/telemetry.rs) | Machine `TelemetrySample` validation and `EwmaMetrics` exponential smoother |
| 5 | [`src/admission.rs`](src/admission.rs) | Dual-band `HysteresisThresholds`, `PressureReason`, `AdmissionState`, and `evaluate_admission` |
| 6 | [`src/lifecycle.rs`](src/lifecycle.rs) | 7-state `NodeState` FSM, `NodeRecord`, `FleetEvent`, and level-triggered `reconcile_node` |
| 7 | [`src/placement.rs`](src/placement.rs) | `WorkloadRequirements`, deterministic `place_workload`, and `NodeRejection` diagnostics |
| 8 | [`src/reconnect.rs`](src/reconnect.rs) | `ReconnectConfig` and overflow-safe SHA-256 equal-jitter `reconnect_delay_ms` |

Then read [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for the formal model, proofs, literature citations, and where the guarantees stop holding, [`docs/ADR-0001-phi-accrual-and-fleet-admission.md`](docs/ADR-0001-phi-accrual-and-fleet-admission.md) for architectural decisions, and run [`examples/walkthrough.rs`](examples/walkthrough.rs) with `cargo run -p opensecond-fleet --example walkthrough`.

## What it doesn't do

- **Zero I/O, zero ambient clock, zero RNG, zero global state.** Callers pass `now_ms: u64` explicitly and implement heartbeats, OS telemetry collectors, and control-plane transports outside the crate.
- **No gossip protocol or transport framing.** SWIM-style UDP probing, TLS/QUIC channels, and message serialization sit in host adapters above `opensecond-fleet`.
- **No lease storage engine.** `FleetEvent::NodeOffline` supplies `stranded_workloads` as an event handoff to `opensecond-durable` rather than owning a database transaction itself.
