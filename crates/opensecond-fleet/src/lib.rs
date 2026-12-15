//! # `opensecond-fleet`
//!
//! **Zero-I/O cluster liveness, admission control, and scheduling**: Hayashibara et al. (2004)
//! Phi Accrual failure detector, EWMA + Schmitt-trigger hysteresis over OS resource pressure, a
//! 7-state Kubernetes-style node lifecycle FSM with `opensecond-durable` lease-reclamation handoff
//! events, capability-aware deterministic placement, and overflow-safe SHA-256 reconnect backoff.
//!
//! All evaluation is deterministic and pure: callers pass `now_ms: u64` explicitly and drive I/O,
//! heartbeats, and lease reclamation outside the crate:
//!
//! ```
//! use std::collections::BTreeSet;
//!
//! use opensecond_fleet::{
//!     CapabilityTag, DEFAULT_EWMA_ALPHA, FleetEvent, HysteresisThresholds, NodeId, NodeRecord,
//!     NodeState, PhiConfig, ReconnectConfig, TelemetrySample, WorkloadId, WorkloadRequirements,
//!     place_workload, reconnect_delay_ms, reconcile_node,
//! };
//!
//! let mut node = NodeRecord::new(
//!     NodeId::new("workstation-5090")?,
//!     BTreeSet::from([
//!         CapabilityTag::new("linux")?,
//!         CapabilityTag::new("gpu:rtx5090")?,
//!     ]),
//!     PhiConfig::default(),
//!     DEFAULT_EWMA_ALPHA,
//!     HysteresisThresholds::default(),
//! )?;
//!
//! let sample = TelemetrySample {
//!     cpu_usage: Some(0.25),
//!     ram_available_bytes: Some(96 * 1024 * 1024 * 1024),
//!     ram_total_bytes: Some(128 * 1024 * 1024 * 1024),
//!     disk_free_bytes: Some(500 * 1024 * 1024 * 1024),
//!     disk_total_bytes: Some(1024 * 1024 * 1024 * 1024),
//!     vram_free_bytes: Some(30 * 1024 * 1024 * 1024),
//!     vram_total_bytes: Some(32 * 1024 * 1024 * 1024),
//!     ..TelemetrySample::default()
//! };
//!
//! node.record_heartbeat(20_000, Some(sample.clone()))?;
//! node.record_heartbeat(40_000, Some(sample))?;
//! assert_eq!(node.state(), NodeState::Ready);
//!
//! let req = WorkloadRequirements {
//!     required_tags: BTreeSet::from([CapabilityTag::new("gpu:rtx5090")?]),
//!     min_vram_bytes: 24 * 1024 * 1024 * 1024,
//!     ..WorkloadRequirements::default()
//! };
//! let outcome = place_workload(std::slice::from_ref(&node), &req)?;
//! assert_eq!(outcome.chosen.node_id.as_str(), "workstation-5090");
//!
//! node.assign_workload(WorkloadId::new("job:render-1")?)?;
//!
//! // Silence past offline_threshold triggers NodeOffline with stranded workloads for opensecond-durable.
//! let events = reconcile_node(&mut node, 120_000)?;
//! assert!(matches!(
//!     events.last(),
//!     Some(FleetEvent::NodeOffline { stranded_workloads, .. })
//!         if stranded_workloads.len() == 1
//! ));
//!
//! let delay = reconnect_delay_ms(&ReconnectConfig::default(), node.node_id(), 3)?;
//! assert!((4_000..=8_000).contains(&delay));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Reading tour
//!
//! Read the modules in order from core identifiers and error types up to cluster control:
//!
//! 1. [`error`]: typed error enums (`IdError`, `ConfigError`, `LifecycleError`, `PlacementError`,
//!    and `FleetError`).
//! 2. [`id`]: validated [`NodeId`], [`WorkloadId`], strictly lowercase [`CapabilityTag`], and
//!    constant-time SHA-256 [`ContentDigest`].
//! 3. [`phi`]: pure-Rust IEEE-754 `erfc`, [`PhiConfig`], and [`PhiDetector`] sliding-window
//!    accrual suspicion detector.
//! 4. [`telemetry`]: [`TelemetrySample`] validation and [`EwmaMetrics`] smoothing.
//! 5. [`admission`]: [`HysteresisThresholds`], [`PressureReason`], [`AdmissionState`], and
//!    [`evaluate_admission`] Schmitt-trigger deadbands.
//! 6. [`lifecycle`]: 7-state [`NodeState`] FSM, [`NodeRecord`], [`FleetEvent`], and level-triggered
//!    [`reconcile_node`].
//! 7. [`placement`]: [`WorkloadRequirements`], [`place_workload`], and per-node
//!    [`RejectionReason`] diagnostics.
//! 8. [`reconnect`]: [`ReconnectConfig`] and overflow-safe deterministic [`reconnect_delay_ms`].
//!
//! Then run `cargo run -p opensecond-fleet --example walkthrough`, and read `docs/CONCEPTS.md` and
//! `docs/ADR-0001-phi-accrual-and-fleet-admission.md`.
//!
//! # What it doesn't do
//!
//! - **Zero I/O, zero ambient clock, zero RNG, zero global state.** Callers pass `now_ms: u64`
//!   explicitly and perform network transport, OS telemetry scraping, and lease storage outside.
//! - **No gossip socket or RPC transport.** `opensecond-fleet` models detector windows, hysteresis, node
//!   states, and reconnect delays as plain serializable Rust values.
//! - **No lease storage engine.** [`FleetEvent::NodeOffline`] reports `stranded_workloads` as the
//!   clean domain handoff into `opensecond-durable` lease reclamation.

pub mod admission;
pub mod error;
pub mod id;
pub mod lifecycle;
pub mod phi;
pub mod placement;
pub mod reconnect;
pub mod telemetry;

pub use admission::{AdmissionState, HysteresisThresholds, PressureReason, evaluate_admission};
pub use error::{ConfigError, FleetError, IdError, LifecycleError, PlacementError};
pub use id::{CONTENT_DIGEST_TAG, CapabilityTag, ContentDigest, ID_MAX_LEN, NodeId, WorkloadId};
pub use lifecycle::{AdminMode, FleetEvent, NodeRecord, NodeState, reconcile_node};
pub use phi::{
    DEFAULT_ACCEPTABLE_PAUSE_MS, DEFAULT_INITIAL_INTERVAL_MS, DEFAULT_MIN_STD_DEV_MS,
    DEFAULT_OFFLINE_THRESHOLD, DEFAULT_SUSPECT_THRESHOLD, DEFAULT_WINDOW_SIZE, Liveness, PhiConfig,
    PhiDetector, erfc, phi_from_stats,
};
pub use placement::{
    NodeRejection, PREFERRED_NODE_BONUS, PlacementOutcome, RejectionReason, ScoredCandidate,
    WorkloadRequirements, place_workload,
};
pub use reconnect::{RECONNECT_JITTER_TAG, ReconnectConfig, reconnect_delay_ms};
pub use telemetry::{DEFAULT_EWMA_ALPHA, EwmaMetrics, GIB, TelemetrySample, ewma_step};

/// Compiles and runs the code examples inside `README.md`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
