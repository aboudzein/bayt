//! Kubernetes-inspired 7-state Node Lifecycle FSM ([`NodeState`], [`NodeRecord`],
//! [`FleetEvent`], [`reconcile_node`]) emitting [`FleetEvent::NodeOffline`] with stranded
//! workloads as the clean handoff into `opensecond-durable` lease reclamation.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::admission::{AdmissionState, HysteresisThresholds, evaluate_admission};
use crate::error::{ConfigError, LifecycleError};
use crate::id::{CapabilityTag, NodeId, WorkloadId};
use crate::phi::{Liveness, PhiConfig, PhiDetector};
use crate::telemetry::{EwmaMetrics, TelemetrySample};

/// Seven-state lifecycle model of a fleet node.
///
/// Only [`NodeState::Ready`] admits new placements (`accepts_new_work() == true`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NodeState {
    /// Registered node awaiting its first heartbeat.
    Joining,
    /// Healthy, alive, admitted, and active; accepts new workloads.
    Ready,
    /// Alive, but one or more hysteresis resource pressure conditions are latched.
    Pressured,
    /// Operator or policy initiated graceful drain; running workloads finish, no new work starts.
    Draining,
    /// Operator cordoned node (or drain completed); refuses new workloads until uncordoned.
    Cordoned,
    /// Accrual `phi` crossed `suspect_threshold`; placement paused pending recovery or offline.
    Suspect,
    /// Accrual `phi` crossed `offline_threshold`; active workloads are stranded for reclamation.
    Offline,
}

impl NodeState {
    /// Returns `true` if and only if the node is in [`NodeState::Ready`].
    #[must_use]
    pub const fn accepts_new_work(self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Returns the lowercase state label (`joining`, `ready`, `pressured`, `draining`,
    /// `cordoned`, `suspect`, or `offline`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Joining => "joining",
            Self::Ready => "ready",
            Self::Pressured => "pressured",
            Self::Draining => "draining",
            Self::Cordoned => "cordoned",
            Self::Suspect => "suspect",
            Self::Offline => "offline",
        }
    }
}

/// Sticky administrative scheduling mode orthogonal to transient liveness and pressure.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum AdminMode {
    /// Normal scheduling subject to liveness and resource pressure.
    #[default]
    Active,
    /// Draining active workloads toward [`AdminMode::Cordoned`].
    Draining,
    /// Administrative cordon forbidding new placements until [`NodeRecord::uncordon`].
    Cordoned,
}

/// Domain events emitted by node heartbeat ingestion, administrative transitions, and time-driven
/// reconciliation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum FleetEvent {
    /// Node transitioned between two distinct [`NodeState`]s.
    StateChanged {
        /// Identifier of the node whose state changed.
        node_id: NodeId,
        /// Previous state.
        from: NodeState,
        /// New state.
        to: NodeState,
        /// Timestamp in milliseconds when the transition occurred.
        at_ms: u64,
    },
    /// Node entered [`NodeState::Suspect`] after `phi` crossed `suspect_threshold`.
    NodeSuspect {
        /// Identifier of the suspected node.
        node_id: NodeId,
        /// Observed accrual score `phi(at_ms)`.
        phi: f64,
        /// Timestamp in milliseconds when suspicion was observed.
        at_ms: u64,
    },
    /// Node crossed `offline_threshold` and entered [`NodeState::Offline`], handing all stranded
    /// workloads to `opensecond-durable` lease reclamation.
    NodeOffline {
        /// Identifier of the offline node.
        node_id: NodeId,
        /// Observed accrual score `phi` exceeding `offline_threshold`.
        phi: f64,
        /// Sorted list of active workloads stranded on this node.
        stranded_workloads: Vec<WorkloadId>,
    },
    /// Node returned from [`NodeState::Suspect`] or [`NodeState::Offline`] upon heartbeat arrival.
    NodeRecovered {
        /// Identifier of the recovered node.
        node_id: NodeId,
        /// Previous impaired liveness state (`Suspect` or `Offline`).
        from: NodeState,
        /// Timestamp in milliseconds of the recovering heartbeat.
        at_ms: u64,
    },
    /// All active workloads finished while draining; node settled into [`NodeState::Cordoned`].
    DrainCompleted {
        /// Identifier of the drained node.
        node_id: NodeId,
        /// Timestamp in milliseconds when draining finished.
        at_ms: u64,
    },
}

/// Complete serializable state of a single node in the fleet control plane.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NodeRecord {
    node_id: NodeId,
    capabilities: BTreeSet<CapabilityTag>,
    state: NodeState,
    admin_mode: AdminMode,
    phi: PhiDetector,
    ewma: EwmaMetrics,
    latest_telemetry: Option<TelemetrySample>,
    admission: AdmissionState,
    thresholds: HysteresisThresholds,
    active_workloads: BTreeSet<WorkloadId>,
}

impl NodeRecord {
    /// Creates a new node in [`NodeState::Joining`] with default initial heartbeat expectation.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `phi_config`, `ewma_alpha`, or `thresholds` fail validation.
    pub fn new(
        node_id: NodeId,
        capabilities: BTreeSet<CapabilityTag>,
        phi_config: PhiConfig,
        ewma_alpha: f64,
        thresholds: HysteresisThresholds,
    ) -> Result<Self, ConfigError> {
        thresholds.validate()?;
        let phi = PhiDetector::new(phi_config)?;
        let ewma = EwmaMetrics::new(ewma_alpha)?;
        Ok(Self {
            node_id,
            capabilities,
            state: NodeState::Joining,
            admin_mode: AdminMode::Active,
            phi,
            ewma,
            latest_telemetry: None,
            admission: AdmissionState::Admit,
            thresholds,
            active_workloads: BTreeSet::new(),
        })
    }

    /// Creates a new node with an explicit `initial_interval_ms` bootstrap expectation before its
    /// second heartbeat arrives.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any detector, EWMA, or hysteresis parameter is invalid.
    pub fn with_initial_interval_ms(
        node_id: NodeId,
        capabilities: BTreeSet<CapabilityTag>,
        phi_config: PhiConfig,
        initial_interval_ms: f64,
        ewma_alpha: f64,
        thresholds: HysteresisThresholds,
    ) -> Result<Self, ConfigError> {
        thresholds.validate()?;
        let phi = PhiDetector::with_initial_interval_ms(phi_config, initial_interval_ms)?;
        let ewma = EwmaMetrics::new(ewma_alpha)?;
        Ok(Self {
            node_id,
            capabilities,
            state: NodeState::Joining,
            admin_mode: AdminMode::Active,
            phi,
            ewma,
            latest_telemetry: None,
            admission: AdmissionState::Admit,
            thresholds,
            active_workloads: BTreeSet::new(),
        })
    }

    /// Returns the node's validated identifier.
    #[must_use]
    pub const fn node_id(&self) -> &NodeId {
        &self.node_id
    }

    /// Returns the capability tags advertised by this node.
    #[must_use]
    pub const fn capabilities(&self) -> &BTreeSet<CapabilityTag> {
        &self.capabilities
    }

    /// Replaces the advertised capability tag set.
    pub fn set_capabilities(&mut self, capabilities: BTreeSet<CapabilityTag>) {
        self.capabilities = capabilities;
    }

    /// Returns the node's current [`NodeState`].
    #[must_use]
    pub const fn state(&self) -> NodeState {
        self.state
    }

    /// Returns `true` if and only if the node is in [`NodeState::Ready`].
    #[must_use]
    pub const fn accepts_new_work(&self) -> bool {
        self.state.accepts_new_work()
    }

    /// Returns the sticky administrative mode (`Active`, `Draining`, or `Cordoned`).
    #[must_use]
    pub const fn admin_mode(&self) -> AdminMode {
        self.admin_mode
    }

    /// Returns the node's [`PhiDetector`].
    #[must_use]
    pub const fn phi(&self) -> &PhiDetector {
        &self.phi
    }

    /// Returns the node's smoothed [`EwmaMetrics`].
    #[must_use]
    pub const fn ewma(&self) -> &EwmaMetrics {
        &self.ewma
    }

    /// Returns the latest raw [`TelemetrySample`] received from this node, if any.
    #[must_use]
    pub const fn latest_telemetry(&self) -> Option<&TelemetrySample> {
        self.latest_telemetry.as_ref()
    }

    /// Returns the current hysteresis [`AdmissionState`].
    #[must_use]
    pub const fn admission(&self) -> &AdmissionState {
        &self.admission
    }

    /// Returns the configured [`HysteresisThresholds`].
    #[must_use]
    pub const fn thresholds(&self) -> &HysteresisThresholds {
        &self.thresholds
    }

    /// Returns the sorted set of workloads currently assigned to this node.
    #[must_use]
    pub const fn active_workloads(&self) -> &BTreeSet<WorkloadId> {
        &self.active_workloads
    }

    /// Records a heartbeat at `now_ms` with optional machine telemetry, updates EWMA and
    /// hysteresis admission state, and reconciles [`NodeState`].
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::ClockRegression`] if `now_ms` precedes the last recorded
    /// heartbeat, or [`LifecycleError::InvalidTelemetry`] if `telemetry` fails validation.
    pub fn record_heartbeat(
        &mut self,
        now_ms: u64,
        telemetry: Option<TelemetrySample>,
    ) -> Result<Vec<FleetEvent>, LifecycleError> {
        if let Some(sample) = &telemetry {
            sample.validate()?;
        }
        if let Some(prev) = self.phi.last_heartbeat_ms()
            && now_ms < prev
        {
            return Err(LifecycleError::ClockRegression {
                previous_ms: prev,
                now_ms,
            });
        }
        if let Some(sample) = telemetry {
            let merged = sample.merge_previous(self.latest_telemetry.as_ref());
            merged.validate()?;
            self.ewma.update(&sample)?;
            self.latest_telemetry = Some(merged);
            self.admission = evaluate_admission(&self.admission, &self.ewma, &self.thresholds)?;
        }
        self.phi.record_heartbeat(now_ms)?;
        self.reconcile_at(now_ms)
    }

    /// Administratively cordons the node so it refuses new workloads until [`Self::uncordon`].
    ///
    /// Existing active workloads continue running. If the node is currently `Suspect` or
    /// `Offline`, the liveness state stays visible until recovery, then lands in `Cordoned`.
    pub fn cordon(&mut self, now_ms: u64) -> Vec<FleetEvent> {
        self.admin_mode = AdminMode::Cordoned;
        self.sync_state(now_ms)
    }

    /// Initiates a graceful drain.
    ///
    /// While `active_workloads` is non-empty (and the node is alive or joining), the node enters
    /// [`NodeState::Draining`]. Once `active_workloads` becomes empty, it emits
    /// [`FleetEvent::DrainCompleted`] and settles into [`NodeState::Cordoned`].
    pub fn drain(&mut self, now_ms: u64) -> Vec<FleetEvent> {
        self.admin_mode = AdminMode::Draining;
        self.sync_state(now_ms)
    }

    /// Lifts an active [`AdminMode::Cordoned`] or [`AdminMode::Draining`] hold and reconciles.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::ClockRegression`] if `now_ms` precedes the last heartbeat, or
    /// [`LifecycleError::InvalidTransition`] if the node is not currently cordoned or draining.
    pub fn uncordon(&mut self, now_ms: u64) -> Result<Vec<FleetEvent>, LifecycleError> {
        if let Some(prev) = self.phi.last_heartbeat_ms()
            && now_ms < prev
        {
            return Err(LifecycleError::ClockRegression {
                previous_ms: prev,
                now_ms,
            });
        }
        if !matches!(self.admin_mode, AdminMode::Cordoned | AdminMode::Draining) {
            return Err(LifecycleError::InvalidTransition {
                node_id: self.node_id.clone(),
                from: self.state.as_str(),
                to: "active",
            });
        }
        self.admin_mode = AdminMode::Active;
        Ok(self.sync_state(now_ms))
    }

    /// Records a newly scheduled workload on this node.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::NodeNotReadyForWork`] unless `state == NodeState::Ready`, or
    /// [`LifecycleError::WorkloadAlreadyActive`] if `workload_id` is already present.
    pub fn assign_workload(&mut self, workload_id: WorkloadId) -> Result<(), LifecycleError> {
        if !self.accepts_new_work() {
            return Err(LifecycleError::NodeNotReadyForWork {
                node_id: self.node_id.clone(),
                state: self.state.as_str(),
            });
        }
        if !self.active_workloads.insert(workload_id.clone()) {
            return Err(LifecycleError::WorkloadAlreadyActive {
                node_id: self.node_id.clone(),
                workload_id,
            });
        }
        Ok(())
    }

    /// Marks `workload_id` finished or reclaimed and reconciles at `now_ms`.
    ///
    /// When the node is draining and the last active workload leaves, this emits
    /// [`FleetEvent::DrainCompleted`] and transitions the node to [`NodeState::Cordoned`].
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::ClockRegression`] if `now_ms` precedes the last heartbeat, or
    /// [`LifecycleError::WorkloadNotActive`] if `workload_id` is not active on this node.
    pub fn remove_workload(
        &mut self,
        workload_id: &WorkloadId,
        now_ms: u64,
    ) -> Result<Vec<FleetEvent>, LifecycleError> {
        if let Some(prev) = self.phi.last_heartbeat_ms()
            && now_ms < prev
        {
            return Err(LifecycleError::ClockRegression {
                previous_ms: prev,
                now_ms,
            });
        }
        if !self.active_workloads.remove(workload_id) {
            return Err(LifecycleError::WorkloadNotActive {
                node_id: self.node_id.clone(),
                workload_id: workload_id.clone(),
            });
        }
        self.reconcile_at(now_ms)
    }

    /// Level-triggered reconciliation at caller-supplied timestamp `now_ms`.
    ///
    /// Evaluates [`PhiDetector::liveness`], [`evaluate_admission`], and `admin_mode` to derive
    /// the authoritative [`NodeState`], emitting [`FleetEvent::NodeOffline`] with all stranded
    /// workloads on entry into [`NodeState::Offline`].
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::ClockRegression`] if `now_ms` precedes the last heartbeat, or
    /// [`LifecycleError::Config`] if thresholds fail validation.
    pub fn reconcile_at(&mut self, now_ms: u64) -> Result<Vec<FleetEvent>, LifecycleError> {
        if let Some(prev) = self.phi.last_heartbeat_ms()
            && now_ms < prev
        {
            return Err(LifecycleError::ClockRegression {
                previous_ms: prev,
                now_ms,
            });
        }
        self.admission = evaluate_admission(&self.admission, &self.ewma, &self.thresholds)?;
        Ok(self.sync_state(now_ms))
    }

    fn sync_state(&mut self, now_ms: u64) -> Vec<FleetEvent> {
        let mut events = Vec::new();
        let mut drain_completed = false;

        if self.admin_mode == AdminMode::Draining && self.active_workloads.is_empty() {
            self.admin_mode = AdminMode::Cordoned;
            drain_completed = true;
        }

        let target = self.desired_state(now_ms);
        let prev = self.state;

        if prev != target {
            self.state = target;
            if matches!(prev, NodeState::Suspect | NodeState::Offline)
                && !matches!(target, NodeState::Suspect | NodeState::Offline)
            {
                events.push(FleetEvent::NodeRecovered {
                    node_id: self.node_id.clone(),
                    from: prev,
                    at_ms: now_ms,
                });
            }
            events.push(FleetEvent::StateChanged {
                node_id: self.node_id.clone(),
                from: prev,
                to: target,
                at_ms: now_ms,
            });
            match target {
                NodeState::Suspect => {
                    events.push(FleetEvent::NodeSuspect {
                        node_id: self.node_id.clone(),
                        phi: self.phi.phi(now_ms),
                        at_ms: now_ms,
                    });
                }
                NodeState::Offline => {
                    events.push(FleetEvent::NodeOffline {
                        node_id: self.node_id.clone(),
                        phi: self.phi.phi(now_ms),
                        stranded_workloads: self.active_workloads.iter().cloned().collect(),
                    });
                }
                NodeState::Joining
                | NodeState::Ready
                | NodeState::Pressured
                | NodeState::Draining
                | NodeState::Cordoned => {}
            }
        }

        if drain_completed {
            events.push(FleetEvent::DrainCompleted {
                node_id: self.node_id.clone(),
                at_ms: now_ms,
            });
        }

        events
    }

    fn desired_state(&self, now_ms: u64) -> NodeState {
        if self.phi.last_heartbeat_ms().is_none() {
            return match self.admin_mode {
                AdminMode::Active => NodeState::Joining,
                AdminMode::Draining => NodeState::Draining,
                AdminMode::Cordoned => NodeState::Cordoned,
            };
        }

        match self.phi.liveness(now_ms) {
            Liveness::Offline => NodeState::Offline,
            Liveness::Suspect => NodeState::Suspect,
            Liveness::Alive => match self.admin_mode {
                AdminMode::Cordoned => NodeState::Cordoned,
                AdminMode::Draining => NodeState::Draining,
                AdminMode::Active => {
                    if self.admission.is_pressured() {
                        NodeState::Pressured
                    } else {
                        NodeState::Ready
                    }
                }
            },
        }
    }
}

/// Level-triggered reconciliation helper delegating to [`NodeRecord::reconcile_at`].
///
/// # Errors
///
/// Returns [`LifecycleError`] if `now_ms` regresses behind the last heartbeat or thresholds are
/// invalid.
pub fn reconcile_node(
    node: &mut NodeRecord,
    now_ms: u64,
) -> Result<Vec<FleetEvent>, LifecycleError> {
    node.reconcile_at(now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::GIB;

    fn mk_node(name: &str) -> NodeRecord {
        NodeRecord::new(
            NodeId::new(name).unwrap(),
            BTreeSet::from([CapabilityTag::new("linux").unwrap()]),
            PhiConfig::default(),
            1.0,
            HysteresisThresholds::default(),
        )
        .unwrap()
    }

    fn healthy_sample() -> TelemetrySample {
        TelemetrySample {
            cpu_usage: Some(0.25),
            ram_available_bytes: Some(32 * GIB),
            ram_total_bytes: Some(64 * GIB),
            disk_free_bytes: Some(200 * GIB),
            disk_total_bytes: Some(500 * GIB),
            ..TelemetrySample::default()
        }
    }

    #[test]
    fn only_ready_accepts_new_work_and_drain_completes_to_cordoned() {
        let mut node = mk_node("node-a");
        assert_eq!(node.state(), NodeState::Joining);
        assert!(!node.accepts_new_work());

        node.record_heartbeat(20_000, Some(healthy_sample()))
            .unwrap();
        assert_eq!(node.state(), NodeState::Ready);
        assert!(node.accepts_new_work());

        let w1 = WorkloadId::new("job:1").unwrap();
        let w2 = WorkloadId::new("job:2").unwrap();
        node.assign_workload(w1.clone()).unwrap();
        node.assign_workload(w2.clone()).unwrap();

        let drain_evs = node.drain(25_000);
        assert_eq!(node.state(), NodeState::Draining);
        assert!(!node.accepts_new_work());
        assert!(drain_evs.iter().any(|e| matches!(
            e,
            FleetEvent::StateChanged {
                from: NodeState::Ready,
                to: NodeState::Draining,
                ..
            }
        )));
        assert!(
            node.assign_workload(WorkloadId::new("job:3").unwrap())
                .is_err()
        );

        let ev_mid = node.remove_workload(&w1, 30_000).unwrap();
        assert_eq!(node.state(), NodeState::Draining);
        assert_eq!(ev_mid, []);

        let ev_done = node.remove_workload(&w2, 35_000).unwrap();
        assert_eq!(node.state(), NodeState::Cordoned);
        assert!(
            ev_done
                .iter()
                .any(|e| matches!(e, FleetEvent::DrainCompleted { .. }))
        );

        node.uncordon(40_000).unwrap();
        assert_eq!(node.state(), NodeState::Ready);
    }

    #[test]
    fn suspect_offline_handoff_and_cordon_preservation_across_recovery() {
        let mut node = mk_node("node-b");
        for i in 1..=5 {
            node.record_heartbeat(i * 20_000, Some(healthy_sample()))
                .unwrap();
        }
        let w1 = WorkloadId::new("job:b").unwrap();
        let w2 = WorkloadId::new("job:a").unwrap();
        node.assign_workload(w1.clone()).unwrap();
        node.assign_workload(w2.clone()).unwrap();

        node.cordon(101_000);
        assert_eq!(node.state(), NodeState::Cordoned);

        // Silence drives Cordoned -> Suspect -> Offline, emitting NodeOffline with sorted workloads.
        let evs_off = reconcile_node(&mut node, 140_000).unwrap();
        assert_eq!(node.state(), NodeState::Offline);
        assert!(evs_off.iter().any(|e| matches!(
            e,
            FleetEvent::NodeOffline {
                stranded_workloads,
                ..
            } if stranded_workloads == &vec![w2.clone(), w1.clone()]
        )));

        // Reconcile again while already Offline does not duplicate NodeOffline.
        assert_eq!(reconcile_node(&mut node, 145_000).unwrap(), []);

        // Recovery restores heartbeat, but sticky AdminMode::Cordoned keeps node in Cordoned.
        let evs_rec = node
            .record_heartbeat(150_000, Some(healthy_sample()))
            .unwrap();
        assert_eq!(node.state(), NodeState::Cordoned);
        assert!(evs_rec.iter().any(|e| matches!(
            e,
            FleetEvent::NodeRecovered {
                from: NodeState::Offline,
                ..
            }
        )));
    }
}
