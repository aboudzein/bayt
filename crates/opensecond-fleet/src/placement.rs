//! Capability-aware, deterministic workload placement scorer with per-node rejection diagnostics.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::PlacementError;
use crate::id::{CapabilityTag, NodeId};
use crate::lifecycle::{NodeRecord, NodeState};
use crate::telemetry::GIB;

/// Affinity bonus added to a [`Ready`](NodeState::Ready) node matching `preferred_node`.
pub const PREFERRED_NODE_BONUS: f64 = 0.25;

/// Hard and soft placement requirements for scheduling a workload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorkloadRequirements {
    /// Capability tags that the target node must advertise (for example `"linux"`, `"gpu:rtx5090"`).
    pub required_tags: BTreeSet<CapabilityTag>,
    /// Minimum immediately available system RAM in bytes (`0` imposes no RAM floor).
    pub min_ram_bytes: u64,
    /// Minimum free GPU VRAM in bytes (`0` imposes no VRAM floor).
    pub min_vram_bytes: u64,
    /// Minimum free disk space in bytes (`0` imposes no disk floor).
    pub min_disk_bytes: u64,
    /// Optional preferred node ID receiving a soft affinity bonus when eligible.
    pub preferred_node: Option<NodeId>,
}

/// Reason a candidate node failed hard eligibility checks for a workload.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RejectionReason {
    /// Node is not in [`NodeState::Ready`] (only `Ready` accepts new work).
    NotReady {
        /// Actual state observed on the node.
        state: NodeState,
    },
    /// Node lacks one or more required capability tags.
    MissingCapabilities {
        /// Missing capability tags sorted lexicographically.
        missing: Vec<CapabilityTag>,
    },
    /// Reported available RAM is missing or below `min_ram_bytes`.
    InsufficientRam {
        /// Required RAM floor in bytes.
        required_bytes: u64,
        /// Available RAM reported in the node's latest telemetry, if known.
        available_bytes: Option<u64>,
    },
    /// Reported free GPU VRAM is missing or below `min_vram_bytes`.
    InsufficientVram {
        /// Required VRAM floor in bytes.
        required_bytes: u64,
        /// Free VRAM reported in the node's latest telemetry, if known.
        available_bytes: Option<u64>,
    },
    /// Reported free disk space is missing or below `min_disk_bytes`.
    InsufficientDisk {
        /// Required disk floor in bytes.
        required_bytes: u64,
        /// Free disk space reported in the node's latest telemetry, if known.
        available_bytes: Option<u64>,
    },
}

/// Hard-requirement failure report for one rejected fleet node.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeRejection {
    /// Identifier of the rejected node.
    pub node_id: NodeId,
    /// All hard requirements failed by this node.
    pub reasons: Vec<RejectionReason>,
}

/// Eligible [`NodeState::Ready`] placement candidate paired with its deterministic score.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScoredCandidate {
    /// Candidate node identifier.
    pub node_id: NodeId,
    /// Deterministic score in `[0.0, 1.0 + PREFERRED_NODE_BONUS]` (higher is better).
    pub score: f64,
    /// Whether this candidate matches [`WorkloadRequirements::preferred_node`].
    pub preferred: bool,
}

/// Result of placing a workload across a fleet snapshot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlacementOutcome {
    /// Highest-scoring eligible node (ties broken deterministically by ascending [`NodeId`]).
    pub chosen: ScoredCandidate,
    /// All eligible candidates sorted descending by `score`, then ascending by [`NodeId`].
    pub candidates: Vec<ScoredCandidate>,
    /// All rejected nodes sorted ascending by [`NodeId`].
    pub rejections: Vec<NodeRejection>,
}

/// Evaluates every node in `nodes` against `requirements` and selects the deterministic best
/// eligible [`NodeState::Ready`] candidate along with complete rejection diagnostics.
///
/// # Errors
///
/// Returns [`PlacementError::EmptyFleet`] if `nodes` is empty,
/// [`PlacementError::DuplicateNode`] if two records share a [`NodeId`], or
/// [`PlacementError::NoEligibleNode`] if every node violates at least one hard requirement.
pub fn place_workload(
    nodes: &[NodeRecord],
    requirements: &WorkloadRequirements,
) -> Result<PlacementOutcome, PlacementError> {
    if nodes.is_empty() {
        return Err(PlacementError::EmptyFleet);
    }

    let mut seen = BTreeSet::new();
    let mut candidates = Vec::new();
    let mut rejections = Vec::new();

    for node in nodes {
        if !seen.insert(node.node_id().clone()) {
            return Err(PlacementError::DuplicateNode {
                node_id: node.node_id().clone(),
            });
        }
        let reasons = collect_rejections(node, requirements);
        if reasons.is_empty() {
            let preferred = requirements.preferred_node.as_ref() == Some(node.node_id());
            let score = score_node(node, requirements, preferred);
            candidates.push(ScoredCandidate {
                node_id: node.node_id().clone(),
                score,
                preferred,
            });
        } else {
            rejections.push(NodeRejection {
                node_id: node.node_id().clone(),
                reasons,
            });
        }
    }

    rejections.sort_by(|left, right| left.node_id.cmp(&right.node_id));
    candidates.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.node_id.cmp(&right.node_id))
    });

    let Some(chosen) = candidates.first().cloned() else {
        return Err(PlacementError::NoEligibleNode { rejections });
    };

    Ok(PlacementOutcome {
        chosen,
        candidates,
        rejections,
    })
}

fn collect_rejections(
    node: &NodeRecord,
    requirements: &WorkloadRequirements,
) -> Vec<RejectionReason> {
    let mut reasons = Vec::new();
    if !node.accepts_new_work() {
        reasons.push(RejectionReason::NotReady {
            state: node.state(),
        });
    }

    let missing: Vec<CapabilityTag> = requirements
        .required_tags
        .iter()
        .filter(|tag| !node.capabilities().contains(*tag))
        .cloned()
        .collect();
    if !missing.is_empty() {
        reasons.push(RejectionReason::MissingCapabilities { missing });
    }

    let telemetry = node.latest_telemetry();
    if requirements.min_ram_bytes > 0 {
        let avail = telemetry.and_then(|sample| sample.ram_available_bytes);
        if avail.is_none_or(|bytes| bytes < requirements.min_ram_bytes) {
            reasons.push(RejectionReason::InsufficientRam {
                required_bytes: requirements.min_ram_bytes,
                available_bytes: avail,
            });
        }
    }
    if requirements.min_vram_bytes > 0 {
        let avail = telemetry.and_then(|sample| sample.vram_free_bytes);
        if avail.is_none_or(|bytes| bytes < requirements.min_vram_bytes) {
            reasons.push(RejectionReason::InsufficientVram {
                required_bytes: requirements.min_vram_bytes,
                available_bytes: avail,
            });
        }
    }
    if requirements.min_disk_bytes > 0 {
        let avail = telemetry.and_then(|sample| sample.disk_free_bytes);
        if avail.is_none_or(|bytes| bytes < requirements.min_disk_bytes) {
            reasons.push(RejectionReason::InsufficientDisk {
                required_bytes: requirements.min_disk_bytes,
                available_bytes: avail,
            });
        }
    }
    reasons
}

fn score_node(node: &NodeRecord, requirements: &WorkloadRequirements, preferred: bool) -> f64 {
    let ewma = node.ewma();
    let cpu_headroom = 1.0 - ewma.cpu_usage.unwrap_or(0.5).clamp(0.0, 1.0);
    let max_psi = [ewma.cpu_psi, ewma.mem_psi, ewma.io_psi]
        .into_iter()
        .flatten()
        .fold(0.0_f64, f64::max)
        .clamp(0.0, 1.0);
    let psi_headroom = 1.0 - max_psi;

    let ram_headroom = ratio_headroom(ewma.ram_available_bytes, ewma.ram_total_bytes, 16 * GIB);
    let disk_headroom = ratio_headroom(ewma.disk_free_bytes, ewma.disk_total_bytes, 64 * GIB);
    let vram_headroom = if requirements.min_vram_bytes > 0 {
        ratio_headroom(ewma.vram_free_bytes, ewma.vram_total_bytes, 16 * GIB)
    } else if let Some(gpu_util) = ewma.gpu_util {
        1.0 - gpu_util.clamp(0.0, 1.0)
    } else {
        0.5
    };

    let active_count = node
        .active_workloads()
        .len()
        .max(ewma.active_sessions.unwrap_or(0) as usize);
    let session_headroom = 1.0 / (1.0 + usize_to_f64(active_count));

    let base_score = 0.25 * cpu_headroom
        + 0.20 * psi_headroom
        + 0.20 * ram_headroom
        + 0.10 * disk_headroom
        + 0.10 * vram_headroom
        + 0.15 * session_headroom;

    if preferred {
        base_score + PREFERRED_NODE_BONUS
    } else {
        base_score
    }
}

fn ratio_headroom(avail: Option<f64>, total: Option<u64>, reference_bytes: u64) -> f64 {
    let Some(avail_bytes) = avail else {
        return 0.5;
    };
    match total {
        Some(total_bytes) if total_bytes > 0 => {
            (avail_bytes / u64_to_f64(total_bytes)).clamp(0.0, 1.0)
        }
        _ => {
            let denom = avail_bytes + u64_to_f64(reference_bytes);
            if denom > 0.0 {
                (avail_bytes / denom).clamp(0.0, 1.0)
            } else {
                0.5
            }
        }
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "byte counts and session counts fit within f64 precision for scoring"
)]
const fn u64_to_f64(value: u64) -> f64 {
    value as f64
}

#[expect(
    clippy::cast_precision_loss,
    reason = "active workload counts are small integers well below 2^53"
)]
const fn usize_to_f64(value: usize) -> f64 {
    value as f64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::HysteresisThresholds;
    use crate::phi::PhiConfig;
    use crate::telemetry::TelemetrySample;

    fn ready_node(name: &str, tags: &[&str], sample: TelemetrySample) -> NodeRecord {
        let caps = tags
            .iter()
            .map(|t| CapabilityTag::new(t).unwrap())
            .collect();
        let mut node = NodeRecord::new(
            NodeId::new(name).unwrap(),
            caps,
            PhiConfig::default(),
            1.0,
            HysteresisThresholds::default(),
        )
        .unwrap();
        node.record_heartbeat(20_000, Some(sample)).unwrap();
        node
    }

    #[test]
    fn empty_and_duplicate_fleets_return_typed_errors() {
        let req = WorkloadRequirements::default();
        assert_eq!(place_workload(&[], &req), Err(PlacementError::EmptyFleet));

        let sample = TelemetrySample {
            cpu_usage: Some(0.1),
            ram_available_bytes: Some(32 * GIB),
            disk_free_bytes: Some(100 * GIB),
            ..TelemetrySample::default()
        };
        let n1 = ready_node("dup", &["linux"], sample.clone());
        let n2 = ready_node("dup", &["linux"], sample);
        assert_eq!(
            place_workload(&[n1, n2], &req),
            Err(PlacementError::DuplicateNode {
                node_id: NodeId::new("dup").unwrap(),
            })
        );
    }

    #[test]
    fn gpu_requirements_and_diagnostics_select_capable_ready_node() {
        let linux_pc = ready_node(
            "linux-pc",
            &["linux", "browser"],
            TelemetrySample {
                cpu_usage: Some(0.20),
                ram_available_bytes: Some(32 * GIB),
                ram_total_bytes: Some(64 * GIB),
                disk_free_bytes: Some(200 * GIB),
                disk_total_bytes: Some(500 * GIB),
                ..TelemetrySample::default()
            },
        );
        let mac = ready_node(
            "macbook-m4",
            &["macos", "xcode"],
            TelemetrySample {
                cpu_usage: Some(0.10),
                ram_available_bytes: Some(24 * GIB),
                ram_total_bytes: Some(36 * GIB),
                disk_free_bytes: Some(300 * GIB),
                disk_total_bytes: Some(1000 * GIB),
                ..TelemetrySample::default()
            },
        );
        let gpu_box = ready_node(
            "workstation-5090",
            &["linux", "gpu:rtx5090"],
            TelemetrySample {
                cpu_usage: Some(0.30),
                ram_available_bytes: Some(96 * GIB),
                ram_total_bytes: Some(128 * GIB),
                disk_free_bytes: Some(800 * GIB),
                disk_total_bytes: Some(2000 * GIB),
                gpu_util: Some(0.10),
                vram_free_bytes: Some(28 * GIB),
                vram_total_bytes: Some(32 * GIB),
                ..TelemetrySample::default()
            },
        );

        let req = WorkloadRequirements {
            required_tags: BTreeSet::from([
                CapabilityTag::new("linux").unwrap(),
                CapabilityTag::new("gpu:rtx5090").unwrap(),
            ]),
            min_vram_bytes: 24 * GIB,
            preferred_node: Some(NodeId::new("linux-pc").unwrap()),
            ..WorkloadRequirements::default()
        };

        let outcome = place_workload(&[linux_pc, mac, gpu_box], &req).unwrap();
        assert_eq!(outcome.chosen.node_id.as_str(), "workstation-5090");
        assert_eq!(outcome.rejections.len(), 2);
        assert_eq!(outcome.rejections[0].node_id.as_str(), "linux-pc");
        assert_eq!(outcome.rejections[1].node_id.as_str(), "macbook-m4");
    }
}
