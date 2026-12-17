//! Core domain types for compute consumers, targets, policies, Space grants, and directives.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::swarm::SwarmBudget;

/// Who is requesting compute.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    /// A persistent Space-scoped Team Lead answering in Channels, Threads, or owned Tasks.
    TeamLead {
        /// Identifier of the persistent agent.
        agent_id: String,
    },
    /// A stateless Task Worker running a bounded Task or Subtask under guarded execution.
    TaskWorker {
        /// Workload profile driving policy selection.
        profile: WorkerProfile,
        /// Identifier of the bounded task.
        task_id: i64,
    },
}

/// Workload profile for stateless Task Workers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerProfile {
    /// Code edits, git worktrees, tests, builds, refactors.
    Coding,
    /// Log inspection, metrics, document synthesis, structured critique.
    Analysis,
    /// Literature and codebase exploration, web research, competitive discovery.
    Research,
    /// Deployments, provisioners, releases, diagnostics, gated maintenance.
    Ops,
}

/// Security boundary classification of a persistent Agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// Owner-aligned or internal team specialist permitted on internal Channels.
    InternalSpecialist,
    /// Agent representing or facing an external partner, vendor, or client.
    ExternalPrincipal,
}

/// Compatibility alias for [`PrincipalKind`].
pub type AgentPrincipalKind = PrincipalKind;

/// Execution engine driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverKind {
    /// Anthropic Claude CLI or native Claude driver.
    Claude,
    /// Agent Client Protocol driver.
    Acp,
    /// `OpenAI` Codex driver.
    Codex,
    /// `OpenCode` harness driver.
    OpenCode,
    /// Direct HTTP model endpoint driver.
    Http,
}

/// Billing and quota classification for a compute target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostClass {
    /// Subscription or included rolling quota window.
    IncludedQuota,
    /// Pay-as-you-go metered API billing.
    MeteredApi,
    /// Local self-hosted model with zero per-token API charge.
    LocalFree,
}

/// A concrete routable runtime target (`device` + `instance_id` + `model`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeTarget {
    /// Machine or runner device name.
    pub device: String,
    /// Provider account or instance identifier on that device.
    pub instance_id: String,
    /// Engine driver used to run turns on this target.
    pub driver: DriverKind,
    /// Shared family key (`"claude"`, `"codex"`, `"opencode"`, etc.) for cheap same-family resume.
    pub continuation_family: String,
    /// Model identifier passed to the driver.
    pub model: String,
    /// Driver-specific key/value options.
    pub options: BTreeMap<String, String>,
    /// Billing class used for cost-aware scoring.
    pub cost_class: CostClass,
    /// Whether this target supports native subagent swarming inside one run.
    pub supports_native_swarm: bool,
    /// Whether this target enforces guarded worker tool gates.
    pub supports_guarded_gate: bool,
}

impl ComputeTarget {
    /// Returns the canonical `(device, instance_id)` identity pair for grant and snapshot matching.
    pub fn target_key(&self) -> (&str, &str) {
        (self.device.as_str(), self.instance_id.as_str())
    }
}

/// One ranked entry inside a [`ComputePolicy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyTier {
    /// Lower numbers represent higher preference (`0` is primary).
    pub priority: u16,
    /// Concrete target configuration for this tier.
    pub target: ComputeTarget,
    /// If `true`, skip unless already pinned as `current_target`.
    pub opt_in_only: bool,
}

/// Ordered cross-provider fallback chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputePolicy {
    /// Stable policy identifier.
    pub id: String,
    /// Human-readable policy label.
    pub label: String,
    /// Ordered priority tiers spanning one or more drivers.
    pub tiers: Vec<PolicyTier>,
    /// Maximum cooldown backoff ceiling in milliseconds.
    pub max_cooldown_ms: i64,
    /// Whether a session may fall back across incompatible `continuation_family` drivers.
    pub allow_cross_provider_handoff: bool,
}

/// Explicit `ReBAC` compute grant hydrated by the coordinator for the requesting Space.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SpaceComputeGrant {
    /// Space identifier holding the compute grant.
    pub space_id: i64,
    /// Permitted device identifier.
    pub device: String,
    /// Permitted provider instance identifier on `device`.
    pub instance_id: String,
}

/// Authoritative execution instruction sent from the coordinator to a thin stateless runner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeDirective {
    /// Unique identifier for audit logs and session reconciliation.
    pub directive_id: String,
    /// Requesting Space identifier.
    pub space_id: i64,
    /// Team Lead or stateless Task Worker requesting execution.
    pub actor: ActorKind,
    /// Exact target selected by [`select_compute`](crate::router::select_compute).
    pub target: ComputeTarget,
    /// Optional monotonic fencing token for single-writer task safety.
    pub fence_token: Option<u64>,
    /// Optional swarm budget enforced on the runner and server gates.
    pub swarm_budget: Option<SwarmBudget>,
    /// When `true`, the runner must execute this exact target or refuse without local fallback.
    pub strict_directive: bool,
}

impl ComputeDirective {
    /// Builds an authoritative [`ComputeDirective`] from a [`ComputeDecision`](crate::router::ComputeDecision).
    pub fn from_decision(
        directive_id: impl Into<String>,
        space_id: i64,
        actor: ActorKind,
        decision: &crate::router::ComputeDecision,
        fence_token: Option<u64>,
        single_token_budget: u64,
        strict_directive: bool,
    ) -> Self {
        let swarm_budget = decision
            .swarm
            .as_ref()
            .map(|swarm| SwarmBudget::from_decision(swarm, single_token_budget));
        Self {
            directive_id: directive_id.into(),
            space_id,
            actor,
            target: decision.selected.clone(),
            fence_token,
            swarm_budget,
            strict_directive,
        }
    }
}
