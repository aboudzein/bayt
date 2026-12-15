//! Property-based (`proptest`) distributed-systems laws for `opensecond-fleet`:
//! 1. Phi monotonicity (`dt2 >= dt1 => phi(dt2) >= phi(dt1) >= 0.0`)
//! 2. Hysteresis deadband stability (oscillations strictly inside band never flip state)
//! 3. Admission exclusivity (only `NodeState::Ready` accepts new placements)
//! 4. Hard-requirement soundness (chosen node always satisfies tags + RAM/VRAM/disk)
//! 5. Offline handoff completeness (crossing `offline_threshold` emits `NodeOffline` listing all active workloads)
//! 6. Reconnect backoff bounds & overflow safety (for all `attempt: u32` and all valid configs)
//! 7. Placement determinism (invariant to input node slice permutation)
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::collections::BTreeSet;

use opensecond_fleet::{
    AdmissionState, CapabilityTag, EwmaMetrics, FleetEvent, GIB, HysteresisThresholds, NodeId,
    NodeRecord, NodeState, PhiConfig, PhiDetector, PlacementError, PressureReason, ReconnectConfig,
    RejectionReason, TelemetrySample, WorkloadId, WorkloadRequirements, evaluate_admission,
    phi_from_stats, place_workload, reconcile_node, reconnect_delay_ms,
};
use proptest::prelude::*;

#[allow(
    clippy::cast_precision_loss,
    reason = "proptest property ranges fit within f64 precision"
)]
const fn u64_to_f64(value: u64) -> f64 {
    value as f64
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "bounded non-negative test offsets fit within u64"
)]
const fn f64_to_u64(value: f64) -> u64 {
    value as u64
}

fn lerp_u64(lo: u64, hi: u64, fraction: f64) -> u64 {
    f64_to_u64((u64_to_f64(lo) + u64_to_f64(hi - lo) * fraction).round())
}

fn arb_node_id() -> impl Strategy<Value = NodeId> {
    "node-[a-z0-9]{1,8}".prop_map(|s| NodeId::new(s).unwrap())
}

fn arb_workload_id() -> impl Strategy<Value = WorkloadId> {
    "job:[0-9]{1,5}".prop_map(|s| WorkloadId::new(s).unwrap())
}

fn arb_tag() -> impl Strategy<Value = CapabilityTag> {
    prop_oneof![
        Just(CapabilityTag::new("linux").unwrap()),
        Just(CapabilityTag::new("macos").unwrap()),
        Just(CapabilityTag::new("xcode").unwrap()),
        Just(CapabilityTag::new("gpu:rtx5090").unwrap()),
        Just(CapabilityTag::new("browser").unwrap()),
    ]
}

fn arb_phi_config() -> impl Strategy<Value = PhiConfig> {
    (
        1_usize..=32,
        10.0_f64..=2_000.0,
        0.0_f64..=5_000.0,
        1.0_f64..=10.0,
        1.0_f64..=10.0,
    )
        .prop_map(|(win, min_std, pause, suspect, delta)| {
            PhiConfig::new(win, min_std, pause, suspect, suspect + delta).unwrap()
        })
}

fn arb_thresholds() -> impl Strategy<Value = HysteresisThresholds> {
    (
        (0.10_f64..=0.60, 0.05_f64..=0.35),
        (0.05_f64..=0.40, 0.05_f64..=0.35),
        (0.05_f64..=0.40, 0.05_f64..=0.35),
        (0.05_f64..=0.40, 0.05_f64..=0.35),
        (1_u64..=16, 1_u64..=16),
        (5_u64..=40, 2_u64..=30),
        (1_u64..=8, 1_u64..=8),
        (10.0_f64..=40.0, 5.0_f64..=30.0),
    )
        .prop_map(
            |(
                (rec_cpu, d_cpu),
                (rec_cpsi, d_cpsi),
                (rec_mpsi, d_mpsi),
                (rec_ipsi, d_ipsi),
                (ent_ram, d_ram),
                (ent_disk, d_disk),
                (ent_cap, d_cap),
                (ent_bat, d_bat),
            )| {
                let thresholds = HysteresisThresholds {
                    recover_cpu_usage: rec_cpu,
                    enter_cpu_usage: (rec_cpu + d_cpu).min(0.99),
                    recover_cpu_psi: rec_cpsi,
                    enter_cpu_psi: (rec_cpsi + d_cpsi).min(0.99),
                    recover_mem_psi: rec_mpsi,
                    enter_mem_psi: (rec_mpsi + d_mpsi).min(0.99),
                    recover_io_psi: rec_ipsi,
                    enter_io_psi: (rec_ipsi + d_ipsi).min(0.99),
                    enter_min_ram_bytes: ent_ram * GIB,
                    recover_min_ram_bytes: (ent_ram + d_ram) * GIB,
                    enter_min_disk_bytes: ent_disk * GIB,
                    recover_min_disk_bytes: (ent_disk + d_disk) * GIB,
                    enter_min_cap_headroom_bytes: ent_cap * GIB,
                    recover_min_cap_headroom_bytes: (ent_cap + d_cap) * GIB,
                    enter_battery_percent: ent_bat,
                    recover_battery_percent: (ent_bat + d_bat).min(95.0),
                };
                thresholds.validate().unwrap();
                thresholds
            },
        )
}

fn build_node_in_state(
    id: NodeId,
    target: u8,
    tags: BTreeSet<CapabilityTag>,
    ram_gib: u64,
    vram_gib: u64,
    disk_gib: u64,
) -> NodeRecord {
    let cfg = PhiConfig::new(8, 200.0, 500.0, 6.0, 10.0).unwrap();
    let thresholds = HysteresisThresholds::default();
    let mut node = NodeRecord::new(id, tags, cfg, 1.0, thresholds).unwrap();
    if target == 0 {
        // Joining (no heartbeats yet).
        return node;
    }

    let healthy = TelemetrySample {
        cpu_usage: Some(0.20),
        cpu_psi: Some(0.02),
        mem_psi: Some(0.02),
        io_psi: Some(0.02),
        ram_available_bytes: Some(ram_gib.max(8) * GIB),
        ram_total_bytes: Some((ram_gib.max(8) + 8) * GIB),
        disk_free_bytes: Some(disk_gib.max(30) * GIB),
        disk_total_bytes: Some((disk_gib.max(30) + 50) * GIB),
        gpu_util: Some(0.10),
        vram_free_bytes: Some(vram_gib * GIB),
        vram_total_bytes: Some((vram_gib + 4) * GIB),
        battery_percent: Some(90.0),
        battery_plugged: Some(true),
        active_sessions: Some(0),
        mem_cap_headroom_bytes: Some(8 * GIB),
    };

    for step in 1..=5_u64 {
        node.record_heartbeat(step * 10_000, Some(healthy.clone()))
            .unwrap();
    }

    match target % 7 {
        1 => {
            // Ready with exact tested telemetry resources.
            let sample = TelemetrySample {
                cpu_usage: Some(0.20),
                ram_available_bytes: Some(ram_gib * GIB),
                ram_total_bytes: Some((ram_gib.max(8) + 8) * GIB),
                disk_free_bytes: Some(disk_gib * GIB),
                disk_total_bytes: Some((disk_gib.max(30) + 50) * GIB),
                vram_free_bytes: Some(vram_gib * GIB),
                vram_total_bytes: Some((vram_gib + 4) * GIB),
                ..healthy
            };
            if ram_gib > 4 && disk_gib > 15 {
                node.record_heartbeat(60_000, Some(sample)).unwrap();
            }
        }
        2 => {
            // Pressured via high CPU.
            let hot = TelemetrySample {
                cpu_usage: Some(0.95),
                ..healthy
            };
            node.record_heartbeat(60_000, Some(hot)).unwrap();
        }
        3 => {
            // Draining (assign a workload then drain).
            node.assign_workload(WorkloadId::new("job:draining").unwrap())
                .unwrap();
            node.drain(55_000);
        }
        4 => {
            // Cordoned.
            node.cordon(55_000);
        }
        5 => {
            // Suspect: advance just enough past mean + pause for z in [5.5, 6.4] -> phi in [6, 10).
            // With mean=10_000, pause=500, std_dev=200 => z=5.5 is at dt=11_600ms (phi ~= 7.42).
            reconcile_node(&mut node, 50_000 + 11_600).unwrap();
        }
        _ => {
            // Offline: advance far past offline_threshold.
            reconcile_node(&mut node, 50_000 + 25_000).unwrap();
        }
    }
    node
}

proptest! {
    // Law 1: Phi monotonicity (dt2 >= dt1 => phi2 >= phi1 >= 0.0).
    #[test]
    fn law_1_phi_monotonicity(
        cfg in arb_phi_config(),
        deltas in prop::collection::vec(100_u64..=30_000, 1..=15),
        dt1 in 0_u64..=300_000,
        extra in 0_u64..=300_000,
        mean in 100.0_f64..=30_000.0,
        std_dev in 10.0_f64..=5_000.0,
        pause in 0.0_f64..=5_000.0,
    ) {
        let mut detector = PhiDetector::new(cfg).unwrap();
        let mut ts = 1_000_u64;
        detector.record_heartbeat(ts).unwrap();
        for dt in deltas {
            ts += dt;
            detector.record_heartbeat(ts).unwrap();
        }
        let phi1 = detector.phi(ts + dt1);
        let phi2 = detector.phi(ts + dt1 + extra);
        prop_assert!(phi1 >= 0.0);
        prop_assert!(phi2 >= phi1, "phi regressed: {phi1} -> {phi2}");

        let f1 = u64_to_f64(dt1);
        let f2 = u64_to_f64(dt1 + extra);
        let s1 = phi_from_stats(f1, mean, std_dev, pause);
        let s2 = phi_from_stats(f2, mean, std_dev, pause);
        prop_assert!(s1 >= 0.0);
        prop_assert!(s2 >= s1, "phi_from_stats regressed: {s1} -> {s2}");
    }

    // Law 2: Hysteresis deadband stability (strict interior oscillations never flip state).
    #[test]
    fn law_2_hysteresis_deadband_stability(
        thresholds in arb_thresholds(),
        alpha in 0.1_f64..=1.0,
        fractions in prop::collection::vec(0.15_f64..=0.85, 1..=12),
    ) {
        let lerp = |lo: f64, hi: f64, f: f64| lo + (hi - lo) * f;

        let mut ewma_admit = EwmaMetrics::new(alpha).unwrap();
        let mut state_admit = AdmissionState::Admit;

        let mut ewma_pressured = EwmaMetrics::new(alpha).unwrap();
        let initial_latched = BTreeSet::from([
            PressureReason::CpuUsage,
            PressureReason::CpuPsi,
            PressureReason::MemPsi,
            PressureReason::IoPsi,
            PressureReason::LowRam,
            PressureReason::LowDisk,
            PressureReason::LowCapHeadroom,
            PressureReason::LowBatteryUnplugged,
        ]);
        let mut state_pressured = AdmissionState::Pressured {
            reasons: initial_latched.clone(),
        };

        for f in fractions {
            let sample = TelemetrySample {
                cpu_usage: Some(lerp(thresholds.recover_cpu_usage, thresholds.enter_cpu_usage, f)),
                cpu_psi: Some(lerp(thresholds.recover_cpu_psi, thresholds.enter_cpu_psi, f)),
                mem_psi: Some(lerp(thresholds.recover_mem_psi, thresholds.enter_mem_psi, f)),
                io_psi: Some(lerp(thresholds.recover_io_psi, thresholds.enter_io_psi, f)),
                ram_available_bytes: Some(lerp_u64(
                    thresholds.enter_min_ram_bytes,
                    thresholds.recover_min_ram_bytes,
                    f,
                )),
                disk_free_bytes: Some(lerp_u64(
                    thresholds.enter_min_disk_bytes,
                    thresholds.recover_min_disk_bytes,
                    f,
                )),
                mem_cap_headroom_bytes: Some(lerp_u64(
                    thresholds.enter_min_cap_headroom_bytes,
                    thresholds.recover_min_cap_headroom_bytes,
                    f,
                )),
                battery_percent: Some(lerp(
                    thresholds.enter_battery_percent,
                    thresholds.recover_battery_percent,
                    f,
                )),
                battery_plugged: Some(false),
                ..TelemetrySample::default()
            };

            ewma_admit.update(&sample).unwrap();
            state_admit = evaluate_admission(&state_admit, &ewma_admit, &thresholds).unwrap();
            prop_assert_eq!(&state_admit, &AdmissionState::Admit);

            ewma_pressured.update(&sample).unwrap();
            state_pressured =
                evaluate_admission(&state_pressured, &ewma_pressured, &thresholds).unwrap();
            prop_assert_eq!(state_pressured.reasons(), Some(&initial_latched));
        }
    }

    // Law 3: Admission exclusivity (only Ready accepts new placements).
    #[test]
    fn law_3_admission_exclusivity(
        variants in prop::collection::vec(0_u8..=6, 1..=8),
    ) {
        let mut nodes = Vec::new();
        for (idx, variant) in variants.into_iter().enumerate() {
            let id = NodeId::new(format!("node-{idx}")).unwrap();
            let node = build_node_in_state(
                id,
                variant,
                BTreeSet::from([CapabilityTag::new("linux").unwrap()]),
                32,
                16,
                200,
            );
            prop_assert_eq!(node.accepts_new_work(), node.state() == NodeState::Ready);
            nodes.push(node);
        }

        let req = WorkloadRequirements::default();
        match place_workload(&nodes, &req) {
            Ok(outcome) => {
                for cand in &outcome.candidates {
                    let node = nodes.iter().find(|n| n.node_id() == &cand.node_id).unwrap();
                    prop_assert_eq!(node.state(), NodeState::Ready);
                }
                for rej in &outcome.rejections {
                    let node = nodes.iter().find(|n| n.node_id() == &rej.node_id).unwrap();
                    prop_assert_ne!(node.state(), NodeState::Ready);
                    let has_not_ready = rej
                        .reasons
                        .iter()
                        .any(|r| matches!(r, RejectionReason::NotReady { .. }));
                    prop_assert!(has_not_ready, "expected NotReady rejection");
                }
            }
            Err(PlacementError::NoEligibleNode { rejections }) => {
                prop_assert_eq!(rejections.len(), nodes.len());
                for node in &nodes {
                    prop_assert_ne!(node.state(), NodeState::Ready);
                }
            }
            Err(other) => prop_assert!(false, "unexpected placement error: {other}"),
        }
    }

    // Law 4: Hard-requirement soundness.
    #[test]
    fn law_4_hard_requirement_soundness(
        specs in prop::collection::vec(
            (
                0_u8..=6,
                prop::collection::btree_set(arb_tag(), 0..=4),
                0_u64..=64,
                0_u64..=32,
                0_u64..=300,
            ),
            1..=8,
        ),
        req_tags in prop::collection::btree_set(arb_tag(), 0..=3),
        min_ram_gib in 0_u64..=32,
        min_vram_gib in 0_u64..=24,
        min_disk_gib in 0_u64..=100,
        pref_idx in proptest::option::of(0_usize..8),
    ) {
        let mut nodes = Vec::new();
        for (idx, (variant, tags, ram, vram, disk)) in specs.into_iter().enumerate() {
            let id = NodeId::new(format!("fleet-{idx}")).unwrap();
            // Ensure Ready variant uses arbitrary ram/disk if variant==1.
            let mut node = build_node_in_state(id, variant, tags, ram.max(8), vram, disk.max(30));
            if variant == 1 {
                // Inject exact requested ram/vram/disk via a fresh node when below Ready floors.
                let sample = TelemetrySample {
                    cpu_usage: Some(0.2),
                    ram_available_bytes: Some(ram.max(6) * GIB),
                    ram_total_bytes: Some(128 * GIB),
                    disk_free_bytes: Some(disk.max(20) * GIB),
                    disk_total_bytes: Some(500 * GIB),
                    vram_free_bytes: Some(vram * GIB),
                    vram_total_bytes: Some(64 * GIB),
                    ..TelemetrySample::default()
                };
                node.record_heartbeat(70_000, Some(sample)).unwrap();
            }
            nodes.push(node);
        }

        let preferred_node = pref_idx
            .and_then(|i| nodes.get(i))
            .map(|n| n.node_id().clone());
        let req = WorkloadRequirements {
            required_tags: req_tags.clone(),
            min_ram_bytes: min_ram_gib * GIB,
            min_vram_bytes: min_vram_gib * GIB,
            min_disk_bytes: min_disk_gib * GIB,
            preferred_node,
        };

        match place_workload(&nodes, &req) {
            Ok(outcome) => {
                prop_assert_eq!(outcome.candidates.len() + outcome.rejections.len(), nodes.len());
                let chosen = nodes
                    .iter()
                    .find(|n| n.node_id() == &outcome.chosen.node_id)
                    .unwrap();
                prop_assert_eq!(chosen.state(), NodeState::Ready);
                for tag in &req_tags {
                    prop_assert!(chosen.capabilities().contains(tag));
                }
                let tel = chosen.latest_telemetry().unwrap();
                if req.min_ram_bytes > 0 {
                    prop_assert!(tel.ram_available_bytes.unwrap() >= req.min_ram_bytes);
                }
                if req.min_vram_bytes > 0 {
                    prop_assert!(tel.vram_free_bytes.unwrap() >= req.min_vram_bytes);
                }
                if req.min_disk_bytes > 0 {
                    prop_assert!(tel.disk_free_bytes.unwrap() >= req.min_disk_bytes);
                }
            }
            Err(PlacementError::NoEligibleNode { rejections }) => {
                prop_assert_eq!(rejections.len(), nodes.len());
                for rej in &rejections {
                    prop_assert!(!rej.reasons.is_empty());
                }
            }
            Err(other) => prop_assert!(false, "unexpected error: {other}"),
        }
    }

    // Law 5: Offline handoff completeness.
    #[test]
    fn law_5_offline_handoff_completeness(
        node_id in arb_node_id(),
        cfg in arb_phi_config(),
        deltas in prop::collection::vec(100_u64..=20_000, 1..=8),
        workloads in prop::collection::btree_set(arb_workload_id(), 0..=10),
    ) {
        let mut node = NodeRecord::new(
            node_id.clone(),
            BTreeSet::from([CapabilityTag::new("linux").unwrap()]),
            cfg,
            1.0,
            HysteresisThresholds::default(),
        )
        .unwrap();

        let healthy = TelemetrySample {
            cpu_usage: Some(0.20),
            ram_available_bytes: Some(32 * GIB),
            disk_free_bytes: Some(200 * GIB),
            ..TelemetrySample::default()
        };
        let mut ts = 1_000_u64;
        for dt in deltas {
            ts += dt;
            node.record_heartbeat(ts, Some(healthy.clone())).unwrap();
        }
        for wid in &workloads {
            node.assign_workload(wid.clone()).unwrap();
        }

        // Advance well past offline_threshold using current detector statistics.
        let (mean, std_dev) = node.phi().effective_stats().unwrap();
        let jump_ms = f64_to_u64((mean + cfg.acceptable_pause_ms + 50.0 * std_dev).ceil());
        let events = reconcile_node(&mut node, ts + jump_ms).unwrap();

        prop_assert_eq!(node.state(), NodeState::Offline);
        let offline_events: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                FleetEvent::NodeOffline {
                    node_id: id,
                    phi,
                    stranded_workloads,
                } => Some((id, *phi, stranded_workloads)),
                _ => None,
            })
            .collect();
        prop_assert_eq!(offline_events.len(), 1);
        let (ev_id, ev_phi, stranded) = offline_events[0];
        prop_assert_eq!(ev_id, &node_id);
        prop_assert!(ev_phi >= cfg.offline_threshold);
        let expected_sorted: Vec<_> = workloads.into_iter().collect();
        prop_assert_eq!(stranded, &expected_sorted);
    }

    // Law 6: Reconnect backoff bounds & overflow safety across all attempt: u32.
    #[test]
    fn law_6_reconnect_backoff_bounds_and_overflow_safety(
        node_id in arb_node_id(),
        base in 1_u64..=100_000,
        extra in 0_u64..=1_000_000,
        mult in 1_u32..=8,
        use_u64_max in any::<bool>(),
        attempt in any::<u32>(),
    ) {
        let max_delay = if use_u64_max { u64::MAX } else { base.saturating_add(extra) };
        let cfg = ReconnectConfig::new(base, max_delay, mult).unwrap();

        for test_attempt in [0, attempt, u32::MAX] {
            let cap = cfg.raw_backoff_ms(test_attempt).unwrap();
            let (lo, hi) = cfg.jitter_bounds_ms(test_attempt).unwrap();
            let d1 = reconnect_delay_ms(&cfg, &node_id, test_attempt).unwrap();
            let d2 = reconnect_delay_ms(&cfg, &node_id, test_attempt).unwrap();
            prop_assert_eq!(d1, d2);
            prop_assert_eq!(hi, cap);
            prop_assert!(cap >= base && cap <= max_delay);
            prop_assert!(d1 >= lo && d1 <= hi);
        }
    }

    // Law 7: Placement determinism under arbitrary node order permutations.
    #[test]
    fn law_7_placement_determinism(
        specs in prop::collection::vec(
            (
                0_u8..=6,
                prop::collection::btree_set(arb_tag(), 0..=4),
                4_u64..=64,
                0_u64..=32,
                15_u64..=300,
            ),
            1..=8,
        ),
        req_tags in prop::collection::btree_set(arb_tag(), 0..=2),
        min_ram_gib in 0_u64..=32,
        min_vram_gib in 0_u64..=16,
        min_disk_gib in 0_u64..=100,
        perm_seed in 0_usize..100,
    ) {
        let mut nodes = Vec::new();
        for (idx, (variant, tags, ram, vram, disk)) in specs.into_iter().enumerate() {
            let id = NodeId::new(format!("det-{idx}")).unwrap();
            nodes.push(build_node_in_state(id, variant, tags, ram, vram, disk));
        }

        let mut rotated = nodes.clone();
        let rot = perm_seed % rotated.len();
        rotated.rotate_left(rot);
        if perm_seed % 2 == 1 {
            rotated.reverse();
        }

        let req = WorkloadRequirements {
            required_tags: req_tags,
            min_ram_bytes: min_ram_gib * GIB,
            min_vram_bytes: min_vram_gib * GIB,
            min_disk_bytes: min_disk_gib * GIB,
            preferred_node: nodes.first().map(|n| n.node_id().clone()),
        };

        let out_a = place_workload(&nodes, &req);
        let out_b = place_workload(&rotated, &req);
        prop_assert_eq!(out_a, out_b);
    }
}
