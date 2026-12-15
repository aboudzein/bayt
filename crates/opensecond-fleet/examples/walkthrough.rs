//! Concrete step-by-step walkthrough of a 3-node `opensecond-fleet` cluster:
//! `linux-pc` (LAN), `macbook-m4` (jittery Wi-Fi), and `workstation-5090` (GPU).
//!
//! Run with `cargo run -p opensecond-fleet --example walkthrough`.

use std::collections::BTreeSet;
use std::error::Error;

use opensecond_fleet::{
    CapabilityTag, DEFAULT_EWMA_ALPHA, FleetEvent, GIB, HysteresisThresholds, NodeId, NodeRecord,
    NodeState, PhiConfig, ReconnectConfig, TelemetrySample, WorkloadId, WorkloadRequirements,
    place_workload, reconcile_node, reconnect_delay_ms,
};

fn main() -> Result<(), Box<dyn Error>> {
    println!("=== opensecond-fleet 3-node cluster walkthrough ===");

    let phi_cfg = PhiConfig::default();
    let thresholds = HysteresisThresholds::default();

    let mut linux_pc = NodeRecord::new(
        NodeId::new("linux-pc")?,
        tags(&["linux", "browser"])?,
        phi_cfg,
        DEFAULT_EWMA_ALPHA,
        thresholds,
    )?;
    let mut macbook_m4 = NodeRecord::new(
        NodeId::new("macbook-m4")?,
        tags(&["macos", "xcode", "browser"])?,
        phi_cfg,
        DEFAULT_EWMA_ALPHA,
        thresholds,
    )?;
    let mut workstation_5090 = NodeRecord::new(
        NodeId::new("workstation-5090")?,
        tags(&["linux", "gpu:rtx5090"])?,
        phi_cfg,
        DEFAULT_EWMA_ALPHA,
        thresholds,
    )?;

    let t_ms = act_1_lan_vs_wifi_heartbeats(&mut linux_pc, &mut macbook_m4, &mut workstation_5090)?;
    let linux_last_ms = act_2_ewma_and_hysteresis_burst(&mut linux_pc, t_ms)?;
    act_3_mac_unplugs_and_drains(&mut macbook_m4, linux_last_ms)?;
    act_4_gpu_placement(&linux_pc, &macbook_m4, &workstation_5090)?;
    act_5_linux_offline_handoff(&mut linux_pc, linux_last_ms)?;
    act_6_reconnect_backoff(linux_pc.node_id())?;

    println!("\nWalkthrough passed.");
    Ok(())
}

fn act_1_lan_vs_wifi_heartbeats(
    linux_pc: &mut NodeRecord,
    macbook_m4: &mut NodeRecord,
    workstation_5090: &mut NodeRecord,
) -> Result<u64, Box<dyn Error>> {
    let linux_base = TelemetrySample {
        cpu_usage: Some(0.20),
        cpu_psi: Some(0.02),
        mem_psi: Some(0.01),
        ram_available_bytes: Some(32 * GIB),
        ram_total_bytes: Some(64 * GIB),
        disk_free_bytes: Some(300 * GIB),
        disk_total_bytes: Some(1_000 * GIB),
        ..TelemetrySample::default()
    };
    let mac_base = TelemetrySample {
        cpu_usage: Some(0.18),
        ram_available_bytes: Some(24 * GIB),
        ram_total_bytes: Some(36 * GIB),
        disk_free_bytes: Some(240 * GIB),
        disk_total_bytes: Some(1_000 * GIB),
        battery_percent: Some(92.0),
        battery_plugged: Some(true),
        ..TelemetrySample::default()
    };
    let gpu_base = TelemetrySample {
        cpu_usage: Some(0.15),
        ram_available_bytes: Some(96 * GIB),
        ram_total_bytes: Some(128 * GIB),
        disk_free_bytes: Some(800 * GIB),
        disk_total_bytes: Some(2_000 * GIB),
        gpu_util: Some(0.08),
        vram_free_bytes: Some(30 * GIB),
        vram_total_bytes: Some(32 * GIB),
        ..TelemetrySample::default()
    };

    let wifi_deltas = [17_000_u64, 23_000, 17_000, 23_000, 17_000, 23_000];
    let mut lan_ts = 20_000_u64;
    let mut wifi_ts = 20_000_u64;

    linux_pc.record_heartbeat(lan_ts, Some(linux_base.clone()))?;
    workstation_5090.record_heartbeat(lan_ts, Some(gpu_base.clone()))?;
    macbook_m4.record_heartbeat(wifi_ts, Some(mac_base.clone()))?;

    for dt in wifi_deltas {
        lan_ts += 20_000;
        wifi_ts += dt;
        linux_pc.record_heartbeat(lan_ts, Some(linux_base.clone()))?;
        workstation_5090.record_heartbeat(lan_ts, Some(gpu_base.clone()))?;
        macbook_m4.record_heartbeat(wifi_ts, Some(mac_base.clone()))?;
    }

    // Both end at t = 140_000 ms; check suspicion at +26_000 ms silence.
    let probe_ms = lan_ts + 26_000;
    println!("\n1. LAN vs jittery Wi-Fi heartbeat distributions (at +26s silence):");
    println!(
        "   linux-pc (LAN):   mean={:.0} ms, std_dev={:.0} ms -> phi({probe_ms})={:.2} ({})",
        linux_pc.phi().mean_ms().unwrap_or(0.0),
        linux_pc.phi().std_dev_ms().unwrap_or(0.0),
        linux_pc.phi().phi(probe_ms),
        linux_pc.phi().liveness(probe_ms).as_str(),
    );
    println!(
        "   macbook-m4 (Wi-Fi): mean={:.0} ms, std_dev={:.0} ms -> phi({probe_ms})={:.2} ({})",
        macbook_m4.phi().mean_ms().unwrap_or(0.0),
        macbook_m4.phi().std_dev_ms().unwrap_or(0.0),
        macbook_m4.phi().phi(probe_ms),
        macbook_m4.phi().liveness(probe_ms).as_str(),
    );
    assert_eq!(linux_pc.state(), NodeState::Ready);
    assert_eq!(macbook_m4.state(), NodeState::Ready);
    assert_eq!(workstation_5090.state(), NodeState::Ready);
    Ok(lan_ts)
}

fn act_2_ewma_and_hysteresis_burst(
    linux_pc: &mut NodeRecord,
    mut t_ms: u64,
) -> Result<u64, Box<dyn Error>> {
    println!("\n2. Transient CPU burst absorbed by EWMA + Schmitt-trigger hysteresis:");
    t_ms += 20_000;
    linux_pc.record_heartbeat(
        t_ms,
        Some(TelemetrySample {
            cpu_usage: Some(0.98),
            ..TelemetrySample::default()
        }),
    )?;
    println!(
        "   after 1st 98% burst: ewma_cpu={:.3}, state={}",
        linux_pc.ewma().cpu_usage.unwrap_or(0.0),
        linux_pc.state().as_str()
    );
    assert_eq!(linux_pc.state(), NodeState::Ready);

    // Sustained saturation pushes EWMA past enter_cpu_usage (0.85) -> Pressured.
    for step in 2..=6 {
        t_ms += 20_000;
        linux_pc.record_heartbeat(
            t_ms,
            Some(TelemetrySample {
                cpu_usage: Some(0.98),
                ..TelemetrySample::default()
            }),
        )?;
        println!(
            "   sustained step {step}: ewma_cpu={:.3}, state={}",
            linux_pc.ewma().cpu_usage.unwrap_or(0.0),
            linux_pc.state().as_str()
        );
    }
    assert_eq!(linux_pc.state(), NodeState::Pressured);

    // Dropping raw CPU to 0.72 puts EWMA inside deadband (0.70, 0.85): remains Pressured.
    for _ in 0..4 {
        t_ms += 20_000;
        linux_pc.record_heartbeat(
            t_ms,
            Some(TelemetrySample {
                cpu_usage: Some(0.72),
                ..TelemetrySample::default()
            }),
        )?;
    }
    println!(
        "   settled into deadband: ewma_cpu={:.3}, state={} (no oscillation!)",
        linux_pc.ewma().cpu_usage.unwrap_or(0.0),
        linux_pc.state().as_str()
    );
    assert_eq!(linux_pc.state(), NodeState::Pressured);

    // Lowering load further brings EWMA <= recover_cpu_usage (0.70) -> recovers to Ready.
    for _ in 0..3 {
        t_ms += 20_000;
        linux_pc.record_heartbeat(
            t_ms,
            Some(TelemetrySample {
                cpu_usage: Some(0.25),
                ..TelemetrySample::default()
            }),
        )?;
    }
    println!(
        "   load subsided below 0.70: ewma_cpu={:.3}, state={}",
        linux_pc.ewma().cpu_usage.unwrap_or(0.0),
        linux_pc.state().as_str()
    );
    assert_eq!(linux_pc.state(), NodeState::Ready);

    // Assign two durable workloads onto linux-pc while Ready.
    linux_pc.assign_workload(WorkloadId::new("task:5599/browser-crawl")?)?;
    linux_pc.assign_workload(WorkloadId::new("task:5599/index-docs")?)?;
    Ok(t_ms)
}

fn act_3_mac_unplugs_and_drains(
    macbook_m4: &mut NodeRecord,
    t_ms: u64,
) -> Result<u64, Box<dyn Error>> {
    macbook_m4.assign_workload(WorkloadId::new("task:5599/ios-archive")?)?;
    let next_ms = t_ms;
    let evs = macbook_m4.record_heartbeat(
        next_ms,
        Some(TelemetrySample {
            battery_percent: Some(15.0),
            battery_plugged: Some(false),
            ..TelemetrySample::default()
        }),
    )?;
    println!("\n3. macbook-m4 unplugs at 15% battery -> enters Pressured then Draining:");
    println!(
        "   battery_pressure_events={:?}, state_after_unplug={}",
        evs,
        macbook_m4.state().as_str()
    );
    assert_eq!(macbook_m4.state(), NodeState::Pressured);

    let drain_evs = macbook_m4.drain(next_ms + 500);
    println!(
        "   drain triggered with 1 active workload -> state={}, events={:?}",
        macbook_m4.state().as_str(),
        drain_evs
    );
    assert_eq!(macbook_m4.state(), NodeState::Draining);
    Ok(next_ms + 500)
}

fn act_4_gpu_placement(
    linux_pc: &NodeRecord,
    macbook_m4: &NodeRecord,
    workstation_5090: &NodeRecord,
) -> Result<(), Box<dyn Error>> {
    let req = WorkloadRequirements {
        required_tags: tags(&["linux", "gpu:rtx5090"])?,
        min_ram_bytes: 16 * GIB,
        min_vram_bytes: 24 * GIB,
        min_disk_bytes: 100 * GIB,
        preferred_node: Some(linux_pc.node_id().clone()),
    };
    let fleet = [
        linux_pc.clone(),
        macbook_m4.clone(),
        workstation_5090.clone(),
    ];
    let outcome = place_workload(&fleet, &req)?;

    println!("\n4. Capability-aware GPU placement (24 GiB VRAM + gpu:rtx5090):");
    println!(
        "   chosen={} (score={:.4}, preferred={})",
        outcome.chosen.node_id, outcome.chosen.score, outcome.chosen.preferred
    );
    for rej in &outcome.rejections {
        println!("   rejected {}: {:?}", rej.node_id, rej.reasons);
    }
    assert_eq!(outcome.chosen.node_id.as_str(), "workstation-5090");
    assert_eq!(outcome.rejections.len(), 2);
    Ok(())
}

fn act_5_linux_offline_handoff(
    linux_pc: &mut NodeRecord,
    last_ms: u64,
) -> Result<(), Box<dyn Error>> {
    println!(
        "\n5. linux-pc drops off network -> Suspect -> Offline handoff into opensecond-durable:"
    );
    let suspect_ms = last_ms + 26_000;
    let evs_suspect = reconcile_node(linux_pc, suspect_ms)?;
    println!(
        "   at +26s: phi={:.2}, state={}, events={:?}",
        linux_pc.phi().phi(suspect_ms),
        linux_pc.state().as_str(),
        evs_suspect
    );
    assert_eq!(linux_pc.state(), NodeState::Suspect);

    let offline_ms = last_ms + 28_000;
    let evs_offline = reconcile_node(linux_pc, offline_ms)?;
    println!(
        "   at +28s: phi={:.2}, state={}, events={:?}",
        linux_pc.phi().phi(offline_ms),
        linux_pc.state().as_str(),
        evs_offline
    );
    assert_eq!(linux_pc.state(), NodeState::Offline);
    assert!(evs_offline.iter().any(|ev| matches!(
        ev,
        FleetEvent::NodeOffline {
            stranded_workloads,
            ..
        } if stranded_workloads.len() == 2
    )));
    Ok(())
}

fn act_6_reconnect_backoff(node_id: &NodeId) -> Result<(), Box<dyn Error>> {
    let cfg = ReconnectConfig::default();
    println!("\n6. Deterministic SHA-256 reconnect schedule for {node_id}:");
    for attempt in [0_u32, 1, 2, 3, 6, 10, u32::MAX] {
        let (lo, hi) = cfg.jitter_bounds_ms(attempt)?;
        let delay = reconnect_delay_ms(&cfg, node_id, attempt)?;
        println!("   attempt={attempt:<10} bounds=[{lo:>5}, {hi:>5}] ms -> delay={delay:>5} ms");
    }
    Ok(())
}

fn tags(items: &[&str]) -> Result<BTreeSet<CapabilityTag>, Box<dyn Error>> {
    let mut set = BTreeSet::new();
    for item in items {
        set.insert(CapabilityTag::new(item)?);
    }
    Ok(set)
}
