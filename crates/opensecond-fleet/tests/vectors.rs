//! Golden test vector verification locking `erfc` and `phi(now_ms)` against Python
//! `math.erfc`, EWMA trajectories, Schmitt-trigger hysteresis transitions, deterministic
//! SHA-256 reconnect backoff delays, and canonical `ContentDigest` framing.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use opensecond_fleet::{
    AdmissionState, CONTENT_DIGEST_TAG, ContentDigest, EwmaMetrics, HysteresisThresholds, NodeId,
    PhiConfig, PhiDetector, RECONNECT_JITTER_TAG, ReconnectConfig, TelemetrySample, erfc,
    evaluate_admission, reconnect_delay_ms,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct GoldenFile {
    content_digests: ContentDigestSection,
    erfc_cases: Vec<ErfcCase>,
    phi_scenarios: Vec<PhiScenario>,
    ewma_trajectory: EwmaTrajectory,
    hysteresis_trajectory: Vec<HysteresisStep>,
    reconnect_backoff: ReconnectSection,
}

#[derive(Deserialize)]
struct ContentDigestSection {
    input_ascii: String,
    sha256_raw: String,
    tagged_default: String,
    custom_tag: String,
    tagged_custom: String,
}

#[derive(Deserialize)]
struct ErfcCase {
    x: f64,
    erfc: f64,
}

#[derive(Deserialize)]
struct PhiScenario {
    name: String,
    config: PhiConfig,
    heartbeats_ms: Vec<u64>,
    mean_ms: f64,
    std_dev_ms: f64,
    evaluations: Vec<PhiEval>,
}

#[derive(Deserialize)]
struct PhiEval {
    now_ms: u64,
    phi: f64,
    liveness: String,
}

#[derive(Deserialize)]
struct EwmaTrajectory {
    alpha: f64,
    steps: Vec<EwmaStep>,
}

#[derive(Deserialize)]
struct EwmaStep {
    cpu_usage: Option<f64>,
    ram_available_bytes: Option<u64>,
    expected_cpu_usage: Option<f64>,
    expected_ram_available_bytes: Option<f64>,
}

#[derive(Deserialize)]
struct HysteresisStep {
    sample: TelemetrySample,
    expected_reasons: Vec<String>,
}

#[derive(Deserialize)]
struct ReconnectSection {
    config: ReconnectConfig,
    cases: Vec<ReconnectCase>,
}

#[derive(Deserialize)]
struct ReconnectCase {
    node_id: String,
    attempt: u32,
    raw_backoff_ms: u64,
    min_delay_ms: u64,
    max_delay_ms: u64,
    jitter_hash_u64: u64,
    delay_ms: u64,
}

fn golden() -> GoldenFile {
    serde_json::from_str(include_str!("vectors/golden.json")).unwrap()
}

#[test]
fn content_digests_match_golden_vectors() {
    let data = golden();
    assert_eq!(CONTENT_DIGEST_TAG, "bayt-fleet-content-v1");
    let raw = ContentDigest::sha256_raw(data.content_digests.input_ascii.as_bytes());
    let tagged = ContentDigest::of_bytes(data.content_digests.input_ascii.as_bytes());
    let custom = ContentDigest::of_tagged(
        &data.content_digests.custom_tag,
        data.content_digests.input_ascii.as_bytes(),
    );

    assert_eq!(raw.to_hex(), data.content_digests.sha256_raw);
    assert_eq!(tagged.to_hex(), data.content_digests.tagged_default);
    assert_eq!(custom.to_hex(), data.content_digests.tagged_custom);
}

#[test]
fn erfc_matches_python_math_erfc_to_sub_1e12() {
    let data = golden();
    for case in &data.erfc_cases {
        let got = erfc(case.x);
        let abs_err = (got - case.erfc).abs();
        let rel_err = if case.erfc > 1e-300 {
            abs_err / case.erfc
        } else {
            abs_err
        };
        assert!(
            abs_err < 1e-12 && rel_err < 1e-12,
            "erfc({}) mismatch: got={got:e}, expected={:e}, abs={abs_err:e}, rel={rel_err:e}",
            case.x,
            case.erfc
        );
    }
}

#[test]
fn phi_detector_matches_python_golden_trajectories() {
    let data = golden();
    for scenario in &data.phi_scenarios {
        let mut detector = PhiDetector::new(scenario.config).unwrap();
        for &hb_ms in &scenario.heartbeats_ms {
            detector.record_heartbeat(hb_ms).unwrap();
        }
        assert!(
            (detector.mean_ms().unwrap() - scenario.mean_ms).abs() < 1e-9,
            "scenario {} mean mismatch",
            scenario.name
        );
        assert!(
            (detector.std_dev_ms().unwrap() - scenario.std_dev_ms).abs() < 1e-9,
            "scenario {} std_dev mismatch",
            scenario.name
        );

        for eval in &scenario.evaluations {
            let got_phi = detector.phi(eval.now_ms);
            let diff = (got_phi - eval.phi).abs();
            assert!(
                diff < 1e-9,
                "scenario {} at {} ms: got={got_phi}, expected={}, diff={diff:e}",
                scenario.name,
                eval.now_ms,
                eval.phi
            );
            assert_eq!(
                detector.liveness(eval.now_ms).as_str(),
                eval.liveness,
                "scenario {} liveness mismatch at {} ms",
                scenario.name,
                eval.now_ms
            );
        }
    }
}

#[test]
fn ewma_trajectory_matches_golden_vectors() {
    let data = golden();
    let mut ewma = EwmaMetrics::new(data.ewma_trajectory.alpha).unwrap();
    for (idx, step) in data.ewma_trajectory.steps.iter().enumerate() {
        let sample = TelemetrySample {
            cpu_usage: step.cpu_usage,
            ram_available_bytes: step.ram_available_bytes,
            ..TelemetrySample::default()
        };
        ewma.update(&sample).unwrap();

        if let Some(expected_cpu) = step.expected_cpu_usage {
            let got_cpu = ewma.cpu_usage.unwrap();
            assert!(
                (got_cpu - expected_cpu).abs() < 1e-12,
                "step {idx}: cpu got={got_cpu}, expected={expected_cpu}"
            );
        }
        if let Some(expected_ram) = step.expected_ram_available_bytes {
            let got_ram = ewma.ram_available_bytes.unwrap();
            assert!(
                (got_ram - expected_ram).abs() < 1.0,
                "step {idx}: ram got={got_ram}, expected={expected_ram}"
            );
        }
    }
}

#[test]
fn hysteresis_trajectory_matches_golden_vectors() {
    let data = golden();
    let thresholds = HysteresisThresholds::default();
    let mut ewma = EwmaMetrics::new(1.0).unwrap();
    let mut admission = AdmissionState::Admit;

    for (idx, step) in data.hysteresis_trajectory.iter().enumerate() {
        ewma.update(&step.sample).unwrap();
        admission = evaluate_admission(&admission, &ewma, &thresholds).unwrap();
        let mut got_reasons: Vec<String> = admission
            .reasons()
            .into_iter()
            .flatten()
            .map(|r| r.as_str().to_owned())
            .collect();
        got_reasons.sort();
        assert_eq!(admission.is_admitting(), step.expected_reasons.is_empty());
        assert_eq!(
            got_reasons, step.expected_reasons,
            "hysteresis mismatch at step {idx}"
        );
    }
}

#[test]
fn reconnect_delays_match_golden_vectors() {
    let data = golden();
    assert_eq!(RECONNECT_JITTER_TAG, "bayt-fleet-reconnect-jitter-v1");
    let cfg = data.reconnect_backoff.config;
    cfg.validate().unwrap();

    for case in &data.reconnect_backoff.cases {
        let node_id = NodeId::new(&case.node_id).unwrap();
        assert_eq!(
            cfg.raw_backoff_ms(case.attempt).unwrap(),
            case.raw_backoff_ms
        );
        assert_eq!(
            cfg.jitter_bounds_ms(case.attempt).unwrap(),
            (case.min_delay_ms, case.max_delay_ms)
        );
        assert_eq!(
            ReconnectConfig::jitter_hash_u64(&node_id, case.attempt),
            case.jitter_hash_u64
        );
        assert_eq!(
            reconnect_delay_ms(&cfg, &node_id, case.attempt).unwrap(),
            case.delay_ms
        );
    }
}
