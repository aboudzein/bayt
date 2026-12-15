# Concepts

Formal model, distributed-systems invariants, literature grounding, and explicit failure boundaries of `opensecond-fleet`.

## 1. Theoretical Foundations

`opensecond-fleet` synthesizes five classical results from distributed failure detection, control theory, Linux kernel resource accounting, and cluster scheduling into a deterministic, zero-I/O Rust core:

1. **The $\varphi$ Accrual Failure Detector** (Hayashibara et al. 2004). Classical binary heartbeat timeouts force a painful trade-off: a short fixed timeout produces false failovers whenever a laptop traverses Wi-Fi jitter or an OS pause, while a long fixed timeout stalls lease reclamation when a wired host actually crashes. Instead of emitting a hard `alive | dead` boolean, [`PhiDetector`](../src/phi.rs) records a sliding window of recent inter-arrival durations $\Delta t_1, \dots, \Delta t_k$, estimates an empirical normal distribution $\mathcal{N}(\mu, \sigma^2)$ floored by `min_std_dev_ms`, shifts the threshold by `acceptable_pause_ms`, and evaluates a continuous suspicion scale at timestamp `now_ms`:

   $$\varphi(\Delta t) = -\log_{10}\!\left(P_{\text{later}}(\Delta t)\right), \qquad P_{\text{later}}(\Delta t) = \frac{1}{2}\,\operatorname{erfc}\!\left(\frac{\Delta t - (\mu + \text{pause})}{\sigma\sqrt{2}}\right).$$

   Under stable LAN traffic ($\mu = 20\,\text{s}, \sigma = 500\,\text{ms}$), $\varphi$ climbs sharply past `suspect_threshold` ($8.0$) and `offline_threshold` ($12.0$) within 27 seconds. Under jittery Wi-Fi traffic ($\mu = 20\,\text{s}, \sigma = 3\,\text{s}$), the detector automatically widens its tail expectation so identical 27-second silence yields $\varphi \approx 1.0$ (`Alive`).
2. **Comparison with SWIM** (Das et al. 2002). SWIM detects node failures over gossip through *direct* pings and *indirect* `ping-req` probes across peer nodes, distinguishing slow direct links from true partitions via random $k$-member indirect probing. `opensecond-fleet` keeps transport and indirect probing outside the zero-I/O core and models the local *accrual belief* once heartbeats or probes reach the coordinator. Both techniques compose cleanly: SWIM indirect probes reduce false positives caused by asymmetric link loss, while $\varphi$ accrual adapts suspicion thresholds continuously to observed network jitter.
3. **EWMA Smoothing + Schmitt-Trigger Hysteresis + Linux PSI** (Control Theory & Kernel Pressure Stall Information). Instantaneous CPU spikes (such as a short cargo build) should not yank a healthy machine out of service, and single-threshold checks (`cpu > 0.85`) cause rapid `Ready <-> Pressured` flapping when load hovers near the cutoff. `opensecond-fleet` applies two safeguards in sequence:
   - [`EwmaMetrics`](../src/telemetry.rs) filters each telemetry signal via $s_t = \alpha x_t + (1 - \alpha)s_{t-1}$ with $\alpha \in (0, 1]$.
   - [`evaluate_admission`](../src/admission.rs) applies dual-band Schmitt-trigger hysteresis (`enter_*` and `recover_*`) over CPU, Linux Pressure Stall Information (`cpu_psi`, `mem_psi`, `io_psi` — measuring actual runnable/memory/I/O contention rather than raw saturation alone), available RAM, free disk, cgroup cap headroom, and unplugged battery charge.
4. **Kubernetes NodeCondition / Drain Lifecycle FSM.** Separating transient health from operator intent prevents recovery races. `NodeRecord` tracks sticky [`AdminMode`](../src/lifecycle.rs) (`Active`, `Draining`, `Cordoned`) independently of live [`Liveness`](../src/phi.rs) and [`AdmissionState`](../src/admission.rs), mapping them deterministically into seven [`NodeState`](../src/lifecycle.rs) values where `accepts_new_work()` holds **exclusively** in `Ready`. When a node crosses `offline_threshold`, [`reconcile_node`](../src/lifecycle.rs) emits [`FleetEvent::NodeOffline`](../src/lifecycle.rs) containing every `stranded_workloads` ID sorted deterministically for `opensecond-durable` lease reclamation.
5. **Deterministic Equal-Jitter Reconnect Backoff** (Brooker 2015). Reconnecting agents following a control-plane blip risk synchronizing into thundering herds. [`reconnect_delay_ms`](../src/reconnect.rs) computes truncated exponential caps $C_n = \min(B \cdot m^n, M)$ in bounded $O(1)$ iterations (overflow-safe for all `attempt: u32`) and selects equal jitter inside $[\lceil C_n/2 \rceil, C_n]$ using domain-tagged `SHA-256(tag || node_id || attempt)`.

## 2. Numerical Accuracy of `erfc` and Underflow-Free `phi`

Standard Rust does not expose `libm`'s `erfc` in `std`. [`erfc`](../src/phi.rs) implements W. J. Cody's (1969) three-region rational Chebyshev approximation (`|x| <= 0.46875`, `(0.46875, 4]`, and `(4, inf)`), splitting `y^2` via `(y * 16).trunc() / 16` to eliminate catastrophic cancellation in $\exp(-y^2)$.

At $x \ge 26.543$, IEEE-754 `f64` $\operatorname{erfc}(x)$ underflows to `0.0`, which would evaluate $-\log_{10}(0) = +\infty$ prematurely and break smooth monotonicity in the far tail. For all $x > 4$, [`phi_from_stats`](../src/phi.rs) evaluates the scaled complementary error function $\operatorname{erfcx}(x) = e^{x^2}\operatorname{erfc}(x)$ directly via Cody's rational polynomial and computes:

$$\varphi = \frac{x^2 - \ln\!\left(\tfrac{1}{2}\operatorname{erfcx}(x)\right)}{\ln 10}.$$

This representation matches `math.erfc` to `< 1e-12` across the core region and stays smooth, finite, and ULP-monotonic across $x = 4.0$ through extreme outage durations (`1000+` standard deviations).

## 3. Worked Numerical Example

Suppose a wired host sends heartbeats every `20_000 ms` with `min_std_dev_ms = 500 ms` and `acceptable_pause_ms = 3_000 ms`:

- Empirical distribution: $\mu = 20\,000\,\text{ms}$, $\sigma = 500\,\text{ms}$.
- Expected arrival including pause budget: $\mu + \text{pause} = 23\,000\,\text{ms}$.
- At `26_000 ms` elapsed (`+3_000 ms` beyond pause budget):
  $$z = \frac{26\,000 - 23\,000}{500} = 6.0, \qquad x = \frac{6.0}{\sqrt{2}} \approx 4.24264, \qquad \varphi \approx 9.0058 \quad (\text{Suspect}).$$
- At `27_000 ms` elapsed:
  $$z = \frac{27\,000 - 23\,000}{500} = 8.0, \qquad x = \frac{8.0}{\sqrt{2}} \approx 5.65685, \qquad \varphi \approx 15.206 \quad (\text{Offline}).$$

## 4. Formal Invariants Verified in `tests/properties.rs`

1. **Phi Monotonicity.** For any valid [`PhiConfig`](../src/phi.rs), any recorded heartbeat history, and any $\Delta t_2 \ge \Delta t_1 \ge 0$, $\varphi(\Delta t_2) \ge \varphi(\Delta t_1) \ge 0$.
2. **Hysteresis Deadband Stability.** Under any valid [`HysteresisThresholds`](../src/admission.rs) and any telemetry trajectory strictly inside every open deadband (`(recover, enter)` for upper-bounded ratios and `(enter, recover)` for lower-bounded floors), an `Admit` state stays `Admit` and a `Pressured { reasons }` state preserves its exact `reasons` set.
3. **Admission Exclusivity.** Across all seven states (`Joining`, `Ready`, `Pressured`, `Draining`, `Cordoned`, `Suspect`, `Offline`), `accepts_new_work()` is `true` **iff** `state == NodeState::Ready`, and [`place_workload`](../src/placement.rs) never schedules onto non-`Ready` nodes.
4. **Hard-Requirement Soundness.** Whenever [`place_workload`](../src/placement.rs) returns `Ok(outcome)`, `outcome.chosen` is `Ready`, carries every required [`CapabilityTag`](../src/id.rs), and satisfies every `min_ram_bytes`, `min_vram_bytes`, and `min_disk_bytes` floor; whenever it returns `NoEligibleNode`, every node fails at least one hard requirement.
5. **Offline Handoff Completeness.** Advancing `now_ms` past `offline_threshold` emits a single [`FleetEvent::NodeOffline`](../src/lifecycle.rs) carrying `phi >= offline_threshold` and every active workload ID sorted lexicographically.
6. **Reconnect Backoff Bounds & Overflow Safety.** For every valid [`ReconnectConfig`](../src/reconnect.rs) (up to `max_delay_ms = u64::MAX`, `multiplier = 1`) and every `attempt: u32` (including `0` and `u32::MAX`), `reconnect_delay_ms` never panics or wraps, executes in $O(1)$ iterations, stays within $[\lceil C_n/2 \rceil, C_n] \subseteq [1, \text{max\_delay\_ms}]$, and is deterministic.
7. **Placement Determinism.** Permuting the input `&[NodeRecord]` slice produces the exact same `PlacementOutcome` or `PlacementError` bit-for-bit.

## 5. Where It Stops Holding

Honest engineering requires stating explicitly where these abstractions break down:

- **Correlated network jitter or step-function latency changes.** The sliding-window Gaussian model assumes stationary inter-arrival intervals over `window_size` samples. If a host roams abruptly from wired Ethernet ($\sigma = 0$) to a congested cellular hotspot, the first several delayed packets occur while the window is still dominated by tight LAN samples, triggering early suspicion until the window flushes. Conversely, if a host exhibits severe multimodal latency before failing, $\sigma$ widens and slows offline detection.
- **Asymmetric network partitions & split-brain heartbeats.** Passing [`PhiDetector`](../src/phi.rs) only coordinator-inbound heartbeats cannot distinguish a dead worker from a worker whose outbound route to the coordinator dropped while it can still reach storage. `opensecond-fleet` does **not** solve split-brain safety alone: [`FleetEvent::NodeOffline`](../src/lifecycle.rs) must feed into `opensecond-durable`'s monotonic [`FenceToken`](../../opensecond-durable/src/id.rs) leases so a partitioned zombie writer cannot commit stale work.
- **Zero-jitter virtual clock distortion & OS sleep.** If a caller passes wall-clock timestamps across laptop lid-close hibernation, `now_ms - last_heartbeat_ms` jumps by hours on wake and immediately marks the sleeping laptop `Offline`. Callers must either want offline reclamation during hibernation (standard for background job runners) or filter host suspend signals explicitly.
- **EWMA phase lag under sudden memory exhaustion.** A large smoothing factor slows pressure detection: with $\alpha = 0.3$, a sudden RAM drop from `32 GiB` to `2 GiB` takes two samples before `ewma.ram_available_bytes` falls below `4 GiB`. Critical out-of-memory guards that must react in a single sample should either set a higher `alpha` or supplement EWMA admission with kernel cgroup hard limits.
- **Placement without capacity reservation.** [`place_workload`](../src/placement.rs) evaluates a read-only fleet snapshot. If two concurrent schedulers call `place_workload` against the same stale snapshot before recording `assign_workload` and waiting for fresh telemetry, both will pick the same top-scoring node. Serialize placement decisions per scheduling loop and pair `assign_workload` with durable lease acquisition in `opensecond-durable`.
- **Single-node missing telemetry ambiguity.** When `min_ram_bytes > 0` (or VRAM/disk $> 0$) and a node reports `None` for that metric, `place_workload` treats the resource as missing and rejects the node (`InsufficientRam { available_bytes: None }`) rather than optimistically guessing. Runners must populate telemetry fields for every resource constrained by workloads.
