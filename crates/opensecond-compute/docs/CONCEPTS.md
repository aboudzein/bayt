# Concepts

The mathematical model, invariants, proofs, and boundaries of `opensecond-compute`.

## 1. Unified Consumers and Fail-Closed Space Isolation

Every compute request enters through one sum type:

$$\mathrm{ActorKind} ::= \mathrm{TeamLead}(\mathrm{agent\_id}) \mid \mathrm{TaskWorker}(\mathrm{profile}, \mathrm{task\_id})$$

with $\mathrm{profile} \in \{\mathrm{Coding}, \mathrm{Analysis}, \mathrm{Research}, \mathrm{Ops}\}$. Rather than attaching models to rooms or hardcoding a single vendor for worker tasks, every target is identified by `(device, instance_id)` and gated by explicit Space grants:

$$\mathrm{Eligible}(\pi, G, s) = \{ t \in \pi.\mathrm{tiers} \mid (s, t.\mathrm{device}, t.\mathrm{instance\_id}) \in G \}$$

If $\mathrm{Eligible}(\pi, G, s) = \emptyset$, [`select_compute`](../src/router.rs) fails closed immediately with `RoutingError::NoPermittedTargetsInSpace { space_id: s }`. Wildcard grants do not exist; a Space with zero grants cannot fall back to another Space's accounts.

## 2. Five-State Quota Hysteresis

Binary utilization cutoffs (for instance, rejecting above $90\%$ and admitting below $90\%$) oscillate around the boundary as rolling 5-hour or 7-day windows decay by tenths of a percent. `opensecond-compute` pairs a Schmitt-trigger enter/exit deadband with cooldown backoff and warmup probing:

| State | Entry condition | Exit condition |
| --- | --- | --- |
| `Healthy` | Initial state, or `Recovering` window finishes inside exit band | Enters `Draining` when $u_{5\mathrm{h}} \ge \theta_{\mathrm{enter},5\mathrm{h}}$ ($85\%$) or $u_{7\mathrm{d}} \ge \theta_{\mathrm{enter},7\mathrm{d}}$ ($90\%$) |
| `Draining` | Enter band crossed without a hard error | Returns to `Healthy` only when **both** $u_{5\mathrm{h}} \le \theta_{\mathrm{exit},5\mathrm{h}}$ ($70\%$) and $u_{7\mathrm{d}} \le \theta_{\mathrm{exit},7\mathrm{d}}$ ($80\%$) |
| `CoolingDown` | Driver reports `QuotaHit` (`consecutive_hits` increments) | Enters `Recovering` when `now_ms >= until_ms` |
| `Recovering` | Cooldown expires | After `recovering_window_ms` ($300{,}000\,\mathrm{ms}$) with zero hits, moves to `Healthy` (if inside exit band) or `Draining` |
| `Unavailable` | External auth/runner fault | Sticky until external operator/health recovery |

When a window reset timestamp satisfies $r \le \mathrm{now\_ms}$, its effective utilization deterministically resets to $0\%$ ($100\%$ headroom). Non-finite telemetry (`NaN` or $\pm\infty$) fails closed to $100\%$ utilization.

When a `QuotaHit` supplies no provider `reset_at_ms` or positive `retry_after_ms`, cooldown duration grows exponentially from `base_cooldown_ms` ($15\,\mathrm{min}$):

$$\Delta_k = \min\bigl(\mathrm{base\_cooldown\_ms} \cdot 2^{k-1},\; \mathrm{max\_cooldown\_ms}\bigr)$$

For default `base_cooldown_ms = 900_000` and `max_cooldown_ms = 3_600_000`, consecutive hits step through $15\,\mathrm{min} \to 30\,\mathrm{min} \to 60\,\mathrm{min}$. During `Recovering`, only up to `max_probe_concurrency` ($1$) non-current session may probe the account so queued workers cannot trigger a thundering herd on reset.

## 3. Deterministic Target Scoring

For each permitted, non-excluded, non-hard-stopped (`< 95%`) target $t$ with effective health $h$, 5-hour headroom $H_{5\mathrm{h}}$, 7-day headroom $H_{7\mathrm{d}}$, active sessions $a$, and tier priority $p$:

$$\mathrm{score}(t) = (200 - 65p) + w_{\mathrm{state}}(h) + 0.40 \min(H_{5\mathrm{h}}, H_{7\mathrm{d}}) + w_{\mathrm{reset}} + w_{\mathrm{sticky}} - 4a - w_{\mathrm{cost}}$$

where:
- $w_{\mathrm{state}}(\mathrm{Healthy}) = +10$, $w_{\mathrm{state}}(\mathrm{Recovering}) = -10$, $w_{\mathrm{state}}(\mathrm{Draining}) = -25$;
- $w_{\mathrm{sticky}} = +12$ when $t$ matches `current_target` in `Healthy` or `Draining` ($<95\%$), keeping active sessions pinned to their static prompt prefix cache;
- $w_{\mathrm{reset}} \in [0, 8]$ rewards a soon-resetting 5-hour window ($<1\,\mathrm{h}$) that still has positive headroom;
- ties break lexicographically by `(priority ASC, device ASC, instance_id ASC)`.

Primary candidates (`Healthy`, `Recovering`, or sticky `Draining`) always outrank non-sticky `Draining` fallbacks, which are used only if every primary candidate is exhausted.

## 4. Quota-Aware Swarm Gating

[`decide_swarm_mode`](../src/swarm.rs) selects one of three execution topologies:

1. **`Single`**: chosen whenever the task is not decomposable (`!decomposable` or `estimated_parts <= 1`), concurrency slots $< 2$, or primary 5-hour headroom $< 15\%$ with $\le 1$ healthy target.
2. **`NativeSwarm`**: chosen when primary supports native subagents, $H_{5\mathrm{h}} \ge 35\%$, $H_{7\mathrm{d}} \ge 25\%$, and homogeneous profiles suffice. Token budget scales linearly with headroom in $[0.5, 1.0]$:
   $$\alpha = 0.5 + 0.5 \cdot \mathrm{clamp}\!\left(\frac{\min(H_{5\mathrm{h}}, H_{7\mathrm{d}}) - 25}{75},\, 0,\, 1\right)$$
   Subagent model downgrade is enabled whenever $H_{5\mathrm{h}} < 60\%$.
3. **`MacroDag`**: chosen when `estimated_parts >= 3`, `healthy_targets >= 2`, aggregate 5-hour headroom $\ge 60\%$, and either profiles are heterogeneous or primary lacks native swarm / sits below $35\%$ 5-hour headroom.

If either `token_budget > ask_owner_token_threshold` ($1{,}500{,}000$) or `estimated_parts > ask_owner_agent_threshold` ($12$), `requires_owner_approval` flips to `true`.

## 5. Lossless Cross-Engine Handoff

When `selected.continuation_family != current_family`, [`build_handoff_directive`](../src/handoff.rs):
1. Scrubs PEM private keys, `Bearer`/`Basic` auth tokens, and known API key prefixes from titles, diff stats, plan steps, and notes.
2. Preserves the exact `worktree_path`, `branch`, `base_sha`, `head_sha`, staged/untracked lists, and authoritative checklist markers (`[x]`, `[>]`, `[!]`, `[-]`, `[ ]`).
3. Trims large diff stats and oldest notes first so newest progress survives within `MAX_HANDOFF_CHARS` ($12{,}000$), enforcing the character bound strictly on UTF-8 boundaries.

## 6. Invariants and Where Guarantees Stop Holding

All five invariants are verified by property tests in `tests/properties.rs`:
1. **Fail-closed Space isolation**: `select_compute` never emits a `(device, instance_id)` lacking a grant in `req.space_id`.
2. **Deadband stability**: while utilization stays strictly inside `(drain_exit, drain_enter)`, neither `Healthy` nor `Draining` flips state.
3. **Permutation invariance**: permuting `grants`, `snapshots`, or `tiers` yields identical decisions and scores.
4. **Swarm safety bounds**: `max_parallel <= caps.max_parallel`, `token_budget <= caps.max_run_tokens`, and approval flags trigger deterministically past thresholds.
5. **Bounded scrubbed handoffs**: `user_turn_envelope.chars().count() <= limit` always holds and scrubbed token literals never survive into the envelope.

**Where promises stop:**
- The crate trusts the caller's `SpaceComputeGrant` list and `TargetUsageSnapshot` readings; if a caller passes stale telemetry or broad grants, routing reflects those inputs.
- `scrub_secrets` catches structured key prefixes, auth headers, and PEM blocks; arbitrary prose passwords without recognizable prefixes require pre-masking by the host guard before reaching `HandoffContext`.
