# OpenSecond Runtime

> The runtime layer of [OpenSecond](https://github.com/opensecond/opensecond). It is the identity, trust and systems foundation that stands alongside [OpenSecond Cognition](https://github.com/opensecond/cognition), the structure, and [OpenSecond Connectors](https://github.com/opensecond/connectors), the bridge: who a machine is, whom it trusts, and what crosses the wire.

**OpenSecond Runtime** is a public multi-crate Rust workspace of standalone systems primitives. Each crate is written for two readers:

1. **A human studying the subject from first principles**: short modules in a reading order, the mathematics worked through with small numbers, decision records, and examples that print every byte.
2. **A systems engineer embedding a module cleanly**: zero-I/O cores, no framework, no global state, strict lints (`unsafe_code = "deny"`, `missing_docs = "warn"`), and formats fixed by test vectors.

Read the illustrated explainer on the OpenSecond explainer site: **[opensecond.github.io/runtime/](https://opensecond.github.io/runtime/)**

## Modules

| Crate | Status | Focus | Explainer |
| --- | --- | --- | --- |
| [`opensecond-runtime-identity`](crates/opensecond-runtime-identity) | **Live** | Machine identity: Ed25519 keys, self-certifying 32-character DNS-label ids, and domain-separated signed statements with one canonical encoding | [opensecond.github.io/runtime/identity/](https://opensecond.github.io/runtime/identity/) |
| [`opensecond-install`](crates/opensecond-install) | **Live** | Declarative host lifecycle: three-plane app specs, SHA-256 receipts, drift diagnostics, atomic migration rollback, and OS service/browser adapters | [opensecond.github.io/runtime/install/](https://opensecond.github.io/runtime/install/) |
| [`opensecond-capability`](crates/opensecond-capability) | **Live** | Capability-based authority: monotonic grants, non-bypassable fixed core, canonical SHA-256 payload binding, invisible-Unicode display escaping, revocation, spend caps, and reference monitor | [opensecond.github.io/runtime/capability/](https://opensecond.github.io/runtime/capability/) |
| [`opensecond-rebac`](crates/opensecond-rebac) | **Live** | Relationship-based access control (Zanzibar): typed relation tuples, userset rewrite algebra, cycle-safe proof witnesses, Zookie New-Enemy protection, `expand`/`list_objects`, and attenuated expiring share links | [opensecond.github.io/runtime/rebac/](https://opensecond.github.io/runtime/rebac/) |
| [`opensecond-durable`](crates/opensecond-durable) | **Live** | Durable execution: time-bounded leases, monotonic fencing tokens, hash-chained checkpoints, idempotent outbox ledger, deterministic backoff retries, and level-triggered reconciliation | [opensecond.github.io/runtime/durable/](https://opensecond.github.io/runtime/durable/) |
| [`opensecond-vault`](crates/opensecond-vault) | **Live** | Cryptographic secret vault & non-exportable broker: `XChaCha20-Poly1305` envelopes with AAD slot/epoch binding, two-factor `Argon2id` + recovery-key KDF, `X25519` device wrapping, rollback-protected sync, host-allowlisted outbound brokering, and OS posture audits | [opensecond.github.io/runtime/vault/](https://opensecond.github.io/runtime/vault/) |
| [`opensecond-fleet`](crates/opensecond-fleet) | **Live** | Cluster liveness & admission control: Hayashibara Phi Accrual failure detector (`erfc` / `erfcx`), EWMA + Schmitt-trigger hysteresis over OS pressure, 7-state node lifecycle FSM with `NodeOffline` lease handoff, capability-aware placement, and SHA-256 reconnect backoff | [opensecond.github.io/runtime/fleet/](https://opensecond.github.io/runtime/fleet/) |
| [`opensecond-agent-turn`](crates/opensecond-agent-turn) | **Live** | Multi-agent turn routing: `active` / `listen` / `mention` participation modes, ordered `@mention` precedence and thread-guest invitations, per-`(scope, agent)` at-least-once read cursors with bounded unread delta slices, `per_channel` / `per_agent` / `task` session lanes, single-flight queuing, and a hop-limit loop guard | [opensecond.github.io/runtime/agent-turn/](https://opensecond.github.io/runtime/agent-turn/) |
| [`opensecond-provisioner`](crates/opensecond-provisioner) | **Live** | Self-host provisioning: allow-listed specs, deterministic hardened cloud-init (keys-only SSH, UFW 22/80/443, unattended upgrades, LUKS2 data volume, Caddy TLS), a one-line generic Linux install command, DigitalOcean and Hetzner adapters over a pluggable HTTP transport, and a rollback-first orchestrator that destroys any server whose build fails | [opensecond.github.io/runtime/provisioner/](https://opensecond.github.io/runtime/provisioner/) |
| [`opensecond-compute`](crates/opensecond-compute) | **Live** | Space-scoped compute routing: unified `TeamLead` / `TaskWorker` consumers, explicit `SpaceComputeGrant` filtering, cross-provider fallback chains, five-state quota hysteresis, quota-aware `SwarmMode` gating (`Single` / `NativeSwarm` / `MacroDag`), and secret-scrubbed cross-engine handoff directives | [opensecond.github.io/runtime/compute/](https://opensecond.github.io/runtime/compute/) |
| `opensecond-runtime-sealed` | Planned | End-to-end encrypted sessions and pairing (Noise and CPace) over the identities above | — |
| `opensecond-runtime-relay` | Planned | Reaching a machine behind NAT through a relay that can't read what it carries | — |
| `opensecond-runtime-acp` | Planned | Harness primitives for driving coding agents over the Agent Client Protocol | — |

## Human Reading Guide

Every live crate follows the same path:

1. Start with the illustrated explainer, **[opensecond.github.io/runtime/identity/](https://opensecond.github.io/runtime/identity/)**. It opens with a real case, byte by byte, before any theory.
2. **`crates/<name>/README.md`**: scope, module map and a minimal snippet.
3. **`crates/<name>/docs/CONCEPTS.md`**: the definitions, the proofs, and where they stop holding.
4. **`crates/<name>/docs/ADR-*.md`**: why the crate is shaped the way it is, and what that costs.
5. **`crates/<name>/src/lib.rs`**: the order to read the source in.
6. **`crates/<name>/examples/walkthrough.rs`**: a program you can trace line by line.

## Quickstart

```bash
# Run every test: unit, property, golden vectors and doctests
cargo test --workspace --all-features

# Follow one machine's identity from its key to its successor's, with every byte printed
cargo run -p opensecond-runtime-identity --example walkthrough

# Trace a full install, doctor check, migration rollback, and KeepData uninstall
cargo run -p opensecond-install --example walkthrough

# Trace capability grants, fixed-core floor, invisible-Unicode escaping, spend caps, and revocation
cargo run -p opensecond-capability --example walkthrough

# Trace a crash-and-recovery cycle: fenced leases, zombie rejection, checkpoint chains, and outbox reconciliation
cargo run -p opensecond-durable --example walkthrough

# Trace two-factor KEK derivation, envelope sealing, epoch rotation, sync anti-rollback, X25519 wrapping, brokering, and OS posture audits
cargo run -p opensecond-vault --example walkthrough

# Trace Zanzibar ReBAC checks, proof witnesses, Zookie New-Enemy defense, and share links
cargo run -p opensecond-rebac --example walkthrough

# Trace Phi Accrual LAN vs Wi-Fi detection, EWMA + hysteresis, battery drain, GPU placement, NodeOffline handoff, and reconnect backoff
cargo run -p opensecond-fleet --example walkthrough

# Trace participation modes, a single-flight queue, a failed turn replayed at least once, a thread guest, a hop-limited agent loop, an isolated Task lane, and a bounded delta slice
cargo run -p opensecond-agent-turn --example walkthrough

# Trace a generic install command, hardened cloud-init, a mock provider catalog, a healthy run, a health-timeout rollback, and a destroy that keeps failing
cargo run -p opensecond-provisioner --example walkthrough

# Trace Space compute grant isolation, hysteresis deadbands, cross-provider failover, swarm gating, and scrubbed handoffs
cargo run -p opensecond-compute --example walkthrough

# Read the API documentation
cargo doc --workspace --all-features --no-deps --open
```

To use a crate, pin a commit:

```toml
[dependencies]
opensecond-runtime-identity = { git = "https://github.com/opensecond/runtime", rev = "<commit>" }
```

The crates need Rust 1.88 or later. They have had no independent security audit.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), copyright `aboudzein`.
