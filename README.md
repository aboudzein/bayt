# Bayt

> *Bayt means a house.* It is the identity, trust and systems foundation that stands alongside [Bunyan](https://github.com/aboudzein/bunyan), the structure, and [Jisr](https://github.com/aboudzein/jisr), the bridge: who a machine is, whom it trusts, and what crosses the wire.

**Bayt** is a public multi-crate Rust workspace of standalone systems primitives. Each crate is written for two readers:

1. **A human studying the subject from first principles**: short modules in a reading order, the mathematics worked through with small numbers, decision records, and examples that print every byte.
2. **A systems engineer embedding a module cleanly**: zero-I/O cores, no framework, no global state, strict lints (`unsafe_code = "deny"`, `missing_docs = "warn"`), and formats fixed by test vectors.

Read the illustrated explainer on the companion site: **[bayt.craftnotes.dev](https://bayt.craftnotes.dev/)** ([Arabic edition](https://bayt.craftnotes.dev/ar/identity/))

## Modules

| Crate | Status | Focus | Explainer |
| --- | --- | --- | --- |
| [`bayt-identity`](crates/bayt-identity) | **Live** | Machine identity: Ed25519 keys, self-certifying 32-character DNS-label ids, and domain-separated signed statements with one canonical encoding | [bayt.craftnotes.dev/identity/](https://bayt.craftnotes.dev/identity/) |
| [`bayt-install`](crates/bayt-install) | **Live** | Declarative host lifecycle: three-plane app specs, SHA-256 receipts, drift diagnostics, atomic migration rollback, and OS service/browser adapters | [bayt.craftnotes.dev/install/](https://bayt.craftnotes.dev/install/) |
| [`bayt-capability`](crates/bayt-capability) | **Live** | Capability-based authority: monotonic grants, non-bypassable fixed core, canonical SHA-256 payload binding, invisible-Unicode display escaping, revocation, spend caps, and reference monitor | [bayt.craftnotes.dev/capability/](https://bayt.craftnotes.dev/capability/) |
| [`bayt-rebac`](crates/bayt-rebac) | **Live** | Relationship-based access control (Zanzibar): typed relation tuples, userset rewrite algebra, cycle-safe proof witnesses, Zookie New-Enemy protection, `expand`/`list_objects`, and attenuated expiring share links | [bayt.craftnotes.dev/rebac/](https://bayt.craftnotes.dev/rebac/) |
| [`bayt-durable`](crates/bayt-durable) | **Live** | Durable execution: time-bounded leases, monotonic fencing tokens, hash-chained checkpoints, idempotent outbox ledger, deterministic backoff retries, and level-triggered reconciliation | [bayt.craftnotes.dev/durable/](https://bayt.craftnotes.dev/durable/) |
| [`bayt-vault`](crates/bayt-vault) | **Live** | Cryptographic secret vault & non-exportable broker: `XChaCha20-Poly1305` envelopes with AAD slot/epoch binding, two-factor `Argon2id` + recovery-key KDF, `X25519` device wrapping, rollback-protected sync, host-allowlisted outbound brokering, and OS posture audits | [bayt.craftnotes.dev/vault/](https://bayt.craftnotes.dev/vault/) |
| [`bayt-fleet`](crates/bayt-fleet) | **Live** | Cluster liveness & admission control: Hayashibara Phi Accrual failure detector (`erfc` / `erfcx`), EWMA + Schmitt-trigger hysteresis over OS pressure, 7-state node lifecycle FSM with `NodeOffline` lease handoff, capability-aware placement, and SHA-256 reconnect backoff | [bayt.craftnotes.dev/fleet/](https://bayt.craftnotes.dev/fleet/) |
| [`bayt-agent-turn`](crates/bayt-agent-turn) | **Live** | Multi-agent turn routing: `active` / `listen` / `mention` participation modes, ordered `@mention` precedence and thread-guest invitations, per-`(scope, agent)` at-least-once read cursors with bounded unread delta slices, `per_channel` / `per_agent` / `task` session lanes, single-flight queuing, and a hop-limit loop guard | [bayt.craftnotes.dev/agent-turn/](https://bayt.craftnotes.dev/agent-turn/) |
| `bayt-sealed` | Planned | End-to-end encrypted sessions and pairing (Noise and CPace) over the identities above | — |
| `bayt-relay` | Planned | Reaching a machine behind NAT through a relay that can't read what it carries | — |
| `bayt-acp` | Planned | Harness primitives for driving coding agents over the Agent Client Protocol | — |

## Human Reading Guide

Every live crate follows the same path:

1. Start with the illustrated explainer, **[bayt.craftnotes.dev/identity/](https://bayt.craftnotes.dev/identity/)**. It opens with a real case, byte by byte, before any theory.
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
cargo run -p bayt-identity --example walkthrough

# Trace a full install, doctor check, migration rollback, and KeepData uninstall
cargo run -p bayt-install --example walkthrough

# Trace capability grants, fixed-core floor, invisible-Unicode escaping, spend caps, and revocation
cargo run -p bayt-capability --example walkthrough

# Trace a crash-and-recovery cycle: fenced leases, zombie rejection, checkpoint chains, and outbox reconciliation
cargo run -p bayt-durable --example walkthrough

# Trace two-factor KEK derivation, envelope sealing, epoch rotation, sync anti-rollback, X25519 wrapping, brokering, and OS posture audits
cargo run -p bayt-vault --example walkthrough

# Trace Zanzibar ReBAC checks, proof witnesses, Zookie New-Enemy defense, and share links
cargo run -p bayt-rebac --example walkthrough

# Trace Phi Accrual LAN vs Wi-Fi detection, EWMA + hysteresis, battery drain, GPU placement, NodeOffline handoff, and reconnect backoff
cargo run -p bayt-fleet --example walkthrough

# Trace participation modes, a single-flight queue, a failed turn replayed at least once, a thread guest, a hop-limited agent loop, an isolated Task lane, and a bounded delta slice
cargo run -p bayt-agent-turn --example walkthrough

# Read the API documentation
cargo doc --workspace --all-features --no-deps --open
```

To use a crate, pin a commit:

```toml
[dependencies]
bayt-identity = { git = "https://github.com/aboudzein/bayt", rev = "<commit>" }
```

The crates need Rust 1.88 or later. They have had no independent security audit.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), copyright `aboudzein`.
