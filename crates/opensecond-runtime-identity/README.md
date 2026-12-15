# `opensecond-runtime-identity`

**Zero-I/O machine identity.** An Ed25519 key pair, a name derived from its public half, and signed statements that each mean exactly one thing, in exactly one protocol.

Illustrated explainer: **[bayt.craftnotes.dev/identity/](https://bayt.craftnotes.dev/identity/)** ([Arabic edition](https://bayt.craftnotes.dev/ar/identity/))

## Input → what happens → output

A phone is away from home. The server it wants is behind a home router, so the two meet at a public relay that neither trusts.

- **Input.** The phone knows one thing from the day it was paired, the server's id: `wbevqa4zoz3epcxkvfxrq45nuu6kbou6`. It sends 32 random bytes, `xJG59rHpXle0Mb7Z5uubOaVrbmzBiP2VsDBIK_ipTdw`.
- **What happens.** The server writes one canonical 127-byte statement (the nonce, its id, the route `relay`, and that it was reached `relayed` at `relay.example`), signs it, and sends back its public key and the signature. The phone hashes the key and compares the result with the id it knows, rebuilds the 131 bytes itself, and verifies.
- **Output.** Accepted. If the relay swaps the key, the hash gives another id. If it replays yesterday's answer, the nonce is another one. If it takes a signature from another statement, or from another protocol that uses the same key, the bytes start with another prefix. Each is refused.

## Use it

```rust
use opensecond_runtime_identity::{Host, Nonce, ProbeStatement, Reached, Scheme, SecretKey};

let server = SecretKey::generate()?;
let known_id = server.machine_id(); // 32 characters of a-z2-7: one DNS label

let question = ProbeStatement::new(
    Nonce::generate()?,
    known_id,
    "relay".parse()?,
    Reached::Relayed,
    Host::normalize("relay.example", Scheme::Https)?,
);
let signature = server.sign(&question);

let key = server.public_key();
known_id.check(&key)?;             // the key proves the id
key.verify(&question, &signature)?; // and it signed this very question
# Ok::<(), Box<dyn std::error::Error>>(())
```

### In your own namespace

The types at the crate's root belong to the namespace `bayt` (`Namespace::BAYT`). A product of its own takes a name of its own, once, and no signature crosses between the two:

```rust
use opensecond_runtime_identity::{Namespace, ProtocolDomain, scoped};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Example {}

impl ProtocolDomain for Example {
    const NAMESPACE: Namespace = Namespace::from_static("example");
    const PAIRING_BASE: &'static str = "https://example.com/pair";
}

pub type SecretKey = scoped::SecretKey<Example>;
pub type MachineId = scoped::MachineId<Example>;
// ...and a line for each other type you use
```

`PairingLink::format_with_base` and `parse_with_base` take the pairing address at run time instead, for a self-hosted page.

## Module map

| Step | File | What it holds |
| --- | --- | --- |
| 1 | [`src/domain.rs`](src/domain.rs) | `Namespace`, `ProtocolDomain` and the default, `OpenSecond Runtime` |
| 2 | [`src/encoding.rs`](src/encoding.rs) | base64url and lowercase base32, one spelling per value |
| 3 | [`src/statement.rs`](src/statement.rs) | The canonical encoding, the twelve prefixes, the sealed `Statement` trait |
| 4 | [`src/keys.rs`](src/keys.rs) | `SecretKey`, `PublicKey`, `Signature`, strict verification |
| 5 | [`src/machine_id.rs`](src/machine_id.rs) | `MachineId`: 160 bits of a hash of the key |
| 6 | [`src/time.rs`](src/time.rs), [`src/nonce.rs`](src/nonce.rs), [`src/random.rs`](src/random.rs) | Freshness: times and nonces |
| 7 | [`src/host.rs`](src/host.rs), [`src/addr.rs`](src/addr.rs), [`src/relay_domain.rs`](src/relay_domain.rs), [`src/machine_name.rs`](src/machine_name.rs), [`src/account.rs`](src/account.rs) | Normal forms of what is signed |
| 8 | [`src/probe.rs`](src/probe.rs) | The story above |
| 9 | [`src/relay_auth.rs`](src/relay_auth.rs), [`src/link.rs`](src/link.rs), [`src/ticket.rs`](src/ticket.rs) | What a machine tells a relay |
| 10 | [`src/pairing_link.rs`](src/pairing_link.rs), [`src/device_key.rs`](src/device_key.rs) | Pairing, device keys and key handover |
| 11 | [`src/sealed.rs`](src/sealed.rs) | The inputs that bind a Noise session and a CPace pairing to one machine |

Then [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for the proofs and their limits, [`docs/ADR-0001`](docs/ADR-0001-domain-separated-machine-identity.md) for the decisions, and [`examples/walkthrough.rs`](examples/walkthrough.rs) to see it run.

## What it doesn't do

- **No I/O.** No files, sockets, clock or threads: you store the key, move the bytes and say what time it is. The only call to the operating system is for randomness, in the three `generate` functions.
- **No encryption.** A verified probe says who answered, not that the relay can't read what follows. That takes an encrypted session, for which this crate fixes the inputs (`sealed_prologue`, `sealed_pair_channel`, `sealed_confirm`) and implements none.
- **No memory.** It doesn't remember nonces, tickets or revoked keys. You do.

## Features

| Feature | Default | Adds |
| --- | --- | --- |
| `serde` | off | `Serialize` and `Deserialize` as text, with the same checks as parsing |
