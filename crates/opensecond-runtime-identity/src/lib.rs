//! # `opensecond-runtime-identity`
//!
//! **Zero-I/O machine identity**: an Ed25519 key pair, a name derived from its public half, and
//! signed statements that each mean exactly one thing, in exactly one protocol.
//!
//! A phone away from home reaches a server at home through a relay neither of them trusts. The
//! phone sends 32 random bytes; the server signs them together with its own id and the way it was
//! reached; the phone checks the key against the id it already knows, then the signature:
//!
//! ```
//! use opensecond_runtime_identity::{Host, Nonce, ProbeStatement, PublicKey, Reached, Scheme, SecretKey};
//!
//! // At home. The id went to the phone once, when the two were paired.
//! let server = SecretKey::generate()?;
//! let known_id = server.machine_id();
//!
//! // Away: the phone's fresh question, and the statement it expects to see signed.
//! let nonce = Nonce::generate()?;
//! let host = Host::normalize("relay.example", Scheme::Https)?;
//! let expected = ProbeStatement::new(nonce, known_id, "relay".parse()?, Reached::Relayed, host);
//!
//! // The server signs, and the relay carries the key and the signature back as text.
//! let (key, signature) = (server.public_key().to_string(), server.sign(&expected).to_string());
//!
//! // The phone: does the key prove the id, and did that key sign this very question?
//! let key: PublicKey = key.parse()?;
//! known_id.check(&key)?;
//! key.verify(&expected, &signature.parse()?)?;
//!
//! // The relay can replay the answer, but never to another question.
//! let host = Host::normalize("relay.example", Scheme::Https)?;
//! let later =
//!     ProbeStatement::new(Nonce::generate()?, known_id, "relay".parse()?, Reached::Relayed, host);
//! assert!(key.verify(&later, &signature.parse()?).is_err());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Reading tour
//!
//! Read the files in this order, from the primitives up to the protocols built on them:
//!
//! 1. `domain.rs`: [`Namespace`] and [`ProtocolDomain`], the two constants a product chooses, and
//!    [`Bayt`], the default.
//! 2. `encoding.rs`: base64url and lowercase base32, each with one spelling per value
//!    ([`DecodeError`]).
//! 3. [`statement`]: the canonical encoding, the twelve [`Prefixes`](statement::Prefixes), and the
//!    sealed [`Statement`] trait.
//! 4. `keys.rs`: [`SecretKey`], [`PublicKey`], [`Signature`] and the strict verification rule.
//! 5. `machine_id.rs`: [`MachineId`], 160 bits of a hash of the key, as one DNS label.
//! 6. `time.rs`, `nonce.rs` and `random.rs`: what makes an answer fresh ([`UnixMillis`],
//!    [`Nonce`]).
//! 7. `host.rs`, `addr.rs`, `relay_domain.rs`, `machine_name.rs` and `account.rs`: every value a
//!    statement signs has one normal form ([`Host`], [`LocalAddr`], [`RelayDomain`],
//!    [`MachineName`], [`AccountId`]).
//! 8. `probe.rs`: [`ProbeStatement`], the story above.
//! 9. `relay_auth.rs`, `link.rs` and `ticket.rs`: what a machine tells a relay
//!    ([`RelayAuthStatement`], [`LinkStatement`], [`UnlinkStatement`], [`RelayTicketStatement`]).
//! 10. `pairing_link.rs` and `device_key.rs`: how a device and a machine meet, and how a key names
//!     its successor ([`PairingLink`], [`DeviceKeyStatement`], [`KeyHandoverStatement`]).
//! 11. `sealed.rs`: what binds a Noise session and a CPace pairing to one machine
//!     ([`SealedStaticStatement`], [`sealed_prologue`], [`sealed_pair_channel`],
//!     [`sealed_confirm`]).
//!
//! Then run `cargo run -p opensecond-runtime-identity --example walkthrough`, and read `docs/CONCEPTS.md` for the
//! proofs and for where they stop holding.
//!
//! # A namespace of your own
//!
//! The types at the crate's root are bound to the [`Bayt`] domain. A product binds the same types,
//! from [`scoped`], to its own with one `impl` and a `type` line for each it uses: see
//! [`ProtocolDomain`]'s module for an example. A signature made in one namespace never verifies in
//! another, even under the same key.
//!
//! # What it doesn't do
//!
//! No files, no sockets, no clock, no threads: the caller stores the key, sends and receives the
//! bytes, and says what time it is. The one call to the operating system is for randomness, in
//! the three `generate` functions ([`SecretKey::generate`], [`Nonce::generate`],
//! [`TicketId::generate`]); each has a `from_bytes` that makes none. The crate names the inputs of
//! Noise and CPace but implements neither.
//!
//! # Features
//!
//! - `serde` (off by default): `Serialize` and `Deserialize` for the keys, ids, nonces,
//!   signatures, names and normal forms, as their text (and [`UnixMillis`] as a number).
//!   Deserializing checks them as parsing does.

mod account;
mod addr;
mod base64_bytes;
mod device_key;
pub mod domain;
mod encoding;
mod host;
mod keys;
mod link;
mod machine_id;
mod machine_name;
mod nonce;
mod pairing_link;
mod probe;
mod random;
mod relay_auth;
mod relay_domain;
mod sealed;
#[cfg(feature = "serde")]
mod serde_text;
pub mod statement;
mod ticket;
mod time;

pub use account::{AccountId, AccountIdError};
pub use addr::{LocalAddr, LocalAddrError};
pub use base64_bytes::Base64Bytes;
pub use device_key::{CodeHash, Role, RoleError};
pub use domain::{Bayt, Namespace, ProtocolDomain};
pub use encoding::DecodeError;
pub use host::{Host, HostError, Scheme};
pub use keys::{
    KeyError, PUBLIC_KEY_LEN, SECRET_KEY_LEN, SIGNATURE_LEN, Signature, SignatureError,
};
pub use machine_name::{MachineName, MachineNameError};
pub use nonce::Nonce;
pub use pairing_link::{PairingLinkError, PairingLinkKey};
pub use probe::{ProbeKind, ProbeKindError, Reached, ReachedError, Via, ViaError};
pub use random::RandomError;
pub use relay_domain::{RelayDomain, RelayDomainError};
pub use sealed::{
    SEALED_ROUTE_KIND, STATIC_KEY_LEN, StaticWindowError, sealed_pair_channel, sealed_prologue,
};
pub use statement::Statement;
pub use ticket::TicketId;
pub use time::{TimeOutOfRange, UnixMillis};

/// Everything whose meaning depends on the protocol domain, with the domain as a parameter.
///
/// The crate's root has the same names bound to [`Bayt`]; bind them to a domain of your own the
/// same way.
pub mod scoped {
    pub use crate::device_key::{DeviceKeyStatement, KeyHandoverStatement};
    pub use crate::keys::{PublicKey, SecretKey};
    pub use crate::link::{LinkStatement, UnlinkStatement};
    pub use crate::machine_id::{MachineId, WrongKey};
    pub use crate::pairing_link::PairingLink;
    pub use crate::probe::ProbeStatement;
    pub use crate::relay_auth::RelayAuthStatement;
    pub use crate::sealed::{
        SealedStaticStatement, sealed_confirm, sealed_pair_channel, sealed_prologue,
    };
    pub use crate::ticket::RelayTicketStatement;
}

/// [`scoped::SecretKey`] in the [`Bayt`] domain.
pub type SecretKey = scoped::SecretKey<Bayt>;
/// [`scoped::PublicKey`] in the [`Bayt`] domain.
pub type PublicKey = scoped::PublicKey<Bayt>;
/// [`scoped::MachineId`] in the [`Bayt`] domain.
pub type MachineId = scoped::MachineId<Bayt>;
/// [`scoped::WrongKey`] in the [`Bayt`] domain.
pub type WrongKey = scoped::WrongKey<Bayt>;
/// [`scoped::ProbeStatement`] in the [`Bayt`] domain.
pub type ProbeStatement = scoped::ProbeStatement<Bayt>;
/// [`scoped::RelayAuthStatement`] in the [`Bayt`] domain.
pub type RelayAuthStatement = scoped::RelayAuthStatement<Bayt>;
/// [`scoped::LinkStatement`] in the [`Bayt`] domain.
pub type LinkStatement = scoped::LinkStatement<Bayt>;
/// [`scoped::UnlinkStatement`] in the [`Bayt`] domain.
pub type UnlinkStatement = scoped::UnlinkStatement<Bayt>;
/// [`scoped::RelayTicketStatement`] in the [`Bayt`] domain.
pub type RelayTicketStatement = scoped::RelayTicketStatement<Bayt>;
/// [`scoped::DeviceKeyStatement`] in the [`Bayt`] domain.
pub type DeviceKeyStatement = scoped::DeviceKeyStatement<Bayt>;
/// [`scoped::KeyHandoverStatement`] in the [`Bayt`] domain.
pub type KeyHandoverStatement = scoped::KeyHandoverStatement<Bayt>;
/// [`scoped::SealedStaticStatement`] in the [`Bayt`] domain.
pub type SealedStaticStatement = scoped::SealedStaticStatement<Bayt>;
/// [`scoped::PairingLink`] in the [`Bayt`] domain.
pub type PairingLink = scoped::PairingLink<Bayt>;

/// [`scoped::sealed_confirm`] in the [`Bayt`] domain.
#[must_use]
pub fn sealed_confirm(role: Role, slot: u8, handshake_hash: &[u8; 32]) -> Vec<u8> {
    scoped::sealed_confirm::<Bayt>(role, slot, handshake_hash)
}

/// The README's snippets, compiled and run.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
