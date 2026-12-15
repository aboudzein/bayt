//! The statements and encodings of sealed sessions: the static key's statement, which an identity key signs, and three encodings that are hashed or keyed but
//! never signed (the Noise prologue, CPace's channel identifier and its confirmation input).

use std::marker::PhantomData;
use std::time::Duration;

use crate::device_key::Role;
use crate::domain::ProtocolDomain;
use crate::host::Host;
use crate::machine_id::MachineId;
use crate::statement::{Encoder, Prefixes, Statement, sealed};
use crate::time::UnixMillis;

/// An X25519 public key's length in bytes.
pub const STATIC_KEY_LEN: usize = 32;

/// `<namespace> sealed static v1`: role, static public key, expires.
///
/// A side's identity key signs it for the X25519 static key it uses in sealed handshakes, so
/// the peer that pinned the identity key knows the static key is its.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SealedStaticStatement<D: ProtocolDomain> {
    role: Role,
    key: [u8; STATIC_KEY_LEN],
    expires: UnixMillis,
    domain: PhantomData<D>,
}

/// Why a static statement's time window doesn't pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum StaticWindowError {
    /// `expires` plus the 24 hours' leeway is no later than the verifier's clock.
    #[error("the static statement has expired")]
    Expired,
    /// `expires` is more than 72 hours after the verifier's clock.
    #[error("the static statement expires too far ahead")]
    TooFarAhead,
}

impl<D: ProtocolDomain> SealedStaticStatement<D> {
    /// How long a statement lasts from when it is made: 48 hours.
    pub const LIFETIME: Duration = Duration::from_secs(48 * 60 * 60);
    /// How long after `expires` a verifier still accepts it: 24 hours.
    pub const LEEWAY: Duration = Duration::from_secs(24 * 60 * 60);
    /// The furthest ahead of the verifier's clock `expires` may be: 72 hours.
    pub const MAX_AHEAD: Duration = Duration::from_secs(72 * 60 * 60);

    /// The statement for `role`'s static public key `key`, good until `expires`.
    #[must_use]
    pub const fn new(role: Role, key: [u8; STATIC_KEY_LEN], expires: UnixMillis) -> Self {
        Self {
            role,
            key,
            expires,
            domain: PhantomData,
        }
    }

    /// Whose static key it is.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// The X25519 static public key.
    #[must_use]
    pub const fn key(&self) -> &[u8; STATIC_KEY_LEN] {
        &self.key
    }

    /// When it expires.
    #[must_use]
    pub const fn expires(&self) -> UnixMillis {
        self.expires
    }

    /// Checks the time window against the verifier's clock `now`: `expires` plus 24 hours is
    /// later than `now`, and `expires` is at most 72 hours after it.
    ///
    /// # Errors
    ///
    /// [`StaticWindowError`] when either check fails.
    pub fn check_window(&self, now: UnixMillis) -> Result<(), StaticWindowError> {
        let expires = u128::from(self.expires.get());
        let now = u128::from(now.get());
        if expires + Self::LEEWAY.as_millis() <= now {
            return Err(StaticWindowError::Expired);
        }
        if expires > now + Self::MAX_AHEAD.as_millis() {
            return Err(StaticWindowError::TooFarAhead);
        }
        Ok(())
    }
}

impl<D: ProtocolDomain> sealed::Sealed for SealedStaticStatement<D> {}

impl<D: ProtocolDomain> Statement for SealedStaticStatement<D> {
    const PREFIX: &'static str = Prefixes::<D>::SEALED_STATIC;

    fn to_bytes(&self) -> Vec<u8> {
        Encoder::new(Self::PREFIX)
            .text(self.role.as_str())
            .bytes(&self.key)
            .time(self.expires)
            .finish()
    }
}

/// The only route kind sealed sessions run on in version 1.
pub const SEALED_ROUTE_KIND: &str = "relay";

/// `<namespace> sealed prologue v1`'s bytes: machine id, route kind, route host. Both sides give
/// them to Noise's `Initialize`; never signed.
///
/// `host` is the relay domain in the host normal form for `https` (lowercase, IDNA A-labels,
/// the port dropped when it is 443).
#[must_use]
pub fn sealed_prologue<D: ProtocolDomain>(machine: &MachineId<D>, host: &Host) -> Vec<u8> {
    Encoder::new(Prefixes::<D>::SEALED_PROLOGUE)
        .text(&machine.to_string())
        .text(SEALED_ROUTE_KIND)
        .text(host.as_str())
        .finish()
}

/// `<namespace> sealed pair v1`'s bytes: CPace's channel identifier for pairing with `machine`.
#[must_use]
pub fn sealed_pair_channel<D: ProtocolDomain>(machine: &MachineId<D>) -> Vec<u8> {
    Encoder::new(Prefixes::<D>::SEALED_PAIR)
        .text(&machine.to_string())
        .finish()
}

/// `<namespace> sealed confirm v1`'s bytes: role, slot (one byte), handshake hash. The input of a
/// pairing slot's confirmation tag, keyed by that slot's CPace key.
#[must_use]
pub fn sealed_confirm<D: ProtocolDomain>(
    role: Role,
    slot: u8,
    handshake_hash: &[u8; 32],
) -> Vec<u8> {
    Encoder::new(Prefixes::<D>::SEALED_CONFIRM)
        .text(role.as_str())
        .bytes(&[slot])
        .bytes(handshake_hash)
        .finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MachineId, Scheme, SealedStaticStatement};

    fn at(millis: u64) -> UnixMillis {
        UnixMillis::new(millis).unwrap()
    }

    #[test]
    fn the_documented_static_statement() {
        let statement =
            SealedStaticStatement::new(Role::Machine, [0x11; 32], at(1_795_561_073_000));
        let bytes = statement.to_bytes();
        assert_eq!(bytes.len(), 81);
        assert_eq!(&bytes[..22], b"bayt sealed static v1\0");
        assert_eq!(&bytes[73..], [0, 0, 1, 0xa2, 0x0f, 0xc7, 0xa9, 0x68]);
    }

    #[test]
    fn the_window_has_a_day_of_leeway_and_three_days_ahead() {
        let hour = 3_600_000;
        let now = 1_795_561_073_000;
        let expiring = |ms| SealedStaticStatement::new(Role::Device, [1; 32], at(ms));
        assert_eq!(expiring(now - 24 * hour + 1).check_window(at(now)), Ok(()));
        assert_eq!(
            expiring(now - 24 * hour).check_window(at(now)),
            Err(StaticWindowError::Expired)
        );
        assert_eq!(expiring(now + 72 * hour).check_window(at(now)), Ok(()));
        assert_eq!(
            expiring(now + 72 * hour + 1).check_window(at(now)),
            Err(StaticWindowError::TooFarAhead)
        );
    }

    #[test]
    fn the_documented_prologue() {
        let machine: MachineId = "aaaabbbbccccddddeeeeffffgggghhhh".parse().unwrap();
        let host = Host::normalize("relay.example.org", Scheme::Https).unwrap();
        let bytes = sealed_prologue(&machine, &host);
        assert_eq!(bytes.len(), 90);
        assert_eq!(&bytes[..24], b"bayt sealed prologue v1\0");
        assert_eq!(sealed_pair_channel(&machine).len(), 56);
    }
}
