//! Relay tickets: a statement a machine gives a paired device, which the device shows the relay
//! to count on a budget of its own.

use std::fmt;
use std::str::FromStr;

use crate::domain::ProtocolDomain;
use crate::encoding::{DecodeError, base64url, from_base64url};
use crate::machine_id::MachineId;
use crate::random::{RandomError, fill_random};
use crate::relay_domain::RelayDomain;
use crate::statement::{Encoder, Prefixes, Statement, sealed};
use crate::time::UnixMillis;

/// A ticket's id: 16 random bytes. Its text is 22 characters of base64url without padding.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TicketId([u8; TicketId::LEN]);

impl TicketId {
    /// A ticket id's length in bytes.
    pub const LEN: usize = 16;

    /// A fresh id from the operating system's random source.
    ///
    /// # Errors
    ///
    /// [`RandomError`] when the operating system can't provide randomness.
    pub fn generate() -> Result<Self, RandomError> {
        let mut bytes = [0_u8; Self::LEN];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// The id whose bytes are `bytes`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// The id's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Display for TicketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&base64url(&self.0))
    }
}

impl fmt::Debug for TicketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TicketId({self})")
    }
}

impl FromStr for TicketId {
    type Err = DecodeError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        from_base64url(text).map(Self)
    }
}

/// `<namespace> relay ticket v1`: machine id, relay domain, ticket id, expires.
///
/// Signed by the machine's identity key. The relay checks it against the key the machine
/// authenticated its uplink with, for the id in the device's path and its own domain, so a
/// ticket is good for one machine at one relay, until it expires or is retired.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelayTicketStatement<D: ProtocolDomain> {
    machine: MachineId<D>,
    relay_domain: RelayDomain,
    ticket: TicketId,
    expires: UnixMillis,
}

impl<D: ProtocolDomain> RelayTicketStatement<D> {
    /// How long a ticket lasts from when it is made: 24 hours.
    pub const LIFETIME: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

    /// The ticket `ticket` for `machine` at `relay_domain`, good until `expires`.
    #[must_use]
    pub const fn new(
        machine: MachineId<D>,
        relay_domain: RelayDomain,
        ticket: TicketId,
        expires: UnixMillis,
    ) -> Self {
        Self {
            machine,
            relay_domain,
            ticket,
            expires,
        }
    }

    /// The machine's id.
    #[must_use]
    pub const fn machine(&self) -> &MachineId<D> {
        &self.machine
    }

    /// The relay's domain.
    #[must_use]
    pub const fn relay_domain(&self) -> &RelayDomain {
        &self.relay_domain
    }

    /// The ticket's id.
    #[must_use]
    pub const fn ticket(&self) -> TicketId {
        self.ticket
    }

    /// When it stops counting.
    #[must_use]
    pub const fn expires(&self) -> UnixMillis {
        self.expires
    }
}

impl<D: ProtocolDomain> sealed::Sealed for RelayTicketStatement<D> {}

impl<D: ProtocolDomain> Statement for RelayTicketStatement<D> {
    const PREFIX: &'static str = Prefixes::<D>::RELAY_TICKET;

    fn to_bytes(&self) -> Vec<u8> {
        Encoder::new(Self::PREFIX)
            .text(&self.machine.to_string())
            .text(self.relay_domain.as_str())
            .bytes(self.ticket.as_bytes())
            .time(self.expires)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretKey;

    #[test]
    fn a_ticket_is_good_for_one_machine_at_one_relay() {
        let key = SecretKey::from_bytes(&[3; 32]);
        let domain: RelayDomain = "relay.example".parse().unwrap();
        let expires = UnixMillis::new(1_795_561_073_000).unwrap();
        let id = TicketId::from_bytes([7; 16]);
        let ticket = RelayTicketStatement::new(key.machine_id(), domain, id, expires);
        let signature = key.sign(&ticket);
        assert_eq!(key.public_key().verify(&ticket, &signature), Ok(()));
        let elsewhere = RelayTicketStatement::new(
            key.machine_id(),
            "other.example".parse().unwrap(),
            id,
            expires,
        );
        assert!(key.public_key().verify(&elsewhere, &signature).is_err());
        assert_eq!(id.to_string().len(), 22);
        assert_eq!(id.to_string().parse::<TicketId>(), Ok(id));
    }
}
