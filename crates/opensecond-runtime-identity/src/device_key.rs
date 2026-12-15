//! The statements a key signs about itself: a device's proof at pairing, and a key's hand-over
//! to its successor.

use std::fmt;
use std::str::FromStr;

use crate::domain::ProtocolDomain;
use crate::keys::PublicKey;
use crate::machine_id::MachineId;
use crate::statement::{Encoder, Prefixes, Statement, sealed};
use crate::time::UnixMillis;

/// Which side of a device and a machine a key or a statement is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// `machine`.
    Machine,
    /// `device`.
    Device,
}

impl Role {
    /// The role's text, as statements sign it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Device => "device",
        }
    }

    /// The other side.
    #[must_use]
    pub const fn peer(self) -> Self {
        match self {
            Self::Machine => Self::Device,
            Self::Device => Self::Machine,
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A role's text that isn't `machine` or `device`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("a role is machine or device")]
pub struct RoleError;

impl FromStr for Role {
    type Err = RoleError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "machine" => Ok(Self::Machine),
            "device" => Ok(Self::Device),
            _ => Err(RoleError),
        }
    }
}

/// A pairing code's hash: SHA-256 of the code normalised (its letters and digits only,
/// uppercase), the value the machine stores.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CodeHash([u8; CodeHash::LEN]);

impl CodeHash {
    /// The hash's length in bytes.
    pub const LEN: usize = 32;

    /// The hash whose bytes are `bytes`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// The hash of the code typed as `typed`: its letters and digits, uppercase.
    #[must_use]
    pub fn of_typed(typed: &str) -> Self {
        use sha2::{Digest, Sha256};
        let normal: String = typed
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_uppercase())
            .collect();
        Self(Sha256::digest(normal.as_bytes()).into())
    }

    /// The hash's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Debug for CodeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Whoever holds an outstanding code's hash can pair with it.
        f.write_str("CodeHash(…)")
    }
}

/// `<namespace> device key v1`: machine id, code hash.
///
/// Signed by the device's identity key when it pairs over a direct route: it proves the device holds the key it asks the machine to keep,
/// for this machine and this code.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceKeyStatement<D: ProtocolDomain> {
    machine: MachineId<D>,
    code: CodeHash,
}

impl<D: ProtocolDomain> DeviceKeyStatement<D> {
    /// The statement for pairing with `machine` by the code whose hash is `code`.
    #[must_use]
    pub const fn new(machine: MachineId<D>, code: CodeHash) -> Self {
        Self { machine, code }
    }

    /// The machine's id.
    #[must_use]
    pub const fn machine(&self) -> &MachineId<D> {
        &self.machine
    }

    /// The code's hash.
    #[must_use]
    pub const fn code(&self) -> &CodeHash {
        &self.code
    }
}

impl<D: ProtocolDomain> sealed::Sealed for DeviceKeyStatement<D> {}

impl<D: ProtocolDomain> Statement for DeviceKeyStatement<D> {
    const PREFIX: &'static str = Prefixes::<D>::DEVICE_KEY;

    fn to_bytes(&self) -> Vec<u8> {
        Encoder::new(Self::PREFIX)
            .text(&self.machine.to_string())
            .bytes(self.code.as_bytes())
            .finish()
    }
}

/// `<namespace> key handover v1`: role, old public key, new public key, time.
///
/// Signed by the old key, to name the new one as its successor. Whether to follow it is the
/// caller's choice: whoever stole the old key can sign one too.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyHandoverStatement<D: ProtocolDomain> {
    role: Role,
    old: PublicKey<D>,
    new: PublicKey<D>,
    time: UnixMillis,
}

impl<D: ProtocolDomain> KeyHandoverStatement<D> {
    /// The statement handing `role`'s key `old` over to `new`, made at `time`.
    #[must_use]
    pub const fn new(role: Role, old: PublicKey<D>, new: PublicKey<D>, time: UnixMillis) -> Self {
        Self {
            role,
            old,
            new,
            time,
        }
    }

    /// Whose key it is.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// The key handing over, which signs.
    #[must_use]
    pub const fn old(&self) -> &PublicKey<D> {
        &self.old
    }

    /// Its successor.
    #[must_use]
    pub const fn new_key(&self) -> &PublicKey<D> {
        &self.new
    }

    /// When it was made.
    #[must_use]
    pub const fn time(&self) -> UnixMillis {
        self.time
    }
}

impl<D: ProtocolDomain> sealed::Sealed for KeyHandoverStatement<D> {}

impl<D: ProtocolDomain> Statement for KeyHandoverStatement<D> {
    const PREFIX: &'static str = Prefixes::<D>::KEY_HANDOVER;

    fn to_bytes(&self) -> Vec<u8> {
        Encoder::new(Self::PREFIX)
            .text(self.role.as_str())
            .bytes(self.old.as_bytes())
            .bytes(self.new.as_bytes())
            .time(self.time)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretKey;

    #[test]
    fn a_code_hash_ignores_case_spaces_and_the_dash() {
        assert_eq!(
            CodeHash::of_typed("abcd-efgh"),
            CodeHash::of_typed("ABCD EFGH")
        );
        assert_ne!(
            CodeHash::of_typed("abcd-efgh"),
            CodeHash::of_typed("abcd-efgj")
        );
        assert_eq!(format!("{:?}", CodeHash::of_typed("x")), "CodeHash(…)");
    }

    #[test]
    fn a_device_key_statement_names_the_machine_and_the_code() {
        let device = SecretKey::from_bytes(&[9; 32]);
        let machine = SecretKey::from_bytes(&[3; 32]).machine_id();
        let statement = DeviceKeyStatement::new(machine, CodeHash::of_typed("ABCD-EFGH"));
        let signature = device.sign(&statement);
        assert_eq!(device.public_key().verify(&statement, &signature), Ok(()));
        let other = DeviceKeyStatement::new(machine, CodeHash::of_typed("ABCD-EFGJ"));
        assert!(device.public_key().verify(&other, &signature).is_err());
    }

    #[test]
    fn roles_read_and_write() {
        for role in [Role::Machine, Role::Device] {
            assert_eq!(role.as_str().parse(), Ok(role));
            assert_eq!(role.peer().peer(), role);
        }
        assert_eq!("Machine".parse::<Role>(), Err(RoleError));
    }
}
