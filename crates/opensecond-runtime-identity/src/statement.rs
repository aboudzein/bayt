//! The one byte encoding of everything a key signs, and of the machine id's hash input.
//!
//! `statement(prefix, fields)` is:
//!
//! - the ASCII prefix, then a `0x00` byte;
//! - then each field as a 4-byte big-endian length followed by its bytes.
//!
//! A time is 8 bytes (big-endian milliseconds since the Unix epoch), a key or nonce its raw
//! bytes, and text its UTF-8 bytes in its normal form. The lengths keep one field from sliding
//! into the next, and the prefix, different for every kind of statement and every
//! [`Namespace`], keeps a signature made for one purpose from being valid for
//! another. `docs/CONCEPTS.md` proves that the encoding is injective.
//!
//! Each kind of statement is a type of this crate that implements [`Statement`]: its prefix and
//! its fields, in order. A new kind is a new type with a label of its own, written by the same
//! encoder.

use std::marker::PhantomData;

use crate::domain::{Namespace, ProtocolDomain};
use crate::time::UnixMillis;

/// The twelve domain-separation prefixes of the domain `D`: its namespace, a space, and a
/// versioned label.
///
/// ```
/// use opensecond_runtime_identity::{Bayt, statement::Prefixes};
///
/// assert_eq!(Prefixes::<Bayt>::PROBE, "bayt probe v1");
/// ```
#[derive(Debug)]
pub struct Prefixes<D>(PhantomData<D>);

macro_rules! prefixes {
    ($($(#[$doc:meta])* $name:ident = $label:literal;)+) => {
        impl<D: ProtocolDomain> Prefixes<D> {
            $(
                $(#[$doc])*
                pub const $name: &'static str = {
                    let joined: &'static Joined = &Joined::new(D::NAMESPACE, $label);
                    joined.as_str()
                };
            )+

            /// All twelve, in the order above.
            pub const ALL: [&'static str; 12] = [$(Self::$name),+];
        }
    };
}

prefixes! {
    /// `machine id v1`, the machine id's hash input: the public key. Hashed, never signed.
    MACHINE_ID = "machine id v1";
    /// `probe v1`, a probe's answer: nonce, machine id, kind, via, local, host.
    PROBE = "probe v1";
    /// `relay auth v1`, the relay handshake: relay domain, nonce, machine name, time.
    RELAY_AUTH = "relay auth v1";
    /// `link v1`, linking a machine to an account: account id, relay domain, machine name, time.
    LINK = "link v1";
    /// `unlink v1`, a machine leaving its account: machine id, relay domain, time.
    UNLINK = "unlink v1";
    /// `relay ticket v1`, a relay ticket: machine id, relay domain, ticket id, expires.
    RELAY_TICKET = "relay ticket v1";
    /// `device key v1`, a device's proof of its key at pairing: machine id, code hash.
    DEVICE_KEY = "device key v1";
    /// `key handover v1`, a key naming its successor: role, old key, new key, time.
    KEY_HANDOVER = "key handover v1";
    /// `sealed static v1`, a sealed session's static key: role, static key, expires.
    SEALED_STATIC = "sealed static v1";
    /// `sealed prologue v1`, a sealed session's Noise prologue: machine id, route kind, route
    /// host. Never signed.
    SEALED_PROLOGUE = "sealed prologue v1";
    /// `sealed pair v1`, CPace's channel identifier in sealed pairing: machine id. Never signed.
    SEALED_PAIR = "sealed pair v1";
    /// `sealed confirm v1`, a pairing slot's confirmation input: role, slot, handshake hash.
    /// Keyed, never signed.
    SEALED_CONFIRM = "sealed confirm v1";
}

/// `<namespace> <label>`, joined at compile time.
struct Joined {
    bytes: [u8; Joined::MAX_LEN],
    len: usize,
}

impl Joined {
    /// Room for the longest namespace, the space and the longest label; a longer label would
    /// fail to compile.
    const MAX_LEN: usize = Namespace::MAX_LEN + 32;

    const fn new(namespace: Namespace, label: &str) -> Self {
        let joined = Self {
            bytes: [0; Self::MAX_LEN],
            len: 0,
        };
        joined.push(namespace.as_str()).push(" ").push(label)
    }

    const fn push(mut self, text: &str) -> Self {
        let text = text.as_bytes();
        let mut i = 0;
        while i < text.len() {
            self.bytes[self.len] = text[i];
            self.len += 1;
            i += 1;
        }
        self
    }

    #[expect(
        clippy::panic,
        reason = "runs at compile time, on two strings joined whole"
    )]
    const fn as_str(&self) -> &str {
        match std::str::from_utf8(self.bytes.split_at(self.len).0) {
            Ok(text) => text,
            Err(_) => panic!("a prefix is ASCII"),
        }
    }
}

/// Something an identity key signs: a prefix and fields, encoded as the module docs say.
///
/// Only this crate's statement types implement it, so every prefix in use is listed in
/// [`Prefixes`], and nothing else can be signed with an identity key. The encodings that are
/// never signed (the sealed prologue, CPace's inputs) are functions in this crate, not
/// statements.
pub trait Statement: sealed::Sealed {
    /// The statement's domain-separation prefix, its namespace included.
    const PREFIX: &'static str;

    /// The bytes that are signed.
    fn to_bytes(&self) -> Vec<u8>;
}

pub(crate) mod sealed {
    /// Keeps [`super::Statement`] to this crate's types.
    pub trait Sealed {}
}

/// The longest field any statement type makes, in bytes: a host with its brackets and port.
const MAX_FIELD: usize = 1024;

/// Writes a statement: the prefix, then fields in order.
#[derive(Debug)]
pub(crate) struct Encoder {
    bytes: Vec<u8>,
}

impl Encoder {
    /// Starts a statement with `prefix` and its `0x00`.
    pub(crate) fn new(prefix: &str) -> Self {
        let mut bytes = Vec::with_capacity(prefix.len() + 128);
        bytes.extend_from_slice(prefix.as_bytes());
        bytes.push(0);
        Self { bytes }
    }

    /// Adds a field of raw bytes. Every field's type bounds it to a few hundred bytes (a host
    /// name to 253, a machine name to 240, an account id to 255), far below what its 4-byte
    /// length holds.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "every field's type bounds it to a few hundred bytes"
    )]
    pub(crate) fn bytes(mut self, field: &[u8]) -> Self {
        debug_assert!(field.len() <= MAX_FIELD, "a field's type bounds its length");
        self.bytes
            .extend_from_slice(&(field.len() as u32).to_be_bytes());
        self.bytes.extend_from_slice(field);
        self
    }

    /// Adds a text field: its UTF-8 bytes.
    pub(crate) fn text(self, field: &str) -> Self {
        self.bytes(field.as_bytes())
    }

    /// Adds a time: 8 bytes, big-endian milliseconds since the Unix epoch.
    pub(crate) fn time(self, time: UnixMillis) -> Self {
        // At most 2^53 - 1, as 8 bytes all the same.
        self.bytes(&time.get().to_be_bytes())
    }

    /// The statement's bytes.
    pub(crate) fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::domain::{Bayt, Other};

    #[test]
    fn prefix_then_zero_then_length_prefixed_fields() {
        let bytes = Encoder::new("p")
            .text("ab")
            .bytes(&[])
            .time(UnixMillis::new(1).unwrap())
            .finish();
        assert_eq!(
            bytes,
            [
                b'p', 0, // the prefix and its terminator
                0, 0, 0, 2, b'a', b'b', // "ab"
                0, 0, 0, 0, // an empty field
                0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1, // the time 1 ms
            ]
        );
    }

    #[test]
    fn fields_cannot_slide_into_each_other() {
        let one = Encoder::new("p").text("ab").text("c").finish();
        let two = Encoder::new("p").text("a").text("bc").finish();
        assert_ne!(one, two);
    }

    #[test]
    fn every_prefix_is_distinct_ascii_without_a_zero() {
        let all = [Prefixes::<Bayt>::ALL, Prefixes::<Other>::ALL].concat();
        assert_eq!(all.len(), 24);
        for (i, a) in all.iter().enumerate() {
            assert!(a.is_ascii() && !a.contains('\0'), "{a}");
            assert!(a.ends_with(" v1"), "{a}");
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert!(all[..12].iter().all(|prefix| prefix.starts_with("bayt ")));
        assert!(all[12..].iter().all(|prefix| prefix.starts_with("other ")));
    }

    /// Reads a statement back: the prefix, then the fields. That this exists and inverts the
    /// encoder is what makes the encoding injective.
    fn decode(bytes: &[u8]) -> (String, Vec<Vec<u8>>) {
        let end = bytes.iter().position(|&byte| byte == 0).unwrap();
        let prefix = String::from_utf8(bytes[..end].to_vec()).unwrap();
        let mut rest = &bytes[end + 1..];
        let mut fields = Vec::new();
        while !rest.is_empty() {
            let (len, after) = rest.split_at(4);
            let len = u32::from_be_bytes(len.try_into().unwrap()) as usize;
            let (field, after) = after.split_at(len);
            fields.push(field.to_vec());
            rest = after;
        }
        (prefix, fields)
    }

    proptest! {
        #[test]
        fn the_encoding_has_an_inverse(
            prefix in "[a-z0-9 -]{1,40}",
            fields in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..40), 0..8),
        ) {
            let bytes = fields
                .iter()
                .fold(Encoder::new(&prefix), |encoder, field| encoder.bytes(field))
                .finish();
            prop_assert_eq!(decode(&bytes), (prefix, fields));
        }
    }
}
