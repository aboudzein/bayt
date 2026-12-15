//! The protocol domain: the two constants that tell one product's identities from another's.
//!
//! Everything else in this crate is the same for every product. What differs is the
//! [`Namespace`], the first word of every domain-separation prefix, and the address its pairing
//! links point at. A product states both once, as a type, and the compiler carries them to
//! every key, id and statement:
//!
//! ```
//! use opensecond_runtime_identity::{Namespace, ProtocolDomain, scoped};
//!
//! #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
//! enum Example {}
//!
//! impl ProtocolDomain for Example {
//!     const NAMESPACE: Namespace = Namespace::from_static("example");
//!     const PAIRING_BASE: &'static str = "https://example.com/pair";
//! }
//!
//! type SecretKey = scoped::SecretKey<Example>;
//!
//! let seed = [7; 32];
//! let here = SecretKey::from_bytes(&seed);
//! let there = opensecond_runtime_identity::SecretKey::from_bytes(&seed);
//! // One key, two namespaces, two unrelated machine ids.
//! assert_eq!(here.public_key().to_bytes(), there.public_key().to_bytes());
//! assert_ne!(here.machine_id().to_string(), there.machine_id().to_string());
//! ```
//!
//! The domain is a compile-time constant on purpose: a namespace read from a config file or a
//! message would let whoever writes that file or message choose what a signature means.

use std::fmt::{self, Debug};
use std::hash::Hash;

/// A protocol's name: the first word of each of its domain-separation prefixes.
///
/// 1 to 32 characters from `a-z`, `0-9` and `-`. It has no space, so the first space of a
/// prefix always ends the namespace, and no two (namespace, label) pairs give one prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Namespace(&'static str);

impl Namespace {
    /// The longest namespace, in characters.
    pub const MAX_LEN: usize = 32;

    /// `bayt`, the namespace of this crate's own domain ([`Bayt`]).
    pub const BAYT: Self = Self::from_static("bayt");

    /// The namespace `name`.
    ///
    /// # Panics
    ///
    /// When `name` isn't 1 to 32 characters from `a-z`, `0-9` and `-`. In a `const`, as
    /// [`ProtocolDomain::NAMESPACE`] is, that is a compile error:
    ///
    /// ```compile_fail
    /// const BAD: opensecond_runtime_identity::Namespace = opensecond_runtime_identity::Namespace::from_static("two words");
    /// ```
    #[must_use]
    pub const fn from_static(name: &'static str) -> Self {
        let bytes = name.as_bytes();
        assert!(
            !bytes.is_empty() && bytes.len() <= Self::MAX_LEN,
            "a namespace is 1 to 32 characters"
        );
        let mut i = 0;
        while i < bytes.len() {
            assert!(
                matches!(bytes[i], b'a'..=b'z' | b'0'..=b'9' | b'-'),
                "a namespace is lowercase letters, digits and hyphens"
            );
            i += 1;
        }
        Self(name)
    }

    /// The namespace as text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for Namespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// A product's protocol domain, as a type with no values (an empty enum).
///
/// The types of [`scoped`](crate::scoped) take it as their parameter, so a machine id of one
/// domain can't be passed where another's is expected. The supertraits are what `derive` asks
/// of a type parameter; `#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]`
/// gives them all.
pub trait ProtocolDomain: Copy + Ord + Hash + Debug + Send + Sync + 'static {
    /// The first word of all twelve prefixes ([`Prefixes`](crate::statement::Prefixes)).
    const NAMESPACE: Namespace;

    /// Where the product's pairing links point, before their `#`: visible ASCII with no `#` of
    /// its own. Use an address you control: the page there can read a link's one-time code.
    const PAIRING_BASE: &'static str;
}

/// This crate's own domain, for programs that don't need one of their own.
///
/// Its pairing address is under `.example`, which RFC 2606 reserves and nobody can register: a
/// link made with it opens no one's page. Give
/// [`PairingLink::format_with_base`](crate::scoped::PairingLink::format_with_base) a real one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bayt {}

impl ProtocolDomain for Bayt {
    const NAMESPACE: Namespace = Namespace::BAYT;
    const PAIRING_BASE: &'static str = "https://bayt.example/pair";
}

/// A second domain for the unit tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Other {}

#[cfg(test)]
impl ProtocolDomain for Other {
    const NAMESPACE: Namespace = Namespace::from_static("other");
    const PAIRING_BASE: &'static str = "https://other.example/pair";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespaces_are_one_lowercase_word() {
        for name in ["bayt", "a", "a-1", "abcdefghijklmnopqrstuvwxyz012345"] {
            assert_eq!(Namespace::from_static(name).to_string(), name);
        }
        for name in [
            "",
            "Bayt",
            "two words",
            "nul\0",
            "café",
            "abcdefghijklmnopqrstuvwxyz0123456",
        ] {
            assert!(
                std::panic::catch_unwind(|| Namespace::from_static(name)).is_err(),
                "{name:?}"
            );
        }
    }
}
