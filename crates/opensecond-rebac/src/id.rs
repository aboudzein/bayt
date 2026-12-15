//! Validated relationship identifiers, canonical tuple keys, monotonic [`Zookie`] causal
//! revision tokens, and constant-time SHA-256 [`ContentDigest`] values.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use data_encoding::HEXLOWER;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::error::IdError;

/// Maximum byte length of a validated [`TypeName`].
pub const TYPE_NAME_MAX_LEN: usize = 64;

/// Maximum byte length of a validated [`RelationName`].
pub const RELATION_NAME_MAX_LEN: usize = 64;

/// Maximum byte length of a validated [`ObjectId`].
pub const OBJECT_ID_MAX_LEN: usize = 128;

/// Maximum byte length of a validated [`ShareTokenId`].
pub const SHARE_TOKEN_ID_MAX_LEN: usize = 128;

/// Default domain tag used by [`ContentDigest::of_bytes`].
pub const CONTENT_DIGEST_TAG: &str = "bayt-rebac-content-v1";

/// Domain tag prefixed onto every canonical [`TupleKey`] byte encoding before SHA-256.
pub const TUPLE_DIGEST_TAG: &str = "bayt-rebac-tuple-v1";

/// Domain tag used by [`hash_share_token`](crate::share::hash_share_token) for share-link
/// verification.
pub const SHARE_TOKEN_DIGEST_TAG: &str = "bayt-rebac-share-token-v1";

/// Domain tag prefixed onto every canonical [`ProofWitness`](crate::eval::ProofWitness) byte
/// encoding before SHA-256.
pub const WITNESS_DIGEST_TAG: &str = "bayt-rebac-witness-v1";

fn validate_lower_symbol(text: &str, max: usize) -> Result<(), IdError> {
    if text.is_empty() {
        return Err(IdError::Empty);
    }
    if text.len() > max {
        return Err(IdError::TooLong {
            max,
            found: text.len(),
        });
    }
    if text.contains("..") {
        return Err(IdError::TraversalForbidden);
    }
    for (idx, ch) in text.char_indices() {
        if ch.is_control() {
            return Err(IdError::ControlCharacter {
                codepoint: u32::from(ch),
                position: idx,
            });
        }
        if idx == 0 {
            if !ch.is_ascii_lowercase() {
                return Err(IdError::LeadingCharacter { ch });
            }
        } else if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-')) {
            return Err(IdError::InvalidCharacter { ch, position: idx });
        }
    }
    Ok(())
}

fn validate_object_id(text: &str) -> Result<(), IdError> {
    if text.is_empty() {
        return Err(IdError::Empty);
    }
    if text.len() > OBJECT_ID_MAX_LEN {
        return Err(IdError::TooLong {
            max: OBJECT_ID_MAX_LEN,
            found: text.len(),
        });
    }
    if text.contains("..") {
        return Err(IdError::TraversalForbidden);
    }
    for (idx, ch) in text.char_indices() {
        if ch.is_control() {
            return Err(IdError::ControlCharacter {
                codepoint: u32::from(ch),
                position: idx,
            });
        }
        if idx == 0 {
            if !ch.is_ascii_alphanumeric() {
                return Err(IdError::LeadingCharacter { ch });
            }
        } else if !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '/' | '-')) {
            return Err(IdError::InvalidCharacter { ch, position: idx });
        }
    }
    Ok(())
}

fn validate_share_token_id(text: &str) -> Result<(), IdError> {
    if text.is_empty() {
        return Err(IdError::Empty);
    }
    if text.len() > SHARE_TOKEN_ID_MAX_LEN {
        return Err(IdError::TooLong {
            max: SHARE_TOKEN_ID_MAX_LEN,
            found: text.len(),
        });
    }
    if text.contains("..") {
        return Err(IdError::TraversalForbidden);
    }
    for (idx, ch) in text.char_indices() {
        if ch.is_control() {
            return Err(IdError::ControlCharacter {
                codepoint: u32::from(ch),
                position: idx,
            });
        }
        if idx == 0 {
            if !ch.is_ascii_alphanumeric() {
                return Err(IdError::LeadingCharacter { ch });
            }
        } else if !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '/' | '-')) {
            return Err(IdError::InvalidCharacter { ch, position: idx });
        }
    }
    Ok(())
}

macro_rules! define_validated_string {
    ($(#[$meta:meta])* $name:ident, $label:literal, $validator:expr) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Validates and constructs a new identifier.
            ///
            /// # Errors
            ///
            /// Returns [`IdError`] if empty, over length limit, containing `..`, or using
            /// disallowed or control characters.
            pub fn new(raw: impl AsRef<str>) -> Result<Self, IdError> {
                Self::parse(raw.as_ref())
            }

            /// Parses a string slice into a validated identifier.
            ///
            /// # Errors
            ///
            /// Returns [`IdError`] if validation fails.
            pub fn parse(text: &str) -> Result<Self, IdError> {
                $validator(text)?;
                Ok(Self(text.to_owned()))
            }

            /// Returns the identifier as a string slice.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", $label, self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <Cow<'de, str>>::deserialize(deserializer)?;
                Self::parse(&text).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_validated_string!(
    /// Validated schema namespace type name (`1..=64` ASCII bytes, leading `[a-z]`, remaining
    /// `[a-z0-9_-]`, rejecting `..`).
    TypeName,
    "TypeName",
    |s| validate_lower_symbol(s, TYPE_NAME_MAX_LEN)
);

define_validated_string!(
    /// Validated relation name on a namespace (`1..=64` ASCII bytes, leading `[a-z]`, remaining
    /// `[a-z0-9_-]`, rejecting `..`).
    RelationName,
    "RelationName",
    |s| validate_lower_symbol(s, RELATION_NAME_MAX_LEN)
);

define_validated_string!(
    /// Validated object identifier (`1..=128` ASCII bytes, leading `[a-zA-Z0-9]`, remaining
    /// `[a-zA-Z0-9._/-]`, rejecting `:`, `#`, `@`, `*`, and `..` so `"ty:id"` is injective).
    ObjectId,
    "ObjectId",
    validate_object_id
);

define_validated_string!(
    /// Validated identifier for an attenuated share grant (`1..=128` ASCII bytes, leading
    /// `[a-zA-Z0-9]`, remaining `[a-zA-Z0-9._:/-]`, rejecting `..`).
    ShareTokenId,
    "ShareTokenId",
    validate_share_token_id
);

/// Canonical typed resource reference formatted as `<type>:<id>`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectRef {
    /// Namespace type name (for example, `document` or `user`).
    pub ty: TypeName,
    /// Resource identifier within that namespace.
    pub id: ObjectId,
}

impl ObjectRef {
    /// Constructs an [`ObjectRef`] from validated [`TypeName`] and [`ObjectId`] components.
    #[must_use]
    pub const fn new(ty: TypeName, id: ObjectId) -> Self {
        Self { ty, id }
    }

    /// Validates raw type and identifier strings and constructs an [`ObjectRef`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if either component violates its identifier alphabet.
    pub fn from_parts(ty: impl AsRef<str>, id: impl AsRef<str>) -> Result<Self, IdError> {
        Ok(Self {
            ty: TypeName::new(ty)?,
            id: ObjectId::new(id)?,
        })
    }

    /// Parses a canonical `<type>:<id>` string.
    ///
    /// # Errors
    ///
    /// Returns [`IdError::MalformedObjectRef`] if `:` is absent, or [`IdError`] if either side
    /// fails validation.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        let Some((ty_str, id_str)) = text.split_once(':') else {
            return Err(IdError::MalformedObjectRef {
                input: text.to_owned(),
            });
        };
        Self::from_parts(ty_str, id_str)
    }

    pub(crate) fn encode_canonical(&self, out: &mut Vec<u8>) {
        put_bytes(out, self.ty.as_str().as_bytes());
        put_bytes(out, self.id.as_str().as_bytes());
    }
}

impl fmt::Display for ObjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.ty, self.id)
    }
}

impl fmt::Debug for ObjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectRef(\"{self}\")")
    }
}

impl FromStr for ObjectRef {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for ObjectRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ObjectRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Subject of a relationship tuple: a direct object, a nested userset, or a typed wildcard.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubjectRef {
    /// Concrete principal or object reference (`<type>:<id>`).
    Direct(ObjectRef),
    /// Dynamic userset indirection (`<type>:<id>#<relation>`).
    Userset {
        /// Target object whose relation members are included.
        object: ObjectRef,
        /// Relation on `object`.
        relation: RelationName,
    },
    /// Type-wide wildcard matching any [`SubjectRef::Direct`] of type `ty` (`<type>:*`).
    Wildcard(TypeName),
}

impl SubjectRef {
    /// Constructs a [`SubjectRef::Direct`] from raw type and identifier strings.
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if either component is invalid.
    pub fn direct(ty: impl AsRef<str>, id: impl AsRef<str>) -> Result<Self, IdError> {
        Ok(Self::Direct(ObjectRef::from_parts(ty, id)?))
    }

    /// Constructs a [`SubjectRef::Userset`] from raw type, identifier, and relation strings.
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if any component is invalid.
    pub fn userset(
        ty: impl AsRef<str>,
        id: impl AsRef<str>,
        relation: impl AsRef<str>,
    ) -> Result<Self, IdError> {
        Ok(Self::Userset {
            object: ObjectRef::from_parts(ty, id)?,
            relation: RelationName::new(relation)?,
        })
    }

    /// Constructs a [`SubjectRef::Wildcard`] from a raw namespace type string.
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if `ty` is invalid.
    pub fn wildcard(ty: impl AsRef<str>) -> Result<Self, IdError> {
        Ok(Self::Wildcard(TypeName::new(ty)?))
    }

    /// Parses `<type>:<id>`, `<type>:<id>#<relation>`, or `<type>:*`.
    ///
    /// # Errors
    ///
    /// Returns [`IdError::MalformedSubjectRef`] or component [`IdError`] on malformed syntax.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        if text.is_empty() {
            return Err(IdError::Empty);
        }
        if let Some((obj_str, rel_str)) = text.split_once('#') {
            if rel_str.contains('#') || obj_str.is_empty() || rel_str.is_empty() {
                return Err(IdError::MalformedSubjectRef {
                    input: text.to_owned(),
                });
            }
            let object = ObjectRef::parse(obj_str)?;
            let relation = RelationName::parse(rel_str)?;
            return Ok(Self::Userset { object, relation });
        }
        if let Some(ty_str) = text.strip_suffix(":*") {
            let ty = TypeName::parse(ty_str)?;
            return Ok(Self::Wildcard(ty));
        }
        if !text.contains(':') {
            return Err(IdError::MalformedSubjectRef {
                input: text.to_owned(),
            });
        }
        Ok(Self::Direct(ObjectRef::parse(text)?))
    }

    pub(crate) fn encode_canonical(&self, out: &mut Vec<u8>) {
        match self {
            Self::Direct(obj) => {
                out.push(0x01);
                obj.encode_canonical(out);
            }
            Self::Userset { object, relation } => {
                out.push(0x02);
                object.encode_canonical(out);
                put_bytes(out, relation.as_str().as_bytes());
            }
            Self::Wildcard(ty) => {
                out.push(0x03);
                put_bytes(out, ty.as_str().as_bytes());
            }
        }
    }
}

impl fmt::Display for SubjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct(obj) => write!(f, "{obj}"),
            Self::Userset { object, relation } => write!(f, "{object}#{relation}"),
            Self::Wildcard(ty) => write!(f, "{ty}:*"),
        }
    }
}

impl fmt::Debug for SubjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SubjectRef(\"{self}\")")
    }
}

impl FromStr for SubjectRef {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for SubjectRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SubjectRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Canonical relationship tuple `<object>#<relation>@<subject>`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TupleKey {
    /// Resource object on which the relation is asserted.
    pub object: ObjectRef,
    /// Relation name on `object`.
    pub relation: RelationName,
    /// Subject granted `relation` on `object`.
    pub subject: SubjectRef,
}

impl TupleKey {
    /// Constructs a [`TupleKey`] from validated components.
    #[must_use]
    pub const fn new(object: ObjectRef, relation: RelationName, subject: SubjectRef) -> Self {
        Self {
            object,
            relation,
            subject,
        }
    }

    /// Parses a canonical `<object>#<relation>@<subject>` tuple string.
    ///
    /// # Errors
    ///
    /// Returns [`IdError::MalformedTupleKey`] or component [`IdError`] if syntax or any field
    /// violates identifier rules.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        let Some((lhs, subj_str)) = text.split_once('@') else {
            return Err(IdError::MalformedTupleKey {
                input: text.to_owned(),
            });
        };
        if subj_str.contains('@') || subj_str.is_empty() {
            return Err(IdError::MalformedTupleKey {
                input: text.to_owned(),
            });
        }
        let Some((obj_str, rel_str)) = lhs.split_once('#') else {
            return Err(IdError::MalformedTupleKey {
                input: text.to_owned(),
            });
        };
        if rel_str.contains('#') || obj_str.is_empty() || rel_str.is_empty() {
            return Err(IdError::MalformedTupleKey {
                input: text.to_owned(),
            });
        }
        Ok(Self {
            object: ObjectRef::parse(obj_str)?,
            relation: RelationName::parse(rel_str)?,
            subject: SubjectRef::parse(subj_str)?,
        })
    }

    pub(crate) fn encode_body(&self, out: &mut Vec<u8>) {
        self.object.encode_canonical(out);
        put_bytes(out, self.relation.as_str().as_bytes());
        self.subject.encode_canonical(out);
    }

    /// Returns the canonical, injective, length-prefixed big-endian byte framing of this tuple.
    ///
    /// Layout:
    /// `put(TUPLE_DIGEST_TAG) || put(object.ty) || put(object.id) || put(relation) || subject_tag || ...`
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        put_bytes(&mut out, TUPLE_DIGEST_TAG.as_bytes());
        self.encode_body(&mut out);
        out
    }

    /// Computes the canonical SHA-256 [`ContentDigest`] committing to all fields of this tuple.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::sha256_raw(&self.canonical_bytes())
    }
}

impl fmt::Display for TupleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}@{}", self.object, self.relation, self.subject)
    }
}

impl fmt::Debug for TupleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TupleKey(\"{self}\")")
    }
}

impl FromStr for TupleKey {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for TupleKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for TupleKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Strictly monotonic causal revision token (Google Zanzibar "Zookie") used to prevent the
/// New-Enemy anomaly across stale snapshot reads.
///
/// Value `0` ([`Zookie::ZERO`]) denotes an empty initial store before any tuple mutation; each
/// state-changing [`TupleStore::write`](crate::store::TupleStore::write) advances the store
/// revision strictly by `+1`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Zookie(u64);

impl Zookie {
    /// Initial revision token (`0`) of an unmutated store.
    pub const ZERO: Self = Self(0);

    /// Revision token (`1`) produced by the first state-changing mutation.
    pub const FIRST: Self = Self(1);

    /// Wraps a raw `u64` into a [`Zookie`].
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the underlying monotonic `u64` revision counter.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns `true` if the token equals [`Zookie::ZERO`].
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Advances the revision token strictly by `+1`.
    ///
    /// # Errors
    ///
    /// Returns [`IdError::ZookieOverflow`] if `self` is already `u64::MAX`.
    pub const fn next(self) -> Result<Self, IdError> {
        match self.0.checked_add(1) {
            Some(next) => Ok(Self(next)),
            None => Err(IdError::ZookieOverflow { current: self }),
        }
    }

    /// Returns `true` when snapshot revision `self` is at least as recent as `min_zookie`.
    #[must_use]
    pub const fn satisfies(self, min_zookie: Self) -> bool {
        self.0 >= min_zookie.0
    }
}

impl fmt::Display for Zookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Canonical 256-bit SHA-256 digest with constant-time equality (`subtle`) and strict lowercase
/// 64-character hexadecimal encoding.
#[derive(Clone, Copy)]
pub struct ContentDigest([u8; 32]);

impl ContentDigest {
    /// Computes the raw SHA-256 digest of `bytes`.
    #[must_use]
    pub fn sha256_raw(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// Computes a domain-tagged, length-prefixed SHA-256 digest over `(tag, payload)`.
    ///
    /// Encodes `u64_be(tag.len()) || tag || u64_be(payload.len()) || payload`.
    #[must_use]
    pub fn of_tagged(tag: &str, payload: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(len_u64(tag.len()).to_be_bytes());
        hasher.update(tag.as_bytes());
        hasher.update(len_u64(payload.len()).to_be_bytes());
        hasher.update(payload);
        Self(hasher.finalize().into())
    }

    /// Computes a canonical tagged SHA-256 digest using [`CONTENT_DIGEST_TAG`].
    #[must_use]
    pub fn of_bytes(payload: &[u8]) -> Self {
        Self::of_tagged(CONTENT_DIGEST_TAG, payload)
    }

    /// Constructs a digest directly from 32 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Constructs a digest from a byte slice if its length is exactly 32.
    ///
    /// # Errors
    ///
    /// Returns [`IdError::InvalidDigestLength`] if `bytes.len() != 32`.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, IdError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| IdError::InvalidDigestLength { found: bytes.len() })?;
        Ok(Self(arr))
    }

    /// Returns the raw 32-byte digest array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the digest as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        HEXLOWER.encode(&self.0)
    }
}

impl PartialEq for ContentDigest {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for ContentDigest {}

impl std::hash::Hash for ContentDigest {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl PartialOrd for ContentDigest {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ContentDigest {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

impl FromStr for ContentDigest {
    type Err = IdError;

    /// Parses strictly 64 lowercase hexadecimal digits, rejecting uppercase letters.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != 64 {
            return Err(IdError::InvalidDigestLength { found: text.len() });
        }
        let mut out = [0_u8; 32];
        let (pairs, _) = text.as_bytes().as_chunks::<2>();
        for (idx, pair) in pairs.iter().enumerate() {
            let hi =
                decode_lower_hex(pair[0]).ok_or(IdError::InvalidDigestHex { position: idx * 2 })?;
            let lo = decode_lower_hex(pair[1]).ok_or(IdError::InvalidDigestHex {
                position: idx * 2 + 1,
            })?;
            out[idx] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

const fn decode_lower_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContentDigest({self})")
    }
}

impl Serialize for ContentDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ContentDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::from_str(&text).map_err(serde::de::Error::custom)
    }
}

pub(crate) fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&len_u64(bytes.len()).to_be_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_relation_and_object_id_alphabets_are_injective() {
        assert!(TypeName::new("document").is_ok());
        assert!(RelationName::new("can_view-2").is_ok());
        assert!(ObjectId::new("spec-1.v2/draft").is_ok());
        assert!(ShareTokenId::new("share:01_abc").is_ok());

        // Delimiters reserved for canonical tuple grammar are forbidden inside ObjectId.
        assert!(ObjectId::new("a:b").is_err());
        assert!(ObjectId::new("a#b").is_err());
        assert!(ObjectId::new("a@b").is_err());
        assert!(ObjectId::new("*").is_err());
        assert!(ObjectId::new("a/../b").is_err());

        // TypeName and RelationName require leading lowercase ASCII.
        assert!(TypeName::new("Document").is_err());
        assert!(RelationName::new("1rel").is_err());
        assert!(TypeName::new("").is_err());
        assert!(TypeName::new("a".repeat(TYPE_NAME_MAX_LEN + 1)).is_err());
    }

    #[test]
    fn canonical_tuple_parsing_round_trips() {
        let direct = TupleKey::parse("document:spec-1#viewer@user:alice").unwrap();
        assert_eq!(direct.to_string(), "document:spec-1#viewer@user:alice");
        assert_eq!(direct.subject, SubjectRef::direct("user", "alice").unwrap());

        let userset = TupleKey::parse("document:spec-1#viewer@group:eng#member").unwrap();
        assert_eq!(
            userset.to_string(),
            "document:spec-1#viewer@group:eng#member"
        );
        assert_eq!(
            userset.subject,
            SubjectRef::userset("group", "eng", "member").unwrap()
        );

        let wildcard = TupleKey::parse("document:public-1#viewer@user:*").unwrap();
        assert_eq!(wildcard.to_string(), "document:public-1#viewer@user:*");
        assert_eq!(wildcard.subject, SubjectRef::wildcard("user").unwrap());

        assert!(TupleKey::parse("document:spec-1#viewer").is_err());
        assert!(TupleKey::parse("document:spec-1@user:alice").is_err());
        assert!(TupleKey::parse("document:spec-1#viewer@user:alice@extra").is_err());
        assert!(TupleKey::parse("document:spec-1#viewer@group:eng#a#b").is_err());
    }

    #[test]
    fn zookie_monotonicity_and_content_digest_hygiene() {
        let z0 = Zookie::ZERO;
        let z1 = z0.next().unwrap();
        assert_eq!(z1, Zookie::FIRST);
        assert!(z1.satisfies(z0));
        assert!(!z0.satisfies(z1));
        assert_eq!(
            Zookie::new(u64::MAX).next(),
            Err(IdError::ZookieOverflow {
                current: Zookie::new(u64::MAX)
            })
        );

        let raw = ContentDigest::sha256_raw(b"abc");
        assert_eq!(
            raw.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_ne!(ContentDigest::of_bytes(b"abc"), raw);
        assert_eq!(
            ContentDigest::from_str(&raw.to_hex().to_uppercase()),
            Err(IdError::InvalidDigestHex { position: 0 })
        );
    }
}
