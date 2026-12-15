//! Typed errors returned by identifier validation, schema validation, relationship evaluation,
//! Zookie freshness enforcement, and attenuated share-link management.

use serde::{Deserialize, Serialize};

use crate::id::{ObjectRef, RelationName, ShareTokenId, TypeName, Zookie};

/// Why a string is not a valid canonical identifier, tuple expression, `Zookie`, or SHA-256
/// [`ContentDigest`](crate::id::ContentDigest).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum IdError {
    /// The input string is empty.
    #[error("identifier must not be empty")]
    Empty,
    /// The input exceeds the maximum byte length for this identifier type.
    #[error("identifier length {found} exceeds maximum {max} bytes")]
    TooLong {
        /// Maximum allowed length in bytes.
        max: usize,
        /// Observed length in bytes.
        found: usize,
    },
    /// The leading character does not match the allowed starting alphabet.
    #[error("invalid leading character {ch:?}")]
    LeadingCharacter {
        /// The disallowed leading character.
        ch: char,
    },
    /// A character outside the allowed ASCII alphabet appeared.
    #[error("invalid character {ch:?} at byte {position}")]
    InvalidCharacter {
        /// The disallowed character.
        ch: char,
        /// Zero-based UTF-8 byte offset.
        position: usize,
    },
    /// A control character appeared inside an identifier.
    #[error("control character U+{codepoint:04X} forbidden at byte {position}")]
    ControlCharacter {
        /// Unicode scalar value of the rejected control character.
        codepoint: u32,
        /// Zero-based UTF-8 byte offset.
        position: usize,
    },
    /// An identifier contains `..` path traversal.
    #[error("traversal segment `..` is forbidden")]
    TraversalForbidden,
    /// An [`ObjectRef`] string was not formatted as `<type>:<id>`.
    #[error("malformed object reference {input:?}: expected `<type>:<id>`")]
    MalformedObjectRef {
        /// Original raw string.
        input: String,
    },
    /// A [`SubjectRef`](crate::id::SubjectRef) string was not formatted as `<type>:<id>`,
    /// `<type>:<id>#<relation>`, or `<type>:*`.
    #[error(
        "malformed subject reference {input:?}: expected `<type>:<id>`, `<type>:<id>#<relation>`, or `<type>:*`"
    )]
    MalformedSubjectRef {
        /// Original raw string.
        input: String,
    },
    /// A [`TupleKey`](crate::id::TupleKey) string was not formatted as `<object>#<relation>@<subject>`.
    #[error("malformed tuple key {input:?}: expected `<object>#<relation>@<subject>`")]
    MalformedTupleKey {
        /// Original raw string.
        input: String,
    },
    /// A SHA-256 hex digest or byte slice is not the expected 32 bytes / 64 hex characters.
    #[error("expected 64 lowercase hex characters (or 32 raw bytes), found {found}")]
    InvalidDigestLength {
        /// Observed byte length.
        found: usize,
    },
    /// A SHA-256 hex digest contains an uppercase or non-hex character.
    #[error("invalid lowercase hex character at byte {position}")]
    InvalidDigestHex {
        /// Zero-based byte offset of the invalid character.
        position: usize,
    },
    /// Incrementing a [`Zookie`] causal revision token would overflow `u64::MAX`.
    #[error("zookie revision overflow at {current}")]
    ZookieOverflow {
        /// Current revision value before overflow.
        current: Zookie,
    },
}

/// Why a declarative userset rewrite schema failed registration or structural validation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum SchemaError {
    /// A namespace with the same [`TypeName`] is already registered.
    #[error("duplicate namespace `{namespace}`")]
    DuplicateNamespace {
        /// Colliding namespace type name.
        namespace: TypeName,
    },
    /// A relation with the same [`RelationName`] is already defined in this namespace.
    #[error("duplicate relation `{namespace}#{relation}`")]
    DuplicateRelation {
        /// Enclosing namespace type name.
        namespace: TypeName,
        /// Colliding relation name.
        relation: RelationName,
    },
    /// A referenced namespace type is not present in the schema registry.
    #[error("unknown namespace `{namespace}`")]
    UnknownNamespace {
        /// Missing namespace type name.
        namespace: TypeName,
    },
    /// A rewrite expression referenced a relation not defined on this namespace.
    #[error("unknown relation `{namespace}#{relation}`")]
    UnknownRelation {
        /// Enclosing namespace type name.
        namespace: TypeName,
        /// Missing relation name.
        relation: RelationName,
    },
    /// A `TupleToUserset` expression referenced a `computed` relation absent from every registered
    /// namespace.
    #[error(
        "relation `{namespace}#{relation}` references unknown computed relation `{computed}` in tuple-to-userset"
    )]
    UnknownComputedRelation {
        /// Enclosing namespace type name.
        namespace: TypeName,
        /// Enclosing relation name.
        relation: RelationName,
        /// Missing target computed relation name.
        computed: RelationName,
    },
    /// A `Union` or `Intersection` rewrite expression contained zero branches.
    #[error("empty {kind} expression in `{namespace}#{relation}`")]
    EmptySetExpr {
        /// Enclosing namespace type name.
        namespace: TypeName,
        /// Enclosing relation name.
        relation: RelationName,
        /// Set expression kind (`union` or `intersection`).
        kind: String,
    },
    /// A relation's rewrite expression directly references itself via `ComputedUserset`.
    #[error("direct computed-userset self-loop on `{namespace}#{relation}`")]
    DirectSelfLoop {
        /// Enclosing namespace type name.
        namespace: TypeName,
        /// Self-referencing relation name.
        relation: RelationName,
    },
    /// A rewrite expression violated another structural schema invariant.
    #[error("invalid rewrite on `{namespace}#{relation}`: {reason}")]
    InvalidRewrite {
        /// Enclosing namespace type name.
        namespace: TypeName,
        /// Enclosing relation name.
        relation: RelationName,
        /// Human-readable description of the invariant violation.
        reason: String,
    },
}

/// Why an access check, tree expansion, or object listing failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum CheckError {
    /// Snapshot causal revision is behind the caller-supplied `min_zookie` (New-Enemy protection).
    #[error("stale snapshot revision {actual} cannot satisfy min_zookie {required}")]
    StaleSnapshot {
        /// Minimum required causal revision token.
        required: Zookie,
        /// Actual revision observed on the snapshot.
        actual: Zookie,
    },
    /// The target object's namespace type is not registered in the schema.
    #[error("unknown namespace `{namespace}`")]
    UnknownNamespace {
        /// Missing namespace type name.
        namespace: TypeName,
    },
    /// The requested relation is not defined on the target object's namespace.
    #[error("unknown relation `{namespace}#{relation}`")]
    UnknownRelation {
        /// Target namespace type name.
        namespace: TypeName,
        /// Missing relation name.
        relation: RelationName,
    },
    /// Evaluation bounds configuration was invalid (for example, zero depth or node budget).
    #[error("invalid evaluator configuration: {reason}")]
    InvalidEvalConfig {
        /// Explanation of the invalid configuration parameter.
        reason: String,
    },
    /// Graph traversal exceeded `EvalConfig::max_depth`.
    #[error("evaluation exceeded max_depth {max_depth} at `{object}#{relation}`")]
    MaxDepthExceeded {
        /// Configured recursion depth limit.
        max_depth: usize,
        /// Object reached when the bound triggered.
        object: ObjectRef,
        /// Relation reached when the bound triggered.
        relation: RelationName,
    },
    /// Graph traversal exceeded `EvalConfig::max_nodes`.
    #[error("evaluation exceeded max_nodes {max_nodes}")]
    MaxNodesExceeded {
        /// Configured visited-node limit.
        max_nodes: usize,
    },
    /// Underlying [`SchemaError`].
    #[error(transparent)]
    Schema(#[from] SchemaError),
}

/// Why registering, redeeming, or revoking an attenuated share grant failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum ShareError {
    /// A share grant with this [`ShareTokenId`] already exists in the ledger.
    #[error("duplicate share grant id `{id}`")]
    DuplicateShareId {
        /// Colliding share token identifier.
        id: ShareTokenId,
    },
    /// Another grant in the ledger already uses the same token digest.
    #[error("duplicate share token digest")]
    DuplicateTokenDigest,
    /// No share grant with this [`ShareTokenId`] exists in the ledger.
    #[error("share grant `{id}` not found")]
    ShareNotFound {
        /// Missing share token identifier.
        id: ShareTokenId,
    },
    /// The presented token digest did not match any registered share grant.
    #[error("invalid share token")]
    InvalidToken,
    /// The share grant has expired at `now >= expires_at`.
    #[error("share grant `{id}` expired at {expires_at} (now={now})")]
    Expired {
        /// Expired share grant identifier.
        id: ShareTokenId,
        /// Expiration Unix timestamp (seconds).
        expires_at: u64,
        /// Caller-supplied timestamp (Unix seconds).
        now: u64,
    },
    /// The share grant was explicitly revoked.
    #[error("share grant `{id}` has been revoked")]
    Revoked {
        /// Revoked share grant identifier.
        id: ShareTokenId,
    },
    /// The share grant has consumed all permitted redemptions.
    #[error("share grant `{id}` exhausted all {max_uses} uses")]
    UsesExhausted {
        /// Exhausted share grant identifier.
        id: ShareTokenId,
        /// Configured maximum number of redemptions.
        max_uses: u32,
    },
    /// Expiration timestamp must be strictly greater than `issued_at`.
    #[error("share grant expires_at ({expires_at}) must exceed issued_at ({issued_at})")]
    InvalidExpiry {
        /// Issuance Unix timestamp (seconds).
        issued_at: u64,
        /// Invalid expiration Unix timestamp (seconds).
        expires_at: u64,
    },
    /// A share grant must permit at least one use (`max_uses >= 1`).
    #[error("share grant max_uses must be at least 1")]
    ZeroMaxUses,
    /// Redemption timestamp `now` preceded the grant's `issued_at` timestamp.
    #[error("timestamp {now} regressed behind share issued_at {issued_at}")]
    ClockRegression {
        /// Issuance Unix timestamp (seconds).
        issued_at: u64,
        /// Caller-supplied timestamp (Unix seconds).
        now: u64,
    },
    /// A [`ShareGrant`](crate::share::ShareGrant) failed structural invariant validation.
    #[error("invalid share grant: {reason}")]
    InvalidGrant {
        /// Description of the violated grant invariant.
        reason: String,
    },
    /// Writing the redeemed tuple overflowed the store's causal [`Zookie`].
    #[error("zookie revision overflow at {current}")]
    ZookieOverflow {
        /// Current revision value before overflow.
        current: Zookie,
    },
}

/// Top-level crate error unifying identifier, schema, evaluation, and share-link failures.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum RebacError {
    /// Identifier, tuple expression, `Zookie`, or digest failure.
    #[error(transparent)]
    Id(#[from] IdError),
    /// Schema definition or validation failure.
    #[error(transparent)]
    Schema(#[from] SchemaError),
    /// Access check, expansion, or object-listing failure.
    #[error(transparent)]
    Check(#[from] CheckError),
    /// Share-grant creation, redemption, or revocation failure.
    #[error(transparent)]
    Share(#[from] ShareError),
}
