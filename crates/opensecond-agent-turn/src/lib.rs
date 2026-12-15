//! # `opensecond-agent-turn`
//!
//! **Zero-I/O multi-agent turn routing.** When a message lands in a conversation that several
//! agents share, this crate decides who answers, on which session lane, with which slice of
//! unread messages, and when the agents must stop talking to each other.
//!
//! The input is the Scope (a Channel, Thread or Task), its roster of agents with their
//! participation modes, the message log, and the relevance verdicts the caller already computed
//! for `listen` agents. The output is one [`Decision`] per agent: `Start { lane, agent, slice }`,
//! `Queue { lane }` or `Skip { agent, reason }`. The crate never calls a model or a database.
//!
//! ```
//! use opensecond_agent_turn::{
//!     AgentId, Decision, LanePolicy, ListenVerdicts, MessageId, MessageMeta,
//!     ParticipationMode, PersonId, Roster, ScopeContext, ScopeId, SpaceId, TurnOutcome,
//!     TurnRequest, TurnRouter, Visibility,
//! };
//!
//! let assistant = AgentId::new("assistant")?;
//! let scribe = AgentId::new("scribe")?;
//! let scope = ScopeContext::channel(SpaceId::new("team")?, ScopeId::new("launch")?, Visibility::Public);
//! let roster = Roster::new()
//!     .with_member(assistant.clone(), ParticipationMode::Active, LanePolicy::PerChannel)
//!     .with_member(scribe.clone(), ParticipationMode::Mention, LanePolicy::PerChannel);
//!
//! let log = [MessageMeta::person(MessageId::new(1), PersonId::new("dana")?, 42)];
//! let mut router = TurnRouter::default();
//! let routing = router.route(&TurnRequest {
//!     scope: &scope,
//!     roster: &roster,
//!     log: &log,
//!     trigger: MessageId::new(1),
//!     verdicts: &ListenVerdicts::new(),
//! })?;
//!
//! // The active assistant answers; the mention-only scribe stays quiet.
//! let Some(Decision::Start { lane, slice, .. }) = routing.for_agent(&assistant) else {
//!     unreachable!("an active agent answers a person's message");
//! };
//! assert_eq!(slice.messages, [MessageId::new(1)]);
//! assert!(matches!(routing.for_agent(&scribe), Some(Decision::Skip { .. })));
//!
//! // The cursor moves only when the turn ends with a reply or NO_REPLY.
//! let lane = lane.clone();
//! let done = router.finish_turn(&lane, TurnOutcome::Replied)?;
//! assert!(done.cursor_moved);
//! assert_eq!(router.cursors().get(&scope.scope, &assistant), Some(MessageId::new(1)));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Reading tour
//!
//! Read the modules from the plain data up to the router:
//!
//! 1. [`error`]: typed errors.
//! 2. [`id`]: validated [`AgentId`], [`PersonId`], [`ScopeId`], [`SpaceId`] and the ordered
//!    [`MessageId`].
//! 3. [`scope`]: [`ScopeContext`], [`ScopeKind`] and [`Visibility`]: Channel, Thread or Task.
//! 4. [`roster`]: [`Roster`], [`ParticipationMode`] (`active`, `listen`, `mention`) and
//!    [`LanePolicy`].
//! 5. [`message`]: [`MessageMeta`] (author, mentions, hop, length) and [`ListenVerdict`].
//! 6. [`precedence`]: the five mention precedence rules as the pure function [`address`].
//! 7. [`cursor`]: [`CursorBook`] and [`TurnOutcome`]: at-least-once read cursors.
//! 8. [`slice`](mod@slice): [`DeltaSlice`] and [`build_delta_slice`]: bounded unread slices with an elision
//!    line.
//! 9. [`lane`]: [`LaneKey`], [`resolve_lane`] and the single-flight [`LaneTable`].
//! 10. [`guard`]: [`HopGuard`], the hop limit and the per-trigger turn budget.
//! 11. [`router`]: [`TurnRouter`], which applies all of the above in order.
//!
//! Then run `cargo run -p opensecond-agent-turn --example walkthrough`, and read `docs/CONCEPTS.md`
//! and `docs/ADR-0001-turn-routing.md`.
//!
//! # What it doesn't do
//!
//! - **Zero I/O, zero clock, zero global state.** The caller loads the roster, the log and the
//!   verdicts, persists the router's state, and runs the turns.
//! - **No relevance model.** `listen` mode reads a verdict the caller computed; a missing verdict
//!   counts as quiet.
//! - **No access control.** Who may see a Scope, and whether a guest may be let in, is the
//!   caller's relationship check. The crate only applies the consequences: guests narrow the lane,
//!   and only a person's mention can make a thread guest.
//! - **No rate ceiling or wake rule.** Hourly ceilings and the server's own wake rules run before
//!   the router is asked.

pub mod cursor;
pub mod error;
pub mod guard;
pub mod id;
pub mod lane;
pub mod message;
pub mod precedence;
pub mod roster;
pub mod router;
pub mod scope;
pub mod slice;

pub use cursor::{CursorBook, TurnOutcome};
pub use error::{IdError, LaneError, LimitsError, RosterError, RouteError};
pub use guard::{
    AGENTS_PAUSED_LINE, HopGuard, MAX_AGENT_HOPS, MAX_AGENT_TURNS_PER_TRIGGER, PauseReason,
    reply_hop,
};
pub use id::{AgentId, ID_MAX_LEN, MessageId, PersonId, ScopeId, SpaceId};
pub use lane::{
    Admission, LaneKey, LaneTable, PendingTrigger, PerAgentRefusal, RunningTurn, per_agent_refusal,
    resolve_lane,
};
pub use message::{Author, ListenVerdict, ListenVerdicts, MessageMeta};
pub use precedence::{Addressing, AnswerReason, InvitationKind, QuietReason, address, candidates};
pub use roster::{LanePolicy, Participation, ParticipationMode, Roster};
pub use router::{
    Decision, Invitation, Routing, SkipReason, TurnFinished, TurnLimits, TurnRequest, TurnRouter,
};
pub use scope::{ScopeContext, ScopeKind, ThreadParent, Visibility};
pub use slice::{
    DeltaLimits, DeltaSlice, Elision, MAX_DELTA_CHARS, MAX_DELTA_MESSAGES, build_delta_slice,
    validate_log,
};

/// Compiles and runs the code examples inside `README.md`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
