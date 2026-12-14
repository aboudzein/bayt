//! What the router needs to know about the Scope a message arrived in: its Space, whether it is
//! ongoing (a Channel) or bounded (a Thread or a Task), who can see it, and whether it has guests.
//!
//! The Scope tree itself lives elsewhere; the router receives this flat summary.

use serde::{Deserialize, Serialize};

use crate::id::{AgentId, ScopeId, SpaceId};

/// Who can see an ongoing Scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    /// Every member of the Space can see and join it (a `#` Channel).
    Public,
    /// Only its members know it exists (a private Channel).
    Private,
}

/// The parent of a Thread.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ThreadParent {
    /// A reply thread under a Channel.
    Channel {
        /// The Channel.
        scope: ScopeId,
        /// The Channel's visibility.
        visibility: Visibility,
    },
    /// A reply thread under a Task.
    Task {
        /// The Task.
        scope: ScopeId,
    },
}

/// What kind of Scope a message arrived in.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ScopeKind {
    /// An ongoing Scope directly under its Space.
    Channel {
        /// Who can see it.
        visibility: Visibility,
    },
    /// A bounded reply thread with no task.
    Thread {
        /// The Scope it hangs under.
        parent: ThreadParent,
    },
    /// A bounded Scope that holds a task's conversation (a Task or a Subtask).
    Task {
        /// The agent that owns the task, if any. In `mention` mode it still answers every message
        /// in its own Task.
        owner: Option<AgentId>,
    },
}

/// The router's view of one Scope.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScopeContext {
    /// The Space the Scope belongs to.
    pub space: SpaceId,
    /// The Scope itself.
    pub scope: ScopeId,
    /// Channel, Thread or Task.
    pub kind: ScopeKind,
    /// Whether anyone from outside holds access to this Scope alone: a thread guest in a Thread
    /// or Task, or an external member of a Channel. Guests narrow the audience, so they change
    /// which lane an agent may use.
    pub has_guests: bool,
}

impl ScopeContext {
    /// A Channel with no guests.
    pub fn channel(space: SpaceId, scope: ScopeId, visibility: Visibility) -> Self {
        Self {
            space,
            scope,
            kind: ScopeKind::Channel { visibility },
            has_guests: false,
        }
    }

    /// A Thread with no guests.
    pub fn thread(space: SpaceId, scope: ScopeId, parent: ThreadParent) -> Self {
        Self {
            space,
            scope,
            kind: ScopeKind::Thread { parent },
            has_guests: false,
        }
    }

    /// A Task (or Subtask) with no guests.
    pub fn task(space: SpaceId, scope: ScopeId, owner: Option<AgentId>) -> Self {
        Self {
            space,
            scope,
            kind: ScopeKind::Task { owner },
            has_guests: false,
        }
    }

    /// The same Scope with `has_guests` set.
    #[must_use]
    pub fn with_guests(mut self, has_guests: bool) -> Self {
        self.has_guests = has_guests;
        self
    }

    /// `true` for a Channel, `false` for a Thread or a Task.
    pub fn is_ongoing(&self) -> bool {
        matches!(self.kind, ScopeKind::Channel { .. })
    }

    /// The agent that owns this Scope's task, if it is a Task with an owner.
    pub fn task_owner(&self) -> Option<&AgentId> {
        match &self.kind {
            ScopeKind::Task { owner } => owner.as_ref(),
            ScopeKind::Channel { .. } | ScopeKind::Thread { .. } => None,
        }
    }
}
