//! Unread delta slices: the messages a turn reads.
//!
//! A slice holds the messages after the agent's cursor up to and including the trigger, oldest
//! first, leaving out the agent's own messages (its session already holds them). It is bounded
//! by a message count and a character count. When it overflows, the **newest** messages are
//! kept as one contiguous run ending at the trigger, and an [`Elision`] says how many older
//! messages were skipped so the agent can fetch them with `node_read`. The trigger is always
//! kept, even when it alone is longer than the character bound.

use serde::{Deserialize, Serialize};

use crate::error::RouteError;
use crate::id::{AgentId, MessageId, ScopeId};
use crate::message::MessageMeta;

/// The most messages a delta slice holds.
pub const MAX_DELTA_MESSAGES: u32 = 40;

/// The most characters a delta slice holds, counting message lengths only.
pub const MAX_DELTA_CHARS: u32 = 12_000;

/// The bounds of a delta slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeltaLimits {
    /// The most messages a slice holds (at least 1).
    pub max_messages: u32,
    /// The most characters a slice holds, unless its only message is the trigger.
    pub max_chars: u32,
}

impl Default for DeltaLimits {
    fn default() -> Self {
        Self {
            max_messages: MAX_DELTA_MESSAGES,
            max_chars: MAX_DELTA_CHARS,
        }
    }
}

/// The older unread messages a slice skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Elision {
    /// How many messages were skipped.
    pub count: u32,
    /// The oldest skipped message.
    pub first: MessageId,
    /// The newest skipped message.
    pub last: MessageId,
}

impl Elision {
    /// The line put before the slice, telling the agent what it did not get and how to fetch it.
    pub fn line(&self) -> String {
        let noun = if self.count == 1 {
            "message"
        } else {
            "messages"
        };
        format!(
            "[{count} earlier unread {noun} skipped ({first}..{last}); node_read reaches them]",
            count = self.count,
            first = self.first,
            last = self.last,
        )
    }
}

/// The input of one turn.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeltaSlice {
    /// The Scope the messages are in.
    pub scope: ScopeId,
    /// The cursor the slice starts after (`None`: from the start of the log).
    pub after: Option<MessageId>,
    /// The trigger: the newest message in the slice, and where the cursor moves when the turn
    /// ends with a reply or `NO_REPLY`.
    pub through: MessageId,
    /// The trigger's hop. The agent's reply carries `trigger_hop + 1`.
    pub trigger_hop: u32,
    /// The messages to show, oldest first. The last one is the trigger.
    pub messages: Vec<MessageId>,
    /// The total length of `messages` in characters.
    pub chars: u64,
    /// The older unread messages left out, if any.
    pub elided: Option<Elision>,
}

impl DeltaSlice {
    /// The hop the agent's reply to this slice carries.
    pub fn reply_hop(&self) -> u32 {
        self.trigger_hop.saturating_add(1)
    }
}

/// Checks that `log` is in strictly increasing id order and returns the index of `trigger`.
///
/// # Errors
///
/// [`RouteError::LogOutOfOrder`] or [`RouteError::TriggerNotInLog`].
pub fn validate_log(log: &[MessageMeta], trigger: MessageId) -> Result<usize, RouteError> {
    for (index, pair) in log.windows(2).enumerate() {
        if pair[1].id <= pair[0].id {
            return Err(RouteError::LogOutOfOrder {
                index: index + 1,
                id: pair[1].id,
            });
        }
    }
    log.binary_search_by_key(&trigger, |m| m.id)
        .map_err(|_| RouteError::TriggerNotInLog { trigger })
}

/// Builds `reader`'s delta slice in `scope` from its cursor `after` through `trigger`.
///
/// `log` is the Scope's messages in strictly increasing id order. It must contain the trigger
/// and every message after `after` that the slice should consider; messages after the trigger
/// are ignored.
///
/// # Errors
///
/// [`RouteError::LogOutOfOrder`] or [`RouteError::TriggerNotInLog`].
pub fn build_delta_slice(
    scope: &ScopeId,
    log: &[MessageMeta],
    reader: &AgentId,
    after: Option<MessageId>,
    trigger: MessageId,
    limits: DeltaLimits,
) -> Result<DeltaSlice, RouteError> {
    let trigger_index = validate_log(log, trigger)?;
    Ok(slice_at(scope, log, trigger_index, reader, after, limits))
}

/// [`build_delta_slice`] over a log already checked by [`validate_log`].
pub(crate) fn slice_at(
    scope: &ScopeId,
    log: &[MessageMeta],
    trigger_index: usize,
    reader: &AgentId,
    after: Option<MessageId>,
    limits: DeltaLimits,
) -> DeltaSlice {
    let trigger_meta = &log[trigger_index];
    let older: Vec<&MessageMeta> = log[..trigger_index]
        .iter()
        .filter(|m| after.is_none_or(|seen| m.id > seen))
        .filter(|m| m.author.agent() != Some(reader))
        .collect();

    let max_messages = usize::try_from(limits.max_messages.max(1)).unwrap_or(usize::MAX);
    let mut chars = u64::from(trigger_meta.chars);
    let mut kept = 0usize;
    for meta in older.iter().rev() {
        let next = chars + u64::from(meta.chars);
        if kept + 1 >= max_messages || next > u64::from(limits.max_chars) {
            break;
        }
        chars = next;
        kept += 1;
    }

    let skipped = &older[..older.len() - kept];
    let elided = match (skipped.first(), skipped.last()) {
        (Some(first), Some(last)) => Some(Elision {
            count: u32::try_from(skipped.len()).unwrap_or(u32::MAX),
            first: first.id,
            last: last.id,
        }),
        _ => None,
    };
    let messages = older[older.len() - kept..]
        .iter()
        .map(|m| m.id)
        .chain(std::iter::once(trigger_meta.id))
        .collect();

    DeltaSlice {
        scope: scope.clone(),
        after,
        through: trigger_meta.id,
        trigger_hop: trigger_meta.hop,
        messages,
        chars,
        elided,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::PersonId;

    fn log(lengths: &[u32]) -> Vec<MessageMeta> {
        let dana = PersonId::new("dana").unwrap();
        lengths
            .iter()
            .zip(1u64..)
            .map(|(&chars, id)| MessageMeta::person(MessageId::new(id * 10), dana.clone(), chars))
            .collect()
    }

    fn ids(raw: &[u64]) -> Vec<MessageId> {
        raw.iter().copied().map(MessageId::new).collect()
    }

    fn slice(
        log: &[MessageMeta],
        after: Option<u64>,
        trigger: u64,
        limits: DeltaLimits,
    ) -> DeltaSlice {
        build_delta_slice(
            &ScopeId::new("launch").unwrap(),
            log,
            &AgentId::new("critic").unwrap(),
            after.map(MessageId::new),
            MessageId::new(trigger),
            limits,
        )
        .unwrap()
    }

    #[test]
    fn everything_after_the_cursor_through_the_trigger() {
        let l = log(&[10, 10, 10, 10, 10]);
        let s = slice(&l, Some(20), 40, DeltaLimits::default());
        assert_eq!(s.messages, ids(&[30, 40]));
        assert_eq!(s.chars, 20);
        assert_eq!(s.elided, None);
        assert_eq!(s.reply_hop(), 1);
    }

    #[test]
    fn overflow_keeps_the_newest_and_elides_the_rest() {
        let l = log(&[10; 6]);
        let limits = DeltaLimits {
            max_messages: 4,
            max_chars: 1_000,
        };
        let s = slice(&l, None, 60, limits);
        assert_eq!(s.messages, ids(&[30, 40, 50, 60]));
        let e = s.elided.unwrap();
        assert_eq!(
            (e.count, e.first, e.last),
            (2, MessageId::new(10), MessageId::new(20))
        );
        assert_eq!(
            e.line(),
            "[2 earlier unread messages skipped (#10..#20); node_read reaches them]"
        );

        let by_chars = slice(
            &l,
            None,
            60,
            DeltaLimits {
                max_messages: 40,
                max_chars: 25,
            },
        );
        assert_eq!(by_chars.messages, ids(&[50, 60]));
        assert_eq!(by_chars.elided.unwrap().count, 4);
    }

    #[test]
    fn a_long_trigger_is_kept_alone() {
        let l = log(&[10, 50_000]);
        let s = slice(&l, None, 20, DeltaLimits::default());
        assert_eq!(s.messages, ids(&[20]));
        assert_eq!(s.elided.unwrap().count, 1);
    }

    #[test]
    fn the_readers_own_messages_are_left_out() {
        let mut l = log(&[10, 10, 10]);
        l[1] = MessageMeta::agent(MessageId::new(20), AgentId::new("critic").unwrap(), 1, 10);
        let s = slice(&l, None, 30, DeltaLimits::default());
        assert_eq!(s.messages, ids(&[10, 30]));
    }

    #[test]
    fn bad_logs_are_refused() {
        let mut l = log(&[1, 1, 1]);
        l.swap(0, 1);
        assert_eq!(
            validate_log(&l, MessageId::new(20)),
            Err(RouteError::LogOutOfOrder {
                index: 1,
                id: MessageId::new(10)
            })
        );
        assert_eq!(
            validate_log(&log(&[1]), MessageId::new(99)),
            Err(RouteError::TriggerNotInLog {
                trigger: MessageId::new(99)
            })
        );
    }
}
