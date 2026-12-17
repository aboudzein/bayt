//! Lossless cross-engine handoff directives with deterministic secret scrubbing and character caps.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::hysteresis::QuotaHit;
use crate::types::ComputeTarget;

/// Default maximum character count for [`HandoffDirective::user_turn_envelope`].
pub const MAX_HANDOFF_CHARS: usize = 12_000;

const REDACTED_MARKER: &str = "[REDACTED]";
const TRUNCATED_MARKER: &str = "\n[...truncated]";

/// Snapshot of the active git worktree captured by the runner prior to handoff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitWorktreeSnapshot {
    /// Filesystem path to the checked-out worktree on the runner.
    pub worktree_path: String,
    /// Active git branch name.
    pub branch: String,
    /// Base commit SHA when the task started.
    pub base_sha: String,
    /// Current `HEAD` commit SHA.
    pub head_sha: String,
    /// Paths currently staged in the git index.
    pub staged_files: Vec<String>,
    /// Output of `git diff --stat` for unstaged modifications.
    pub unstaged_diff_stat: String,
    /// Untracked file paths inside the worktree.
    pub untracked_files: Vec<String>,
}

/// Snapshot of one task plan checklist item carried across engine boundaries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStepSnapshot {
    /// Step identifier from the coordinator plan store.
    pub step_id: i64,
    /// Short single-line title of the step.
    pub title: String,
    /// Step status: `"todo"`, `"doing"`, `"done"`, `"blocked"`, or `"skipped"`.
    pub status: String,
}

/// Structured inputs assembled by Layer 2 to construct a cross-engine handoff turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffContext {
    /// Task identifier.
    pub task_id: i64,
    /// Human-readable task title.
    pub task_title: String,
    /// Target that hit the quota or rate limit.
    pub from_target: ComputeTarget,
    /// Replacement target selected to continue execution.
    pub to_target: ComputeTarget,
    /// Advanced monotonic fencing token from `opensecond-durable`.
    pub fence_token: u64,
    /// Structured quota hit that triggered the handoff.
    pub quota_hit: QuotaHit,
    /// Git worktree snapshot preserved across engines, if running inside a repository.
    pub worktree: Option<GitWorktreeSnapshot>,
    /// Authoritative checklist steps so completed steps are not repeated.
    pub plan_steps: Vec<PlanStepSnapshot>,
    /// Recent coordinator or worker notes (`pre-masked` or scrubbed inline).
    pub recent_notes: Vec<String>,
    /// Character ceiling for [`HandoffDirective::user_turn_envelope`] (`0` uses [`MAX_HANDOFF_CHARS`]).
    pub max_chars: usize,
}

/// Authoritative handoff payload attached to the replacement engine's first user turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffDirective {
    /// Superseded `(device, instance_id)` target.
    pub from_target: (String, String),
    /// Replacement `(device, instance_id)` target.
    pub to_target: (String, String),
    /// Advanced single-writer fencing token.
    pub fence_token: u64,
    /// Preserved worktree directory path, if present.
    pub worktree_path: Option<String>,
    /// Preserved git branch name, if present.
    pub branch: Option<String>,
    /// Scrubbed, character-bounded `[Handoff]` prompt block injected as a user turn.
    pub user_turn_envelope: String,
}

/// Scrubs common API keys, auth headers, and PEM private key blocks deterministically without I/O.
///
/// Serves as an invariant-preserving defense-in-depth redactor before notes or diff stats cross
/// provider boundaries.
pub fn scrub_secrets(input: &str) -> String {
    let pem_redacted = redact_pem_blocks(input);
    let auth_redacted = redact_auth_headers(&pem_redacted);
    redact_token_prefixes(&auth_redacted)
}

/// Builds a bounded, secret-scrubbed [`HandoffDirective`] preserving worktree state and plan steps.
///
/// The `[Handoff]` block is formatted for injection in the replacement session's **first user
/// turn** (never the system prompt) so static prompt prefixes remain cacheable across turns.
pub fn build_handoff_directive(ctx: &HandoffContext) -> HandoffDirective {
    let limit = if ctx.max_chars == 0 {
        MAX_HANDOFF_CHARS
    } else {
        ctx.max_chars
    };

    let (header_and_worktree, unstaged_diff_stat) = render_header_and_worktree(ctx);
    let plan_block = render_plan_block(&ctx.plan_steps);

    let footer = "\nContinue directly from the active step without repeating completed [x] steps or discarding worktree changes.";
    let sanitized_notes: Vec<String> = ctx
        .recent_notes
        .iter()
        .map(|note| scrub_secrets(note.trim()))
        .filter(|note| !note.is_empty())
        .collect();

    let diff_section = if unstaged_diff_stat.is_empty() {
        String::new()
    } else {
        format!("\n## Unstaged Diff Stat\n{unstaged_diff_stat}\n")
    };
    let notes_section = format_notes_section(&sanitized_notes);

    let full = format!("{header_and_worktree}{plan_block}{diff_section}{notes_section}{footer}");
    let bounded = if full.chars().count() <= limit {
        full
    } else {
        trim_to_limit(
            &header_and_worktree,
            &plan_block,
            &unstaged_diff_stat,
            &sanitized_notes,
            footer,
            limit,
        )
    };

    HandoffDirective {
        from_target: (
            ctx.from_target.device.clone(),
            ctx.from_target.instance_id.clone(),
        ),
        to_target: (
            ctx.to_target.device.clone(),
            ctx.to_target.instance_id.clone(),
        ),
        fence_token: ctx.fence_token,
        worktree_path: ctx.worktree.as_ref().map(|wt| wt.worktree_path.clone()),
        branch: ctx.worktree.as_ref().map(|wt| wt.branch.clone()),
        user_turn_envelope: bounded,
    }
}

fn render_header_and_worktree(ctx: &HandoffContext) -> (String, String) {
    let task_title = scrub_secrets(&ctx.task_title);
    let hit_kind = scrub_secrets(&ctx.quota_hit.kind);
    let hit_message = scrub_secrets(&ctx.quota_hit.message);

    let mut header = String::new();
    let _ = writeln!(header, "[Handoff]");
    let _ = writeln!(header, "Task #{}: {task_title}", ctx.task_id);
    let _ = writeln!(
        header,
        "From: {}:{} ({:?}, {}) -> To: {}:{} ({:?}, {})",
        ctx.from_target.device,
        ctx.from_target.instance_id,
        ctx.from_target.driver,
        ctx.from_target.model,
        ctx.to_target.device,
        ctx.to_target.instance_id,
        ctx.to_target.driver,
        ctx.to_target.model,
    );
    let _ = writeln!(header, "Fence token: {}", ctx.fence_token);
    let _ = writeln!(
        header,
        "Previous engine hit {hit_kind} limit: {hit_message}"
    );

    let mut unstaged_diff_stat = String::new();
    if let Some(worktree) = &ctx.worktree {
        let _ = writeln!(header, "\n## Git Worktree");
        let _ = writeln!(header, "worktree_path: {}", worktree.worktree_path);
        let _ = writeln!(header, "branch: {}", worktree.branch);
        let _ = writeln!(
            header,
            "base_sha: {}  head_sha: {}",
            worktree.base_sha, worktree.head_sha
        );
        if !worktree.staged_files.is_empty() {
            let staged = scrub_secrets(&worktree.staged_files.join(", "));
            let _ = writeln!(header, "staged_files: {staged}");
        }
        if !worktree.untracked_files.is_empty() {
            let untracked = scrub_secrets(&worktree.untracked_files.join(", "));
            let _ = writeln!(header, "untracked_files: {untracked}");
        }
        unstaged_diff_stat = scrub_secrets(worktree.unstaged_diff_stat.trim());
    }
    (header, unstaged_diff_stat)
}

fn render_plan_block(plan_steps: &[PlanStepSnapshot]) -> String {
    let mut plan_block = String::new();
    if !plan_steps.is_empty() {
        plan_block.push_str("\n## Plan Checklist\n");
        for step in plan_steps {
            let marker = match step.status.as_str() {
                "done" => "[x]",
                "doing" => "[>]",
                "blocked" => "[!]",
                "skipped" => "[-]",
                _ => "[ ]",
            };
            let title = scrub_secrets(&step.title);
            let _ = writeln!(plan_block, "- {marker} #{}: {title}", step.step_id);
        }
    }
    plan_block
}

fn format_notes_section(notes: &[String]) -> String {
    if notes.is_empty() {
        return String::new();
    }
    let mut out = String::from("\n## Recent Notes\n");
    for note in notes {
        let _ = writeln!(out, "- {note}");
    }
    out
}

fn trim_to_limit(
    header_and_worktree: &str,
    plan_block: &str,
    unstaged_diff_stat: &str,
    sanitized_notes: &[String],
    footer: &str,
    limit: usize,
) -> String {
    // 1. Try keeping newest notes and trimming older notes + diff stat first.
    let mut kept_notes: Vec<&str> = sanitized_notes.iter().map(String::as_str).collect();
    let mut diff_text = unstaged_diff_stat.to_owned();

    // Trim diff_stat down before dropping all notes if it dominates the budget.
    let fixed_chars = header_and_worktree.chars().count()
        + plan_block.chars().count()
        + footer.chars().count()
        + TRUNCATED_MARKER.chars().count();

    if fixed_chars < limit {
        let available = limit - fixed_chars;
        if diff_text.chars().count() > available / 2 {
            diff_text = truncate_chars_with_marker(&diff_text, available / 2);
        }
    }

    loop {
        let diff_section = if diff_text.is_empty() {
            String::new()
        } else {
            format!("\n## Unstaged Diff Stat\n{diff_text}\n")
        };
        let notes_section = if kept_notes.is_empty() {
            String::new()
        } else {
            let mut s = String::from("\n## Recent Notes\n");
            for note in &kept_notes {
                let _ = writeln!(s, "- {note}");
            }
            s
        };
        let dropped_note = kept_notes.len() < sanitized_notes.len();
        let marker = if dropped_note { TRUNCATED_MARKER } else { "" };
        let candidate = format!(
            "{header_and_worktree}{plan_block}{diff_section}{notes_section}{marker}{footer}"
        );
        if candidate.chars().count() <= limit {
            return candidate;
        }
        if !kept_notes.is_empty() {
            // Drop oldest note first so newest progress notes remain.
            kept_notes.remove(0);
            continue;
        }
        if !diff_text.is_empty() {
            diff_text.clear();
            continue;
        }
        break;
    }

    // 2. Fallback: truncate deterministically on a UTF-8 char boundary.
    let minimal = format!("{header_and_worktree}{plan_block}{footer}");
    truncate_chars_with_marker(&minimal, limit)
}

fn truncate_chars_with_marker(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let marker_chars = TRUNCATED_MARKER.chars().count();
    if max_chars <= marker_chars {
        return text.chars().take(max_chars).collect();
    }
    let keep = max_chars - marker_chars;
    let mut out: String = text.chars().take(keep).collect();
    out.push_str(TRUNCATED_MARKER);
    out
}

fn redact_pem_blocks(input: &str) -> String {
    const BEGIN_PREFIX: &str = "-----BEGIN ";
    const END_PREFIX: &str = "-----END ";

    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin_idx) = rest.find(BEGIN_PREFIX) {
        out.push_str(&rest[..begin_idx]);
        let after_begin = &rest[begin_idx..];
        if let Some(end_idx) = after_begin.find(END_PREFIX) {
            let after_end = &after_begin[end_idx..];
            if let Some(close_dashes) = after_end.find('\n') {
                out.push_str(REDACTED_MARKER);
                rest = &after_end[close_dashes..];
                continue;
            }
            if let Some(last_dash) = after_end.rfind("-----") {
                out.push_str(REDACTED_MARKER);
                rest = &after_end[last_dash + 5..];
                continue;
            }
        }
        out.push_str(BEGIN_PREFIX);
        rest = &rest[begin_idx + BEGIN_PREFIX.len()..];
    }
    out.push_str(rest);
    out
}

fn redact_auth_headers(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    let bytes = input.as_bytes();
    while idx < bytes.len() {
        let slice = &input[idx..];
        let matched_scheme = ["Bearer ", "bearer ", "Basic ", "basic "]
            .iter()
            .find(|&&scheme| slice.starts_with(scheme));
        if let Some(&scheme) = matched_scheme {
            let at_boundary = idx == 0 || !is_token_char(bytes[idx - 1]);
            if at_boundary {
                let token_start = idx + scheme.len();
                let mut token_end = token_start;
                while token_end < bytes.len() && is_auth_token_byte(bytes[token_end]) {
                    token_end += 1;
                }
                if token_end - token_start >= 8 {
                    out.push_str(scheme);
                    out.push_str(REDACTED_MARKER);
                    idx = token_end;
                    continue;
                }
            }
        }
        let ch = slice.chars().next().unwrap_or_default();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn redact_token_prefixes(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "github_pat_",
        "sk-ant-",
        "sk-proj-",
        "sk-",
        "AIza",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "AKIA",
    ];

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let slice = &input[idx..];
        let at_boundary = idx == 0 || !is_token_char(bytes[idx - 1]);
        if at_boundary && let Some(&prefix) = PREFIXES.iter().find(|&&p| slice.starts_with(p)) {
            let tail_start = idx + prefix.len();
            let mut tail_end = tail_start;
            while tail_end < bytes.len() && is_token_char(bytes[tail_end]) {
                tail_end += 1;
            }
            let min_tail = if prefix == "AKIA" { 16 } else { 12 };
            if tail_end - tail_start >= min_tail {
                out.push_str(REDACTED_MARKER);
                idx = tail_end;
                continue;
            }
        }
        let ch = slice.chars().next().unwrap_or_default();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

fn is_auth_token_byte(byte: u8) -> bool {
    is_token_char(byte) || matches!(byte, b'+' | b'/' | b'=')
}
