//! Honest canonical display rendering that escapes invisible Unicode format, bidirectional,
//! zero-width, and non-printable control characters as explicit `[U+XXXX]` tokens.
//!
//! This closes visual approval spoofing attacks (for example, Trojan Source `U+202E` bidi
//! overrides or zero-width joiners hiding payload differences from a human approver).

use std::borrow::Cow;
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::effect::{
    ActionGroup, EffectClass, EffectRequest, MoneyAmount, PayloadDigest, ResourceId, ScopeId,
};
use crate::principal::PrincipalId;

/// Unicode 16 General Category `Cf` (format) codepoint ranges.
const FORMAT_RANGES: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

/// Returns `true` if `c` is an invisible Unicode format character (`Cf`), a line/paragraph
/// separator (`U+2028`/`U+2029`), or a non-whitespace control character (`0x0000..=0x001F`
/// except `\n` and `\t`, `0x007F`, or `0x0080..=0x009F`).
#[must_use]
pub fn is_invisible(c: char) -> bool {
    let code = u32::from(c);
    if matches!(code, 0x0000..=0x001F if !matches!(c, '\n' | '\t')) {
        return true;
    }
    if matches!(code, 0x007F | 0x0080..=0x009F | 0x2028..=0x2029) {
        return true;
    }
    FORMAT_RANGES
        .iter()
        .any(|&(first, last)| (first..=last).contains(&code))
}

/// Replaces every invisible or control character in `text` with `[U+XXXX]` (uppercase hex),
/// borrowing `text` directly when nothing needs escaping.
#[must_use]
pub fn escape_invisible(text: &str) -> Cow<'_, str> {
    if !text.chars().any(is_invisible) {
        return Cow::Borrowed(text);
    }
    let (escaped, _) = escape_invisible_counted(text);
    Cow::Owned(escaped)
}

/// Escapes every invisible or control character in `text` as `[U+XXXX]` and returns both the
/// escaped string and the count of replaced characters.
#[must_use]
pub fn escape_invisible_counted(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut count = 0_usize;
    for ch in text.chars() {
        if is_invisible(ch) {
            let _written = write!(out, "[U+{:04X}]", u32::from(ch));
            count = count.saturating_add(1);
        } else {
            out.push(ch);
        }
    }
    (out, count)
}

/// Canonical display entry for one attachment in an [`EffectRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CanonicalAttachmentDisplay {
    /// Escaped filename shown to the reviewer.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 digest of the attachment content.
    pub sha256: PayloadDigest,
}

/// Honest canonical representation of an [`EffectRequest`] rendered for human or external
/// approval, with all invisible/bidi/control characters made visible and attachment lists sorted.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CanonicalDisplay {
    /// Actor requesting the effect.
    pub actor: PrincipalId,
    /// Class originally declared by the caller.
    pub declared_class: EffectClass,
    /// Effective class after fixed-core content classification.
    pub effective_class: EffectClass,
    /// Escaped target destination.
    pub target: String,
    /// Escaped human-readable summary.
    pub summary: String,
    /// Escaped outward text payload, if present.
    pub text: Option<String>,
    /// Resource or connection the effect acts on, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceId>,
    /// Action group within the resource, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_group: Option<ActionGroup>,
    /// Scope identifier, if present.
    pub scope_id: Option<ScopeId>,
    /// Structured payment amount, if present.
    pub money: Option<MoneyAmount>,
    /// Attachments sorted canonically by `(sha256, raw name, size)` with escaped filenames.
    pub attachments: Vec<CanonicalAttachmentDisplay>,
    /// Canonical SHA-256 digest committing to the exact underlying request.
    pub payload_digest: PayloadDigest,
    /// Total number of invisible/control characters expanded to `[U+XXXX]`.
    pub escaped_count: usize,
}

impl CanonicalDisplay {
    /// Builds an honest [`CanonicalDisplay`] from an [`EffectRequest`].
    #[must_use]
    pub fn from_request(req: &EffectRequest) -> Self {
        let effective_class = req.effective_class();
        let payload_digest = req.payload_digest();
        let (target, c_target) = escape_invisible_counted(&req.target);
        let (summary, c_summary) = escape_invisible_counted(&req.summary);
        let (text, c_text) = match &req.text {
            Some(raw) => {
                let (escaped, n) = escape_invisible_counted(raw);
                (Some(escaped), n)
            }
            None => (None, 0),
        };

        let mut sorted: Vec<_> = req.attachments.iter().collect();
        sorted.sort_by(|a, b| {
            (a.sha256, a.name.as_str(), a.size).cmp(&(b.sha256, b.name.as_str(), b.size))
        });

        let mut c_files = 0_usize;
        let attachments = sorted
            .into_iter()
            .map(|att| {
                let (escaped_name, n) = escape_invisible_counted(&att.name);
                c_files = c_files.saturating_add(n);
                CanonicalAttachmentDisplay {
                    name: escaped_name,
                    size: att.size,
                    sha256: att.sha256,
                }
            })
            .collect();

        let escaped_count = c_target
            .saturating_add(c_summary)
            .saturating_add(c_text)
            .saturating_add(c_files);

        Self {
            actor: req.actor.clone(),
            declared_class: req.declared_class.clone(),
            effective_class,
            target,
            summary,
            text,
            resource: req.resource.clone(),
            action_group: req.action_group.clone(),
            scope_id: req.scope_id.clone(),
            money: req.money.clone(),
            attachments,
            payload_digest,
            escaped_count,
        }
    }

    /// Returns `true` if any invisible or control characters were expanded into `[U+XXXX]`.
    #[must_use]
    pub const fn has_escaped_characters(&self) -> bool {
        self.escaped_count > 0
    }

    /// Renders a deterministic multi-line representation suitable for approval cards and audit logs.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "actor: {}", self.actor);
        if self.declared_class == self.effective_class {
            let _ = writeln!(out, "class: {}", self.effective_class);
        } else {
            let _ = writeln!(
                out,
                "class: {} (raised from {})",
                self.effective_class, self.declared_class
            );
        }
        let _ = writeln!(out, "target: {}", self.target);
        let _ = writeln!(out, "summary: {}", self.summary);
        if let Some(resource) = &self.resource {
            let _ = writeln!(out, "resource: {resource}");
        }
        if let Some(group) = &self.action_group {
            let _ = writeln!(out, "action_group: {group}");
        }
        if let Some(scope) = &self.scope_id {
            let _ = writeln!(out, "scope: {scope}");
        }
        if let Some(money) = &self.money {
            let _ = writeln!(out, "amount: {} {}", money.minor_units, money.currency);
        }
        if let Some(text) = &self.text {
            let _ = writeln!(out, "text: {text}");
        }
        for att in &self.attachments {
            let _ = writeln!(
                out,
                "attachment: {} ({} bytes, sha256:{})",
                att.name, att.size, att.sha256
            );
        }
        let _ = writeln!(out, "digest: {}", self.payload_digest);
        let _ = write!(out, "escaped_invisible: {}", self.escaped_count);
        out
    }
}

impl fmt::Display for CanonicalDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effect::{AttachmentDigest, CurrencyCode};

    #[test]
    fn escapes_bidi_overrides_zero_width_tags_and_controls() {
        assert_eq!(
            escape_invisible("invoice\u{202E}fdp.exe"),
            "invoice[U+202E]fdp.exe"
        );
        assert_eq!(
            escape_invisible("a\u{2066}b\u{200D}c\u{FEFF}d\u{E0041}"),
            "a[U+2066]b[U+200D]c[U+FEFF]d[U+E0041]"
        );
        assert_eq!(
            escape_invisible("line\r\n\x1B[31m"),
            "line[U+000D]\n[U+001B][31m"
        );
        assert_eq!(
            escape_invisible("sep\u{0085}\u{2028}\u{2029}end"),
            "sep[U+0085][U+2028][U+2029]end"
        );
        assert!(matches!(
            escape_invisible("plain\ttext\n"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn canonical_display_counts_and_formats_request() {
        let req = EffectRequest {
            actor: PrincipalId::new("worker-a").unwrap(),
            declared_class: EffectClass::ExternalSend,
            target: "ops\u{202E}chat".to_owned(),
            summary: "deploy note".to_owned(),
            text: Some("hello\u{200B} world".to_owned()),
            scope_id: Some(ScopeId::new("job:42").unwrap()),
            money: Some(MoneyAmount::new(1500, CurrencyCode::new("USD").unwrap())),
            attachments: vec![AttachmentDigest::of("note.txt", b"hi")],
            resource: None,
            action_group: None,
        };

        let disp = req.canonical_display();
        assert!(disp.has_escaped_characters());
        assert_eq!(disp.escaped_count, 2);
        assert_eq!(disp.target, "ops[U+202E]chat");
        assert_eq!(disp.text.as_deref(), Some("hello[U+200B] world"));
        let rendered = disp.to_string();
        assert!(rendered.contains("escaped_invisible: 2"));
        assert!(rendered.contains("ops[U+202E]chat"));
    }
}
