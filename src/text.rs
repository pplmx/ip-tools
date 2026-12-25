//! Terminal- and text-safety helpers shared by the CLI and reports.

use std::fmt::Write as _;

/// Whether `c` is an invisible bidi/format control character.
///
/// Such characters can spoof the visual order or hide text in terminals and
/// spreadsheets (bidi overrides/isolates, zero-width characters, line/paragraph
/// separators, BOM). Callers rendering peer-controlled text escape these
/// alongside C0/C1 controls.
#[must_use]
pub const fn is_unsafe_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
    )
}

/// Term-print-safe rendering of server- or caller-controlled text.
///
/// C0 control characters — above all ANSI ESC (`\x1b`) that a hostile body or
/// certificate could otherwise use to spoof styled verdicts, plus newlines
/// that would split a report row — and C1 controls are emitted as visible
/// escapes. JSON escapes by its serializer and CSV by its field quoting; this
/// is the human-only guard, also applied when extracting certificate names so
/// hostile peers cannot smuggle control bytes into CSV/JSON either.
#[must_use]
pub fn escape_control_chars(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\x1b' => out.push_str("\\x1b"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\u{0}'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{7f}' => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            '\u{80}'..='\u{9f}' => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c if is_unsafe_format_char(c) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            _ => out.push(c),
        }
    }
    out
}
