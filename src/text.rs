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
        '\u{00ad}'
            | '\u{034f}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061c}'
            | '\u{06dd}'
            | '\u{070f}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08e2}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}'
    )
}

fn push_json_unicode_escape(out: &mut String, c: char) {
    let mut buf = [0u16; 2];
    for unit in c.encode_utf16(&mut buf) {
        let _ = write!(out, "\\u{unit:04x}");
    }
}

/// Escape C1 controls and invisible format characters inside JSON string
/// literals as JSON `\uXXXX` escapes. The decoded JSON value is unchanged,
/// while raw terminal/email/table output cannot carry spoofing characters.
pub(crate) fn escape_json_invisibles(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let mut chars = json.chars();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if !in_string {
            if c == '"' {
                in_string = true;
            }
            out.push(c);
            continue;
        }
        match c {
            '"' => {
                in_string = false;
                out.push(c);
            }
            '\\' => {
                out.push(c);
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            '\u{7f}'..='\u{9f}' => push_json_unicode_escape(&mut out, c),
            c if is_unsafe_format_char(c) => push_json_unicode_escape(&mut out, c),
            _ => out.push(c),
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_format_characters_cover_hidden_unicode_controls() {
        for c in [
            '\u{00ad}',
            '\u{0600}',
            '\u{070f}',
            '\u{180e}',
            '\u{fff9}',
            '\u{110bd}',
            '\u{110cd}',
            '\u{e0020}',
        ] {
            assert!(is_unsafe_format_char(c), "U+{:04X} must be escaped", u32::from(c));
            let escaped = escape_control_chars(&format!("a{c}b"));
            assert!(
                escaped.starts_with('a') && escaped.ends_with('b') && escaped.contains("\\u{"),
                "U+{:04X} must render visibly: {escaped:?}",
                u32::from(c)
            );
        }
        assert!(!is_unsafe_format_char('a'));
    }
}
