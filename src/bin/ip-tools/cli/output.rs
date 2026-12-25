//! Output and CSV helpers shared by the CLI handlers.
//!
//! Human/JSON/CSV reports all flow through [`print_stdout`] so a closed pipe is
//! success while a genuine write failure is exit 1, and every server-controlled
//! CSV cell goes through [`csv_field`] so quoting, formula neutralization and
//! control-character escaping stay one implementation.

/// An `io::Write` that treats a closed pipe (`completions zsh | head`, a pager)
/// as success. Rust ignores `SIGPIPE` and surfaces `EPIPE` as an error, and
/// panicking on a downstream consumer closing early is the worst exit for
/// output that is, by definition, disposable shell script.
struct PipeTolerant(std::io::Stdout);

impl std::io::Write for PipeTolerant {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.0.write(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(buf.len()),
            other => other,
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self.0.flush() {
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
            other => other,
        }
    }
}

/// Write a report to stdout treating a closed pipe (`tcp -L | head`, a pager)
/// as success — the universal form of the [`PipeTolerant`] rule above: Rust
/// ignores `SIGPIPE` and surfaces `EPIPE` as an error, so a report piped into
/// `head`/`jq`/a pager that closes early would otherwise panic with a
/// backtrace and exit 101, the worst exit for output that is, by definition,
/// disposable shell script.
///
/// A *genuine* write failure (ENOSPC redirecting to a full disk, an `EIO`) is
/// the opposite case: the report is lost, and returning success would be a
/// false green for a capture-enabled health check. Returns `false` (having
/// printed the reason to stderr) on any non-EPIPE error so the caller turns
/// it into exit 1.
pub(super) fn print_stdout(s: &str) -> bool {
    use std::io::Write as _;
    let mut out = PipeTolerant(std::io::stdout());
    match out.write_all(s.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("Error: failed to write report to stdout: {e}");
            false
        }
    }
}

/// Format an optional `u64` for a CSV cell: empty when absent, decimal when
/// present. Shared by the DNS/HTTP/TCP/TLS/probe/route CSV renderers so an
/// absent measurement stays an empty field rather than a fabricated zero.
pub(super) fn opt_u64(value: Option<u64>) -> String {
    value.map_or_else(String::new, |n| n.to_string())
}

/// Quote a value for a CSV field per RFC 4180: quote when it contains a
/// comma, quote, CR or LF, doubling embedded quotes. The CR case matters
/// because Excel and Python's csv (unlike a naive line-splitter) treat a bare
/// `\r` as a record terminator even when the field is not quoted — a
/// server-controlled body snippet carrying a bare CR would otherwise split the
/// row into two records.
///
/// Other control characters (ESC, TAB, NUL, C1, ...) are escaped to visible
/// escapes so a hostile response body or header cannot inject ANSI sequences
/// or corrupt a terminal when the CSV is viewed directly. CR/LF remain quoted
/// verbatim because RFC 4180 allows multi-line cells. A text cell beginning
/// with a spreadsheet formula sigil (`=`, `+`, `-`, `@`) is neutralized with
/// a leading apostrophe so server-controlled bodies/headers cannot execute as
/// formulas when the CSV is opened in Excel/Calc/Sheets.
pub(super) fn csv_field(value: &str) -> String {
    use std::fmt::Write as _;
    let mut cleaned = String::with_capacity(value.len() + 1);
    if value.chars().next().is_some_and(|c| matches!(c, '=' | '+' | '-' | '@')) {
        cleaned.push('\'');
    }
    let mut needs_quote = false;
    for ch in value.chars() {
        match ch {
            ',' | '"' | '\r' | '\n' => {
                needs_quote = true;
                cleaned.push(ch);
            }
            '\x1b' => cleaned.push_str("\\x1b"),
            '\t' => cleaned.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(cleaned, "\\x{:02x}", u32::from(c));
            }
            c => cleaned.push(c),
        }
    }
    if needs_quote {
        format!("\"{}\"", cleaned.replace('"', "\"\""))
    } else {
        cleaned
    }
}
