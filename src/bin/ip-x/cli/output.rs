use ip_x::model::{FailureCount, LatencySummary};

pub(super) const JSON_SCHEMA_VERSION: u32 = 1;

#[derive(serde::Serialize)]
pub(super) struct JsonEnvelope<'a, T> {
    pub schema_version: u32,
    pub targets: &'a [T],
}

impl<'a, T> JsonEnvelope<'a, T> {
    pub(super) const fn new(targets: &'a [T]) -> Self {
        Self {
            schema_version: JSON_SCHEMA_VERSION,
            targets,
        }
    }
}

#[derive(serde::Serialize)]
pub(super) struct JsonTarget<'a, T> {
    pub target: &'a str,
    pub results: &'a [T],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'a str>,
}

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

pub(super) fn print_json<T: serde::Serialize>(value: &T) -> bool {
    match ip_x::report::to_json(value) {
        Ok(mut json) => {
            json.push('\n');
            print_stdout(&json)
        }
        Err(e) => {
            eprintln!("Error: failed to serialize JSON report: {e}");
            false
        }
    }
}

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

pub(super) fn opt_u64(value: Option<u64>) -> String {
    value.map_or_else(String::new, |n| n.to_string())
}

/// Append the trailing `error` column to a rendered observation row.
pub(super) fn push_csv_error(out: &mut String, error: Option<&str>) {
    out.push(',');
    if let Some(error) = error {
        out.push_str(&csv_field(error));
    }
}

/// Emit a row for a target that produced no address, leaving observation
/// columns empty and placing the resolution/scope failure in `error`.
pub(super) fn push_csv_unresolved_row(out: &mut String, host: &str, empty_columns: usize, error: &str) {
    out.push_str(&csv_field(host));
    for _ in 0..=empty_columns {
        out.push(',');
    }
    out.push_str(&csv_field(error));
    out.push('\n');
}

pub(super) fn push_latency_csv(out: &mut String, latency: &LatencySummary) {
    for value in [
        latency.mean,
        latency.min,
        latency.p50,
        latency.p90,
        latency.p95,
        latency.p99,
        latency.max,
        latency.jitter,
    ] {
        out.push_str(&opt_u64(value));
        out.push(',');
    }
}

pub(super) fn failure_counts_csv(counts: &[FailureCount]) -> String {
    counts
        .iter()
        .map(|fc| format!("{}={}", fc.kind.as_str(), fc.count))
        .collect::<Vec<_>>()
        .join(";")
}

pub(super) fn csv_field(value: &str) -> String {
    use ip_x::text::is_unsafe_format_char;
    use std::fmt::Write as _;
    let mut cleaned = String::with_capacity(value.len() + 1);
    if value
        .trim_start_matches(char::is_whitespace)
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@'))
    {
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
            c if is_unsafe_format_char(c) => {
                let _ = write!(cleaned, "\\u{{{:x}}}", u32::from(c));
            }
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

#[cfg(test)]
mod tests {
    use super::csv_field;

    #[test]
    fn csv_field_neutralizes_whitespace_prefixed_formulas_and_format_controls() {
        let value = "\t=HYPERLINK(\"http://evil\")\u{202e}txt";
        let cell = csv_field(value);
        assert!(
            cell.trim_start_matches('"').starts_with('\''),
            "formula must be neutralized: {cell:?}"
        );
        assert!(
            cell.starts_with("\"'"),
            "quoted cell must keep the apostrophe inside quotes: {cell:?}"
        );
        assert!(cell.contains("\\t"), "tab must be escaped: {cell:?}");
        assert!(cell.contains("\\u{202e}"), "bidi override must be escaped: {cell:?}");
        assert!(
            !cell.contains('\u{202e}'),
            "raw bidi character must not survive: {cell:?}"
        );
    }

    #[test]
    fn latency_and_failure_helpers_keep_csv_columns_aligned() {
        use ip_x::model::{FailureCount, FailureKind, LatencyStats};
        let mut stats = LatencyStats::default();
        stats.push(3);
        stats.push(9);
        let mut out = String::new();
        super::push_latency_csv(&mut out, &stats.summarize());
        assert_eq!(out.split(',').count(), 9, "8 values plus trailing comma: {out:?}");
        assert_eq!(out.matches(',').count(), 8);
        assert_eq!(
            super::failure_counts_csv(&[
                FailureCount {
                    kind: FailureKind::Timeout,
                    count: 2,
                },
                FailureCount {
                    kind: FailureKind::ConnectionReset,
                    count: 1,
                },
            ]),
            "timeout=2;connection_reset=1"
        );
    }
}
