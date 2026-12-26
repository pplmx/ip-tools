//! ip-x CLI entry point.

// Replace the standard stderr macros so a closed stderr pipe (for example
// `ip-x ... 2>&1 | head`) never panics the CLI on EPIPE.
macro_rules! eprintln {
    () => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock());
    }};
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}

macro_rules! eprint {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = write!(std::io::stderr().lock(), $($arg)*);
    }};
}

mod cli;

fn main() -> std::process::ExitCode {
    cli::run()
}
