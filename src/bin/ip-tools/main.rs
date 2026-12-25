//! ip-tools CLI entry point.

mod cli;

fn main() -> std::process::ExitCode {
    cli::run()
}
