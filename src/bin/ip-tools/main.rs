//! Command-line entry point for `ip-tools`.

mod cli;

fn main() -> std::process::ExitCode {
    cli::run()
}
