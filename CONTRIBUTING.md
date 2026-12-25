# Contribution guidelines

First off, thank you for considering contributing to ip-tools.

If your contribution is not straightforward, please first discuss the change you
wish to make by creating a new issue before making the change.

## Reporting issues

Before reporting an issue on the
[issue tracker](https://github.com/pplmx/ip-tools/issues),
please check that it has not already been reported by searching for some related
keywords.

## Pull requests

Try to do one pull request per change.

### Updating the changelog

Update the changes you have made in
[CHANGELOG](https://github.com/pplmx/ip-tools/blob/main/CHANGELOG.md)
file under the **Unreleased** section.

Add the changes of your pull request to one of the following subsections,
depending on the types of changes defined by
[Keep a changelog](https://keepachangelog.com/en/1.1.0/):

- `Added` for new features.
- `Changed` for changes in existing functionality.
- `Deprecated` for soon-to-be removed features.
- `Removed` for now removed features.
- `Fixed` for any bug fixes.
- `Security` in case of vulnerabilities.

If the required subsection does not exist yet under **Unreleased**, create it.
Keep entries concise and user-visible; avoid recording internal process notes.

## Developing

### Set up

```shell
git clone https://github.com/pplmx/ip-tools
cd ip-tools
cargo test
```

Git hooks live in `.husky/` and are installed automatically by
[husky-rs](https://github.com/pplmx/husky-rs) when test dependencies build
(`cargo test` or `just init`). They enforce `cargo fmt --check` on commit
(`pre-commit`), Conventional Commits on commit messages (`commit-msg`), and
the full local gate on push (`pre-push`: `just quick`). Skip installation with
`NO_HUSKY_HOOKS=1 cargo test`, or skip a specific hook run with
`HUSKY=0 git commit`.

### Project layout

The package targets Rust 2024 (MSRV 1.100) and separates the reusable library
from the binary CLI:

- `src/lib.rs` — library root, module declarations and public re-exports.
- `src/model.rs` + `src/model/` — typed observations and diagnoses, free of I/O.
- `src/dns.rs`, `src/tcp.rs`, `src/tls.rs`, `src/http.rs` + `src/http/`,
  `src/http2.rs`, `src/http3.rs` — protocol probes and shared HTTP helpers.
- `src/diagnostics.rs` + `src/diagnostics/` — deterministic diagnostic engine.
- `src/cert.rs`, `src/time.rs` — private certificate/date domain helpers shared
  by probes, diagnostics and reports.
- `src/report.rs`, `src/style.rs`, `src/text.rs`, `src/target.rs`,
  `src/local_ip.rs` — shared rendering, terminal styling/text escaping, target
  parsing and legacy local-IP helpers.
- `src/bin/ip-tools/main.rs` + `src/bin/ip-tools/cli.rs` + `src/bin/ip-tools/cli/`
  — binary-only CLI (argument tree, handlers, progress rendering).
- `tests/` — CLI and local-fixture integration tests; `benches/` — benchmarks.
- `.husky/` — Git hooks managed by `husky-rs`.

Module files use the modern `foo.rs` + `foo/` layout (no `mod.rs`), and
`Cargo.toml` owns compiler/Clippy lint configuration in `[lints]`.

### Useful Commands

- Build and run release version:

  ```shell
  cargo build --release && cargo run --release
  ```

- Run the library example:

  ```shell
  cargo run --example ip_info
  ```

- Run Clippy (the pedantic/nursery and documentation policy lives in
  `Cargo.toml` `[lints]`):

  ```shell
  cargo clippy --all-targets --all-features --workspace -- -D warnings
  ```

- Run all tests (unit, integration, and documentation tests):

  ```shell
  cargo test --all-features --workspace
  ```

- Check to see if there are code formatting issues

  ```shell
  cargo fmt --all --check
  ```

- Format the code in the project

  ```shell
  cargo fmt --all
  ```

- Check code coverage (requires [cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov)):

  ```shell
  cargo llvm-cov --all-features --workspace
  ```

  CI enforces a minimum of 80% line coverage via `--fail-under-lines 80`.
  Generate an HTML report for detailed inspection with
  `cargo llvm-cov --all-features --workspace --html`.
