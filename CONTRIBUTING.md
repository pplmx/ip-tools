# Contributing

Discuss non-trivial changes in an issue first.

## Pull requests

- Keep one change per pull request and update `CHANGELOG.md` under
  **Unreleased** with user-visible changes only.
- Run `just quick` before pushing; run `just ci` for coverage, MSRV, audit,
  deny, and public-API checks.

## Development

Requires Rust 1.100 (edition 2024). `just init` installs local tools and
dependencies; Git hooks in `.husky/` are installed automatically by
`husky-rs` when `cargo test` or `just init` runs. Disable them with
`NO_HUSKY_HOOKS=1 cargo test` or `HUSKY=0 git commit`.

```shell
just init
just quick        # fmt, clippy, Markdown, docs, doctests, tests
just ci           # full gate
```

Layout: `src/` is the library; `src/bin/ip-tools/` is the CLI; `tests/` holds
integration tests; `benches/` holds Criterion benchmarks. Module files use
`foo.rs` + `foo/` layout, and `Cargo.toml` owns lint configuration.
