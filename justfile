# ip-x justfile — network tool with library + binary
nightly := "nightly-2026-12-26"

default:
    @just --list

# Install local dev tools; husky-rs installs .husky/ hooks during this build.
init:
    uv tool install rumdl==0.4.4
    rustup component add llvm-tools
    rustup toolchain install {{nightly}} --profile minimal
    cargo install cargo-llvm-cov --version 0.9.4 --locked
    cargo install cargo-audit --version 0.22.2 --locked
    cargo install cargo-deny --version 0.22.3 --locked
    cargo install cargo-public-api --version 0.52.0 --locked
    cargo test --no-run --workspace
    @echo "Setup complete. Run 'just quick' for fast checks or 'just ci' for the full gate."

# Build release binary
build:
    cargo build --release

# Run all tests
test:
    cargo test --locked --all-features --workspace

# Format check (CI style)
fmt-check:
    cargo fmt --all --check

# Run clippy (CI style; pedantic/nursery policy lives in Cargo.toml [lints])
clippy:
    cargo clippy --locked --all-targets --all-features --workspace -- -D warnings

# Check Markdown docs (rumdl; installed by `just init`)
md-check:
    rumdl check .

# Check documentation (CI style)
doc-check:
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --document-private-items --all-features --workspace --examples

# Run doctests (/// examples in src/lib.rs)
doctest:
    cargo test --locked --doc --workspace --all-features

# Run coverage check
coverage:
    cargo llvm-cov --locked --all-features --workspace --fail-under-lines 80

# Run benchmarks
bench:
    cargo bench --workspace

# Quick read-only checks (local loop)
quick: fmt-check clippy md-check doc-check doctest test

# Full CI gate
ci: quick coverage msrv audit deny public-api-check

# MSRV check (rust-toolchain.toml pins the MSRV toolchain)
msrv:
    cargo check --locked --all-targets --all-features --workspace

# Check public API against `api-baseline.txt`.
public-api-check:
    RUSTUP_TOOLCHAIN={{nightly}} cargo public-api --manifest-path Cargo.toml --all-features -sss | diff -u - api-baseline.txt || (echo "Public API changed. Run 'just public-api-baseline' to update." && false)

# Regenerate public API baseline (run after intentional API changes)
public-api-baseline:
    RUSTUP_TOOLCHAIN={{nightly}} cargo public-api --manifest-path Cargo.toml --all-features -sss > api-baseline.txt.tmp && mv api-baseline.txt.tmp api-baseline.txt || { rm -f api-baseline.txt.tmp; exit 1; }

# Auto-fix clippy + format
fix:
    cargo clippy --fix --allow-dirty --allow-staged --all-targets --all-features --workspace -- -D warnings
    cargo fmt --all

# Security audit
audit:
    cargo audit

# Dependency policy check
deny:
    cargo deny check

# Clean build artifacts
clean:
    cargo clean
