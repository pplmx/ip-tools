# ip-tools justfile — network tool with library + binary
default:
    @just --list

# Install local dev tools; husky-rs installs .husky/ hooks during this build.
init:
    uv tool install rumdl==0.4.3
    cargo test --no-run --workspace
    @echo "Setup complete. Run 'just quick' to run all local checks."

# Build release binary
build:
    cargo build --release

# Run all tests
test:
    cargo test --all-features --workspace

# Format check (CI style)
fmt-check:
    cargo fmt --all --check

# Run clippy (CI style; pedantic/nursery policy lives in Cargo.toml [lints])
clippy:
    cargo clippy --all-targets --all-features --workspace -- -D warnings

# Check Markdown docs (rumdl; installed by `just init`)
md-check:
    rumdl check .

# Check documentation (CI style)
doc-check:
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items --all-features --workspace --examples

# Run doctests (/// examples in src/lib.rs)
doctest:
    cargo test --doc --workspace --all-features

# Run coverage check
coverage:
    cargo llvm-cov --all-features --workspace --fail-under-lines 80

# Run benchmarks
bench:
    cargo bench --workspace

# Quick read-only checks (local loop)
quick: fmt-check clippy md-check doc-check doctest test

# Full CI gate
ci: quick coverage msrv audit deny public-api-check

# MSRV check
msrv:
    cargo +1.100 check --all-targets --all-features --workspace

# Check public API hasn't changed (fails if baseline differs)
# Compared as text against `api-baseline.txt` (-sss = simplified, low-noise
# output). `cargo public-api diff` with no args compares against the last
# *published* version instead, which is wrong before a release. The pinned
# toolchain matches `.github/workflows/ci.yml` (cargo-public-api 0.52.0); the
# test-only `test-server` feature module is intentionally outside this baseline.
public-api-check:
    RUSTUP_TOOLCHAIN=nightly-2026-11-23 cargo public-api --manifest-path Cargo.toml -sss | diff -u - api-baseline.txt || (echo "Public API changed. Run 'just public-api-baseline' to update." && false)

# Regenerate public API baseline (run after intentional API changes)
public-api-baseline:
    RUSTUP_TOOLCHAIN=nightly-2026-11-23 cargo public-api --manifest-path Cargo.toml -sss > api-baseline.txt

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
