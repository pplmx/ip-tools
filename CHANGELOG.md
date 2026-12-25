# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- CLI and async `ip_tools` library covering DNS (system, custom, DoH, DoT),
  TCP, TLS, HTTP/1.1, HTTP/2, HTTP/3/QUIC, repeated probes, and Linux
  traceroute.
- Deterministic `diagnose` engine with typed diagnoses, severity/confidence,
  evidence, stable `rule` IDs, and possible causes.
- Multi-target sweeps, deterministic output ordering, TTY-aware color and
  progress, JSON schema v1, RFC 4180 CSV, shell completions, and automation
  gates (`--strict`, `--fail-on`, `--expect-*`).
- Bounded HTTP response bodies/headers, request controls, SNI/Host overrides,
  `--plain` cleartext HTTP, IP-family scoping, and split-horizon DNS handling.
- Public `HttpProbeOptions` builder (including `plain` mode), structured
  `ProbeError::stage`, and local TLS/HTTP/DNS test fixtures behind the
  `test-server` feature.

### Changed

- Rust 2024 / MSRV 1.100; dependency, lint, CI, CD, and API-baseline tooling
  updated and centralized in `Cargo.toml` and `justfile`.
- CLI argument tree, report renderers, protocol rules, and shared HTTP helpers
  split into focused modules; CLI HTTP variants share one runner/options path
  and shared sweep state uses `Arc`.
- `DiagnosticCategory::Tcp` removed; reverse-DNS PTR lookups in `diagnose` run
  concurrently with deterministic ordering.

### Fixed

- DNS: NODATA/NXDOMAIN/SERVFAIL semantics, hickory wire validation, UDP-to-TCP
  fallback, DoH/DoT endpoint validation and caching, timeouts, and safe
  rendering of control bytes.
- HTTP: single wall-clock timeout, pre-network validation, Host/authority and
  framing headers, body caps, incomplete-body handling, preserved TLS,
  status, and certificate evidence on failures, and typed DoH body-limit
  detection.
- Diagnostics: local-no-route and certificate/TLS-only false positives,
  duplicate intermittent verdicts, deterministic evidence ordering, and
  unclassified-failure accounting.
- CLI/reporting: snake_case CSV failure kinds, EPIPE-safe output, strict port
  parsing, bracketed IPv6 handling, and certificate coverage in CSV.
- Route: bounded ICMP timeouts, descriptor hygiene, reply validation, and
  destination-unreachable handling.

### Security

- Upgraded `hickory-resolver`/`hickory-proto` for DNS parsing advisories;
  `cargo audit` and `cargo deny` run in CI.

## [0.2.0] - 2026-07-24

- Initial Rust CLI/library baseline: local IP/interface commands, JSON output,
  tests, benchmarks, CI, and contributor tooling.

## [v0.1.0] - 2022-08-02

- Initial release.
