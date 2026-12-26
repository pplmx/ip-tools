# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.4.0] - 2026-12-26

### Changed

- Public probe APIs now use `HttpProbeOptions`, `TlsProbeOptions`,
  `TlsTrust`, and options-based repeat functions; positional wrappers were
  removed.
- Removed stale naming and documentation remnants.
- DNS endpoints for DoH/DoT resolve through configured resolvers; CLI request
  sweeps share request state via `Arc`; deterministic interface ordering;
  root `HttpProbeOptions`/`traceroute` exports; route JSON adds `reached` and
  error objects; CLI inputs and header lists are bounded.
- Certificate SAN summaries retain only DNS and IP names; wildcard coverage
  follows webpki label rules; report/diagnostic status divergence compares
  status values.

### Fixed

- TCP/SNI pre-connect failures no longer fabricate failed TLS observations or
  false HTTP-layer diagnoses.
- HTTP/2 responses validate `Content-Length` and reject truncated/overlong
  bodies; HTTP/1.1/2/3 propagate `--output-body` write failures as local I/O
  failures and exit non-zero.
- System-resolver split-horizon misses no longer fall through to unclassified
  anomalies; DNS names render consistently across resolver paths.
- DoH/DoT failover divides connect budgets across addresses and interleaves
  IPv4/IPv6; endpoint host resolution races configured resolvers and is cached.
- `--output-body` preflight checks the parent-directory temporary path;
  `diagnose` DNS labels ignore ports; route strict checks destination reach;
  repeat route PTR names resolve per address; route runtime failures emit
  schema-v1 JSON error objects and reverse-DNS lookup failures warn on stderr
  with bounded concurrency; missing PTR records stay silent; local JSON errors
  follow schema version 1.
- Sanitized local `--output-body` failure messages, rejected invisible format
  characters (including U+110BD/U+110CD) in endpoints and reports, and avoided
  exposing local filesystem paths in structured errors.
- Expanded Unicode format-character escaping, eliminated duplicate TLS leaf
  parsing, improved parallel task cleanup on panics, and made CI cargo gates
  use `--locked`; CD skips stripping Windows binaries.

## [0.3.0] - 2026-12-25

### Added

- CLI and async `ip_x` library covering DNS (system, custom, DoH, DoT),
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

- HTTP: `--max-body-bytes` applies to diagnose repeat probes, header-only
  responses set `body_capped`, failed HTTP/1.1 and HTTP/2 TLS validation keeps
  the failed TLS observation and captured certificate, and HTTP/3 rejects
  TLS 1.2 before network I/O.
- Input/reporting: duplicate `Host` headers, URL delimiters in targets,
  IP-literal forward DNS record types, and incomplete `--expect-status`
  attempts are rejected consistently; unresolved targets remain in JSON/CSV
  with resolver details, diagnose CSV carries `rule`/`error`, and route JSON
  normalizes targets and deduplicates PTR lookups.
- DNS: NODATA/NXDOMAIN/SERVFAIL semantics, hickory wire validation, UDP-to-TCP
  fallback, DoH/DoT endpoint validation and caching, timeouts, and safe
  rendering of control bytes.
- HTTP: single wall-clock timeout, pre-network validation, Host/authority and
  framing headers, body caps, incomplete-body handling, preserved TLS,
  status, and certificate evidence on failures, and typed DoH body-limit
  detection.
- Diagnostics: local-no-route and certificate/TLS-only false positives,
  same-day `notBefore` classification, duplicate intermittent verdicts,
  deterministic evidence ordering, and unclassified-failure accounting.
- CLI/reporting: snake_case CSV failure kinds, EPIPE-safe output, strict port
  parsing, bracketed IPv6 handling, and certificate coverage in CSV.
- Route: bounded ICMP timeouts, descriptor hygiene, reply validation, and
  destination-unreachable handling.

### Security

- Upgraded `hickory-resolver`/`hickory-proto` for DNS parsing advisories;
  `cargo audit` and `cargo deny` run in CI.
