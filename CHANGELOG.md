# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `CertificateSummary::covers_hostname` keeps DNS and IP SANs distinct;
  `curated_response_header` is shared by human and CSV reports;
  `RouteRepeatCoverage` and `traceroute_repeat_with_coverage` expose per-run
  strict-mode route coverage; `DnsClient::with_resolver_limit` bounds resolver
  concurrency.
- Added DNS `HTTPS` and `SVCB` (RFC 9460) record support across system/custom
  resolvers, DoH/DoT wire responses, `--record-type`, and human/JSON/CSV output.
- Added Linux IPv6 traceroute support alongside IPv4, including ICMPv6 error
  parsing, hop-limit configuration, and IPv6 loopback coverage.
- Added TLS certificate serial, signature algorithm, public-key algorithm, and
  key-size metadata to certificate summaries and human/JSON output.

### Changed

- CLI target/header input limits apply cumulatively across inline, file, and
  stdin sources; positional targets are never treated as comments; duplicate
  `--doh`/`--dot` endpoints are ignored in first-seen order; resolver work is
  bounded by `--concurrency`; stderr writes tolerate closed pipes.
- `--ipv4`/`--ipv6` suppress out-of-scope A/AAAA resolver failures in probe
  warnings and diagnose verdicts while diagnose JSON keeps raw observations;
  progress finishes before warnings and per-target notes stay in input order.
- DNS custom resolvers honor RFC 6761 special-use names, support root queries,
  keep the full UDP timeout with a hedged TCP fallback, accept search-domain
  NODATA without mistaking NXDOMAIN for NODATA, and validate CNAME chains in
  linear time with deterministic resolver error ordering.
- HTTP/2 disables push and limits concurrent streams and response headers;
  HTTP/3 limits response field sections, disables QUIC's idle timeout, and
  tolerates zero-length DATA frames without truncating bodies; all HTTP
  versions reject non-zero `Content-Length` on 204/205 responses.
- `--output-body` rejects directories, symlinks, and special files and
  preserves existing regular-file permissions; unclassified diagnose failures
  are reported alongside specific diagnoses; PTR-only evidence no longer
  raises Healthy confidence.
- Updated the Rust toolchain/MSRV to 1.101, rustdoc nightly to 2026-12-26,
  `h3` to 0.0.9, `h3-quinn` to 0.0.12, `cargo-llvm-cov` to 0.9.4, and
  `cargo-deny` to 0.22.3; refreshed pinned GitHub Actions to
  setup-rust-toolchain v2.0.2, install-action v2.91.10, and setup-uv v10.4.2.
- Route repeat `--strict` requires clean runs and target reachability in every
  run, JSON `reached` reflects all runs, zero traceroute config values are
  rejected, and route aggregate deduplication is linear. Curated
  response-header matching is shared by reports and CSVs.

### Removed

- Removed the legacy `report::cert_covers_hostname` combined-SAN helper in
  favor of `CertificateSummary::covers_hostname`.
- Removed redundant DNS record-conversion aliases and duplicated release
  packaging logic.

### Fixed

- HTTP/3 CLI concurrency no longer deadlocks while resolving hostname DoH/DoT
  endpoints.
- Release-asset rebuilds normalize `refs/tags/` before naming and uploading
  assets; manual crate publishing verifies the input points at a real tag and
  omits registry credentials from dry runs; public-API gates cover all
  features; release binaries are architecture-checked where available.
- The Security audit workflow installs the pinned `cargo-audit` with
  `cargo install` instead of the failing cargo-binstall fallback, and release
  workflows share validation, cross-dependency, and packaging scripts.
- CI macOS tests run on the `macos-15-intel` runner to avoid arm64 hosted
  runner capacity queues.
- README and contributor docs document the revised CLI, HTTP, DNS, diagnose,
  and route contracts; `AGENTS.md` records the actual release-asset inputs.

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
