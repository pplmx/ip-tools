# ip-tools

[![Crates.io](https://img.shields.io/crates/v/ip-tools.svg)](https://crates.io/crates/ip-tools)
[![Docs.rs](https://docs.rs/ip-tools/badge.svg)](https://docs.rs/ip-tools)
[![CI](https://github.com/pplmx/ip-tools/workflows/CI/badge.svg)](https://github.com/pplmx/ip-tools/actions)

Network observability and diagnostics toolkit written in Rust. `ip-tools`
measures what actually happens at each layer (DNS, TCP, TLS, HTTP/1.1, HTTP/2,
HTTP/3/QUIC, and route) and turns the observations into deterministic,
evidence-based diagnoses.

**Core principle:** a failed connection is an observation, not a verdict.
`ip-tools` separates measurement from diagnosis, keeps failure modes distinct,
probes every resolved address independently, and always lists alternative
explanations.

## Features

- **Probes:** DNS (system, custom, DNS-over-HTTPS, DNS-over-TLS), TCP, TLS,
  HTTP/1.1, HTTP/2, HTTP/3/QUIC, repeated latency/status probes, and Linux
  traceroute.
- **Diagnostics:** `diagnose` runs the full pipeline and produces typed
  verdicts with severity, confidence, evidence, and possible causes. Rules are
  deterministic and perform no network I/O.
- **Fleet sweeps:** multiple targets, `@file`/stdin target lists, IPv4/IPv6
  scoping, shared bounded concurrency, and deterministic output ordering.
- **Output:** readable human reports (TTY-aware color and progress), `--json`,
  and spreadsheet-friendly `--csv`.
- **Automation:** `--strict`, `--fail-on`, and `--expect-*` gates for scripts
  and CI; distinct exit codes for usage errors and verdict failures.
- **Library:** reusable async Rust API via the `ip_tools` crate.
- **Platform support:** Linux, macOS, and Windows; route tracing is Linux-only
  and requires `CAP_NET_RAW`/root.

## Installation

```shell
cargo install ip-tools
# or from a checkout:
cargo install --path .
```

Requires Rust 1.100 (edition 2024).

## Quick start

```shell
ip-tools diagnose example.com                      # evidence-based verdicts
ip-tools tcp example.com --strict                  # connectivity gate
ip-tools dns example.com --record-type MX          # mail routing check
ip-tools http example.com --expect-status 2xx      # response assertion
ip-tools probe example.com --protocol tls --count 20 --expect-rate 0.99
ip-tools route example.com                         # Linux, requires root
```

## Command overview

| Command       | Purpose                                                                |
| ------------- | ---------------------------------------------------------------------- |
| `diagnose`    | Full pipeline: DNS, TCP, TLS, HTTP/1.1+2+3, stability probes, verdicts |
| `dns`         | Resolve records via system, custom, DoH, and/or DoT resolvers          |
| `tcp`         | TCP connect probes with latency and classified failures                |
| `tls`         | TLS handshake, ALPN, cipher, certificate and hostname coverage         |
| `http`        | HTTP/1.1 request over TLS or cleartext (`--plain`)                     |
| `http2`       | HTTP/2 request over an ALPN `h2` connection                            |
| `http3`       | HTTP/3 request over QUIC (UDP)                                         |
| `probe`       | Repeated TCP/TLS/HTTP probes with latency and status statistics        |
| `route`       | Hop-by-hop traceroute and repeated path-stability view (Linux)         |
| `get`, `list` | Local IP address and network interfaces                                |
| `completions` | Shell completion scripts for bash, zsh, fish, elvish, powershell       |

Run `ip-tools <command> --help` for the complete, authoritative flag list.

### Common behavior

**Targets.** Hostnames, IP literals, `host:port`, and bracketed IPv6
(`[2001:db8::1]:443`) are accepted. The default port is `443` (`80` for
`--plain`). Multi-target commands accept multiple targets, `@path` to read one
target per line from a file, and `-` to read from stdin. Use `--ipv4` or
`--ipv6` to restrict a run to one address family.

**DNS resolvers.** `dns`, `tcp`, `tls`, `http`, `http2`, `http3`, `probe`, and
`diagnose` accept repeatable `--server IP[:PORT]`, `--doh URL`, and
`--dot HOST[:PORT]`; `route` uses the system resolver only. Answers are merged,
deduplicated, and probed per address. Encrypted resolvers and probes share the
global `--insecure` switch (certificate validation skipped; signatures on the
wire are still verified).

**Time and concurrency.** `--timeout` is per operation in milliseconds
(default `5000`; `route` defaults to `1000`). `--concurrency` bounds parallel
work (hard cap `256`; default `32` for probe commands, `1` for `dns` sweeps).
TLS-over-TCP probes accept `--tls-version 1.2|1.3|auto`; `http3` is QUIC/TLS
1.3 only and rejects the flag.

**Output.** Human output is the default; `--json` and `--csv` are mutually
exclusive with each other and force plain text. Color and the live per-host
stderr progress counter are enabled only on a terminal and are disabled by
`--no-color` or `NO_COLOR=1`. JSON preserves the full observation/report
structures and multi-target commands emit a per-target array; CSV rows are
RFC 4180 escaped.

**Exit codes.** `0` means the run completed and passed any requested gate. `1`
means a runtime failure (no probed address, report-write failure, or a
`--strict`/`--expect-*`/`--fail-on` violation). `2` means an invalid
invocation (parse, validation, or contradictory flags). A completed probe with
connection failures still exits `0` unless a gate is requested.

## DNS

```shell
ip-tools dns example.com
ip-tools dns example.com --server 1.1.1.1 --server 8.8.8.8
ip-tools dns example.com --doh https://cloudflare-dns.com/dns-query
ip-tools dns example.com --dot 1.1.1.1 --count 30
ip-tools dns example.com --record-type MX
ip-tools dns --record-type PTR 192.0.2.77
```

`dns` queries `A` and `AAAA` by default, or one type with
`--record-type A|AAAA|CNAME|MX|TXT|NS|SOA|CAA|SRV|PTR`. `--ipv4`/`--ipv6` are
shorthands for A-only/AAAA-only. `--count N` repeats resolution and aggregates
latency, failures, success rate, and the minimum answer TTL.

A NOERROR answer with no records of the requested type is NODATA and counts as
a successful empty answer; NXDOMAIN, SERVFAIL, REFUSED, timeouts, and
CNAME-only wire answers remain failures. For IP-literal targets, forward
lookups report the literal directly; `--count` and configured resolvers do not
apply to those forward rows. `--strict` fails if any lookup fails; a
system-resolver split-horizon miss is suppressed when an explicit resolver
answered the same record type, while any configured-resolver failure counts.

## TCP and TLS

```shell
ip-tools tcp example.com
ip-tools tcp example.com:443 --timeout 2000 --concurrency 16
ip-tools tls example.com --tls-version 1.3
ip-tools tls 10.0.0.5:443 --insecure
```

TCP classifies failure modes (timeout, refused, reset, unreachable) rather
than collapsing them into one error. TLS reports SNI, negotiated version,
cipher, ALPN, certificate subject/issuer, validity, SANs, and a
`covers <name>: yes/no` verdict. Certificates are annotated when expiring
within 30 days or already expired.

Use `--sni NAME` to connect to one address while presenting a different
hostname as SNI (and HTTP `Host`):

```shell
ip-tools tls 104.20.23.154:443 --sni example.com
ip-tools http 104.20.23.154:443 --sni example.com
ip-tools diagnose 104.20.23.154:443 --sni example.com
```

## HTTP probes

`http`, `http2`, and `http3` send one request to each resolved address and
report status, redirect, response headers (bounded), body size, a bounded body
snippet, TTFB, latency, and embedded TLS details.

```shell
ip-tools http example.com
ip-tools http example.com --method POST --body '{"key":"value"}' \
    --header 'content-type: application/json'
ip-tools http example.com --path /healthz --header 'authorization: Bearer abc123'
ip-tools http 10.0.0.5:8080 --plain
ip-tools http2 example.com --method HEAD
ip-tools http3 example.com
```

- `--plain` probes cleartext HTTP/1.1 without a TLS handshake and defaults to
  port `80`; it is mutually exclusive with `--tls-version` and with `--insecure`
  unless an encrypted resolver is configured.
- `--path`, `--header NAME:VALUE|@file|-`, and `--body TEXT|@file|-` control the
  request. Only one input may use stdin (`-`) per invocation.
- `--output-body FILE` writes the full response body after a probe produces
  one; writability is checked up front without truncating an existing file.
- `--max-body-bytes N` bounds the response-body read (default 1 MiB; `0` reads
  headers only).
- `--expect-status SPEC` (`200`, `2xx`, …) and `--expect-contains NEEDLE` gate
  the exit code on every probed address. Violations are reported on stderr.

## Diagnosis

`diagnose` runs DNS, TCP, TLS, HTTP/1.1, HTTP/2, HTTP/3, and a repeated
stability phase, then evaluates the observations with the deterministic
diagnostic engine.

```shell
ip-tools diagnose example.com
ip-tools diagnose example.com --fail-on medium
ip-tools diagnose example.com --count 30 --ipv4
ip-tools diagnose 192.0.2.77 --reverse
ip-tools diagnose 10.0.0.5:8080 --plain
ip-tools diagnose a.example b.example --json
```

`--count N` sizes the stability phase (default `3`). `--strict` fails on any
non-`Healthy` verdict; `--fail-on low|medium|high` gates on a minimum
severity and conflicts with `--strict`. `--plain` skips TLS and probes
cleartext HTTP/1.1 (port `80` by default). `--reverse` adds PTR evidence for
IP-literal targets. `--ipv4`/`--ipv6` scope the whole probe pipeline to one
family. Request flags (`--method`, `--path`, `--header`, `--body`, `--sni`,
`--tls-version`, `--max-body-bytes`) apply to the HTTP/TLS phases.

The engine distinguishes local no-route conditions from destination failures,
compares addresses and protocol paths, flags certificate expiry and hostname
coverage, detects HTTP status flapping and latency tails, and reports resolver
disagreement only when multiple resolvers were actually compared. It never
claims censorship merely because a connection failed.

`--json` includes the raw observations plus verdicts. `--csv` emits one row
per diagnosis with severity, category, confidence, summary, evidence, and
possible causes.

## Repeated probes

```shell
ip-tools probe example.com --count 100
ip-tools probe example.com --count 100 --concurrency 16
ip-tools probe example.com --protocol tls --count 50 --tls-version 1.3
ip-tools probe example.com --protocol http2 --count 100 --method HEAD
ip-tools probe example.com --protocol http --count 30 --plain
ip-tools probe example.com --protocol http --count 30 --expect-status 2xx
ip-tools probe example.com --expect-rate 0.97 --count 100
```

`--protocol tcp|tls|http|http2|http3` selects the probe (default `tcp`).
Attempts per address are sequential so latency and jitter statistics reflect
real per-attempt timing; addresses are probed in parallel under the shared
`--concurrency` bound. HTTP repeats also report TTFB percentiles and the
observed status distribution.

`--expect-rate RATE` (fraction or percent) gates on aggregate success rate.
`--expect-status SPEC` gates on every observed HTTP status and is only valid
for HTTP protocols. Both are independent of `--strict`.

## Route

Linux only; requires root or `CAP_NET_RAW`.

```shell
ip-tools route example.com
ip-tools route 8.8.8.8 --max-hops 20 --probes-per-hop 3 --timeout 700
ip-tools route example.com --count 5
ip-tools route example.com --csv
```

Lost hops (`*`) are recorded without over-interpretation. `--count N` repeats
the trace and aggregates per-hop answer rates, distinct routers, min/p50/max
RTT, and a `path changed` marker. `--strict` treats a hop that never answered
across any run as lost.

## Utilities

```shell
ip-tools get                     # local IP address
ip-tools list                    # network interfaces
ip-tools get --json
ip-tools completions bash        # also: zsh, fish, elvish, powershell
```

## Library usage

Published as the `ip_tools` crate. Probe functions are async and use Tokio:

```rust
use ip_tools::tcp;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = "127.0.0.1:8080".parse()?;
    let obs = tcp::probe(addr, Duration::from_secs(2)).await;
    println!("success={} latency={:?}", obs.success, obs.latency_ms);
    Ok(())
}
```

## Development

```shell
cargo test --all-features --workspace   # unit, integration and fixture tests
just quick                              # fmt, clippy, Markdown, docs, doctests, tests
```

Tests use local sockets and an in-process TLS/HTTP fixture (`test-server`
feature) and do not require external network access, apart from a few
resolver-path tests that expect NXDOMAIN for reserved `.invalid`/`.example`
names. See [CONTRIBUTING.md](CONTRIBUTING.md) for layout, hooks, and tooling.
Git hooks in `.husky/` are installed automatically by
[husky-rs](https://github.com/pplmx/husky-rs) when test dependencies build.

## License

Licensed under either of Apache License, Version 2.0
([LICENSE-APACHE](LICENSE-APACHE)) or MIT license
([LICENSE-MIT](LICENSE-MIT)) at your option.
