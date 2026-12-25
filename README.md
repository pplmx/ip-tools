# ip-x

[![Crates.io](https://img.shields.io/crates/v/ip-x.svg)](https://crates.io/crates/ip-x)
[![Docs.rs](https://docs.rs/ip-x/badge.svg)](https://docs.rs/ip-x)
[![CI](https://github.com/pplmx/ip-x/workflows/CI/badge.svg)](https://github.com/pplmx/ip-x/actions)

Network observability and diagnostics toolkit in Rust. It measures DNS, TCP,
TLS, HTTP/1.1, HTTP/2, HTTP/3/QUIC, and route behavior, then turns the
observations into deterministic, evidence-based diagnoses.

This project was formerly named `ip-tools`; the library crate is `ip_x` and
the CLI command is `ip-x`.

## Quick start

```shell
cargo install ip-x
ip-x diagnose example.com
ip-x dns example.com --record-type MX
ip-x tcp example.com --strict
ip-x http example.com --expect-status 2xx
ip-x probe example.com --protocol tls --count 20 --expect-rate 0.99
ip-x route example.com        # Linux, root or CAP_NET_RAW
```

Requires Rust 1.100 (edition 2024). Run `ip-x <command> --help` for flags.

| Command                  | Purpose                                         |
| ------------------------ | ----------------------------------------------- |
| `diagnose`               | Full pipeline with deterministic verdicts       |
| `dns`                    | System/custom/DoH/DoT resolution                |
| `tcp`, `tls`             | Connect and handshake probes                    |
| `http`, `http2`, `http3` | HTTP/1.1 (incl. `--plain`), HTTP/2, HTTP/3/QUIC |
| `probe`                  | Repeated probes with latency/status statistics  |
| `route`                  | Linux traceroute and path stability             |
| `get`, `list`            | Local IP and interfaces                         |
| `completions`            | Shell completions                               |

## Common behavior

- Targets: hostnames, IP literals, `host:port`, and bracketed IPv6. URL
  delimiters (`/`, `?`, `#`, `%`, `\`) are rejected (`--path` carries the HTTP
  request target). Default port is `443` (`80` with `--plain`). Multi-target
  commands accept `@file` and `-` (stdin). `--ipv4`/`--ipv6` restrict the
  address family.
- Resolvers: `--server IP[:PORT]`, `--doh URL`, and `--dot HOST[:PORT]` are
  repeatable; answers are merged, deduplicated, and probed per address.
  `--insecure` skips certificate validation for encrypted resolvers and probes.
- Time/concurrency: `--timeout` is milliseconds (`5000` default; `1000` for
  `route`); `--concurrency` caps parallel work (`256` max; `32` default for
  probes, `1` for `dns` sweeps). TLS probes support `--tls-version 1.2|1.3|auto`.
- Output: human by default; `--json` and `--csv` are mutually exclusive.
  Colors and progress are TTY-only and disabled by `--no-color`/`NO_COLOR=1`.
- JSON: every document is an object with `"schema_version": 1`. Sweep
  commands emit `{"schema_version":1,"targets":[...]}`; probe entries contain
  `results`, unresolved targets remain in the array with empty `results` and an
  `error` string, DNS entries add `mode` (`single`/`repeat`), `diagnose` entries
  are report objects whose diagnoses carry `rule`, `category`, and `confidence`
  (unresolved targets carry an `error`), `route` entries add `mode`
  (`single`/`repeat`), and `get`/`list` emit `ip`/`interfaces`. CSV uses
  RFC 4180 escaping and snake_case failure fields; probe-family CSVs include a
  trailing `error` column with one row for each unresolved target, and
  `diagnose` CSV carries `rule`, `possible_causes`, and `error`.
- Exit codes: `0` completed and gates passed; `1` runtime or gate failure; `2`
  invalid invocation. A completed probe with connection failures exits `0`
  unless a gate is requested.

## Command notes

```shell
ip-x dns example.com --server 1.1.1.1 --doh https://cloudflare-dns.com/dns-query --count 10
ip-x tls 10.0.0.5:443 --sni example.com
ip-x http example.com --method POST --header 'content-type: application/json' --body '{}'
ip-x http3 example.com --output-body response.bin --max-body-bytes 65536
ip-x diagnose example.com --count 30 --ipv4 --fail-on medium
ip-x diagnose 192.0.2.77 --reverse
ip-x probe example.com --protocol http2 --count 50 --expect-status 2xx
ip-x route example.com --count 5
```

- `dns` queries A/AAAA by default or `--record-type A|AAAA|CNAME|MX|TXT|NS|SOA|CAA|SRV|PTR`.
  NOERROR with no records is NODATA (successful empty answer); NXDOMAIN,
  SERVFAIL, REFUSED, timeouts, and CNAME-only wire answers fail. IP-literal
  targets support A/AAAA and PTR only; other forward record types are rejected
  as invalid invocations. `--strict` fails on any failed lookup except
  split-horizon system misses answered by an explicit resolver.
- `tls` reports SNI, version, cipher, ALPN, certificate validity/SAN coverage,
  and expiry. `--sni NAME` connects to the target address while presenting a
  different name.
- `http*` probes report status, redirect, bounded headers/body snippet, body
  size, TTFB, latency, and TLS details. `--plain` probes cleartext HTTP/1.1 and
  is incompatible with `--tls-version`; `--path`, `--header`, `--body`,
  `--output-body`, and `--max-body-bytes` shape the request/response handling.
  `--max-body-bytes 0` reads response headers only and marks a body-bearing
  response `body_capped: true`; HTTP/1.1 and HTTP/2 retain a failed TLS
  observation (including a captured certificate) when certificate validation
  fails. HTTP/3 uses QUIC TLS 1.3 only and reports `cipher` as `null`/empty
  because quinn does not expose the negotiated cipher suite.
- `diagnose` runs DNS, TCP, TLS, HTTP/1.1+2+3, and stability probes (HTTP
  stability repeats honor `--max-body-bytes`). `--strict` fails on any
  non-Healthy verdict; `--fail-on low|medium|high` gates severity; `--plain`
  skips TLS; `--reverse` adds PTR evidence; `--count` sizes repeated probes.
  `--json` includes raw observations and structured unresolved-target errors;
  `--csv` emits one row per diagnosis with `rule`, evidence, causes, and an
  `error` column (or an error-only row for unresolved targets).
- `probe` supports `tcp|tls|http|http2|http3`, sequential attempts per address,
  percentile/jitter/TTFB/status distributions, and `--expect-rate` /
  `--expect-status` gates. `--expect-status` requires every attempted exchange
  to complete with the expected status; use `--expect-rate` to tolerate partial
  failures.
- `route` is Linux/IPv4 only (target port ignored) and resolves the target via
  the system resolver (it does not accept `--server`/`--doh`/`--dot`). Lost hops
  are recorded; `--count` must be at least 1 and aggregates answer rates,
  routers, RTT bounds, and path changes. JSON reports the normalized target
  host.

## Library

```rust
use ip_x::tcp;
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

 `just quick` runs fmt, clippy, Markdown, docs, doctests, and tests; `just ci`
 runs the full gate. Tests use local in-process fixtures (`test-server` feature)
 and need no external network. See [CONTRIBUTING.md](CONTRIBUTING.md) and
 [AGENTS.md](AGENTS.md) for repository-specific agent rules.

## License

Apache-2.0 OR MIT.
