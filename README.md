# ip-x

[![Crates.io](https://img.shields.io/crates/v/ip-x.svg)](https://crates.io/crates/ip-x)
[![Docs.rs](https://docs.rs/ip-x/badge.svg)](https://docs.rs/ip-x)
[![CI](https://github.com/pplmx/ip-x/workflows/CI/badge.svg)](https://github.com/pplmx/ip-x/actions)

Network observability and diagnostics toolkit in Rust. It measures DNS, TCP,
TLS, HTTP/1.1, HTTP/2, HTTP/3/QUIC, and route behavior, then turns the
observations into deterministic, evidence-based diagnoses.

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

Requires the Rust toolchain pinned in `rust-toolchain.toml` (edition 2024;
`rust-version` in `Cargo.toml` is the MSRV). Run `ip-x <command> --help` for
flags.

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
  request target); `%` rejection also means scoped IPv6 zone IDs are not
  supported. Default port is `443` (`80` with `--plain`). Multi-target
  commands accept `@file` and `-` (stdin); target input is bounded to 1 MiB and
  10,000 targets, header input to 256 KiB and 1,024 headers, and only one
  input source may read stdin. `--ipv4`/`--ipv6` restrict the address family.
- Resolvers: `--server IP[:PORT]`, `--doh URL`, and `--dot HOST[:PORT]` are
  repeatable; answers are merged, deduplicated, and probed per address.
  DoH/DoT endpoint hostnames are resolved through the configured resolvers
  (system plus `--server`). `--insecure` skips certificate validation for
  encrypted resolvers and probes.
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
  (`single`/`repeat`), `reached`, and optional `error`, and `get`/`list` emit
  `ip`/`interfaces`. Runtime failures for `route`/`get`/`list` with `--json`
  emit a schema-v1 object with an `error` field. CSV uses RFC 4180 escaping and
  snake_case failure fields; probe-family and `route` CSVs include a trailing
  `error` column (probe-family rows exist for each unresolved target; `route`
  emits an empty-hop error row on runtime/resolution failure), and `diagnose`
  CSV carries `rule`, `possible_causes`, and `error`.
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
  split-horizon system misses answered by an explicit resolver. DNS names are
  rendered consistently for system/custom and DoH/DoT paths, including root
  `"."`; TXT JSON values are plain text while human/CSV display quotes them.
  DoH/DoT endpoint hostnames resolve through the configured resolvers, racing
  resolvers so a silent one cannot consume the whole budget, and cached briefly.
- `tls` reports SNI, version, cipher, ALPN, certificate validity/SAN coverage,
  and expiry. `--sni NAME` connects to the target address while presenting a
  different name.
- `http*` probes report status, redirect, bounded headers/body snippet, body
  size, TTFB, latency, and TLS details. `--plain` probes cleartext HTTP/1.1 and
  is incompatible with `--tls-version`; `--path`, `--header`, `--body`,
  `--output-body`, and `--max-body-bytes` shape the request/response handling.
  `--max-body-bytes 0` reads response headers only and marks a body-bearing
  response `body_capped: true`; HTTP/1.1 and HTTP/2 retain a failed TLS
  observation (including a captured certificate) only when certificate
  validation fails, not for pre-connect TCP or SNI errors. HTTP/2 and HTTP/3
  validate response `Content-Length` and report malformed, conflicting,
  truncated, or overlong bodies as failures. A local `--output-body` write
  failure is recorded as an I/O failure and exits non-zero. HTTP/3 uses QUIC
  TLS 1.3 only and reports `cipher` as `null`/empty because quinn does not
  expose the negotiated cipher suite.
- `diagnose` runs DNS, TCP, TLS, HTTP/1.1+2+3, and stability probes (HTTP
  stability repeats honor `--max-body-bytes`). `--strict` fails on any
  non-Healthy verdict; `--fail-on low|medium|high` gates severity; `--plain`
  skips TLS; `--tls-version 1.2` skips HTTP/3 because QUIC is TLS 1.3-only;
  `--reverse` adds PTR evidence; `--count` sizes repeated probes. `--json`
  includes raw observations and structured unresolved-target errors; `--csv`
  emits one row per diagnosis with `rule`, evidence, causes, and an `error`
  column (or a host plus error row with empty diagnosis columns for unresolved
  targets). System-resolver split-horizon misses answered by an explicit
  resolver do not become unclassified anomalies.
- `probe` supports `tcp|tls|http|http2|http3`, sequential attempts per address,
  percentile/jitter/TTFB/status distributions, and `--expect-rate` /
  `--expect-status` gates. `--expect-status` requires every attempted exchange
  to complete with the expected status; use `--expect-rate` to tolerate partial
  failures.
- `route` is Linux/IPv4 only (target port ignored) and resolves the target via
  the system resolver (it does not accept `--server`/`--doh`/`--dot`). Lost hops
  are recorded; `--strict` also requires a reply from the destination address,
  and JSON reports `reached` alongside the normalized target host. A silent hop
  can cost up to `probes-per-hop × timeout` (default 3 × 1 s per hop) and a
  trace has no global deadline, so a full `max-hops` trace (default 30) can
  take up to `max-hops × probes-per-hop × timeout`; `--count` runs traces
  sequentially and must be at least 1, multiplying that bound by the count and
  aggregating answer rates, routers, RTT bounds, and path changes. Reverse DNS
  for single and repeated hops is best-effort: missing PTR records are silent,
  resolver failures are reported on stderr, lookups are bounded to 1024
  distinct addresses at 32 concurrent queries, and changed paths join
  per-address PTR names when available.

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
and need no external service; a few resolver/route tests also exercise the host
resolver and TEST-NET addresses, so they assume normal local resolver behavior
for `.example`/`.invalid` names. See [CONTRIBUTING.md](CONTRIBUTING.md) and
[AGENTS.md](AGENTS.md) for repository-specific agent rules.

## License

Apache-2.0 OR MIT.
