# ip-tools

[![Crates.io](https://img.shields.io/crates/v/ip-tools.svg)](https://crates.io/crates/ip-tools)
[![Docs.rs](https://docs.rs/ip-tools/badge.svg)](https://docs.rs/ip-tools)
[![CI](https://github.com/pplmx/ip-tools/workflows/CI/badge.svg)](https://github.com/pplmx/ip-tools/actions)

Network observability and diagnostics toolkit in Rust. It measures DNS, TCP,
TLS, HTTP/1.1, HTTP/2, HTTP/3/QUIC, and route behavior, then turns the
observations into deterministic, evidence-based diagnoses.

## Quick start

```shell
cargo install ip-tools
ip-tools diagnose example.com
ip-tools dns example.com --record-type MX
ip-tools tcp example.com --strict
ip-tools http example.com --expect-status 2xx
ip-tools probe example.com --protocol tls --count 20 --expect-rate 0.99
ip-tools route example.com        # Linux, root or CAP_NET_RAW
```

Requires Rust 1.100 (edition 2024). Run `ip-tools <command> --help` for flags.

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

- Targets: hostnames, IP literals, `host:port`, and bracketed IPv6. Default
  port is `443` (`80` with `--plain`). Multi-target commands accept `@file`
  and `-` (stdin). `--ipv4`/`--ipv6` restrict the address family.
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
  `results`, DNS entries add `mode` (`single`/`repeat`), `diagnose` entries are
  report objects whose diagnoses carry `rule`, `category`, and `confidence`,
  `route` entries add `mode` (`single`/`repeat`), and `get`/`list` emit
  `ip`/`interfaces`. CSV uses RFC 4180 escaping and snake_case failure fields.
- Exit codes: `0` completed and gates passed; `1` runtime or gate failure; `2`
  invalid invocation. A completed probe with connection failures exits `0`
  unless a gate is requested.

## Command notes

```shell
ip-tools dns example.com --server 1.1.1.1 --doh https://cloudflare-dns.com/dns-query --count 10
ip-tools tls 10.0.0.5:443 --sni example.com
ip-tools http example.com --method POST --header 'content-type: application/json' --body '{}'
ip-tools http3 example.com --output-body response.bin --max-body-bytes 65536
ip-tools diagnose example.com --count 30 --ipv4 --fail-on medium
ip-tools diagnose 192.0.2.77 --reverse
ip-tools probe example.com --protocol http2 --count 50 --expect-status 2xx
ip-tools route example.com --count 5
```

- `dns` queries A/AAAA by default or `--record-type A|AAAA|CNAME|MX|TXT|NS|SOA|CAA|SRV|PTR`.
  NOERROR with no records is NODATA (successful empty answer); NXDOMAIN,
  SERVFAIL, REFUSED, timeouts, and CNAME-only wire answers fail. `--strict`
  fails on any failed lookup except split-horizon system misses answered by an
  explicit resolver.
- `tls` reports SNI, version, cipher, ALPN, certificate validity/SAN coverage,
  and expiry. `--sni NAME` connects to the target address while presenting a
  different name.
- `http*` probes report status, redirect, bounded headers/body snippet, body
  size, TTFB, latency, and TLS details. `--plain` probes cleartext HTTP/1.1 and
  is incompatible with `--tls-version`; `--path`, `--header`, `--body`,
  `--output-body`, and `--max-body-bytes` shape the request/response handling.
- `diagnose` runs DNS, TCP, TLS, HTTP/1.1+2+3, and stability probes.
  `--strict` fails on any non-Healthy verdict; `--fail-on low|medium|high`
  gates severity; `--plain` skips TLS; `--reverse` adds PTR evidence;
  `--count` sizes repeated probes. `--json` and `--csv` include raw evidence.
- `probe` supports `tcp|tls|http|http2|http3`, sequential attempts per address,
  percentile/jitter/TTFB/status distributions, and `--expect-rate` /
  `--expect-status` gates.
- `route` is Linux/IPv4 only (target port ignored). Lost hops are recorded;
  `--count` aggregates answer rates, routers, RTT bounds, and path changes.

## Library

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

`just quick` runs fmt, clippy, Markdown, docs, doctests, and tests; `just ci`
runs the full gate. Tests use local in-process fixtures (`test-server` feature)
and need no external network. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0 OR MIT.
