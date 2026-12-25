# ip-tools

[![Crates.io](https://img.shields.io/crates/v/ip-tools.svg)](https://crates.io/crates/ip-tools)
[![Docs.rs](https://docs.rs/ip-tools/badge.svg)](https://docs.rs/ip-tools)
[![CI](https://github.com/pplmx/ip-tools/workflows/CI/badge.svg)](https://github.com/pplmx/ip-tools/actions)

A network observability and diagnostics toolkit.

`ip-tools` measures *what actually happens* when you try to reach a
destination, at each protocol layer (DNS → addressing → TCP → TLS → HTTP …),
and reports evidence and confidence rather than jumping to conclusions.

**Core principle:** a failed connection is an observation, not a verdict.
`ip-tools` never claims a network failure is censorship merely because a
connection fails. It separates measurement from diagnosis, distinguishes
failure modes (`timeout != reset != refused`), treats every resolved address
independently, and always lists alternative explanations consistent with the
evidence.

## Status

Currently implements: **DNS**, **TCP**, **TLS**, **HTTPS/HTTP1.1**, **HTTP/2**,
**HTTP/3/QUIC**, **route diagnostics (Linux, traceroute)**, **repeated
probing with latency statistics**, and the **evidence-based diagnostic engine**.

- DNS: A + AAAA via the system resolver and/or explicit DNS servers, plus
  DNS-over-HTTPS (`--doh`, RFC 8484) and DNS-over-TLS (`--dot`, RFC 7858)
  endpoints, with latency.
- TCP: per-address connect probes with classified failure modes (timeout /
  refused / reset / unreachable) and latency.
- TLS: handshake with SNI, ALPN, cipher, TLS version and certificate
  subject/issuer/validity, per address.
- HTTPS/HTTP1.1: single request per address over TLS (status, redirect,
  protocol, body size and a bounded body-content snippet).
- HTTP/2 and HTTP/3/QUIC: per-address requests with the same bounded response
  evidence, plus cleartext HTTP/1.1 with `--plain`.
- Route diagnostics (Linux): hop-by-hop traceroute with loss and RTT stats.
- Repeated probes: per-address success rate, min/p50/p90/p95/p99/max latency,
  jitter, and failure distribution.
- Diagnostics: deterministic, evidence-based verdicts across DNS, TCP, TLS,
  HTTP and repeated probes, including fleet sweeps and `--fail-on` severity gates.
- IPv4 and IPv6 are kept separate and never collapsed.
- Human, `--json`, and `--csv` output.

## Installation

```shell
cargo install ip-tools
```

Rust edition: 2024. MSRV: 1.100.

## Testing

The default test suite requires no external network: TCP, TLS, HTTP/1.1,
HTTP/2 and HTTP/3 probes are exercised against local listeners and an
**in-process fixture** — a self-signed certificate plus local hyper (HTTP/1.1
and HTTP/2) and quinn/h3 (HTTP/3) servers, enabled by the `test-server`
feature. A few resolver-path tests also query the host's configured system
resolver alongside local `--server` fixtures, so they assume the usual
NXDOMAIN answer for reserved `.invalid`/`.example` names:

```shell
cargo test                        # unit + CLI + localhost TCP/probe tests
cargo test --all-features         # adds the local HTTP/2 + HTTP/3 fixture tests
```

Running the whole suite is what CI does (`cargo test --all-features`).

## Usage

### Choosing a command

- **Start with `diagnose`** when you want one evidence-based verdict across
  DNS, TCP, TLS, HTTP/1.1, HTTP/2, HTTP/3 and repeat probes. It is the
  fleet/CI health-check entry point.
- Use the layer commands (`dns`, `tcp`, `tls`, `http`, `http2`, `http3`) when
  you need to inspect one protocol or one response in detail.
- Use `probe --count N` (or `dns --count N`, `route --count N`) when the
  question is stability or latency distribution over time.
- Use `route` for hop-by-hop path evidence (Linux, raw ICMP).

### Human output and color

Every command renders a human-readable report by default. When stdout is a
terminal, the report is colored so a quick scan can pick out the verdicts —
green `PASS`/2xx/`covers: yes`, red failures and 4xx/5xx/`HIGH` diagnoses,
yellow warnings (3xx, near-expiry certs, `path changed`), cyan `INFO` hints.

Color is **strictly gated on the terminal**, so piping or redirecting never
carries escape codes and other formats stay clean:

```shell
ip-tools tcp example.com                  # colored on a TTY
ip-tools tcp example.com | grep PASS      # piping: plain text, no escapes
ip-tools tcp example.com --json           # JSON: never colored
ip-tools tcp --csv example.com            # CSV: never colored
ip-tools --no-color tcp example.com       # force plain even on a TTY
NO_COLOR=1 ip-tools tcp example.com       # standard env-var escape (no-color.org)
```

`--no-color` is a global flag and `NO_COLOR` honours the
[no-color.org](https://no-color.org) convention; either one disables color,
which also makes the bytes identical to what older versions printed.

Multi-target sweeps (`dns`, `tcp`, `tls`, `http`, `http2`, `http3`,
`probe`, `diagnose`) also show a live per-host counter on **stderr**
(`\r  3/10 hostname`) while the run progresses — so a long fleet sweep is
watchable instead of a frozen cursor. It is gated the same way (a terminal
and no `--no-color`/`NO_COLOR`), never printed for a single target, and
never touches stdout, so piped or redirected results stay byte-clean.

### DNS diagnostics

Resolve a hostname via the system resolver and any custom servers:

```shell
ip-tools dns example.com
ip-tools dns example.com --server 1.1.1.1 --server 8.8.8.8
ip-tools dns example.com --ipv6        # AAAA only
ip-tools dns example.com --record-type MX    # mail exchange records
ip-tools dns example.com --record-type TXT   # SPF / DKIM text
ip-tools dns example.com --json        # raw observations as JSON
ip-tools dns example.com --count 30    # repeated resolution, latency stats
ip-tools dns example.com example.org another.net   # DNS health sweep (multi-target)
```

`dns` accepts **multiple targets** — a DNS health sweep — resolving each in
turn (or in parallel with `--concurrency N`, which keeps output in target
order). Human output renders every host; `--json` with >1 target emits a
per-target array; `--strict` fails if any resolver on any target failed.
A NOERROR answer with no records of the requested type (NODATA, e.g. AAAA on
an IPv4-only host) is a successful empty answer — rendered as
`no <TYPE> records found` and counted as a success; NXDOMAIN, SERVFAIL,
timeouts and other resolver errors remain failures. `--strict` follows the
probe family's split-horizon rule: a system-resolver error is suppressed when
an explicit `--server`/`--doh`/`--dot` resolver answered the same record type,
while any configured-resolver failure still counts.
Every multi-target command also reads a target list from a file or stdin:
`@hosts.txt` expands to the file's `host[:port]` lines (blank lines and `#`
comments skipped) and `-` reads them from stdin, so a big sweep doesn't need
one giant shell command line.
`--csv` emits a `host,resolver,record_type,attempts,success_rate,latency_p50_ms,
latency_p95_ms,latency_max_ms,failures,ttl,records` row per (resolver, record
type) — single-shot rows are
attempts=1 and carry the record TTL **and the resolved records** (the actual
addresses/CNAME/MX/TXT/… values), while `--count` repeat rows use the
aggregated latency stats and carry the **minimum TTL** observed across the
successful answers (the caching-relevant bound) — so a DNS sweep loads into a
spreadsheet with both the timing and the answers.

By default `dns` queries `A` and `AAAA`. `--record-type TYPE` queries a single
specific type — `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `CAA`, `SRV`
or `PTR`
— so you can inspect mail routing (`MX`), `SPF`/`DKIM` (`TXT`), aliasing
(`CNAME`), authority (`NS`/`SOA`), which CAs may issue certs (`CAA`), or
service endpoints like SIP/XMPP/LDAP (`SRV`) the same way you check addresses.
`PTR` is reverse DNS: `dns --record-type PTR 192.0.2.77` auto-builds the
`in-addr.arpa`/`ip6.arpa` reverse-zone name for an IP target and resolves the
hostname(s) mapped to it (e.g. for rDNS / mail anti-spam checks).
`--ipv4`/`--ipv6` are the shorthands for A-only / AAAA-only; they conflict
with `--record-type` and with each other.

An IP-literal target is shorthand for "this is already an address": `dns
1.1.1.1` reports the literal as its own `A` record (and a clean NODATA-style
empty `AAAA`), with no resolver consulted — consistent with the probe
subcommands, and never a `--strict` failure.

`--count N` repeats each resolution N times and aggregates per-resolver /
per-record-type latency statistics (min/p50/p95/p99/max, jitter) plus the
success rate, failure distribution and the **minimum record TTL** across the
answers — the DNS analogue of `probe`'s
per-layer repeat view. Resolver flakiness and intermittent `SERVFAIL` /
`REFUSED` answers that a single lookup cannot show become visible over
repeated queries. With `--count 1` (the default) the output is the ordinary
single-shot report.

Example output:

```text
DNS example.com
  system
    A   : 104.20.23.154, 172.66.147.243 (15 ms)
    AAAA: 2606:4700:10::ac42:93f3, 2606:4700:10::6814:179a (1 ms)
  1.1.1.1:53
    A   : 104.20.23.154 (71 ms)
```

#### DNS-over-HTTPS

Query a DNS-over-HTTPS (RFC 8484) endpoint directly, so the answer cannot
be seen or altered by the local resolver:

```shell
ip-tools dns example.com --doh https://cloudflare-dns.com/dns-query
ip-tools dns example.com --doh https://1.1.1.1/dns-query --insecure
ip-tools dns example.com --doh https://dns.google/dns-query --doh https://mozilla.cloudflare-dns.com/dns-query
```

Each `--doh` endpoint is queried for both A and AAAA (subject to `--ipv6`)
and reported alongside the system and `--server` results, so disagreement
between the local path and an encrypted, tamper-resistant path is visible
side by side. `--insecure` is for IP-literal endpoints whose TLS certificate
does not cover that address: certificates are usually issued to a hostname,
so `https://1.1.1.1/dns-query` typically needs it — but some providers
publish a matching IP subject-alt-name (Cloudflare's `1.1.1.1` does), in
which case the certificate validates either way.

#### DNS-over-TLS

Query a DNS-over-TLS (RFC 7858) endpoint directly, so the answer cannot be
seen or altered by the local resolver over a TLS-protected channel (raw DNS
inside TLS on port 853, no HTTP):

```shell
ip-tools dns example.com --dot 1.1.1.1
ip-tools dns example.com --dot 8.8.8.8:853 --dot dns.google
ip-tools dns example.com --dot 1.1.1.1 --count 30
```

Each `--dot` endpoint is queried for both A and AAAA (subject to `--ipv6`)
and reported alongside the system, `--server` and `--doh` results — so the
UDP/plain path can be compared with both encrypted transports side by side
(DoT's TLS-over-853 channel is a first-class alternative to DoH for detecting
steering or tampering). The port defaults to 853; `--insecure` is for an
IP-literal endpoint whose certificate does not cover that address. `--count`
loops the DoT query and aggregates latency/failure statistics like the other
resolvers.

### Custom DNS resolvers

Every subcommand that resolves a hostname through the shared resolver path —
`dns`, `tcp`, `tls`, `http`, `http2`, `http3`, `probe` and `diagnose` — accepts
repeatable `--server` arguments to query explicit DNS servers in addition to
the system resolver (`route` resolves through the system resolver only):

```shell
ip-tools tcp host.example --server 1.1.1.1 --server 8.8.8.8
ip-tools probe host.example --server 1.1.1.1 --count 20
```

Probing through a chosen resolver is how you check whether the *system*
resolver is the thing being steered: compare the addresses returned by
`1.1.1.1` with those from the system resolver, then probe them. Addresses are
de-duplicated, and IP-literal targets skip resolution entirely.

The per-address probe commands (`tcp`, `tls`, `http`, `http2`, `http3`,
`probe`) also accept the same repeatable encrypted resolvers as `dns` and
`diagnose` — `--doh URL` (DNS-over-HTTPS) and `--dot HOST[:PORT]`
(DNS-over-TLS) — so a fleet sweep can resolve and probe through a
tamper-resistant channel in one step:

```shell
ip-tools tcp host.example --doh https://1.1.1.1/dns-query
ip-tools probe host.example --dot 1.1.1.1 --count 20
```

As with `--server`, every such resolver's answers feed the same addressed
pool, so probing through an encrypted resolver is a steering-detection path
that the *system* resolver cannot silently redirect. Endpoints whose
certificate does not cover an IP-literal endpoint use `--insecure` (available
on every probe command; on `tcp` it applies only to `--doh`/`--dot` endpoint
certificate checks).

### TCP connectivity

Probe TCP connectivity to a host, across every address it resolves to:

```shell
ip-tools tcp example.com
ip-tools tcp example.com:443
ip-tools tcp 127.0.0.1:8080 --timeout 2000 --concurrency 16
ip-tools tcp a.example b.example c.example   # fleet connectivity sweep (multi-target)
```

Every per-address probe subcommand — `tcp`, `tls`, `http`, `http2`, `http3`
and `probe` — accepts **multiple targets** (a fleet/connectivity sweep): hosts
are resolved and probed concurrently (bounded by `--concurrency`; `1` keeps
the per-host sequential behavior), with output re-sorted to the given target
order. Human output labels each host block; `--json` emits a per-target array
for more than one host; `--strict` aggregates failed probes across all targets.

`--csv` exports a fleet sweep to a spreadsheet: `tcp` rows carry
`host,destination,success,latency_ms,failure`; `tls` adds the handshake details
(version/cipher/ALPN/certificate subject/issuer/expiry); `http`/`http2`/`http3`
carry the response `protocol,status,location,body_bytes,ttfb_ms,latency_ms,
sni,version,cipher,alpn,subject,issuer,not_after_utc,sans,covers,headers,body_snippet,failure,body_capped`
— the negotiated TLS handshake each HTTPS observation already embeds, plus the
certificate SAN list and `covers <sni>` verdict, the observed response
headers (`server`, `via`, `cf-ray`, `cache-control`, … joined as `Name: value`
pairs), the bounded **body snippet** (WAF page / JS challenge / auth or API
error / captive-portal prompt) and whether `body_bytes` hit the body cap
(`body_capped=1`) or the response ended there naturally (`0`), so a fleet sweep
keeps the cert/protocol-version, server/edge, content and truncation evidence
(HTTP/3's QUIC summary exposes version + ALPN).
`probe --csv` instead reports the aggregated `--count` latency statistics (the
HTTP repeat rows also carry `ttfb_p50_ms,ttfb_p95_ms,ttfb_max_ms` — the
server-response latency — while transport-repeat rows leave those empty), and
`--csv`/`--json`/human output are mutually exclusive on every command.

On a dual-stack host, `--ipv4` probes only the IPv4 addresses and `--ipv6` only
the IPv6 addresses of each target (mutually exclusive). This avoids
broken-family timeouts and lets you test one family in isolation — for example
confirming whether IPv6 is actually up. The same flags are available on
`diagnose`, where they scope the **entire** pipeline to one family — so a
diagnosis on a host whose other family is known-broken doesn't trip over it,
and no `AddressFamily` asymmetry verdict is raised for the family you
deliberately excluded:

```shell
ip-tools probe example.com --count 20 --ipv6 --strict
ip-tools diagnose example.com --ipv4
```

Example output:

```text
TCP connect
  104.20.23.154:443        PASS      198 ms
  172.66.147.243:443       PASS      179 ms
  [2606:4700:10::ac42:93f3]:443 network unreachable
```

### TLS diagnostics

Perform a TLS handshake (with the target hostname as SNI) to each address:

```shell
ip-tools tls example.com
ip-tools tls 10.0.0.5:443 --insecure   # skip certificate validation
ip-tools tls example.com --tls-version 1.3   # offer TLS 1.3 only
```

`--insecure` (also on `http`, `http2`, `http3`, `diagnose`, and `tcp` when
resolving via `--doh`/`--dot`) skips TLS/QUIC certificate validation — useful
for self-signed or private-PKI endpoints. Signatures on the wire are still
verified; only the certificate chain check is skipped.

`--tls-version 1.2|1.3` offers only that protocol version during the handshake
(default `auto` = rustls defaults), so you can verify *which* TLS versions an
endpoint actually negotiates — e.g. confirming a server still accepts or has
dropped TLS 1.2 for compliance. It applies to the TLS-over-TCP probes (`tls`,
the `http`/`http2` HTTP probes, and the repeated `probe --protocol tls|http|
http2`; `http3` is QUIC and only negotiates TLS 1.3). The negotiated version
is reported in the `TLS:` row.

The certificate row also annotates the remaining lifetime when it is
actionable: `(expires in N days)` within 30 days, or `(expired)` once past
`notAfter` — an expiring certificate is invisible in a raw timestamp, so the
report makes it explicit.

The certificate row also lists its **Subject Alternative Names** (`; sans:
example.com, 127.0.0.1`), so you can see exactly which hostnames/IPs the
certificate is valid for — and whether the host you probed is among them
(searchable when you've a hostname that doesn't match, or a wildcard-only cert).

The TLS report also gives an explicit **`covers <name>: yes/no`** verdict —
whether the served certificate's SANs cover the hostname/SNI you presented
(RFC 6125-style: exact or single-label wildcard for hostnames, exact match for
IP literals). This surfaces a wrong-host or wildcard-mismatch certificate even
under `--insecure`, where chain validation is skipped and the mismatch is
otherwise silent. The `http`/`http2`/`http3` reports show the same **`cert :`
row and `covers <name>: yes/no`** verdict (from the same embedded
observation), so inspecting HTTPS in the terminal keeps the coverage signal.

Example output:

```text
TLS handshake
  104.20.23.154:443
    SNI: example.com
    TLS: TLSv1.3
    cipher: TLS_AES_256_GCM_SHA384
    ALPN: h2
    cert : CN=example.com issued by C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3 (valid 2026-07-29T22:10:08..2026-10-27T22:17:21)
    latency: 447 ms
```

The report names the SNI presented per address when it differs from the
destination literal — explicit when `--sni` overrides an IP literal (below).

### SNI / Host override

Probe one address while presenting a different hostname as SNI (and, for the
HTTP protocols, the `Host` header). This is the "connect to this IP as if it
were that hostname" pattern — it lets you probe a specific CDN edge, a
`--server` result, or any IP literal as if it were a real hostname, and have
the hostname's certificate validate:

```shell
ip-tools tls 104.20.23.154:443 --sni example.com
ip-tools http 104.20.23.154:443 --sni example.com
ip-tools http2 104.20.23.154:443 --sni example.com --method HEAD
ip-tools probe 104.20.23.154:443 --protocol http --sni example.com --count 20
```

Resolution still uses the target (an IP literal is used directly); only the
name presented on the wire changes. Without `--sni`, an IP-literal target
would present the literal as SNI and the hostname's certificate would not
match (requiring `--insecure`).

`diagnose --sni <name>` scopes the entire diagnosis the same way: the full
probe pipeline (DNS → TCP → TLS → HTTP/1.1+2+3 → repeated) connects to the
target's addresses while presenting the chosen name, so a conclusion about
"why is this address failing as that hostname" is evaluated under the name
users actually connect with:

```shell
ip-tools diagnose 104.20.23.154:443 --sni example.com
ip-tools diagnose example.com --path /healthz
ip-tools diagnose example.com --method HEAD --header 'authorization: Bearer abc123'
```

`diagnose` accepts the same request-control flags as the HTTP probes —
`--method`, `--path`, `--header`, `--body` (plus `--sni` above), and
`--tls-version 1.2|1.3` to scope the TLS and HTTP/1.1+HTTP/2 evidence to a
forced protocol version. It also accepts `--max-body-bytes N` to bound the
HTTP phase's response-body reads (default 1 MiB), exactly like the single-shot
`http`/`http2`/`http3` probes — so a `diagnose` run can observe a larger
response body — so the HTTP
evidence the engine reasons over can be scoped to a specific request: a
`/healthz` behind a WAF, an authenticated endpoint, a HEAD-only route, or a
`POST`/API endpoint that requires a body. The rest of the pipeline
(DNS/TCP/TLS/repeated) is unaffected.

Issue a single request over TLS to each address (redirects not followed):

```shell
ip-tools http example.com
ip-tools http example.com --method HEAD
ip-tools http example.com --path /healthz
ip-tools http example.com --method POST --body '{"key":"value"}' --header 'content-type: application/json'
ip-tools http example.com --header 'authorization: Bearer abc123'
ip-tools http example.com --path /private --header 'cookie: session=xyz'
ip-tools http 10.0.0.5:8080 --plain   # cleartext HTTP (no TLS handshake)
```

`--plain` (on the `http` command) probes **cleartext HTTP/1.1** with no TLS
handshake — for internal services, captive portals, HTTP-only health checks or
plaintext proxies where a TLS probe would fail with a handshake error instead
of observing the real HTTP behaviour. It is mutually exclusive with
`--tls-version`; `--insecure` only applies to the target TLS handshake (none in
plain mode) or to configured `--doh`/`--dot` endpoints, so combining `--plain`
with `--insecure` requires one of those encrypted resolvers. The response is
the same HTTP observation (status, headers, body, TTFB), just without the
embedded TLS row.

When no port is given, `--plain` probes default to port 80; an explicit
`host:port` (including `:443`) is still honored.

`--path` requests a specific resource instead of the default `/` (also on
`http2`, `http3` and `probe --protocol http|http2|http3`), so path-dependent
behavior — a WAF rule, a CDN cache key, a per-endpoint route — can be
observed. The report shows the path when it is not `/`.

`--header NAME:VALUE` (repeatable) sends an extra request header verbatim on
every protocol — an `authorization`, `cookie`, or any header an endpoint
requires to answer truthfully (the `user-agent`/`accept` defaults are always
sent). `--header @file` reads `NAME:VALUE` lines from a file and `--header -`
reads them from stdin, so a common set of headers can be reused without shell
escaping (`-` consumes all of stdin — don't combine with `--body -`).

`--body <TEXT>` sends a request body verbatim (also on `http2`, `http3`,
`probe --protocol http|http2|http3` and `diagnose`), so a `POST`/`PUT`/API
endpoint — a JSON payload, form data, or any health check that requires a
body — can be probed truthfully. Content is sent with an explicit
`content-length`; content-type is not set automatically, so add a
`--header 'content-type: ...'` when the endpoint needs one. `--body @file`
reads the request body from a file (for large or JSON payloads without shell
quoting), and `--body -` reads it from stdin — useful for piping a payload in.

The probes also record the **response headers** (bounded to the first 24):
the `--json` observation carries every header, and the human report shows the
diagnostic-relevant ones — server identity (`server`, `x-powered-by`,
`x-served-by`), CDN/proxy evidence (`via`, `x-cache`, `x-cache-hits`,
`cf-ray`, `cf-cache-status`, `age`, `alt-svc`), caching (`cache-control`,
`expires`, `etag`, `last-modified`), and `set-cookie`/`content-type` — so
*which* server or CDN actually answered is visible in both modes.

The probes also capture a **bounded textual snippet of the response body**
(the first 1024 bytes, or fewer when `--max-body-bytes` is lower, lossy-UTF8,
with an explicit `…` when the body continues past that cap): the human report
shows a `body content:` line and `--json` carries the `body_snippet` field. Because the body is what makes a
status code meaningful — a WAF block page, an auth/JSON error, a rate-limit
message, a JS challenge, a captive-portal prompt — surfacing it completes the
HTTP observation (request control, headers, status, and now content).

`--output-body FILE` (on `http`/`http2`/`http3`) additionally writes the
full response body (bounded to the request's body-read cap) verbatim to a
file, so an operator can inspect the actual bytes of a block page, challenge,
or API error without re-running in curl — the in-memory report still shows
only the captured snippet (up to 1 KiB) and the total byte count. The path is checked for
writability before any probe runs **without truncating an existing file**,
and the body is written only once a probe actually produces one — so a path
that cannot be written fails the run up front, while a failed probe leaves a
previous capture intact (and does not leave an empty file for a new path).
Only a failure mid-write (e.g. disk full) is best-effort and reported on
stderr.

`--max-body-bytes N` raises or lowers that response-body read cap (default
`1048576`, i.e. 1 MiB; `0` reads headers only) and the `--output-body` write
together, so a genuinely
large API error, page, or download (the fixture's `big.invalid` serves 2 MiB)
can be captured in full without weakening the default safety bound for
everyone.

`--expect-status SPEC` and `--expect-contains NEEDLE` (on `http`, `http2` and
`http3`) assert the **response shape** you expected, and gate the exit code on
it — a single-process health check that previously needed a pipe to `grep`:

```shell
ip-tools http example.com --expect-status 200 && echo "up, 200"
ip-tools http example.com --expect-status 2xx --expect-contains "<html" || echo "not a normal page"
```

`--expect-status` takes an exact code (`200`, `503`) or a status class
(`2xx`, `3xx`, `4xx`, `5xx`); `--expect-contains` checks that the bounded
body snippet contains the given text. The assertion applies to **every**
probed address independently: if any observation violates it (a mismatched
status, a missing needle, or a probe that failed to complete — there is no
response to assert on), the run exits non-zero and prints one
`expectation violated: <destination>: ...` line per offender on **stderr**;
the full report on stdout is still rendered untouched. `--expect-*` is a
verdict on the actual response, independent of `--strict` (which only gates
probes that failed to complete), and it works with human, `--json` and
`--csv` output alike. The default run without `--expect-*` is byte-identical
to before.

Example output:

```text
HTTPS
  104.20.23.154:443
    host: example.com
    HTTP/1.1 200
    TLS: TLSv1.3
    ALPN: http/1.1
    body: 559 bytes
    body content: <html>...
    latency: 899 ms
    ttfb:    734 ms
```

The HTTP probes also report **TTFB** (time-to-first-byte): the time from
sending the request to receiving the response headers, separate from the total
latency — so a slow server response is distinct from a slow body transfer.
`--json` carries it as `ttfb_ms`.

### HTTP/2

Perform a single request over an HTTP/2 (ALPN `h2`) connection to each address:

```shell
ip-tools http2 example.com
ip-tools http2 example.com --method HEAD
```

Example output:

```text
HTTPS
  104.20.23.154:443
    host: example.com
    HTTP/2 200
    TLS: TLSv1.3
    ALPN: h2
    body: 559 bytes
    latency: 916 ms
```

Compare `http` (HTTP/1.1) and `http2` to reveal protocol-selective behavior:
`HTTP/1.1 PASS / HTTP/2 FAIL` is an observable, useful signal — not an
automatic censorship verdict.

### HTTP/3 (QUIC)

Probe the UDP/QUIC path with a single HTTP/3 request to each address:

```shell
ip-tools http3 example.com
ip-tools http3 cloudflare.com --method GET
```

Example output:

```text
HTTPS
  104.16.132.229:443
    host: cloudflare.com
    HTTP/3 301
    redirect: https://www.cloudflare.com/
    TLS: TLSv1.3
    ALPN: h3
    body: 167 bytes
    latency: 251 ms
```

Comparing the TCP path (`http`/`http2`) with the QUIC path (`http3`) reveals
protocol/transport-selective behavior. A QUIC-only failure is reported as a
QUIC failure, never conflated with a TCP failure or an automatic censorship
verdict.

### Full diagnosis

Run the full probe pipeline (DNS, TCP, TLS, HTTP/1.1, HTTP/2, HTTP/3 and
repeated probes) then evaluate the evidence with the deterministic engine:

```shell
ip-tools diagnose example.com
ip-tools diagnose example.com --json
ip-tools diagnose 192.0.2.77 --reverse   # add reverse-DNS (PTR) evidence for an IP target
ip-tools diagnose example.com --count 30 # longer stability window (default 3)
ip-tools diagnose 10.0.0.5:8080 --plain  # cleartext HTTP endpoint (no TLS)
ip-tools diagnose example.com --ipv4     # scope the whole pipeline to one family
```

`--count N` sizes the stability phase — the repeated TCP and HTTP attempts per
address that drive the intermittent / status-flapping / latency-instability
rules (default `3`, matching the sample those rules were validated against). A
larger count gives a longer observation window for subtler instability.

`--strict` fails on every non-`Healthy` diagnosis, including Low findings such
as a host that simply does not advertise QUIC. For production gates that
should only fail on serious problems, use `--fail-on low|medium|high`: the run
exits non-zero only when at least one non-`Healthy` diagnosis reaches that
severity. The two flags are mutually exclusive:

```shell
ip-tools diagnose example.com --fail-on medium
```

`--plain` runs the whole pipeline against a **cleartext HTTP/1.1** endpoint
(the same probe `http --plain` uses): the TLS observation phase is skipped
(so the endpoint is not falsely diagnosed as "TLS handshake fails where TCP
connects") and the HTTP phase + stability repeat probe the endpoint over plain
HTTP/1.1 — for internal services, captive portals and HTTP-only health checks.
A target without an explicit port defaults to port 80 under `--plain` (443
otherwise).

`--ipv4`/`--ipv6` scope the whole diagnosis to one address family (the same
family selection the probe commands have): the probed address pool — TCP, TLS,
HTTP, QUIC and the stability repeat — is filtered to that family, so a
diagnosis on a dual-stack host whose other family is known-broken doesn't trip
over it. Resolution evidence is unscoped (both families' DNS answers are still
shown), but with one family's observations the cross-family `AddressFamily`
asymmetry verdict is not raised for the family you deliberately excluded; an
IP-literal of the wrong family fails cleanly as "no address".

`diagnose` accepts **multiple targets** — a fleet/health sweep. Hosts are
probed concurrently (bounded by `--concurrency`, which also bounds the
per-host address and protocol probes). TCP, TLS and the HTTP/1.1, HTTP/2 and
HTTP/3 single-shot phases fan out concurrently; the repeated stability phase
runs after them so latency samples are not mixed with the single-shot probes.
A `--concurrency 1` serializes individual probes. Output is always re-sorted
to the given target order:

```shell
ip-tools diagnose a.example b.example c.example
ip-tools diagnose a.example b.example --json      # one array of per-host reports
ip-tools diagnose a.example b.example --csv       # spreadsheet-friendly rows per diagnosis
```

Human output renders every host's evidence + verdicts; `--json` emits the
existing single-report object for one host and a JSON array for more than one;
`--csv` emits a `host,severity,category,confidence,summary,evidence,
possible_causes` row per diagnosis (a single host still gets one row per
verdict; evidence and possible causes are semicolon-joined so the reason
behind each verdict stays in the spreadsheet); `--strict` exits non-zero if
**any** host raised an anomaly, and `--fail-on` applies its severity threshold
across the whole sweep.

When an anomaly was found, the human report ends with a one-line colored
verdict — `Anomalies: 2 (HIGH: 1, MEDIUM: 1)` — red when a High-severity
verdict is present, yellow otherwise, so a fleet scan's "did anything turn
up?" is answered without reading every row. A fully healthy run prints no
such line (its output is unchanged).

Example output (on a host whose IPv6 has no route — the IPv4 path works, the
IPv6 and QUIC paths fail locally):

```text
DNS example.com
  system
    A   : 104.20.23.154, 172.66.147.243 (15 ms)
TCP connect
  104.20.23.154:443        PASS      203 ms
  [2606:4700:10::ac42:93f3]:443 network unreachable
Diagnosis
[LOW] AddressFamily (Medium confidence)
    IPv6 connectivity fails while the other family works
    Evidence:
      - IPv4: reachable
      - IPv6: unreachable
    Possible causes:
      - broken or missing IPv6
      - destination has no working IPv6
      - firewall / ISP IPv6 filtering
      - routing problem for one family
[LOW] Quic (Medium confidence)
    QUIC/HTTP3 fails while TCP+HTTPS succeeds for example.com
    ...
```

Because the failures above are the *local* address family being unroutable —
not the destination's addresses being partially down — the engine reports the
honest address-family and QUIC verdicts and does **not** raise a
destination-side partial-connectivity or filtering alarm. A resolver
*disagreement* diagnosis requires comparing resolvers (`--server`, `--doh`
and/or `--dot`); a single system-resolver run answers A+AAAA normally and is
not "disagreeing with itself". `diagnose --dot <endpoint>` folds a DNS-over-TLS
resolver into the same evidence and address pool as `--doh`.

The engine separates measurement from diagnosis: each diagnosis carries a
severity, a category, a confidence, the evidence that supports it, and the
mundane alternative explanations that remain consistent with the evidence.
`--json` includes the full raw observations plus the diagnoses.

### Route diagnostics

Trace the network path (Linux, requires root/`CAP_NET_RAW`):

```shell
ip-tools route example.com
ip-tools route 8.8.8.8 --max-hops 20 --probes-per-hop 3 --timeout 700
ip-tools route example.com --csv      # hop-by-hop rows for a path spreadsheet
ip-tools route example.com --count 5  # repeat the trace to see path stability
```

Example output:

```text
Traceroute
   1  *
   2  10.135.5.254                             0 ms
   3  10.135.1.1                               1 ms
   4  100.244.0.50                             46 ms
```

A missing hop (`*`) is recorded as lost but not over-interpreted: routers
frequently deprioritize or filter TTL-expired responses.

`--csv` emits a `ttl,hostname,addr,rtt_ms,lost` row per hop (lost hops keep
empty hostname/address/RTT and `lost=1`), so a traceroute path loads into a
spreadsheet for path analysis; `--csv`/`--json`/human output are mutually
exclusive.

`--count N` repeats the whole trace N times and aggregates per hop — how many
runs the hop answered in, a min/p50/max latency bound, the distinct router
addresses observed, and a `path changed` marker when a hop's router differed
between runs. A single trace cannot show a flapping next-hop, a load-balanced
router or BGP/MPLS churn; the repeat view makes the path stability (or
instability) explicit. The repeat `--csv` emits
`ttl,hostname,addr,rtt_min_ms,rtt_p50_ms,rtt_max_ms,answered,runs,path_changed`
rows (addresses joined with `;` when the path changed); `--strict` counts a
hop as lost when it never answered across any run. The middle latency column is
`p50` (nearest-rank percentile, matching the JSON `rtt.p50`), not a true
median.

### Repeated probes

Repeatedly probe connectivity and report latency statistics per address.
TCP is the default; `--protocol tls|http|http2|http3` repeats a TLS handshake
or an HTTP/1.1, HTTP/2 or HTTP/3 request instead (with `--method` on the HTTP
protocols and, for self-signed endpoints, `--insecure`). `--protocol http
--plain` repeats a **cleartext** HTTP/1.1 request (no TLS handshake) — the
repeat form of `http --plain`, for plaintext HTTP health/stability sweeps (a
target without an explicit port defaults to port 80 under `--plain`; otherwise
443):

```shell
ip-tools probe example.com --count 100
ip-tools probe example.com --count 100 --concurrency 16
ip-tools probe example.com --protocol tls --count 50
ip-tools probe example.com --protocol tls --count 50 --tls-version 1.3
ip-tools probe example.com --protocol http2 --count 100 --method HEAD
ip-tools probe example.com --protocol http3 --count 30 --insecure
ip-tools probe 10.0.0.5:8080 --protocol http --count 30 --plain
```

Per-address attempts run sequentially (so the latency distribution reflects
genuine per-attempt timing and jitter); addresses are probed in parallel,
bounded by `--concurrency`.

For the HTTP protocols the repeat also reports **TTFB** (time-to-first-byte:
request sent → response headers arrived) as its own latency block — the
server-response-latency signal, so a stability sweep can tell a slow-to-respond
backend (a TTFB tail) from a slow body transfer (total latency). The transport
(`tcp`/`tls`) repeats carry no such signal and omit it.

Like the single-shot commands, the repeat takes **asserted-reliability gates**
— but on the *aggregate* instead of one response:
`--expect-status SPEC` (e.g. `200` or a `2xx` class) requires **every** HTTP
status observed across the `--count` attempts to be in the set — a
`200x57 / 503x3` flapping mix fails a `2xx` gate that a single lucky 200 would
pass — and `--expect-rate RATE` (a fraction `0.97` / `1` or a percent `97%`)
requires the aggregate `success_rate` to meet the bar. An address whose
attempts produced no HTTP response violates `--expect-status` even when no
status was observed. Each offender prints an
`expectation violated: <destination>: …` line on **stderr** and makes the run
exit non-zero, independent of `--strict`; `--expect-status` applies only to
`--protocol http|http2|http3` (a `tcp`/`tls` repeat has no status to assert
on):

```shell
ip-tools probe example.com --protocol http --count 30 --expect-status 2xx
ip-tools probe example.com --protocol http --expect-rate 0.97 --count 100
```

Example output:

```text
Repeated probes
  104.20.23.154:443
    attempts: 8
    success:  8 (100.0%)
    failure:  0
    latency:
      min:  197 ms
      p50:  198 ms
      p95:  200 ms
      p99:  200 ms
      max:  200 ms
      jitter: 1 ms
```

`--csv` emits a `host,destination,attempts,success_rate,latency_p50_ms,
latency_p95_ms,latency_max_ms,jitter_ms,ttfb_p50_ms,ttfb_p95_ms,ttfb_max_ms,
failures,statuses` row per destination across single and multi-target sweeps —
the `ttfb_*` columns carry the server-response latency on HTTP repeats (empty
for `tcp`/`tls` repeats) and `statuses` the observed HTTP status distribution
(e.g. `200x60`, or blank when no attempt produced a response) — so a
connectivity-health sweep loads straight into a spreadsheet
(`--csv`/`--json`/human output are mutually exclusive).

### Scripting exit codes

A failed probe is an observation, not an error, so by default the CLI exits
`0` as long as the run completed. For scripting and CI, pass `--strict`
on any of `dns`, `tcp`, `tls`, `http`, `http2`, `http3`, `probe`, `route`
or `diagnose` to exit non-zero when the run found failures:

```shell
ip-tools tcp example.com --strict && echo "all addresses reachable"
ip-tools probe example.com --count 20 --strict || echo "packet loss detected"
ip-tools diagnose example.com --strict || echo "anomaly diagnosed"
ip-tools dns example.com --strict || echo "a resolver failed"
ip-tools route example.com --strict || echo "a hop was lost"
```

`--strict` is per-command: a failed/address probe (each address), any failed
attempt (repeated `probe`), any HTTP response whose headers arrived but whose
body did not complete (also a `--expect-*` violation), any configured resolver
lookup that failed while another resolver answered (the probe family prints a
`Warning:` even without `--strict`; `diagnose` raises a non-`Healthy` DNS
diagnosis for the same condition), any failed DNS lookup (`dns`; NODATA empty
answers are successes), any non-`Healthy` diagnosis (`diagnose`) or any lost
hop (`route`). Output is still rendered in full; only the exit code changes.

`diagnose` also accepts `--fail-on low|medium|high` to gate on a minimum
diagnosis severity instead of every non-`Healthy` verdict — useful when Low
notices such as a host that does not serve QUIC should not fail CI. It
conflicts with `--strict`.

Exit codes are split by failure class: `0` means the run completed and no
assertion/strict gate failed; `1` means a run/verdict failure (a target that
produced no address to probe — hostname unresolved or emptied by the
`--ipv4`/`--ipv6` scope — a route/traceroute runtime failure, report write
failure, or a `--strict`/`--expect-*`/`--fail-on` violation); `2` means an
invalid invocation — clap parse errors, malformed targets/headers/body/server
values, an empty target list, unsupported record types/ranges, incompatible
flags, or a conflicting `--json`/`--csv` combination. A run that completes
(every address probed, even with refused/unreachable failures) stays `0`, so
`--strict` remains the gate that turns failures into non-zero exits.

For **assertions** — "exit non-zero unless the response is *exactly* the shape
I expected" — the `--expect-*` gates take over: `--expect-status` /
`--expect-contains` on the single-shot `http`/`http2`/`http3` commands, and
`--expect-status` / `--expect-rate` on the repeated `probe` (see the sections
above). Unlike `--strict`, a violated assertion also names each offender on
stderr.

### Local IP helpers

```shell
ip-tools get      # local IP address
ip-tools list     # network interfaces
ip-tools get --json
```

### Shell tab-completion

Every command, flag and value can be tab-completed by generating a script once
for your shell (the scripts are driven off the live argument tree, so a future
flag appears automatically — regenerate to refresh):

```shell
ip-tools completions bash > /etc/bash_completion.d/ip-tools   # or your user dir
ip-tools completions zsh   > "${fpath[1]}/_ip-tools"          # then: compinit
ip-tools completions fish  > ~/.config/fish/completions/ip-tools.fish
ip-tools completions elvish
ip-tools completions powershell
```

## Diagnostics model

`ip-tools` separates measurement from diagnosis:

```text
measurement layer  →  normalized observations  →  diagnostic engine  →  report
```

The model (`src/model/`) is typed: every probe produces an observation with
classified failure kinds, latencies, and the data needed to reason about *why*
a connection behaves as it does. The diagnostic engine is deterministic and
performs no network I/O.

## Interpreting results

- `timeout`, `connection refused`, and `connection reset` are distinct and
  imply different failure mechanisms. They are never collapsed.
- IPv4 working while IPv6 fails is reported as an address-family difference —
  usually broken IPv6 / routing / firewall, not censorship.
- Different addresses of the same hostname are tested independently (CDN,
  anycast, load balancing, partial filtering).
- **Different addresses of the same host are compared**: when the probed
  addresses of a hostname return different HTTP response classes (one 2xx,
  another non-2xx) on the same protocol and address family, `diagnose` raises
  a Low `Http` diagnosis naming the divergent addresses — surfacing a partial
  deployment, a per-node WAF/edge difference, a load-balancer health-check /
  draining member, or one CDN edge failing. The addresses are tested
  independently, so the diagnosis only fires when two addresses genuinely
  disagree on the same wire protocol.
- An **expired or expiring serving certificate is reported as a `Certificate`
  diagnosis** (Medium for expired, Low for expiring within 30 days) — so a
  scripted/CI `diagnose --strict` run surfaces a certificate that will break
  the service, not just an annotation in the rendered TLS row.
- A **certificate whose SANs do not cover the presented hostname** (wrong-host
  cert, wildcard/apex mismatch, or no SANs) is also reported as a `Certificate`
  diagnosis (Medium) — this is what catches a mismatch under `--insecure`,
  where chain validation is skipped and the `covers <sni>: no` row would
  otherwise be the only visible signal.
- **HTTP status flapping** is reported as a `Intermittent` diagnosis: when a
  repeated HTTP probe succeeds at the transport layer on every attempt yet
  observes both 2xx and non-2xx status classes (e.g. `200` most attempts but
  `503` on some), the endpoint is flapping (degraded backend, A/B /
  partial deployment, or capacity / rate-limit cycling). `diagnose` now runs
  an HTTP status repeat alongside its TCP repeat so this visible instability
  is not hidden by transport pass/fail counts.
- **Latency instability** is also reported as an `Intermittent` diagnosis:
  when a repeat probe succeeds at the transport layer with a stable status
  but shows a long latency tail (p95 well above p50), the endpoint is
  degrading under load or on a congested / flapping path. `diagnose` uses the
  jitter and percentile data the repeat probes already populate, so no extra
  flag is needed.

**`ip-tools` does not claim a network failure is censorship merely because a
connection fails.** Many mundane explanations (CDN node failure, routing
asymmetry, destination outage, local firewall, packet loss, transit
congestion) usually explain the observations.

## Library usage

Published as the `ip_tools` crate. Low-level probe functions are async
(Tokio):

```rust
use ip_tools::tcp;
use std::net::SocketAddr;
use std::time::Duration;

let addr: SocketAddr = "127.0.0.1:8080".parse()?;
let obs = tcp::probe(addr, Duration::from_secs(2)).await;
println!("success={} latency={:?}", obs.success, obs.latency_ms);
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
