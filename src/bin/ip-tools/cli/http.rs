//! `http` subcommand handler (HTTP/1.1).

use super::{ProbeFlowConfig, run_probe_flow};
use clap::ArgMatches;
use ip_tools::http as ip_http;
use ip_tools::model::HttpObservation;
use ip_tools::report::{cert_covers_hostname, render_http, render_http_plain};
use ip_tools::style::Style;
use ip_tools::target::strip_host_brackets;
use std::process::ExitCode;

/// Resolve a target's addresses and perform an HTTPS/HTTP1.1 request to each
/// in parallel (bounded by `--concurrency`).
pub(super) async fn run_http(sub_m: &ArgMatches, style: Style) -> ExitCode {
    // `target -` / `--header -` / `--body -` all read the same stdin; reject
    // requesting more than one source up front (the header parser runs before
    // the target list and would otherwise eat the user's target stdin).
    if let Err(e) = super::check_stdin_conflict(sub_m) {
        return super::usage_error(e);
    }
    if let Some(code) = super::check_plain_insecure(sub_m) {
        return code;
    }
    let method = sub_m.get_one::<String>("method").expect("method has default").clone();
    let path = sub_m.get_one::<String>("path").expect("path has default").clone();
    let plain = sub_m.get_flag("plain");
    let insecure = sub_m.get_flag("insecure");
    let protocol = super::parse_tls_protocol(sub_m);
    let expect_check = match super::parse_expectation(sub_m) {
        Ok(e) => expect_check(e),
        Err(e) => return super::usage_error(e),
    };
    let headers = match super::parse_custom_headers(sub_m) {
        Ok(v) => v,
        Err(e) => return super::usage_error(e),
    };
    let body = match super::parse_body(sub_m) {
        Ok(b) => b,
        Err(e) => return super::usage_error(e),
    };
    let output_body = sub_m.try_get_one::<String>("output-body").ok().flatten().cloned();
    let max_body_bytes = *sub_m
        .get_one::<u64>("max-body-bytes")
        .expect("max-body-bytes has default");
    // A cleartext run has no TLS layer at all, so its block is headed `HTTP`
    // rather than `HTTPS` — the observations alone cannot signal this (a
    // failed TLS handshake also leaves `tls: None`), so the renderer is
    // selected here from the flag.
    let render_human: fn(&Style, &[HttpObservation]) -> String = if plain { render_http_plain } else { render_http };
    run_probe_flow(
        sub_m,
        ProbeFlowConfig {
            style,
            render: render_human,
            sort_key: |obs: &HttpObservation| obs.destination,
            failed: probe_failed,
            csv_render: Some(render_http_csv),
            expect: expect_check,
            probe: move |host: String, dest: std::net::SocketAddr, timeout: std::time::Duration| {
                let method = method.clone();
                let path = path.clone();
                let headers = headers.clone();
                let body = body.clone();
                let output_body = output_body.clone();
                async move {
                    let header_refs: Vec<(&str, &str)> =
                        headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                    let output = output_body.as_deref().map(std::path::Path::new);
                    if plain {
                        ip_http::probe_plain_output(
                            dest,
                            &host,
                            &method,
                            &path,
                            &header_refs,
                            body.as_deref(),
                            timeout,
                            max_body_bytes,
                            output,
                        )
                        .await
                    } else if insecure {
                        ip_http::probe_insecure_with_version_output(
                            dest,
                            &host,
                            &method,
                            &path,
                            &header_refs,
                            body.as_deref(),
                            timeout,
                            protocol,
                            max_body_bytes,
                            output,
                        )
                        .await
                    } else {
                        ip_http::probe_with_version_output(
                            dest,
                            &host,
                            &method,
                            &path,
                            &header_refs,
                            body.as_deref(),
                            timeout,
                            protocol,
                            max_body_bytes,
                            output,
                        )
                        .await
                    }
                }
            },
        },
    )
    .await
}

/// Whether an HTTP-family observation failed to complete: either a transport/
/// protocol failure or headers followed by a body that never reached its end
/// (`body_bytes: None`). The latter is a successful header exchange but an
/// incomplete probe, so `--strict` must count it as a failure too.
pub(super) const fn probe_failed(obs: &HttpObservation) -> bool {
    obs.failure.is_some() || (obs.status.is_some() && obs.body_bytes.is_none())
}

/// Build the per-observation `--expect-status` / `--expect-contains` checker
/// for an HTTP-family probe from its parsed expectation. The asserted shape is
/// evaluated per observed address; a probe that failed to complete — including
/// a response whose headers arrived but whose body stalled — can never satisfy
/// the expectation. Shared by `http`, `http2` and `http3`.
pub(super) fn expect_check(expectation: Option<super::Expectation>) -> Option<super::ExpectCheck<HttpObservation>> {
    let e = expectation?;
    Some(Box::new(move |obs: &HttpObservation| {
        e.violation(
            &obs.destination,
            obs.status,
            obs.body_snippet.as_deref(),
            obs.body_bytes,
            probe_failed(obs),
        )
    }) as super::ExpectCheck<HttpObservation>)
}

/// Render an HTTP family fleet sweep as CSV: a header then one row per
/// destination, with the response status/protocol/TTFB when present. Shared
/// by `http`, `http2` and `http3`.
pub(super) fn render_http_csv(per_target: &[(String, Vec<HttpObservation>)]) -> String {
    let mut out = String::from(
        "host,destination,protocol,status,location,body_bytes,ttfb_ms,latency_ms,sni,version,cipher,alpn,subject,issuer,not_after_utc,sans,covers,headers,body_snippet,failure,body_capped\n",
    );
    for (host, results) in per_target {
        for o in results {
            // The HTTPS probes embed the negotiated TLS handshake in each
            // observation, so expose it in CSV (mirroring `tls --csv`) — a
            // fleet sweep otherwise loses the cert/protocol-version evidence.
            let tls = o.tls.as_ref();
            // The presented identity is what TLS observed, or the host the
            // probe was asked to present when no TLS layer exists (a failed
            // connection or a cleartext `--plain` row).
            let presented_sni = tls.map_or_else(|| strip_host_brackets(&o.host), |t| t.sni.as_str());
            out.push_str(&csv_field(host));
            out.push(',');
            out.push_str(&csv_field(&o.destination.to_string()));
            out.push(',');
            out.push_str(&csv_field(o.protocol.as_deref().unwrap_or("")));
            out.push(',');
            out.push_str(&csv_field(&opt(o.status.map(u64::from))));
            out.push(',');
            out.push_str(&csv_field(o.location.as_deref().unwrap_or("")));
            out.push(',');
            out.push_str(&csv_field(&opt(o.body_bytes)));
            out.push(',');
            out.push_str(&csv_field(&opt(o.ttfb_ms)));
            out.push(',');
            out.push_str(&csv_field(&opt(o.latency_ms)));
            out.push(',');
            out.push_str(&csv_field(presented_sni));
            out.push(',');
            out.push_str(&csv_field(tls.and_then(|t| t.version.as_deref()).unwrap_or("")));
            out.push(',');
            out.push_str(&csv_field(tls.and_then(|t| t.cipher.as_deref()).unwrap_or("")));
            out.push(',');
            out.push_str(&csv_field(tls.and_then(|t| t.alpn.as_deref()).unwrap_or("")));
            let cert = tls.and_then(|t| t.certificate.as_ref());
            out.push(',');
            out.push_str(&csv_field(cert.map_or("", |c| c.subject.as_str())));
            out.push(',');
            out.push_str(&csv_field(cert.map_or("", |c| c.issuer.as_str())));
            out.push(',');
            out.push_str(&csv_field(cert.and_then(|c| c.not_after_utc.as_deref()).unwrap_or("")));
            out.push(',');
            // The served certificate's SANs and the `covers <sni>` verdict,
            // mirroring `tls --csv` and the human `covers <sni>: yes/no` row —
            // a wrong-host/wildcard mismatch must survive a spreadsheet sweep.
            out.push_str(&csv_field(&cert.map_or_default(|c| c.sans.join(";"))));
            out.push(',');
            // The `covers` verdict: "yes" when the SANs cover the presented
            // SNI, "no" when a certificate was presented but does not cover it
            // (wrong-host / wildcard mismatch), empty when no certificate was
            // observed at all — so a spreadsheet can tell the mismatch from a
            // failed handshake.
            out.push_str(match cert {
                Some(c) if cert_covers_hostname(presented_sni, &c.sans) => "yes",
                Some(_) => "no",
                None => "",
            });
            out.push(',');
            // The observed response headers (the diagnostic-relevant set the
            // human report curates: server identity, CDN/proxy hops, caching,
            // security markers) as `Name: value` pairs joined by "; ", so a
            // fleet sweep in a spreadsheet retains the server/edge evidence
            // instead of dropping it (parity with the TTL/status columns).
            out.push_str(&csv_field(&curated_headers_csv(&o.headers)));
            out.push(',');
            // The bounded body snippet (WAF block page / JS challenge / auth or
            // API error / captive-portal prompt) — the content that makes a
            // bare status meaningful, which the human report and JSON carry.
            // Quoted via the shared csv_field helper (may span commas/quotes).
            out.push_str(&csv_field(o.body_snippet.as_deref().unwrap_or("")));
            out.push(',');
            out.push_str(&csv_field(
                &o.failure.as_ref().map_or_else(String::new, |e| e.kind.to_string()),
            ));
            // Whether `body_bytes` stopped at `--max-body-bytes` (1) or the
            // response ended there naturally (0) — appended last so existing
            // column positions stay stable.
            out.push(',');
            out.push_str(if o.body_capped { "1" } else { "0" });
            out.push('\n');
        }
    }
    out
}

/// Join the diagnostic-relevant response headers as `Name: value` pairs
/// separated by "; " for the CSV `headers` column (empty when there are none
/// or the probe failed before headers). Matches the curated set the human
/// report renders and the `Name: value` formatting it uses.
fn curated_headers_csv(headers: &[(String, String)]) -> String {
    let mut parts = Vec::new();
    for (name, value) in headers {
        if matches!(
            name.to_ascii_lowercase().as_str(),
            "server"
                | "via"
                | "x-powered-by"
                | "x-served-by"
                | "x-cache"
                | "x-cache-hits"
                | "cf-ray"
                | "cf-cache-status"
                | "age"
                | "cache-control"
                | "expires"
                | "etag"
                | "last-modified"
                | "content-type"
                | "alt-svc"
                | "set-cookie"
        ) {
            parts.push(format!("{name}: {value}"));
        }
    }
    parts.join("; ")
}

fn opt(v: Option<u64>) -> String {
    v.map_or_else(String::new, |x| x.to_string())
}

/// Quote a CSV field when it contains a comma, quote, or newline (RFC 4180).
use super::csv_field;

#[cfg(test)]
mod tests {
    use super::*;
    use ip_tools::model::{CertificateSummary, TlsObservation};

    fn obs(destination: &str, cert: Option<CertificateSummary>) -> HttpObservation {
        HttpObservation {
            destination: destination.parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: Some(TlsObservation {
                destination: destination.parse().unwrap(),
                sni: "example.com".into(),
                success: true,
                version: Some("TLSv1.3".into()),
                cipher: Some("AES_256_GCM".into()),
                alpn: Some("h2".into()),
                certificate: cert,
                latency_ms: Some(7),
                failure: None,
            }),
            protocol: Some("HTTP/1.1".into()),
            status: Some(200),
            location: Some("/moved".into()),
            headers: vec![("server".into(), "fixture".into())],
            body_bytes: Some(2),
            body_capped: false,
            body_snippet: Some("ok".into()),
            latency_ms: Some(7),
            ttfb_ms: Some(3),
            failure: None,
        }
    }

    fn cert(sans: &[&str]) -> CertificateSummary {
        CertificateSummary {
            subject: "CN=example.com".into(),
            issuer: "CN=CA".into(),
            not_before_utc: None,
            not_after_utc: Some("2027-01-01T00:00:00Z".into()),
            sans: sans.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    fn head(destination: &str) -> String {
        // The repeated leading columns (host..not_after), after which the
        // per-row assertions anchor the sans+covers pair.
        format!(
            "example.com,{destination},HTTP/1.1,200,/moved,2,3,7,example.com,TLSv1.3,AES_256_GCM,h2,CN=example.com,CN=CA,2027-01-01T00:00:00Z,"
        )
    }

    #[test]
    fn render_http_csv_emits_cert_sans_and_covers() {
        let per_target = vec![(
            "example.com".to_string(),
            vec![
                // A cert whose SANs cover the presented SNI → covers=yes.
                obs("192.0.2.1:443", Some(cert(&["example.com"]))),
                // SANs only cover a different name → covers left blank, the
                // wrong-host/wildcard-mismatch signal a spreadsheet sweep needs.
                obs("192.0.2.2:443", Some(cert(&["other.example"]))),
                // No cert (failed/TLS-less row) → blank sans and covers.
                obs("192.0.2.3:443", None),
            ],
        )];
        let out = render_http_csv(&per_target);
        let mut lines = out.lines();
        assert_eq!(
            lines.next(),
            Some(
                "host,destination,protocol,status,location,body_bytes,ttfb_ms,latency_ms,sni,version,cipher,alpn,subject,issuer,not_after_utc,sans,covers,headers,body_snippet,failure,body_capped"
            )
        );
        assert!(
            lines
                .next()
                .is_some_and(|l| l.starts_with(&format!("{}example.com,yes,", head("192.0.2.1:443")))),
            "covering SANs must render covers=yes: {out}"
        );
        assert!(
            lines
                .next()
                .is_some_and(|l| l.starts_with(&format!("{}other.example,no,", head("192.0.2.2:443")))),
            "non-covering SANs render the SANs and covers=no: {out}"
        );
        // Cert-less row: no subject/issuer/not_after either, then blank sans
        // and covers before the shared trailing columns.
        assert_eq!(
            lines.next(),
            Some(
                "example.com,192.0.2.3:443,HTTP/1.1,200,/moved,2,3,7,example.com,TLSv1.3,AES_256_GCM,h2,,,,,,server: fixture,ok,,0"
            ),
            "cert-less row renders blank sans and covers: {out}"
        );
        assert!(lines.next().is_none());
    }

    #[test]
    fn render_http_csv_marks_a_capped_body() {
        let mut capped = obs("192.0.2.5:443", None);
        capped.body_capped = true;
        let out = render_http_csv(&[("example.com".to_string(), vec![capped])]);
        let row = out.lines().nth(1).expect("data row");
        assert!(row.ends_with(",1"), "capped body must set body_capped=1: {row}");

        let normal = obs("192.0.2.6:443", None);
        let out = render_http_csv(&[("example.com".to_string(), vec![normal])]);
        let row = out.lines().nth(1).expect("data row");
        assert!(row.ends_with(",0"), "complete body must set body_capped=0: {row}");
    }

    #[test]
    fn render_http_csv_keeps_presented_sni_without_a_tls_observation() {
        // A failed connect or a cleartext `--plain` row has no TLS observation,
        // but the presented host/SNI is still known and must not leave the sni
        // column blank.
        let mut plain = obs("192.0.2.4:80", None);
        plain.tls = None;
        plain.protocol = Some("HTTP/1.1".into());
        let out = render_http_csv(&[("example.com".to_string(), vec![plain])]);
        let row = out.lines().nth(1).expect("data row");
        let columns: Vec<&str> = row.split(',').collect();
        assert_eq!(columns.get(8).copied(), Some("example.com"), "sni column: {row}");

        let mut v6_plain = obs("[::1]:80", None);
        v6_plain.host = "[::1]".into();
        v6_plain.tls = None;
        let out = render_http_csv(&[("example.com".to_string(), vec![v6_plain])]);
        let row = out.lines().nth(1).expect("data row");
        let columns: Vec<&str> = row.split(',').collect();
        assert_eq!(
            columns.get(8).copied(),
            Some("::1"),
            "plain/failed IPv6 row must present the wire SNI form: {row}"
        );
    }
}
