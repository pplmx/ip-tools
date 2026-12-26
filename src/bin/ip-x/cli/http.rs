use super::output::{csv_field, opt_u64, push_csv_error, push_csv_unresolved_row};
use super::{CsvRow, ProbeFlowConfig, run_probe_flow};
use clap::ArgMatches;
use ip_x::http as ip_http;
use ip_x::http::HttpProbeOptions;
use ip_x::http2 as ip_http2;
use ip_x::http3 as ip_http3;
use ip_x::model::{FailureKind, HttpObservation};
use ip_x::report::{cert_covers_hostname, render_http, render_http_plain};
use ip_x::style::Style;
use ip_x::target::strip_host_brackets;
use ip_x::tls::{TlsProtocol, TlsTrust};
use std::process::ExitCode;
use std::sync::Arc;

struct HttpProbeArgs {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    output_body: Option<String>,
    max_body_bytes: u64,
    expect_check: Option<super::ExpectCheck<HttpObservation>>,
    insecure: bool,
    tls_protocol: TlsProtocol,
}

struct SharedHttpArgs {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    output_body: Option<String>,
}

async fn parse_http_probe_args(sub_m: &ArgMatches, validate_h2_h3: bool) -> Result<HttpProbeArgs, String> {
    let method = sub_m.get_one::<String>("method").expect("method has default").clone();
    let path = sub_m.get_one::<String>("path").expect("path has default").clone();
    let insecure = sub_m.get_flag("insecure");
    let tls_protocol = super::parse_tls_protocol(sub_m);
    let expect_check = expect_check(super::parse_expectation(sub_m)?);
    let output_body = sub_m.try_get_one::<String>("output-body").ok().flatten().cloned();
    let max_body_bytes = *sub_m
        .get_one::<u64>("max-body-bytes")
        .expect("max-body-bytes has default");
    ip_x::http::validate_max_body_bytes(max_body_bytes)?;
    if output_body.is_some() && max_body_bytes == 0 {
        return Err("--output-body cannot be combined with --max-body-bytes 0 (no response body is read)".to_string());
    }
    let headers = super::parse_custom_headers(sub_m).await?;
    if validate_h2_h3 {
        ip_x::http::validate_h2_h3_request_headers(&headers)?;
    }
    let body = super::parse_body(sub_m).await?;
    Ok(HttpProbeArgs {
        method,
        path,
        headers,
        body,
        output_body,
        max_body_bytes,
        expect_check,
        insecure,
        tls_protocol,
    })
}

#[derive(Clone, Copy)]
enum HttpFlavor {
    Http1 { plain: bool },
    Http2,
    Http3,
}

async fn run_flavor(sub_m: &ArgMatches, style: Style, flavor: HttpFlavor) -> ExitCode {
    if let Err(e) = super::check_stdin_conflict(sub_m) {
        return super::usage_error(e);
    }
    if matches!(flavor, HttpFlavor::Http1 { .. })
        && let Some(code) = super::check_plain_insecure(sub_m)
    {
        return code;
    }
    let validate_h2_h3 = !matches!(flavor, HttpFlavor::Http1 { .. });
    let HttpProbeArgs {
        method,
        path,
        headers,
        body,
        output_body,
        max_body_bytes,
        expect_check,
        insecure,
        tls_protocol,
    } = match parse_http_probe_args(sub_m, validate_h2_h3).await {
        Ok(args) => args,
        Err(e) => return super::usage_error(e),
    };
    let request = Arc::new(SharedHttpArgs {
        method,
        path,
        headers,
        body,
        output_body,
    });
    let render_human: fn(&Style, &[HttpObservation]) -> String = if matches!(flavor, HttpFlavor::Http1 { plain: true })
    {
        render_http_plain
    } else {
        render_http
    };
    run_probe_flow(
        sub_m,
        ProbeFlowConfig {
            style,
            render: render_human,
            sort_key: |obs: &HttpObservation| obs.destination,
            failed: probe_failed,
            fatal_failure: Some(probe_fatal),
            csv_render: Some(render_http_csv),
            expect: expect_check,
            probe: move |host: String, dest: std::net::SocketAddr, timeout: std::time::Duration| {
                let request = Arc::clone(&request);
                async move {
                    let header_refs: Vec<(&str, &str)> =
                        request.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                    let output = request.output_body.as_deref().map(std::path::Path::new);
                    let trust = if insecure {
                        TlsTrust::Insecure
                    } else {
                        TlsTrust::SystemRoots
                    };
                    let options = HttpProbeOptions::new(&host, &request.method, &request.path, timeout)
                        .headers(&header_refs)
                        .body(request.body.as_deref())
                        .protocol(tls_protocol)
                        .max_body_bytes(max_body_bytes)
                        .output(output)
                        .trust(trust);
                    match flavor {
                        HttpFlavor::Http1 { plain } => ip_http::probe_with_options(dest, options.plain(plain)).await,
                        HttpFlavor::Http2 => ip_http2::probe_with_options(dest, options).await,
                        HttpFlavor::Http3 => ip_http3::probe_with_options(dest, options).await,
                    }
                }
            },
        },
    )
    .await
}

pub(super) async fn run_http(sub_m: &ArgMatches, style: Style) -> ExitCode {
    run_flavor(
        sub_m,
        style,
        HttpFlavor::Http1 {
            plain: sub_m.get_flag("plain"),
        },
    )
    .await
}

pub(super) async fn run_http2(sub_m: &ArgMatches, style: Style) -> ExitCode {
    run_flavor(sub_m, style, HttpFlavor::Http2).await
}

pub(super) async fn run_http3(sub_m: &ArgMatches, style: Style) -> ExitCode {
    run_flavor(sub_m, style, HttpFlavor::Http3).await
}

pub(super) const fn probe_failed(obs: &HttpObservation) -> bool {
    obs.failure.is_some() || (obs.status.is_some() && obs.body_bytes.is_none())
}

fn probe_fatal(obs: &HttpObservation) -> bool {
    obs.failure.as_ref().is_some_and(|error| error.kind == FailureKind::Io)
}

pub(super) fn expect_check(expectation: Option<super::Expectation>) -> Option<super::ExpectCheck<HttpObservation>> {
    let e = expectation?;
    Some(Box::new(move |obs: &HttpObservation| {
        let local_io_failed = obs.failure.as_ref().is_some_and(|error| error.kind == FailureKind::Io);
        e.violation(
            &obs.destination,
            obs.status,
            obs.body_snippet.as_deref(),
            obs.body_bytes,
            probe_failed(obs),
            local_io_failed,
        )
    }) as super::ExpectCheck<HttpObservation>)
}

pub(super) fn render_http_csv(rows: &[CsvRow<'_, HttpObservation>]) -> String {
    let mut out = String::from(
        "host,destination,protocol,method,path,status,location,body_bytes,ttfb_ms,latency_ms,sni,version,cipher,alpn,subject,issuer,not_before_utc,not_after_utc,sans,covers,headers,body_snippet,failure_kind,failure_message,body_capped,error\n",
    );
    for row in rows {
        match row {
            CsvRow::Target { target: host, results } => {
                for o in *results {
                    let tls = o.tls.as_ref();
                    let presented_sni = tls.map_or_else(|| strip_host_brackets(&o.host), |t| t.sni.as_str());
                    out.push_str(&csv_field(host));
                    out.push(',');
                    out.push_str(&csv_field(&o.destination.to_string()));
                    out.push(',');
                    out.push_str(&csv_field(o.protocol.as_deref().unwrap_or("")));
                    out.push(',');
                    out.push_str(&csv_field(&o.method));
                    out.push(',');
                    out.push_str(&csv_field(&o.path));
                    out.push(',');
                    out.push_str(&csv_field(&opt_u64(o.status.map(u64::from))));
                    out.push(',');
                    out.push_str(&csv_field(o.location.as_deref().unwrap_or("")));
                    out.push(',');
                    out.push_str(&csv_field(&opt_u64(o.body_bytes)));
                    out.push(',');
                    out.push_str(&csv_field(&opt_u64(o.ttfb_ms)));
                    out.push(',');
                    out.push_str(&csv_field(&opt_u64(o.latency_ms)));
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
                    out.push_str(&csv_field(cert.and_then(|c| c.not_before_utc.as_deref()).unwrap_or("")));
                    out.push(',');
                    out.push_str(&csv_field(cert.and_then(|c| c.not_after_utc.as_deref()).unwrap_or("")));
                    out.push(',');
                    out.push_str(&csv_field(&cert.map_or_default(|c| c.sans.join(";"))));
                    out.push(',');
                    out.push_str(match cert {
                        Some(c) if cert_covers_hostname(presented_sni, &c.sans) => "yes",
                        Some(_) => "no",
                        None => "",
                    });
                    out.push(',');
                    out.push_str(&csv_field(&curated_headers_csv(&o.headers)));
                    out.push(',');
                    out.push_str(&csv_field(o.body_snippet.as_deref().unwrap_or("")));
                    out.push(',');
                    out.push_str(&csv_field(o.failure.as_ref().map_or("", |e| e.kind.as_str())));
                    out.push(',');
                    out.push_str(&csv_field(o.failure.as_ref().map_or("", |e| e.message.as_str())));
                    out.push(',');
                    out.push_str(if o.body_capped { "1" } else { "0" });
                    push_csv_error(&mut out, None);
                    out.push('\n');
                }
            }
            CsvRow::Unresolved { target: host, error } => push_csv_unresolved_row(&mut out, host, 24, error),
        }
    }
    out
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use ip_x::model::{CertificateSummary, TlsObservation};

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
        format!(
            "example.com,{destination},HTTP/1.1,GET,/,200,/moved,2,3,7,example.com,TLSv1.3,AES_256_GCM,h2,CN=example.com,CN=CA,,2027-01-01T00:00:00Z,"
        )
    }

    #[test]
    fn render_http_csv_emits_cert_sans_and_covers() {
        let per_target = [(
            "example.com".to_string(),
            vec![
                obs("192.0.2.1:443", Some(cert(&["example.com"]))),
                obs("192.0.2.2:443", Some(cert(&["other.example"]))),
                obs("192.0.2.3:443", None),
            ],
        )];
        let results: Vec<HttpObservation> = per_target
            .iter()
            .flat_map(|(_, results)| results.iter().cloned())
            .collect();
        let out = render_http_csv(&[CsvRow::Target {
            target: "example.com",
            results: &results,
        }]);
        let mut lines = out.lines();
        assert_eq!(
            lines.next(),
            Some(
                "host,destination,protocol,method,path,status,location,body_bytes,ttfb_ms,latency_ms,sni,version,cipher,alpn,subject,issuer,not_before_utc,not_after_utc,sans,covers,headers,body_snippet,failure_kind,failure_message,body_capped,error"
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
        assert_eq!(
            lines.next(),
            Some(
                "example.com,192.0.2.3:443,HTTP/1.1,GET,/,200,/moved,2,3,7,example.com,TLSv1.3,AES_256_GCM,h2,,,,,,,server: fixture,ok,,,0,"
            ),
            "cert-less row renders blank sans and covers: {out}"
        );
        assert!(lines.next().is_none());
    }

    #[test]
    fn render_http_csv_marks_a_capped_body() {
        let mut capped = obs("192.0.2.5:443", None);
        capped.body_capped = true;
        let out = render_http_csv(&[CsvRow::Target {
            target: "example.com",
            results: &[capped],
        }]);
        let row = out.lines().nth(1).expect("data row");
        assert!(row.ends_with(",1,"), "capped body must set body_capped=1: {row}");

        let normal = obs("192.0.2.6:443", None);
        let out = render_http_csv(&[CsvRow::Target {
            target: "example.com",
            results: &[normal],
        }]);
        let row = out.lines().nth(1).expect("data row");
        assert!(row.ends_with(",0,"), "complete body must set body_capped=0: {row}");
    }

    #[test]
    fn render_http_csv_keeps_presented_sni_without_a_tls_observation() {
        let mut plain = obs("192.0.2.4:80", None);
        plain.tls = None;
        plain.protocol = Some("HTTP/1.1".into());
        let out = render_http_csv(&[CsvRow::Target {
            target: "example.com",
            results: &[plain],
        }]);
        let row = out.lines().nth(1).expect("data row");
        let columns: Vec<&str> = row.split(',').collect();
        assert_eq!(columns.get(10).copied(), Some("example.com"), "sni column: {row}");

        let mut v6_plain = obs("[::1]:80", None);
        v6_plain.host = "[::1]".into();
        v6_plain.tls = None;
        let out = render_http_csv(&[CsvRow::Target {
            target: "example.com",
            results: &[v6_plain],
        }]);
        let row = out.lines().nth(1).expect("data row");
        let columns: Vec<&str> = row.split(',').collect();
        assert_eq!(
            columns.get(10).copied(),
            Some("::1"),
            "plain/failed IPv6 row must present the wire SNI form: {row}"
        );
    }
}
