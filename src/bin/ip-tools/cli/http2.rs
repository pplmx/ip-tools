//! `http2` subcommand handler.

use super::{ProbeFlowConfig, run_probe_flow};
use clap::ArgMatches;
use ip_tools::http2 as ip_http2;
use ip_tools::model::HttpObservation;
use ip_tools::report::render_http;
use ip_tools::style::Style;
use std::process::ExitCode;

/// Resolve a target's addresses and perform an HTTPS/HTTP2 request to each in
/// parallel (bounded by `--concurrency`).
pub(super) async fn run_http2(sub_m: &ArgMatches, style: Style) -> ExitCode {
    // `target -` / `--header -` / `--body -` all read the same stdin; reject
    // requesting more than one source up front (the header parser runs before
    // the target list and would otherwise eat the user's target stdin).
    if let Err(e) = super::check_stdin_conflict(sub_m) {
        return super::usage_error(e);
    }
    let method = sub_m.get_one::<String>("method").expect("method has default").clone();
    let path = sub_m.get_one::<String>("path").expect("path has default").clone();
    let insecure = sub_m.get_flag("insecure");
    let protocol = super::parse_tls_protocol(sub_m);
    let headers = match super::parse_custom_headers(sub_m) {
        Ok(v) => v,
        Err(e) => return super::usage_error(e),
    };
    if let Err(e) = ip_tools::http::validate_h2_h3_request_headers(&headers) {
        return super::usage_error(e);
    }
    let body = match super::parse_body(sub_m) {
        Ok(b) => b,
        Err(e) => return super::usage_error(e),
    };
    let output_body = sub_m.try_get_one::<String>("output-body").ok().flatten().cloned();
    let max_body_bytes = *sub_m
        .get_one::<u64>("max-body-bytes")
        .expect("max-body-bytes has default");
    let expect_check = match super::parse_expectation(sub_m) {
        Ok(e) => super::http::expect_check(e),
        Err(e) => return super::usage_error(e),
    };
    run_probe_flow(
        sub_m,
        ProbeFlowConfig {
            style,
            render: render_http,
            sort_key: |obs: &HttpObservation| obs.destination,
            failed: super::http::probe_failed,
            csv_render: Some(super::http::render_http_csv),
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
                    if insecure {
                        ip_http2::probe_insecure_with_version_output(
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
                        ip_http2::probe_with_version_output(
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
