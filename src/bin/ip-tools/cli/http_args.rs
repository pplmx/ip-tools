use clap::ArgMatches;
use ip_tools::model::HttpObservation;
use ip_tools::tls::TlsProtocol;

pub(super) struct HttpProbeArgs {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub output_body: Option<String>,
    pub max_body_bytes: u64,
    pub expect_check: Option<super::ExpectCheck<HttpObservation>>,
    pub insecure: bool,
    pub tls_protocol: TlsProtocol,
}

pub(super) fn parse_http_probe_args(sub_m: &ArgMatches, validate_h2_h3: bool) -> Result<HttpProbeArgs, String> {
    let method = sub_m.get_one::<String>("method").expect("method has default").clone();
    let path = sub_m.get_one::<String>("path").expect("path has default").clone();
    let insecure = sub_m.get_flag("insecure");
    let tls_protocol = super::parse_tls_protocol(sub_m);
    let expect_check = super::http::expect_check(super::parse_expectation(sub_m)?);
    let output_body = sub_m.try_get_one::<String>("output-body").ok().flatten().cloned();
    let max_body_bytes = *sub_m
        .get_one::<u64>("max-body-bytes")
        .expect("max-body-bytes has default");
    ip_tools::http::validate_max_body_bytes(max_body_bytes)?;
    if output_body.is_some() && max_body_bytes == 0 {
        return Err("--output-body cannot be combined with --max-body-bytes 0 (no response body is read)".to_string());
    }
    let headers = super::parse_custom_headers(sub_m)?;
    if validate_h2_h3 {
        ip_tools::http::validate_h2_h3_request_headers(&headers)?;
    }
    let body = super::parse_body(sub_m)?;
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
