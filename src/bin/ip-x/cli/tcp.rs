use super::output::{csv_field, opt_u64, push_csv_error, push_csv_unresolved_row};
use super::{CsvRow, ProbeFlowConfig, run_probe_flow};
use clap::ArgMatches;
use ip_x::model::TcpObservation;
use ip_x::report::render_tcp;
use ip_x::style::Style;
use ip_x::tcp as ip_tcp;
use std::process::ExitCode;

pub(super) async fn run_tcp(sub_m: &ArgMatches, style: Style) -> ExitCode {
    let no_encrypted_resolver = sub_m.get_many::<String>("doh").is_none() && sub_m.get_many::<String>("dot").is_none();
    if sub_m.get_flag("insecure") && no_encrypted_resolver {
        eprintln!(
            "Error: --insecure does not apply to tcp (no TLS handshake); it only disables --doh/--dot endpoint certificate checks"
        );
        return ExitCode::from(2);
    }
    run_probe_flow(
        sub_m,
        ProbeFlowConfig {
            style,
            render: render_tcp,
            sort_key: |obs: &TcpObservation| obs.destination,
            failed: |obs: &TcpObservation| !obs.success,
            fatal_failure: None,
            csv_render: Some(render_tcp_csv),
            expect: None, /* `--expect-*` is an HTTP response-shape assertion (`tcp` has no status/body) */
            probe: |_host: String, dest: std::net::SocketAddr, timeout: std::time::Duration| async move {
                ip_tcp::probe(dest, timeout).await
            },
        },
    )
    .await
}

fn render_tcp_csv(rows: &[CsvRow<'_, TcpObservation>]) -> String {
    let mut out = String::from("host,destination,success,latency_ms,failure_kind,failure_message,error\n");
    for row in rows {
        match row {
            CsvRow::Target { target: host, results } => {
                for o in *results {
                    out.push_str(&csv_field(host));
                    out.push(',');
                    out.push_str(&csv_field(&o.destination.to_string()));
                    out.push(',');
                    out.push(if o.success { '1' } else { '0' });
                    out.push(',');
                    out.push_str(&csv_field(&opt_u64(o.latency_ms)));
                    out.push(',');
                    out.push_str(&csv_field(o.failure.as_ref().map_or("", |e| e.kind.as_str())));
                    out.push(',');
                    out.push_str(&csv_field(o.failure.as_ref().map_or("", |e| e.message.as_str())));
                    push_csv_error(&mut out, None);
                    out.push('\n');
                }
            }
            CsvRow::Unresolved { target: host, error } => push_csv_unresolved_row(&mut out, host, 5, error),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{CsvRow, render_tcp_csv};
    use ip_x::model::{FailureKind, ProbeError, TcpObservation};

    #[test]
    fn render_tcp_csv_uses_machine_failure_kind() {
        let obs = TcpObservation {
            destination: "192.0.2.1:443".parse().unwrap(),
            success: false,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::ConnectionRefused,
                message: "connection refused".into(),
                stage: None,
            }),
        };
        let out = render_tcp_csv(&[CsvRow::Target {
            target: "example.com",
            results: &[obs],
        }]);
        assert_eq!(
            out.lines().nth(1),
            Some("example.com,192.0.2.1:443,0,,connection_refused,connection refused,")
        );
    }
}
