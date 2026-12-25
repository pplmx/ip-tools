use crate::model::probe::{FailureCount, ProbeResult, StatusCount};
use crate::model::{FailureKind, HttpObservation, LatencyStats};
use crate::tcp;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

/// Repeatedly probe a TLS handshake.
pub async fn tls_repeat(
    destination: SocketAddr,
    sni: &str,
    attempts: usize,
    timeout: Duration,
    insecure: bool,
) -> ProbeResult {
    tls_repeat_with_version(
        destination,
        sni,
        attempts,
        timeout,
        insecure,
        crate::tls::TlsProtocol::Auto,
    )
    .await
}

/// [`tls_repeat`] with an explicit TLS protocol version.
pub async fn tls_repeat_with_version(
    destination: SocketAddr,
    sni: &str,
    attempts: usize,
    timeout: Duration,
    insecure: bool,
    protocol: crate::tls::TlsProtocol,
) -> ProbeResult {
    repeat_impl(destination, attempts, || async {
        let obs = if insecure {
            crate::tls::probe_insecure_with_version(destination, sni, timeout, protocol).await
        } else {
            crate::tls::probe_with_version(destination, sni, timeout, protocol).await
        };
        if obs.success {
            (true, obs.latency_ms, None, None, None)
        } else {
            (false, None, obs.failure.map(|f| f.kind), None, None)
        }
    })
    .await
}

/// Repeatedly probe TCP connectivity.
pub async fn tcp_repeat(destination: SocketAddr, attempts: usize, timeout: Duration) -> ProbeResult {
    repeat_impl(destination, attempts, || async {
        let obs = tcp::probe(destination, timeout).await;
        if obs.success {
            (true, obs.latency_ms, None, None, None)
        } else {
            (false, None, obs.failure.map(|f| f.kind), None, None)
        }
    })
    .await
}

#[allow(clippy::too_many_arguments)]
/// Repeatedly probe HTTPS/HTTP/1.1.
pub async fn http_repeat(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    attempts: usize,
    timeout: Duration,
    insecure: bool,
) -> ProbeResult {
    http_repeat_with_version(
        destination,
        host,
        method,
        path,
        headers,
        body,
        attempts,
        timeout,
        insecure,
        crate::tls::TlsProtocol::Auto,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
/// [`http_repeat`] with an explicit TLS protocol version.
pub async fn http_repeat_with_version(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    attempts: usize,
    timeout: Duration,
    insecure: bool,
    protocol: crate::tls::TlsProtocol,
) -> ProbeResult {
    let trust = if insecure {
        crate::http::HttpTrust::Insecure
    } else {
        crate::http::HttpTrust::SystemRoots
    };
    let options = crate::http::HttpProbeOptions::new(host, method, path, timeout)
        .headers(headers)
        .body(body)
        .protocol(protocol)
        .trust(trust);
    http_repeat_with_options(destination, options, attempts).await
}

/// Repeatedly probe HTTP/1.1 using shared [`crate::http::HttpProbeOptions`].
///
/// Each attempt runs [`crate::http::probe_with_options`] with `options`, so
/// `max_body_bytes`, trust policy and capture path apply to every attempt.
pub async fn http_repeat_with_options(
    destination: SocketAddr,
    options: crate::http::HttpProbeOptions<'_>,
    attempts: usize,
) -> ProbeResult {
    repeat_impl(destination, attempts, || async move {
        let obs = crate::http::probe_with_options(destination, options).await;
        http_outcome(obs)
    })
    .await
}

#[allow(clippy::too_many_arguments)] // see `http_repeat`
/// Repeatedly probe cleartext HTTP/1.1.
pub async fn http_repeat_plain(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    attempts: usize,
    timeout: Duration,
) -> ProbeResult {
    let options = crate::http::HttpProbeOptions::new(host, method, path, timeout)
        .headers(headers)
        .body(body)
        .plain(true);
    http_repeat_with_options(destination, options, attempts).await
}

#[allow(clippy::too_many_arguments)] // see `http_repeat`
/// Repeatedly probe HTTPS/HTTP/2.
pub async fn http2_repeat(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    attempts: usize,
    timeout: Duration,
    insecure: bool,
) -> ProbeResult {
    http2_repeat_with_version(
        destination,
        host,
        method,
        path,
        headers,
        body,
        attempts,
        timeout,
        insecure,
        crate::tls::TlsProtocol::Auto,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
/// [`http2_repeat`] with an explicit TLS protocol version.
pub async fn http2_repeat_with_version(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    attempts: usize,
    timeout: Duration,
    insecure: bool,
    protocol: crate::tls::TlsProtocol,
) -> ProbeResult {
    repeat_impl(destination, attempts, || async {
        let obs = if insecure {
            crate::http2::probe_insecure_with_version(destination, host, method, path, headers, body, timeout, protocol)
                .await
        } else {
            crate::http2::probe_with_version(destination, host, method, path, headers, body, timeout, protocol).await
        };
        http_outcome(obs)
    })
    .await
}

#[allow(clippy::too_many_arguments)] // see `http_repeat`
/// Repeatedly probe HTTPS/HTTP/3.
pub async fn http3_repeat(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    attempts: usize,
    timeout: Duration,
    insecure: bool,
) -> ProbeResult {
    repeat_impl(destination, attempts, || async {
        let obs = if insecure {
            crate::http3::probe_insecure(destination, host, method, path, headers, body, timeout).await
        } else {
            crate::http3::probe(destination, host, method, path, headers, body, timeout).await
        };
        http_outcome(obs)
    })
    .await
}

fn http_outcome(obs: HttpObservation) -> (bool, Option<u64>, Option<FailureKind>, Option<u16>, Option<u64>) {
    if obs.failure.is_none() {
        if obs.body_bytes.is_none() {
            return (false, None, Some(FailureKind::Timeout), obs.status, obs.ttfb_ms);
        }
        (true, obs.latency_ms, None, obs.status, obs.ttfb_ms)
    } else {
        let kind = obs.failure.map(|f| f.kind);
        (false, None, kind, obs.status, obs.ttfb_ms)
    }
}

async fn repeat_impl<F, Fut>(destination: SocketAddr, attempts: usize, mut attempt: F) -> ProbeResult
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = (bool, Option<u64>, Option<FailureKind>, Option<u16>, Option<u64>)>,
{
    let mut latency = LatencyStats::default();
    let mut ttfb = LatencyStats::default();
    let mut failures: HashMap<FailureKind, usize> = HashMap::new();
    let mut statuses: HashMap<u16, usize> = HashMap::new();
    let mut successes = 0usize;

    for _ in 0..attempts {
        let (ok, latency_ms, kind, status, ttfb_ms) = attempt().await;
        if let Some(status) = status {
            *statuses.entry(status).or_default() += 1;
        }
        if let Some(ttfb_ms) = ttfb_ms {
            ttfb.push(ttfb_ms);
        }
        if ok {
            successes += 1;
            latency.push(latency_ms.unwrap_or(0));
        } else {
            *failures.entry(kind.unwrap_or(FailureKind::Unknown)).or_default() += 1;
        }
    }

    let failures_total = attempts.saturating_sub(successes);
    let mut failure_counts: Vec<FailureCount> = failures
        .into_iter()
        .map(|(kind, count)| FailureCount { kind, count })
        .collect();
    failure_counts.sort_by_key(|failure| (std::cmp::Reverse(failure.count), failure.kind as u8));
    let mut status_counts: Vec<StatusCount> = statuses
        .into_iter()
        .map(|(status, count)| StatusCount { status, count })
        .collect();
    status_counts.sort_by_key(|s| (std::cmp::Reverse(s.count), s.status));

    ProbeResult {
        destination,
        attempts,
        successes,
        failures: failures_total,
        success_rate: if attempts == 0 {
            0.0
        } else {
            successes as f64 / attempts as f64
        },
        latency: latency.summarize(),
        ttfb: ttfb.summarize(),
        failure_counts,
        status_counts,
    }
}

#[cfg(test)]
mod tests {
    use super::{http_outcome, repeat_impl};
    use crate::model::FailureKind;

    fn stalled_obs(latency_ms: u64) -> crate::model::HttpObservation {
        crate::model::HttpObservation {
            destination: "192.0.2.1:443".parse().unwrap(),
            host: "stall.invalid".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some("HTTP/1.1".into()),
            status: Some(200),
            location: None,
            headers: Vec::new(),
            body_bytes: None, // headers arrived, then the stream stalled
            body_capped: false,
            body_snippet: None,
            latency_ms: Some(latency_ms), // the full wall-clock wait
            ttfb_ms: Some(0),             // headers answered immediately
            failure: None,
        }
    }

    #[test]
    fn http_outcome_keeps_status_and_ttfb_for_a_failed_observation() {
        let mut obs = stalled_obs(50);
        obs.failure = Some(crate::model::ProbeError {
            kind: FailureKind::Http,
            message: "body reset".into(),
            stage: None,
        });
        obs.body_bytes = None;
        let (ok, latency, kind, status, ttfb) = http_outcome(obs);
        assert!(!ok);
        assert_eq!(latency, None);
        assert_eq!(kind, Some(FailureKind::Http));
        assert_eq!(status, Some(200), "status observed before the body error must survive");
        assert_eq!(ttfb, Some(0), "TTFB observed before the body error must survive");
    }

    #[test]
    fn http_outcome_treats_a_stalled_body_as_a_failure() {
        let (ok, latency, kind, status, ttfb) = http_outcome(stalled_obs(801));
        assert!(!ok, "a body-stalled exchange is not a completed probe");
        assert_eq!(latency, None, "no polluting timeout-scaled latency sample");
        assert_eq!(kind, Some(FailureKind::Timeout));
        assert_eq!(status, Some(200), "the status is still surfaced");
        assert_eq!(ttfb, Some(0), "the server-response latency is still sampled");
    }

    #[tokio::test]
    async fn repeat_impl_accounts_unclassified_failures_as_unknown() {
        let result = repeat_impl("192.0.2.1:443".parse().unwrap(), 2, || async {
            (false, None, None, None, None)
        })
        .await;
        assert_eq!(result.attempts, 2);
        assert_eq!(result.successes, 0);
        assert_eq!(result.failures, 2);
        assert_eq!(result.failure_counts.len(), 1);
        assert_eq!(result.failure_counts[0].kind, FailureKind::Unknown);
        assert_eq!(result.failure_counts[0].count, 2);
        let counted: usize = result.failure_counts.iter().map(|f| f.count).sum();
        assert_eq!(counted, result.failures, "failure distribution must sum to failures");
    }

    #[test]
    fn http_outcome_keeps_a_completed_body_a_success() {
        let mut obs = stalled_obs(9);
        obs.body_bytes = Some(12); // body completed
        let (ok, latency, kind, _, ttfb) = http_outcome(obs);
        assert!(ok);
        assert_eq!(latency, Some(9));
        assert_eq!(kind, None);
        assert_eq!(ttfb, Some(0));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn repeat_impl_aggregates_http_status_counts() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let attempt = std::sync::Arc::new(AtomicU32::new(0));
        let r = repeat_impl("1.1.1.1:443".parse().unwrap(), 4, move || {
            let attempt = std::sync::Arc::clone(&attempt);
            async move {
                match attempt.fetch_add(1, Ordering::SeqCst) + 1 {
                    1..=3 => (true, Some(5), None, Some(200), Some(2)),
                    4 => (true, Some(9), None, Some(503), Some(8)),
                    _ => (false, None, None, None, None),
                }
            }
        })
        .await;
        assert_eq!(r.successes, 4, "transport-success semantics preserved");
        assert_eq!(r.failures, 0);
        assert_eq!(r.status_counts.len(), 2, "200 and 503 both recorded");
        let pairs: Vec<(u16, usize)> = r.status_counts.iter().map(|s| (s.status, s.count)).collect();
        assert!(pairs.contains(&(200, 3)), "200x3: {pairs:?}");
        assert!(pairs.contains(&(503, 1)), "503x1: {pairs:?}");
        assert_eq!(r.ttfb.count, 4, "ttfb should cover every completed response");
        assert_eq!(r.ttfb.min, Some(2));
        assert_eq!(r.ttfb.max, Some(8));
        assert_eq!(r.ttfb.p50, Some(2));
    }
}
