//! Bounded concurrency helpers shared by every multi-probe CLI sweep.
//!
//! A single [`tokio::sync::Semaphore`] bounds concurrent probe work across
//! nested target/address/diagnose phases, and the cap is shared so the
//! `--concurrency` flag has one meaning everywhere.

use clap::ArgMatches;

/// Hard upper bound on concurrency to avoid resource exhaustion.
const MAX_CONCURRENCY: usize = 256;

/// Print a stderr `Note:` when `--concurrency` exceeds the [`MAX_CONCURRENCY`]
/// cap, so an operator who asked for parallelism 1000 is told the run actually
/// uses 256 instead of discovering the clamp from a slower-than-expected
/// sweep. Reads the value from `sub_m`; silent when the flag is absent or
/// within the cap.
pub(super) fn note_concurrency_cap(sub_m: &ArgMatches) {
    if let Some(concurrency) = sub_m.get_one::<usize>("concurrency")
        && *concurrency > MAX_CONCURRENCY
    {
        eprintln!(
            "Note: --concurrency {concurrency} is capped at {MAX_CONCURRENCY} (a hard bound against socket exhaustion)"
        );
    }
}

/// Apply `f` to `items` concurrently, bounded by `concurrency` (capped at
/// [`MAX_CONCURRENCY`]).
///
/// A task that panics is reported on stderr and dropped: for a diagnostics
/// tool, silently missing an address would make the report look complete when
/// it is not. Well-behaved probe closures capture failures into observations,
/// so this only fires on programming errors.
pub(super) async fn parallel_map<I, T, F, Fut>(items: Vec<I>, concurrency: usize, f: F) -> Vec<T>
where
    I: Send + 'static,
    T: Send + 'static,
    F: Fn(I) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    parallel_map_with_limit(items, shared_semaphore(concurrency), f).await
}

/// A [`Semaphore`] permitting `concurrency` concurrent jobs, clamped to
/// `1..=MAX_CONCURRENCY` like [`parallel_map`]. Callers that run probe work
/// from several `parallel_map` sites over the same sweep share **one** such
/// semaphore through [`parallel_map_with_limit`], so `--concurrency N` is a
/// true bound on concurrent probes rather than a per-site level (which would
/// let a fleet sweep fan out to `N × sites` simultaneous sockets).
#[must_use]
pub(super) fn shared_semaphore(concurrency: usize) -> std::sync::Arc<tokio::sync::Semaphore> {
    std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency.clamp(1, MAX_CONCURRENCY)))
}

/// Apply `f` to `items` concurrently, bounded by a caller-provided [`Semaphore`]
/// instead of a fresh one. This is the concurrency primitive the probe sweep
/// and the `diagnose` pipeline share across their two levels: the outer
/// `parallel_map` bounds how many *targets* run at once, and every inner
/// per-address `parallel_map` draws from this *same* limit — so
/// `--concurrency N` is a true bound on concurrent probes, not a per-nesting
/// level bound that would let a fleet sweep fan out to N × (addresses per
/// target) simultaneous sockets.
pub(super) async fn parallel_map_with_limit<I, T, F, Fut>(
    items: Vec<I>,
    limit: std::sync::Arc<tokio::sync::Semaphore>,
    f: F,
) -> Vec<T>
where
    I: Send + 'static,
    T: Send + 'static,
    F: Fn(I) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let f = std::sync::Arc::new(f);
    let mut tasks = tokio::task::JoinSet::new();
    for item in items {
        let permit = limit.clone().acquire_owned().await.expect("semaphore not closed");
        let f = std::sync::Arc::clone(&f);
        tasks.spawn(async move {
            let result = f(item).await;
            drop(permit);
            result
        });
    }
    let mut out = Vec::with_capacity(tasks.len());
    while let Some(res) = tasks.join_next().await {
        match res {
            Ok(value) => out.push(value),
            Err(err) => eprintln!("Error: a parallel probe task failed and its result was dropped: {err}"),
        }
    }
    out
}
