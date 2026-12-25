use clap::ArgMatches;

const MAX_CONCURRENCY: usize = 256;

pub(super) fn note_concurrency_cap(sub_m: &ArgMatches) {
    if let Some(concurrency) = sub_m.get_one::<usize>("concurrency")
        && *concurrency > MAX_CONCURRENCY
    {
        eprintln!(
            "Note: --concurrency {concurrency} is capped at {MAX_CONCURRENCY} (a hard bound against socket exhaustion)"
        );
    }
}

pub(super) async fn parallel_map<I, T, F, Fut>(items: Vec<I>, concurrency: usize, f: F) -> Vec<T>
where
    I: Send + 'static,
    T: Send + 'static,
    F: Fn(I) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    parallel_map_with_limit(items, shared_semaphore(concurrency), f).await
}

#[must_use]
pub(super) fn shared_semaphore(concurrency: usize) -> std::sync::Arc<tokio::sync::Semaphore> {
    std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency.clamp(1, MAX_CONCURRENCY)))
}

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
            Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
            Err(err) => eprintln!("Error: a parallel probe task was cancelled: {err}"),
        }
    }
    out
}
