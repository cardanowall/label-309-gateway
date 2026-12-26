//! The worker loop: claim, dispatch to a handler, apply the outcome.
//!
//! The loop blends a wake-hint with an interval poll: the runtime wakes it when a
//! notification on [`crate::JOB_AVAILABLE_CHANNEL`] names one of its queues, but it
//! always falls back to a periodic poll so a missed notification only ever delays
//! work, never drops it.
//!
//! For each claimed job it builds a [`super::JobContext`], invokes the
//! registered [`super::JobHandler`], and translates the returned
//! [`super::JobOutcome`] into the matching fenced write
//! ([`super::claim::complete`] / [`super::claim::fail`] /
//! [`super::claim::defer`]). A fenced write that returns
//! [`crate::Error::LostOwnership`] is logged and the result discarded: a fresh
//! claimant now owns the job.

use std::sync::Arc;

use futures_util::FutureExt;

use super::{claim, Backoff, ClaimToken, Job, JobContext, JobError, JobHandler, JobOutcome};
use crate::Error;

/// Tuning for a worker loop.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// Queues this worker pulls from.
    pub queues: Vec<String>,
    /// How many jobs run at a time.
    pub concurrency: usize,
    /// Fallback poll interval when nothing wakes the loop.
    pub poll_interval: std::time::Duration,
    /// How often to refresh the heartbeat on an in-flight job.
    pub heartbeat_interval: std::time::Duration,
}

/// Drives claim/dispatch/outcome for one worker over the given queues until
/// `shutdown` resolves.
///
/// `wake` says that there may be work before the next poll. A wake that comes while the loop
/// is busy is kept for when it waits again.
///
/// `handler_for` resolves a queue name to its registered handler; a job for a
/// queue with no handler is failed with a structured error rather than left
/// claimed.
///
/// On shutdown the loop stops claiming new work, lets every in-flight job finish
/// (and apply its outcome), then returns. A worker never abandons a job it
/// already claimed: that would strand the row until the sweeper reclaimed it.
///
/// A claim that fails is tried again on the next poll. The database being away for a moment
/// is no reason to stop, least of all while jobs are running that have yet to end.
pub async fn run_worker<F>(
    pool: sqlx::PgPool,
    worker_id: String,
    config: WorkerConfig,
    wake: Arc<tokio::sync::Notify>,
    handler_for: F,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) where
    F: Fn(&str) -> Option<Arc<dyn ErasedHandler>> + Send + Sync + 'static,
{
    let mut ticker = tokio::time::interval(config.poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let slots = config.concurrency.max(1);
    let mut running = tokio::task::JoinSet::new();
    while !*shutdown.borrow() {
        // Fill the free slots. A job takes a slot for as long as it runs, so a long one
        // leaves the others to the rest of the queue.
        let free = slots - running.len();
        if free > 0 {
            let limit = i64::try_from(free).unwrap_or(i64::MAX);
            match claim::claim_batch(&pool, &worker_id, &config.queues, limit).await {
                Ok(claimed) => {
                    for (job, token) in claimed {
                        let handler = handler_for(&job.queue);
                        let heartbeat_interval = config.heartbeat_interval;
                        running.spawn(process_one(
                            pool.clone(),
                            job,
                            token,
                            handler,
                            heartbeat_interval,
                        ));
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "no jobs could be claimed; trying again on the next poll");
                }
            }
        }

        // Come back when a slot is freed or, with one free already, when there may be
        // work. A shutdown is noticed by the wait or once the next job ends.
        let has_free_slot = running.len() < slots;
        tokio::select! {
            Some(ended) = running.join_next() => report_dispatch(ended),
            _ = ticker.tick(), if has_free_slot => {}
            () = wake.notified(), if has_free_slot => {}
            _ = shutdown.changed(), if has_free_slot => {}
        }
    }
    while let Some(ended) = running.join_next().await {
        report_dispatch(ended);
    }
}

/// Report a dispatch task that did not end cleanly.
///
/// [`process_one`] catches a panicking handler itself and records it as the outcome of the
/// job. A failure here is one of the dispatch code, and must not pass unseen: that is how
/// a recurring subsystem dies without anybody noticing.
fn report_dispatch(ended: std::result::Result<(), tokio::task::JoinError>) {
    if let Err(join_err) = ended {
        tracing::error!(
            error = %join_err,
            "job dispatch task did not complete cleanly (cancelled or panicked outside the handler)"
        );
    }
}

/// Run one job to its outcome with a heartbeat ticking underneath it.
async fn process_one(
    pool: sqlx::PgPool,
    job: Job,
    token: ClaimToken,
    handler: Option<Arc<dyn ErasedHandler>>,
    heartbeat_interval: std::time::Duration,
) {
    let job_id = job.id;
    // Carried into the retry write so the backoff delay is computed once, in the
    // saturating Rust implementation, against this claim's attempt count.
    let backoff = job.backoff;
    let attempt = job.attempts;

    let Some(handler) = handler else {
        // A claimed job whose queue has no handler is failed with a structured
        // error rather than left running until the lease lapses.
        let err = JobError::new(
            "no_handler",
            format!("no handler registered for queue {:?}", job.queue),
        );
        apply_outcome(
            &pool,
            job_id,
            token,
            backoff,
            attempt,
            JobOutcome::Fail { error: err },
        )
        .await;
        return;
    };

    // The queue names the subsystem in any panic log below; bind it before the
    // job is consumed into the context.
    let queue = job.queue.clone();

    let ctx = JobContext {
        job_id,
        queue: queue.clone(),
        payload: job.payload.clone(),
        attempt: job.attempts,
        is_final_attempt: job.attempts >= job.max_attempts,
        defer_count: job.defer_count,
    };

    // The heartbeat task refreshes heartbeat_at on the interval; the moment a fenced
    // heartbeat reports lost ownership (the sweeper reclaimed this job), it stops. The
    // handler keeps running but its outcome will no-op against the row a fresh claimant now
    // owns, which the apply step detects. The task lives in a set of its own, which aborts
    // it when this future is dropped: a job that nobody runs any more must not look alive.
    let hb_pool = pool.clone();
    let mut heartbeat = tokio::task::JoinSet::new();
    heartbeat.spawn(async move {
        let mut ticker = tokio::time::interval(heartbeat_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // First tick fires immediately; skip it so we do not double-write the
        // heartbeat the claim already stamped.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            match claim::heartbeat(&hb_pool, job_id, token).await {
                Ok(()) => {}
                Err(Error::LostOwnership(_)) => {
                    tracing::debug!(job = %job_id, "heartbeat lost ownership; stopping heartbeat");
                    return;
                }
                Err(err) => {
                    tracing::warn!(job = %job_id, error = %err, "heartbeat write failed");
                }
            }
        }
    });

    // Run the handler with the panic boundary around BOTH constructing and
    // awaiting its future. A handler panic — whether it fires synchronously while
    // the future is being built (a panic in the async fn body before its first
    // await, or in guard/argument setup) or later at an await point — is then a
    // contained, observable, recoverable event rather than an unwind that escapes
    // this task. Catching it keeps the heartbeat teardown below reachable, so a
    // panicked job releases its lease and gets a recorded outcome instead of being
    // stranded `running` forever (which would silently kill a recurring single-job
    // subsystem — scan, FX refresh, webhook fan-out, storage reconcile,
    // confirmation tracker — recoverable only by the slow sweeper, and only after
    // its lease timeout). The construction MUST live inside the `async move` block
    // so a construction-time panic is caught too: wrapping only `handler.handle(ctx)`
    // would build the future before `catch_unwind` ever sees it, leaking that panic.
    //
    // `AssertUnwindSafe` over the shared `Arc<dyn ErasedHandler>` is justified by
    // what the handlers actually are. Every registered handler is a stateless
    // dispatcher: it borrows `&self` (a pool handle, immutable config, immutable
    // dependencies) and carries the per-attempt state in the owned `ctx`, so a
    // panic cannot leave half-written handler state for the next job that reuses
    // the same `Arc`. The two handlers that do hold interior-mutable state
    // (process-local optimisation/dedup caches behind a `std::sync::Mutex`) take
    // that lock only for a trivial, infallible critical section — read, compare,
    // write a scalar/insert an id — and drop the guard before any `.await` or
    // fallible work, so the lock can never be held at the instant a panic unwinds
    // and can never be poisoned by one. Nothing observes handler-local state after
    // a panic anyway: the future and its captures are dropped, and the only
    // post-panic action is the fenced fail write below, which reads solely from
    // the job row.
    let limit = handler.time_limit();
    let handled = std::panic::AssertUnwindSafe(async move {
        tokio::time::timeout(limit, handler.handle(ctx)).await
    })
    .catch_unwind()
    .await;

    // Stop the heartbeat before applying the terminal/retry write so the two
    // never race on the same row. This runs on both the normal and the panicked
    // path: a panic is caught above rather than unwinding past this point, so the
    // lease is always released and the heartbeat task never leaks detached.
    heartbeat.shutdown().await;

    let outcome = match handled {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(_elapsed)) => {
            tracing::error!(
                job = %job_id,
                queue = %queue,
                attempt,
                limit_seconds = limit.as_secs(),
                "job handler is stuck; giving the attempt up"
            );
            JobOutcome::Fail {
                error: JobError::new("handler_stuck", format!("not done within {limit:?}")),
            }
        }
        Err(panic) => {
            let detail = panic_message(panic.as_ref());
            // Name the queue (the subsystem) and the job so a dead recurring
            // subsystem is visible at error level, not just silently degraded.
            tracing::error!(
                job = %job_id,
                queue = %queue,
                attempt,
                panic = %detail,
                "job handler panicked; releasing the lease and recording a failure so the job can retry or terminalise"
            );
            // A panicked attempt fails like any other: the fenced fail write
            // retries the job (if attempts remain) or terminalises it, so the
            // subsystem recovers on the next claim/tick rather than wedging.
            JobOutcome::Fail {
                error: JobError::new("handler_panic", format!("handler panicked: {detail}")),
            }
        }
    };

    apply_outcome(&pool, job_id, token, backoff, attempt, outcome).await;
}

/// Best-effort human-readable message from a caught panic payload.
///
/// `catch_unwind` hands back a `Box<dyn Any>`; the two payload shapes the
/// standard panic machinery produces are `&'static str` (a `panic!("literal")`)
/// and `String` (a `panic!("{}", formatted)`). Anything else is summarised
/// generically so we never panic again trying to describe the first panic.
fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = panic.downcast_ref::<&'static str>() {
        (*s).to_string()
    } else if let Some(s) = panic.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// Apply a handler outcome via the matching fenced write.
///
/// A fenced write returning [`Error::LostOwnership`] means the job was reclaimed
/// out from under this worker; the write no-ops and we log rather than error so
/// the fresh claimant's processing stands.
async fn apply_outcome(
    pool: &sqlx::PgPool,
    job_id: uuid::Uuid,
    token: ClaimToken,
    backoff: Backoff,
    attempt: i32,
    outcome: JobOutcome,
) {
    let result = match outcome {
        JobOutcome::Complete => claim::complete(pool, job_id, token).await,
        JobOutcome::Fail { error } => {
            claim::fail(pool, job_id, token, backoff, attempt, &error).await
        }
        JobOutcome::Defer { until } => claim::defer(pool, job_id, token, until).await,
    };

    match result {
        Ok(()) => {}
        Err(Error::LostOwnership(_)) => {
            tracing::info!(
                job = %job_id,
                "job was reclaimed before its outcome could be applied; discarding outcome"
            );
        }
        Err(err) => {
            tracing::error!(job = %job_id, error = %err, "failed to apply job outcome");
        }
    }
}

/// Object-safe erasure over [`JobHandler`] so handlers for different queues can
/// be stored in one registry and resolved by name.
pub trait ErasedHandler: Send + Sync + 'static {
    /// Process one attempt, returning the outcome as a boxed future.
    fn handle<'a>(
        &'a self,
        ctx: super::JobContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = super::JobOutcome> + Send + 'a>>;

    /// How long an attempt may take.
    fn time_limit(&self) -> std::time::Duration;
}

impl<H: JobHandler> ErasedHandler for H {
    fn handle<'a>(
        &'a self,
        ctx: super::JobContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = super::JobOutcome> + Send + 'a>> {
        Box::pin(JobHandler::handle(self, ctx))
    }

    fn time_limit(&self) -> std::time::Duration {
        JobHandler::time_limit(self)
    }
}
