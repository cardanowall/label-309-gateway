//! The job runtime when the database fails it or its host drops it.
//!
//! Each test breaks something in a database of its own.
#![cfg(feature = "pg-tests")]

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use gateway_core::runtime::enqueue::{enqueue, EnqueueOptions};
use gateway_core::runtime::policy::QueuePolicy;
use gateway_core::runtime::{claim, Backoff, JobContext, JobHandler, JobOutcome, Runtime};
use gateway_core::testsupport::TestDb;
use serde_json::json;
use sqlx::PgPool;

const QUEUE: &str = "work";

/// Holds a job whose payload says `waits` until it is told to stop.
struct WaitingHandler {
    stop: Arc<tokio::sync::Notify>,
}

impl JobHandler for WaitingHandler {
    async fn handle(&self, ctx: JobContext) -> JobOutcome {
        if ctx.payload["waits"] == true {
            self.stop.notified().await;
        }
        JobOutcome::Complete
    }
}

async fn runtime(pool: &PgPool, stop: &Arc<tokio::sync::Notify>) -> Arc<Runtime> {
    Arc::new(
        Runtime::builder(pool.clone())
            .worker_id("worker")
            .queue_policy(QueuePolicy::standard(
                QUEUE,
                1,
                Backoff::Fixed { base_secs: 1 },
                30,
                2,
            ))
            .poll_interval(Duration::from_millis(50))
            .heartbeat_interval(Duration::from_millis(100))
            .handler(QUEUE, WaitingHandler { stop: stop.clone() })
            .build()
            .await
            .expect("build the runtime"),
    )
}

async fn add(pool: &PgPool, payload: serde_json::Value) {
    enqueue(pool, QUEUE, &payload, EnqueueOptions::default())
        .await
        .expect("enqueue");
}

async fn execute(pool: &PgPool, sql: &'static str) {
    sqlx::raw_sql(sql).execute(pool).await.expect(sql);
}

async fn until_there_are(pool: &PgPool, count: i64, state: &str) {
    let reached = async {
        loop {
            let now: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM cw_core.job WHERE queue = $1 AND state = $2",
            )
            .bind(QUEUE)
            .bind(state)
            .fetch_one(pool)
            .await
            .expect("count jobs");
            if now == count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), reached)
        .await
        .unwrap_or_else(|_| panic!("never {count} jobs {state}"));
}

/// A database that is away for a moment ends neither the runtime nor a queue: the worker goes
/// on claiming, also while a long job of the same queue is still running.
#[tokio::test]
async fn a_failed_claim_does_not_stop_the_queue() {
    let db = TestDb::fresh().await.expect("fresh db");
    let stop = Arc::new(tokio::sync::Notify::new());
    let rt = runtime(&db.pool, &stop).await;
    add(&db.pool, json!({ "waits": true })).await;
    let running = tokio::spawn({
        let rt = rt.clone();
        async move { rt.run().await }
    });
    until_there_are(&db.pool, 1, "running").await;

    execute(&db.pool, "ALTER TABLE cw_core.job RENAME TO job_away").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    execute(&db.pool, "ALTER TABLE cw_core.job_away RENAME TO job").await;

    add(&db.pool, json!({})).await;
    until_there_are(&db.pool, 1, "completed").await;
    stop.notify_one();
    until_there_are(&db.pool, 2, "completed").await;
    rt.shutdown();
    running.await.expect("join").expect("a clean shutdown");
}

/// A claim that fails half way claims nothing. A job with one attempt would otherwise have
/// spent it without ever reaching its handler.
#[tokio::test]
async fn a_failed_claim_spends_no_attempt() {
    let db = TestDb::fresh().await.expect("fresh db");
    runtime(&db.pool, &Arc::default()).await;
    add(&db.pool, json!({ "runnable": true })).await;
    add(&db.pool, json!({ "runnable": false })).await;
    execute(
        &db.pool,
        "UPDATE cw_core.job SET deadline = now() - interval '1 second' \
          WHERE payload->>'runnable' = 'false'; \
         CREATE FUNCTION public.refuse() RETURNS trigger LANGUAGE plpgsql AS \
           $$ BEGIN RAISE EXCEPTION 'refused'; END $$; \
         CREATE TRIGGER refuse BEFORE UPDATE ON cw_core.job FOR EACH ROW \
           WHEN (NEW.state = 'failed') EXECUTE FUNCTION public.refuse()",
    )
    .await;

    let claimed = claim::claim_batch(&db.pool, "worker", &[QUEUE.to_string()], 10).await;
    assert!(claimed.is_err(), "the deadline could not be recorded");
    let (state, attempts): (String, i32) = sqlx::query_as(
        "SELECT state, attempts FROM cw_core.job WHERE payload->>'runnable' = 'true'",
    )
    .fetch_one(&db.pool)
    .await
    .expect("read the job");
    assert_eq!((state.as_str(), attempts), ("available", 0));
}

/// A runtime whose host drops it no longer runs its jobs, so nothing may go on keeping them
/// alive: another runtime could never take them over.
#[tokio::test]
async fn a_dropped_runtime_leaves_no_heartbeat_behind() {
    let db = TestDb::fresh().await.expect("fresh db");
    let rt = runtime(&db.pool, &Arc::default()).await;
    add(&db.pool, json!({ "waits": true })).await;
    let running = tokio::spawn(async move { rt.run().await });
    until_there_are(&db.pool, 1, "running").await;
    running.abort();
    let _ = running.await;

    let heartbeat = || async {
        // Past a heartbeat that was under way when the runtime was dropped.
        tokio::time::sleep(Duration::from_millis(300)).await;
        sqlx::query_scalar::<_, DateTime<Utc>>("SELECT heartbeat_at FROM cw_core.job")
            .fetch_one(&db.pool)
            .await
            .expect("read the heartbeat")
    };
    assert_eq!(heartbeat().await, heartbeat().await);
}
