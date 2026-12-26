//! Enqueueing jobs.
//!
//! Both entry points are generic over [`sqlx::PgExecutor`], so a caller can
//! enqueue against the pool for a standalone insert or against
//! `&mut Transaction` to make the enqueue atomic with their own writes (enqueue
//! a job only if the surrounding business transaction commits).
//!
//! Each enqueue resolves its `max_attempts` and `backoff` defaults from the
//! queue's policy row in the same statement (`COALESCE` against a `queue_policy`
//! subquery), so the insert is a single round-trip even on a borrowed
//! transaction executor that can only run one query. A queue with no registered
//! policy yields no policy row, which surfaces as [`crate::Error::UnknownQueue`]
//! rather than a silent partial insert.

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use super::Backoff;
use crate::{Error, Result};

/// A newtype over a job's UUIDv7 primary key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JobId(pub Uuid);

/// Optional enqueue parameters. Defaults pull `max_attempts` and `backoff` from
/// the queue policy when left unset.
#[derive(Debug, Clone, Default)]
pub struct EnqueueOptions {
    /// Delay first availability until this instant. Defaults to `now()`.
    pub run_at: Option<DateTime<Utc>>,
    /// Override the queue policy's attempt budget for this job.
    pub max_attempts: Option<i32>,
    /// Override the queue policy's backoff for this job.
    pub backoff: Option<Backoff>,
    /// Singleton dedupe key. With [`enqueue_dedupe`] a conflicting in-flight
    /// job suppresses the enqueue; with [`enqueue`] it is an error.
    pub singleton_key: Option<String>,
    /// Hard wall-clock lifetime bound for the job.
    pub deadline: Option<DateTime<Utc>>,
}

/// Outcome of the shared insert CTE: how many policy rows matched the queue and
/// the id of the inserted job (NULL when an `ON CONFLICT DO NOTHING` suppressed
/// the insert).
#[derive(sqlx::FromRow)]
struct InsertOutcome {
    policy_count: i64,
    new_id: Option<Uuid>,
}

/// The shared CTE both entry points run. `conflict_clause` is either empty (the
/// plain `enqueue`, where a singleton collision raises a unique-violation that
/// propagates as a database error) or the `ON CONFLICT ... DO NOTHING` form (the
/// dedupe variant, where a collision is a successful no-op).
///
/// `policy_count` distinguishes a missing queue policy (0) from a suppressed
/// insert (1 policy, NULL id), so the dedupe variant never confuses
/// "unknown queue" with "duplicate".
fn insert_sql(conflict_clause: &str) -> String {
    format!(
        "WITH pol AS ( \
            SELECT max_attempts, backoff FROM cw_core.queue_policy WHERE queue = $2 \
         ), \
         ins AS ( \
            INSERT INTO cw_core.job \
                (id, queue, payload, state, run_at, max_attempts, backoff, singleton_key, deadline) \
            SELECT $1, $2, $3, 'available', COALESCE($4, now()), \
                COALESCE($5, pol.max_attempts), \
                COALESCE($6::jsonb, pol.backoff), \
                $7, $8 \
            FROM pol \
            {conflict_clause} \
            RETURNING id \
         ) \
         SELECT (SELECT count(*) FROM pol) AS policy_count, (SELECT id FROM ins) AS new_id"
    )
}

/// Enqueue a job, returning its id.
///
/// A new UUIDv7 is allocated for the row. If `opts.singleton_key` collides with
/// an in-flight job for the queue the insert violates the partial unique index
/// and this returns an error; callers that want the conflict to be silent use
/// [`enqueue_dedupe`].
pub async fn enqueue<'e, E, P>(
    executor: E,
    queue: &str,
    payload: &P,
    opts: EnqueueOptions,
) -> Result<JobId>
where
    E: sqlx::PgExecutor<'e>,
    P: Serialize + Sync,
{
    let id = Uuid::now_v7();
    let payload = serde_json::to_value(payload)?;
    let backoff = opts.backoff.map(serde_json::to_value).transpose()?;

    // No ON CONFLICT clause: a singleton collision aborts the statement with a
    // unique-violation that propagates as Error::Database, the documented
    // contract for the non-dedupe path. The statement structure is constant
    // (only $N bind params carry data), so AssertSqlSafe is an audited use.
    let outcome: InsertOutcome = sqlx::query_as(sqlx::AssertSqlSafe(insert_sql("")))
        .bind(id)
        .bind(queue)
        .bind(payload)
        .bind(opts.run_at)
        .bind(opts.max_attempts)
        .bind(backoff)
        .bind(opts.singleton_key)
        .bind(opts.deadline)
        .fetch_one(executor)
        .await?;

    if outcome.policy_count == 0 {
        return Err(Error::UnknownQueue(queue.to_string()));
    }
    match outcome.new_id {
        Some(id) => Ok(JobId(id)),
        // With no conflict clause the only way to get a policy row but no insert
        // is impossible in practice; treat it as a not-found-style invariant
        // breach rather than silently returning a fabricated id.
        None => Err(Error::Config(format!(
            "enqueue produced no row for queue {queue:?} despite a registered policy"
        ))),
    }
}

/// Have `queue`'s handler see to whatever there is, as soon as this transaction commits.
///
/// Whoever leaves work for a queue in its tables (an outbox row for the fan-out, a delivery
/// row for the delivery worker) calls this in the same transaction, and need not wait for
/// the schedule of the queue.
///
/// Every call leaves a job of its own. Transactions that leave work at the same time do not
/// wait for each other, and work that comes when a run has done its last look gets another
/// run. A burst still takes one: the job that is claimed answers all the wakes there are
/// (see [`super::claim::claim_batch`]).
pub async fn wake<'e, E>(executor: E, queue: &str) -> Result<()>
where
    E: sqlx::PgExecutor<'e>,
{
    let whatever_there_is = serde_json::Value::Null;
    enqueue(
        executor,
        queue,
        &whatever_there_is,
        EnqueueOptions::default(),
    )
    .await?;
    Ok(())
}

/// Enqueue a job unless a singleton conflict suppresses it.
///
/// Returns `Some(JobId)` when the row was inserted and `None` when an in-flight
/// job already holds `(queue, singleton_key)`. The `None` case is NOT an error:
/// it preserves the dedupe contract where a duplicate enqueue is a successful
/// no-op. Implemented with `INSERT ... ON CONFLICT DO NOTHING` against the
/// singleton partial unique index.
pub async fn enqueue_dedupe<'e, E, P>(
    executor: E,
    queue: &str,
    payload: &P,
    opts: EnqueueOptions,
) -> Result<Option<JobId>>
where
    E: sqlx::PgExecutor<'e>,
    P: Serialize + Sync,
{
    let id = Uuid::now_v7();
    let payload = serde_json::to_value(payload)?;
    let backoff = opts.backoff.map(serde_json::to_value).transpose()?;

    // The conflict target names the partial unique index by repeating its
    // predicate so Postgres infers the same index the live-table uniqueness is
    // enforced on. A collision leaves `ins` empty (new_id NULL) without aborting
    // the statement, which the caller reads as a successful dedupe no-op.
    let conflict_clause = "ON CONFLICT (queue, singleton_key) \
         WHERE singleton_key IS NOT NULL AND state IN ('available', 'running') \
         DO NOTHING";

    let outcome: InsertOutcome = sqlx::query_as(sqlx::AssertSqlSafe(insert_sql(conflict_clause)))
        .bind(id)
        .bind(queue)
        .bind(payload)
        .bind(opts.run_at)
        .bind(opts.max_attempts)
        .bind(backoff)
        .bind(opts.singleton_key)
        .bind(opts.deadline)
        .fetch_one(executor)
        .await?;

    if outcome.policy_count == 0 {
        return Err(Error::UnknownQueue(queue.to_string()));
    }
    // policy_count == 1 with a NULL id is the suppressed-duplicate case: the
    // contract returns None, not an error.
    Ok(outcome.new_id.map(JobId))
}
