//! Idempotent replay of mutating responses.
//!
//! A mutating request may carry an `Idempotency-Key`. The key is bound to the request before
//! any of its work is done, so a different request under the same key is a conflict even while
//! the first one runs. Once the request has settled something, its response is stored, and the
//! same request replays it byte for byte (stamped `Idempotent-Replayed`).
//!
//! A request that settled nothing (a 402, an outage) gives its key back, so that a retry after
//! a top-up runs fresh and may name another quote. One that was carried out in part leaves no
//! response, and its key stays with it for a while, so that it can be sent again and nothing
//! else can.
//!
//! The key stays bound for as long as its request is being worked on, however long that takes,
//! and a claim that has lapsed all the same decides nothing about the one that came after it.
//!
//! The same request sent twice at once runs twice: what it does is exactly-once by itself, on
//! the record or on the content, and waiting for the first would leave its retry without an
//! answer when the first has died. Each of them holds the key, and it is free once the last
//! one has given it back.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::problem::Problem;
use crate::api::state::AppState;
use crate::Result;

/// How long a stored response is replayed, and its key taken.
const REPLAY_SECONDS: i32 = 24 * 60 * 60;

/// How long a key stays bound to a request that has left no response, because the process or
/// the connection died under it, or because only a part of it was carried out. As long as a
/// quote lives: a retry after that names another.
const CLAIM_SECONDS: i32 = 15 * 60;

/// How often a request that is still being worked on says so. A large upload takes longer than
/// [`CLAIM_SECONDS`].
const RENEWAL: Duration = Duration::from_secs(CLAIM_SECONDS as u64 / 3);

/// What a request has come to, as far as its key is concerned.
#[derive(Debug, Clone, Copy)]
pub enum Settled<'a> {
    /// It is done, and this response is for its repetitions as well.
    Whole(StatusCode, &'a str),
    /// A part of it is done, and the same request sent again goes on with the rest.
    InPart,
    /// Nothing has come of it.
    Nothing,
}

/// The bound key of a request that is being worked on. Dropped unsettled, it stays bound.
#[must_use]
pub struct Claim {
    key: BoundKey,
    renewal: Arc<Renewal>,
}

/// Renews a bound key until it is dropped.
pub struct Renewal(tokio::task::JoinHandle<()>);

impl Drop for Renewal {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A key bound to a request. `bound_at` tells the binding from a later one of the same key.
#[derive(Clone)]
struct BoundKey {
    pool: sqlx::PgPool,
    account_id: Uuid,
    key: String,
    bound_at: DateTime<Utc>,
}

/// Bind the `Idempotency-Key` of a request to it. `None` when the request carries none.
///
/// `Err` is the answer to the request: the stored response, or a conflict when the key names a
/// different request. `body` is what tells two requests apart.
pub async fn claim(
    state: &AppState,
    account_id: Uuid,
    headers: &HeaderMap,
    path: &str,
    body: &[u8],
    trace: Uuid,
) -> std::result::Result<Option<Claim>, Response> {
    let key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim);
    let Some(key) = key.filter(|key| !key.is_empty()) else {
        return Ok(None);
    };
    let hash = request_hash(path, body);
    let problem = match bind(&state.pool, account_id, key, &hash).await {
        Ok(Bound::ToThis(bound_at)) => {
            return Ok(Some(Claim::keep(BoundKey {
                pool: state.pool.clone(),
                account_id,
                key: key.to_string(),
                bound_at,
            })))
        }
        Ok(Bound::Settled(response)) => return Err(response.replay()),
        Ok(Bound::ToAnother) => Problem::of(
            "idempotency-key-conflict",
            "the idempotency key was reused with a different request",
        ),
        Err(e) => {
            tracing::error!(error = %e, "an idempotency key could not be looked up");
            Problem::of(
                "service-unavailable",
                "the idempotency store is temporarily unavailable",
            )
        }
    };
    Err(problem.into_response_with(&state.config.problem_type_base, trace))
}

/// What a key is bound to.
enum Bound {
    /// To the request that asked, since then, and it has settled nothing so far.
    ToThis(DateTime<Utc>),
    /// To the request that asked, which has been answered.
    Settled(StoredResponse),
    /// To a different request.
    ToAnother,
}

async fn bind(
    pool: &sqlx::PgPool,
    account_id: Uuid,
    key: &str,
    request_hash: &[u8],
) -> Result<Bound> {
    loop {
        let bound_at: Option<DateTime<Utc>> = sqlx::query_scalar(
            "INSERT INTO cw_core.idempotency_keys AS k \
               (account_id, idempotency_key, request_hash, expires_at) \
             VALUES ($1, $2, $3, now() + make_interval(secs => $4)) \
             ON CONFLICT (account_id, idempotency_key) DO UPDATE \
               SET request_hash = EXCLUDED.request_hash, response_status = NULL, \
                   response_body = NULL, created_at = now(), holders = 1, \
                   expires_at = EXCLUDED.expires_at \
             WHERE k.expires_at <= now() \
             RETURNING created_at",
        )
        .bind(account_id)
        .bind(key)
        .bind(request_hash)
        .bind(CLAIM_SECONDS)
        .fetch_optional(pool)
        .await?;
        if let Some(bound_at) = bound_at {
            return Ok(Bound::ToThis(bound_at));
        }
        let row: Option<BoundRow> = sqlx::query_as(
            "UPDATE cw_core.idempotency_keys \
                SET holders = holders \
                  + (request_hash = $3 AND response_status IS NULL)::integer, \
                    expires_at = CASE WHEN request_hash = $3 AND response_status IS NULL \
                                      THEN now() + make_interval(secs => $4) \
                                      ELSE expires_at END \
              WHERE account_id = $1 AND idempotency_key = $2 \
             RETURNING request_hash, created_at, response_status, response_body, \
                       response_content_type",
        )
        .bind(account_id)
        .bind(key)
        .bind(request_hash)
        .bind(CLAIM_SECONDS)
        .fetch_optional(pool)
        .await?;
        // Without a row its request has just given the key back.
        if let Some(row) = row {
            return Ok(row.seen_by(request_hash));
        }
    }
}

impl Claim {
    /// Keep the key bound until the claim is dropped.
    fn keep(key: BoundKey) -> Self {
        let kept = key.clone();
        let renewal = tokio::spawn(async move {
            loop {
                tokio::time::sleep(RENEWAL).await;
                match kept.renew().await {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(e) => tracing::warn!(error = %e, "an idempotency key was not renewed"),
                }
            }
        });
        Self {
            key,
            renewal: Arc::new(Renewal(renewal)),
        }
    }

    /// For the work that goes on when the request is given up on: its key stays bound until
    /// this is dropped as well.
    #[must_use]
    pub fn renewal(&self) -> Arc<Renewal> {
        self.renewal.clone()
    }

    /// Record what the request has come to. Its response goes out whether or not this works.
    pub async fn settle(self, settled: Settled<'_>) {
        let settled = match settled {
            Settled::Whole(status, body) => self.key.store(status, body).await,
            Settled::InPart => Ok(()),
            Settled::Nothing => self.key.release().await,
        };
        if let Err(e) = settled {
            tracing::error!(error = %e, "an idempotency key could not be settled");
        }
    }
}

impl BoundKey {
    /// Whether the key was still bound to this request.
    async fn renew(&self) -> Result<bool> {
        let renewed = sqlx::query(
            "UPDATE cw_core.idempotency_keys \
                SET expires_at = now() + make_interval(secs => $4) \
              WHERE account_id = $1 AND idempotency_key = $2 AND created_at = $3 \
                AND response_status IS NULL",
        )
        .bind(self.account_id)
        .bind(&self.key)
        .bind(self.bound_at)
        .bind(CLAIM_SECONDS)
        .execute(&self.pool)
        .await?;
        Ok(renewed.rows_affected() == 1)
    }

    async fn store(&self, status: StatusCode, body: &str) -> Result<()> {
        sqlx::query(
            "UPDATE cw_core.idempotency_keys \
                SET response_status = $4, response_body = $5, \
                    expires_at = now() + make_interval(secs => $6) \
              WHERE account_id = $1 AND idempotency_key = $2 AND created_at = $3 \
                AND response_status IS NULL",
        )
        .bind(self.account_id)
        .bind(&self.key)
        .bind(self.bound_at)
        .bind(i16::try_from(status.as_u16()).unwrap_or(500))
        .bind(body.as_bytes())
        .bind(REPLAY_SECONDS)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn release(&self) -> Result<()> {
        let mut txn = self.pool.begin().await?;
        let left: Option<i32> = sqlx::query_scalar(
            "UPDATE cw_core.idempotency_keys SET holders = greatest(holders - 1, 0) \
              WHERE account_id = $1 AND idempotency_key = $2 AND created_at = $3 \
                AND response_status IS NULL \
             RETURNING holders",
        )
        .bind(self.account_id)
        .bind(&self.key)
        .bind(self.bound_at)
        .fetch_optional(&mut *txn)
        .await?;
        if left == Some(0) {
            sqlx::query(
                "DELETE FROM cw_core.idempotency_keys \
                  WHERE account_id = $1 AND idempotency_key = $2",
            )
            .bind(self.account_id)
            .bind(&self.key)
            .execute(&mut *txn)
            .await?;
        }
        txn.commit().await?;
        Ok(())
    }
}

/// Delete the keys that are bound no longer.
pub async fn prune_expired(pool: &sqlx::PgPool) -> Result<u64> {
    let pruned = sqlx::query("DELETE FROM cw_core.idempotency_keys WHERE expires_at <= now()")
        .execute(pool)
        .await?;
    Ok(pruned.rows_affected())
}

/// The path is part of the request, so one key on two endpoints is a conflict.
fn request_hash(path: &str, body: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"POST\n");
    hasher.update(path.as_bytes());
    hasher.update(b"\n");
    hasher.update(body);
    hasher.finalize().to_vec()
}

#[derive(sqlx::FromRow)]
struct BoundRow {
    request_hash: Vec<u8>,
    created_at: DateTime<Utc>,
    response_status: Option<i16>,
    response_body: Option<Vec<u8>>,
    response_content_type: String,
}

impl BoundRow {
    fn seen_by(self, request_hash: &[u8]) -> Bound {
        if self.request_hash != request_hash {
            return Bound::ToAnother;
        }
        match (self.response_status, self.response_body) {
            (Some(status), Some(body)) => Bound::Settled(StoredResponse {
                status: u16::try_from(status).unwrap_or(500),
                body,
                content_type: self.response_content_type,
            }),
            _ => Bound::ToThis(self.created_at),
        }
    }
}

struct StoredResponse {
    status: u16,
    body: Vec<u8>,
    content_type: String,
}

impl StoredResponse {
    fn replay(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::OK);
        let content_type = header::HeaderValue::from_str(&self.content_type)
            .unwrap_or_else(|_| header::HeaderValue::from_static("application/json"));
        let mut response = (status, self.body).into_response();
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, content_type);
        headers.insert(
            "idempotent-replayed",
            header::HeaderValue::from_static("true"),
        );
        response
    }
}
