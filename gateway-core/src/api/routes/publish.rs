//! The publish surface: single publish, batch publish, and content uploads.
//!
//! The publish path is the engine's exactly-once write: one transaction inserts
//! the `poe_record`, consumes the quote (the signed-negative debit, bound to the
//! record), enqueues the Cardano submit job, and appends the `submitting` subject
//! event. Because all four writes share one transaction the debit and the submit
//! can never diverge: a record is charged exactly once and its submit is enqueued
//! exactly once. A fresh publish returns 202; submitting identical record bytes
//! for the same account again returns 200 with the prior row's projection (dedup
//! on `(account_id, record_sha256)`), so a retry is idempotent without the caller
//! supplying a key.
//!
//! Batch publish carries per-record independence: one record's affordability
//! failure does not roll back another's commit. The batch idempotency key replays
//! the whole response; a 402 on any record is non-committing so a same-key retry
//! runs fresh against the new balance.
//!
//! [`consume_quote_in_tx`]: crate::ledger::quote::consume_quote_in_tx

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::ids::encode_poe_id;
use crate::api::middleware::auth::Viewer;
use crate::api::middleware::idempotency::{self, Settled};
use crate::api::middleware::rate_limit::RateDecision;
use crate::api::middleware::scope;
use crate::api::problem::Problem;
use crate::api::routes::guard;
use crate::api::state::AppState;
use crate::api::wire::{project_record, RecordProjection};
use crate::chain::submit::{SubmitJob, SUBMIT_QUEUE};
use crate::ledger::journal::load_balance_micros;
use crate::ledger::quote::{
    consume_quote_in_tx, ConsumeOutcome, ConsumeRejection, MAX_QUOTE_RECORD_BYTES,
};
use crate::runtime::enqueue::{enqueue, EnqueueOptions};

/// The maximum records a single publish-batch may carry.
const MAX_BATCH_RECORDS: usize = 50;

/// The `POST /api/v1/poe/publish` request body.
#[derive(Debug, Deserialize)]
struct PublishBody {
    /// Hex canonical-CBOR record bytes.
    record: String,
    /// The quote id from `/poe/quote`.
    quote_id: String,
}

/// `POST /api/v1/poe/publish` — publish a single record.
///
/// Requires `poe:create`. Binds the idempotency key, validates the record, then
/// either dedups (200) or runs the exactly-once publish transaction
/// (202: record insert + in-transaction quote consume + submit enqueue +
/// `submitting` subject event). A 402 is non-committing so a retry after a top-up
/// runs fresh.
pub async fn publish_one(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let trace = guard::new_trace_id();
    let base = &state.config.problem_type_base;

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_POE_CREATE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    let parsed: PublishBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => {
            return finish(
                Problem::of(
                    "invalid-body",
                    format!("request body is not valid JSON: {e}"),
                )
                .into_response_with(base, trace),
                &decision,
            )
        }
    };

    let path = "/api/v1/poe/publish";
    let account = viewer.account_id;
    let claim = match idempotency::claim(&state, account, &headers, path, &body, trace).await {
        Ok(claim) => claim,
        Err(answer) => return finish(answer, &decision),
    };

    let published = publish_record(&state, &viewer, &parsed.record, &parsed.quote_id, trace).await;
    let published = published.map(PublishOutcome::into_single_parts);
    if let Some(claim) = claim {
        let settled = match &published {
            Ok((status, body)) => Settled::Whole(*status, body),
            Err(failure) if failure.unclear => Settled::InPart,
            Err(_) => Settled::Nothing,
        };
        claim.settle(settled).await;
    }
    let response = match published {
        Ok((status, body)) => {
            (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
        }
        Err(failure) => failure.into_problem(base, trace),
    };

    finish(response, &decision)
}

/// One entry in a publish-batch request.
#[derive(Debug, Deserialize)]
struct BatchEntry {
    /// Hex canonical-CBOR record bytes.
    record: String,
    /// The quote id from `/poe/quote`.
    quote_id: String,
}

/// The `POST /api/v1/poe/publish-batch` request body.
#[derive(Debug, Deserialize)]
struct BatchBody {
    records: Vec<BatchEntry>,
}

/// `POST /api/v1/poe/publish-batch` — publish 1..50 records with per-record
/// independence.
///
/// Requires `poe:create`. Charges N rate tokens (one per record). Each record
/// succeeds or fails independently; a 402 on one does not roll back the others.
/// The batch idempotency key replays the whole 200 body; a 402 on any record is
/// non-committing so a same-key retry runs fresh.
pub async fn publish_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let trace = guard::new_trace_id();
    let base = &state.config.problem_type_base;

    let scope = scope::SCOPE_POE_CREATE;
    let viewer = match guard::authenticate(&state, &headers, scope, trace).await {
        Ok(viewer) => viewer,
        Err(resp) => return resp,
    };

    // A batch costs a token for each of its records. One that is refused below costs one.
    let parsed: std::result::Result<BatchBody, _> = serde_json::from_slice(&body);
    let token_cost = match &parsed {
        Ok(b) if (1..=MAX_BATCH_RECORDS).contains(&b.records.len()) => b.records.len() as i64,
        _ => 1,
    };
    let decision = match guard::meter(&state, &viewer, token_cost, trace).await {
        Ok(decision) => decision,
        Err(resp) => return resp,
    };

    let parsed = match parsed {
        Ok(b) => b,
        Err(e) => {
            return finish(
                Problem::of(
                    "invalid-body",
                    format!("request body is not valid JSON: {e}"),
                )
                .into_response_with(base, trace),
                &decision,
            )
        }
    };

    if parsed.records.is_empty() {
        return finish(
            Problem::of("validation-failed", "records must carry at least one entry")
                .into_response_with(base, trace),
            &decision,
        );
    }
    if parsed.records.len() > MAX_BATCH_RECORDS {
        return finish(
            Problem::of(
                "batch-too-large",
                format!("a publish-batch carries at most {MAX_BATCH_RECORDS} records"),
            )
            .into_response_with(base, trace),
            &decision,
        );
    }

    let path = "/api/v1/poe/publish-batch";
    let account = viewer.account_id;
    let claim = match idempotency::claim(&state, account, &headers, path, &body, trace).await {
        Ok(claim) => claim,
        Err(answer) => return finish(answer, &decision),
    };

    // Run each record independently; a per-record failure becomes an error object
    // in the results array, never an aborted batch.
    let mut results: Vec<Value> = Vec::with_capacity(parsed.records.len());
    let mut last_balance: Option<String> = None;
    let mut any_non_committing = false;
    let mut any_unclear = false;

    for (idx, entry) in parsed.records.iter().enumerate() {
        match publish_record(&state, &viewer, &entry.record, &entry.quote_id, trace).await {
            Ok(outcome) => {
                last_balance = Some(outcome.balance_after.clone());
                let mut item = outcome.into_wire();
                if let Value::Object(ref mut map) = item {
                    map.insert("record_idx".into(), json!(idx));
                }
                results.push(item);
            }
            Err(failure) => {
                any_non_committing |= failure.non_committing;
                any_unclear |= failure.unclear;
                results.push(json!({
                    "record_idx": idx,
                    "error": { "code": failure.code, "detail": failure.detail },
                }));
            }
        }
    }

    // The batch balance is the latest successful debit's post-balance, or the
    // current balance when nothing committed. A failed read is a 503, never a
    // fabricated "0" balance; nothing committed, so a retry runs the batch fresh.
    let any_committed = last_balance.is_some();
    let balance_after = match last_balance {
        Some(b) => b,
        None => match load_balance_micros(&state.pool, viewer.account_id).await {
            Ok(b) => b.to_string(),
            Err(e) => {
                if let Some(claim) = claim {
                    let settled = if any_unclear {
                        Settled::InPart
                    } else {
                        Settled::Nothing
                    };
                    claim.settle(settled).await;
                }
                return finish(
                    Problem::of(
                        "service-unavailable",
                        "the balance is temporarily unavailable",
                    )
                    .caused_by(&e)
                    .into_response_with(base, trace),
                    &decision,
                );
            }
        },
    };

    let body = serde_json::to_string(&json!({
        "results": results,
        "balance_after_usd_micros": balance_after,
    }))
    .unwrap_or_else(|_| "{}".into());

    // A batch with a record nobody could pay for (402) leaves no response: sent again after
    // a top-up, it goes on with that record. If another record of it was paid, or may have
    // been, the key stays bound to this batch meanwhile, and does not serve to pay for a different one.
    if let Some(claim) = claim {
        let settled = match (any_non_committing, any_committed || any_unclear) {
            (false, _) => Settled::Whole(StatusCode::OK, &body),
            (true, true) => Settled::InPart,
            (true, false) => Settled::Nothing,
        };
        claim.settle(settled).await;
    }

    finish(
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response(),
        &decision,
    )
}

// ===========================================================================
// The single-record publish core, shared by publish and publish-batch.
// ===========================================================================

/// A successful single-record publish outcome, fresh or deduped.
struct PublishOutcome {
    /// The wire id (`poe_<crockford>`).
    id: String,
    /// The transaction hash, once a submit has landed (None on a fresh publish).
    tx_hash: Option<String>,
    /// The lifecycle status string the SDK reads.
    status: String,
    /// The record projection (items, signed, sealed, conformance profile).
    projection: RecordProjection,
    /// The balance after the debit, as a decimal string.
    balance_after: String,
    /// 202 for a fresh publish, 200 for a dedup replay.
    fresh: bool,
}

impl PublishOutcome {
    /// The single-publish `(status, body)` parts: 202 fresh, 200 dedup.
    fn into_single_parts(self) -> (StatusCode, String) {
        let status = if self.fresh {
            StatusCode::ACCEPTED
        } else {
            StatusCode::OK
        };
        let body = serde_json::to_string(&self.into_wire()).unwrap_or_else(|_| "{}".into());
        (status, body)
    }

    /// The publish-response JSON object (the SDK `PublishResponse` shape).
    fn into_wire(self) -> Value {
        json!({
            "id": self.id,
            "tx_hash": self.tx_hash,
            "status": self.status,
            "items_count": self.projection.items_count,
            "signed": self.projection.signed,
            "sealed": self.projection.sealed,
            "items": self.projection.items,
            "conformance_profile": self.projection.conformance_profile(),
            "balance_after_usd_micros": self.balance_after,
        })
    }
}

/// A single-record publish failure: a stable code, a detail, whether the
/// failure is non-committing (a 402, so a same-key retry runs fresh), whether the record may
/// have been published all the same, and any extension members the problem body carries (e.g.
/// the 402's balance/shortfall).
struct PublishFailure {
    code: String,
    detail: String,
    non_committing: bool,
    unclear: bool,
    extensions: serde_json::Map<String, Value>,
}

impl PublishFailure {
    /// Render the failure as an RFC 7807 problem (the single-publish route).
    fn into_problem(self, base: &str, trace: Uuid) -> Response {
        let mut problem = Problem::of(&self.code, self.detail);
        for (key, value) in self.extensions {
            problem = problem.with_extension(key, value);
        }
        problem.into_response_with(base, trace)
    }
}

/// Run the exactly-once publish for one record, deduping on
/// `(account_id, record_sha256)`.
///
/// On a fresh record: one transaction inserts the record (`submitting`), consumes
/// the quote (the debit, bound to the record), enqueues the Cardano submit, and
/// appends the `submitting` subject event, then commits, returning the 202
/// outcome. Submitting identical bytes for the same account again returns the
/// prior row's projection (the 200 dedup outcome), unless that one failed for good. A
/// consume rejection rolls the whole transaction back, leaving no debit and no record.
async fn publish_record(
    state: &AppState,
    viewer: &Viewer,
    record_hex: &str,
    quote_id_str: &str,
    trace: Uuid,
) -> std::result::Result<PublishOutcome, PublishFailure> {
    // Refuse an oversized record before decoding it: no quote can be priced for one,
    // so every further step over its bytes is work an attacker gets for free.
    if record_hex.len() > 2 * MAX_QUOTE_RECORD_BYTES as usize {
        return Err(validation(&format!(
            "record exceeds the {MAX_QUOTE_RECORD_BYTES}-byte maximum"
        )));
    }
    let record_bytes =
        hex::decode(record_hex).map_err(|_| validation("record must be canonical-CBOR hex"))?;
    let quote_id = Uuid::parse_str(quote_id_str)
        .map_err(|_| validation("quote_id must be a valid quote id"))?;

    // Reject a structurally invalid record before any write.
    let projection = project_record(&record_bytes)
        .ok_or_else(|| validation("record is not a valid Label 309 canonical-CBOR record"))?;

    let record_sha256 = Sha256::digest(&record_bytes).to_vec();

    // Dedup: the same record bytes for this account return the prior row (200).
    if let Some(existing) = find_existing(state, viewer.account_id, &record_sha256)
        .await
        .map_err(db_failure)?
    {
        let balance = load_balance_micros(&state.pool, viewer.account_id)
            .await
            .map_err(db_failure)?;
        return Ok(dedup_outcome(existing, projection, balance));
    }

    // Resolve the operator that owns this account (its wallet pool publishes).
    let operator_id = operator_for_account(state, viewer.account_id)
        .await
        .map_err(db_failure)?
        .ok_or_else(|| PublishFailure {
            code: "not-found".into(),
            detail: "no operator is provisioned for this account".into(),
            non_committing: false,
            unclear: false,
            extensions: serde_json::Map::new(),
        })?;

    let record_id = Uuid::now_v7();
    let request_id = trace.to_string();

    let mut txn = state.pool.begin().await.map_err(|e| db_failure(e.into()))?;

    // Insert the record in `submitting` so the submit handler picks it up. The
    // ON CONFLICT guards the dedup race: a concurrent publish of the same record
    // makes one INSERT a no-op.
    let inserted = sqlx::query(
        "INSERT INTO cw_core.poe_record \
           (id, operator_id, account_id, record_bytes, record_sha256, status, request_id) \
         VALUES ($1, $2, $3, $4, $5, 'submitting', $6) \
         ON CONFLICT (account_id, record_sha256) \
           WHERE account_id IS NOT NULL AND record_sha256 IS NOT NULL \
             AND status <> 'permanent_failure' \
           DO NOTHING",
    )
    .bind(record_id)
    .bind(operator_id)
    .bind(viewer.account_id)
    .bind(&record_bytes)
    .bind(&record_sha256)
    .bind(&request_id)
    .execute(&mut *txn)
    .await
    .map_err(|e| db_failure(e.into()))?;

    if inserted.rows_affected() == 0 {
        // A concurrent publish of the same record won the race between the SELECT
        // and this INSERT. Roll back and replay the winner.
        txn.rollback().await.ok();
        let existing = find_existing(state, viewer.account_id, &record_sha256)
            .await
            .map_err(db_failure)?
            .ok_or_else(|| PublishFailure {
                code: "internal-error".into(),
                detail: "the dedup race left no winning row".into(),
                non_committing: false,
                unclear: false,
                extensions: serde_json::Map::new(),
            })?;
        let balance = load_balance_micros(&state.pool, viewer.account_id)
            .await
            .map_err(db_failure)?;
        return Ok(dedup_outcome(existing, projection, balance));
    }

    // Consume the quote on the SAME transaction: the signed-negative debit for the
    // network plus service charge, bound to the record, charged against the
    // balance. Storage is charged separately at upload, so it is not part of this
    // debit and a publish-then-permanent-fail refund excludes it. The actual
    // decoded record length is passed so the consume can refuse a record larger
    // than the quote was priced for before any debit lands; a record this long
    // already fits a u32 because the quote it consumes was created for a record of
    // at most MAX_QUOTE_RECORD_BYTES.
    let actual_record_bytes = u32::try_from(record_bytes.len())
        .map_err(|_| validation("record is larger than any quote could have been priced for"))?;
    let consume = consume_quote_in_tx(
        &mut txn,
        quote_id,
        viewer.account_id,
        record_id,
        actual_record_bytes,
        Some(trace),
    )
    .await
    .map_err(db_failure)?;

    let balance_after = match consume {
        ConsumeOutcome::Consumed { balance_micros } => balance_micros,
        ConsumeOutcome::AlreadyConsumed => {
            // Impossible for a freshly minted record id; treat as an invariant
            // breach rather than a silent success.
            txn.rollback().await.ok();
            return Err(PublishFailure {
                code: "internal-error".into(),
                detail: "the quote was already consumed for a fresh record".into(),
                non_committing: false,
                unclear: false,
                extensions: serde_json::Map::new(),
            });
        }
        ConsumeOutcome::Rejected(reason) => {
            txn.rollback().await.ok();
            return Err(reject_to_failure(reason));
        }
    };

    // Enqueue the Cardano submit on the SAME transaction.
    enqueue(
        &mut *txn,
        SUBMIT_QUEUE,
        &SubmitJob {
            request_id: request_id.clone(),
            record_id,
            replacement_for: None,
            forced_inputs: Vec::new(),
        },
        EnqueueOptions::default(),
    )
    .await
    .map_err(db_failure)?;

    // Append the `submitting` subject event on the SAME transaction, so an SSE
    // stream sees the record enter its lifecycle as part of the publish commit.
    crate::events::append_subject_event(
        &mut txn,
        "poe_record",
        &record_id.to_string(),
        "submitting",
        &json!({
            "id": encode_poe_id(record_id),
            "status": "submitting",
            "request_id": request_id,
        }),
    )
    .await
    .map_err(db_failure)?;

    // Without an answer to the commit nobody knows whether the record is in.
    txn.commit().await.map_err(|e| PublishFailure {
        unclear: true,
        ..db_failure(e.into())
    })?;

    Ok(PublishOutcome {
        id: encode_poe_id(record_id),
        tx_hash: None,
        status: "submitting".into(),
        projection,
        balance_after: balance_after.to_string(),
        fresh: true,
    })
}

/// Build the 200 dedup outcome from an existing record row.
fn dedup_outcome(
    existing: ExistingRecord,
    projection: RecordProjection,
    balance: i64,
) -> PublishOutcome {
    PublishOutcome {
        id: encode_poe_id(existing.id),
        tx_hash: existing.tx_hash.map(hex::encode),
        status: existing.status,
        projection,
        balance_after: balance.to_string(),
        fresh: false,
    }
}

/// A validation failure (a 422 publish failure).
fn validation(detail: &str) -> PublishFailure {
    PublishFailure {
        code: "validation-failed".into(),
        detail: detail.into(),
        non_committing: false,
        unclear: false,
        extensions: serde_json::Map::new(),
    }
}

/// Map a consume rejection to its publish failure (and HTTP semantics).
fn reject_to_failure(reason: ConsumeRejection) -> PublishFailure {
    match reason {
        ConsumeRejection::NotFound => PublishFailure {
            code: "quote-not-found".into(),
            detail: "the quote does not exist for this account".into(),
            non_committing: false,
            unclear: false,
            extensions: serde_json::Map::new(),
        },
        ConsumeRejection::NotPending => PublishFailure {
            code: "quote-already-consumed".into(),
            detail: "the quote was already spent by a prior publish".into(),
            non_committing: false,
            unclear: false,
            extensions: serde_json::Map::new(),
        },
        ConsumeRejection::Expired => PublishFailure {
            code: "quote-expired".into(),
            detail: "the quote's time-to-live lapsed before it was consumed".into(),
            non_committing: false,
            unclear: false,
            extensions: serde_json::Map::new(),
        },
        ConsumeRejection::RecordTooLarge {
            actual_bytes,
            quoted_bytes,
        } => PublishFailure {
            // A quote is a fixed-price contract for a specific record size, so a
            // larger record violates the contract the request submitted. This is a
            // client validation failure (422), not a money/availability problem:
            // the caller must request a new quote for the record it is publishing.
            code: "validation-failed".into(),
            detail: format!(
                "the record is {actual_bytes} bytes but the quote was priced for at most \
                 {quoted_bytes} bytes; request a new quote for this record size"
            ),
            non_committing: false,
            unclear: false,
            extensions: serde_json::Map::new(),
        },
        ConsumeRejection::InsufficientFunds {
            balance_micros,
            required_micros,
        } => {
            // The documented 402 extension members: the balance observed under the
            // consume lock and the charge it could not cover, as decimal strings
            // (micro-USD amounts stay strings on the wire, like every ledger
            // amount, so a bigint never loses precision in JSON).
            let mut extensions = serde_json::Map::new();
            extensions.insert(
                "balance_usd_micros".into(),
                json!(balance_micros.to_string()),
            );
            extensions.insert(
                "required_usd_micros".into(),
                json!(required_micros.to_string()),
            );
            PublishFailure {
                code: "insufficient-funds".into(),
                detail: "the account balance does not cover the quoted price".into(),
                // A 402 is non-committing: a retry after a top-up runs fresh.
                non_committing: true,
                unclear: false,
                extensions,
            }
        }
    }
}

/// Map a database error to a transient publish failure.
///
/// Non-committing: a database failure is transient and leaves nothing a fresh run
/// would contradict (the publish dedups on the record bytes), so a batch carrying
/// one is not stored under its idempotency key and a same-key retry runs fresh
/// instead of replaying the outage.
fn db_failure(e: crate::Error) -> PublishFailure {
    tracing::error!(error = %e, "a publish could not be recorded");
    PublishFailure {
        code: "service-unavailable".into(),
        detail: "the publish path could not reach the database".into(),
        non_committing: true,
        unclear: false,
        extensions: serde_json::Map::new(),
    }
}

/// An existing record row (the dedup hit).
struct ExistingRecord {
    id: Uuid,
    tx_hash: Option<Vec<u8>>,
    status: String,
}

/// Find the record an account has published with these bytes. One that failed for good was
/// refunded and will never be on chain, so it does not stand in the way of another try.
async fn find_existing(
    state: &AppState,
    account_id: Uuid,
    record_sha256: &[u8],
) -> crate::Result<Option<ExistingRecord>> {
    let row: Option<(Uuid, Option<Vec<u8>>, String)> = sqlx::query_as(
        "SELECT id, tx_hash, status FROM cw_core.poe_record \
         WHERE account_id = $1 AND record_sha256 = $2 AND status <> 'permanent_failure'",
    )
    .bind(account_id)
    .bind(record_sha256)
    .fetch_optional(&state.pool)
    .await?;
    Ok(row.map(|(id, tx_hash, status)| ExistingRecord {
        id,
        tx_hash,
        status,
    }))
}

/// Resolve the operator that owns an account (its `account_detail` satellite).
async fn operator_for_account(state: &AppState, account_id: Uuid) -> crate::Result<Option<Uuid>> {
    let op: Option<Uuid> =
        sqlx::query_scalar("SELECT operator_id FROM cw_core.account_detail WHERE account_id = $1")
            .bind(account_id)
            .fetch_optional(&state.pool)
            .await?;
    Ok(op)
}

/// Stamp the rate-limit headers onto a finished response.
fn finish(mut response: Response, decision: &RateDecision) -> Response {
    guard::apply_rate_headers(&mut response, decision);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insufficient_funds_is_non_committing_and_carries_the_shortfall() {
        let f = reject_to_failure(ConsumeRejection::InsufficientFunds {
            balance_micros: 100,
            required_micros: 500,
        });
        assert_eq!(f.code, "insufficient-funds");
        assert!(f.non_committing);
        // The documented 402 extension members ride the problem body as decimal
        // strings, so the payer sees exactly how short the account is.
        assert_eq!(f.extensions["balance_usd_micros"], json!("100"));
        assert_eq!(f.extensions["required_usd_micros"], json!("500"));
    }

    #[test]
    fn quote_rejections_map_to_their_codes() {
        assert_eq!(
            reject_to_failure(ConsumeRejection::NotFound).code,
            "quote-not-found"
        );
        assert_eq!(
            reject_to_failure(ConsumeRejection::NotPending).code,
            "quote-already-consumed"
        );
        assert_eq!(
            reject_to_failure(ConsumeRejection::Expired).code,
            "quote-expired"
        );
        assert!(!reject_to_failure(ConsumeRejection::NotFound).non_committing);
    }

    #[test]
    fn record_too_large_is_a_committing_validation_failure() {
        // A record larger than the quote was priced for is a client validation
        // failure (the quote is a fixed-price contract for a record size), not a
        // money/availability problem: it maps to the 422 validation code and is
        // committing so a same-key retry is not silently re-run against a balance.
        let f = reject_to_failure(ConsumeRejection::RecordTooLarge {
            actual_bytes: 8_192,
            quoted_bytes: 1,
        });
        assert_eq!(f.code, "validation-failed");
        assert!(!f.non_committing);
        assert!(
            f.detail.contains("8192") && f.detail.contains('1'),
            "the detail names the actual and quoted sizes"
        );
    }
}
