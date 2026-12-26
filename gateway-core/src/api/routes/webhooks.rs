//! The account-scoped webhook subscription routes (data plane).
//!
//! `POST/GET/PATCH/DELETE /api/v1/webhooks` let a third party that authenticates
//! AS an account manage its own delivery subscriptions. Every route is pinned to
//! the bearer's account, so one tenant can never see or mutate another's
//! subscription. The operator firehose is a separate control-plane surface.
//!
//! # Secret custody
//!
//! Create returns the signing secret exactly once. Thereafter only the secret
//! *fingerprint* appears in any response: the secret is encrypted at rest under the
//! webhook secret-wrap data key (the server must read it back to MAC each delivery,
//! so it is encrypted rather than one-way hashed), and no read path returns the
//! plaintext or ciphertext.
//!
//! # The mid-stream cutoff is implicit
//!
//! Create is a plain INSERT. A subscription receives exactly the events fanned out
//! after its row commits; there is no cutoff value to read or freeze, so the route
//! never touches the outbox.

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::middleware::scope;
use crate::api::problem::Problem;
use crate::api::routes::guard;
use crate::api::state::{AppState, WebhookState};
use crate::api::webhook_wire::{self, CreateBody, PatchBody};
use crate::page::Page;
use crate::webhook::registration::{
    self, DeliveryState, EndpointChange, EndpointScope, RedriveOutcome,
};

/// Resolve the webhook seam or return the feature-unavailable problem.
///
/// A deployment that has not enabled webhooks (no secret-wrap data key) leaves the
/// seam `None`; every webhook route then reports `webhooks-disabled` rather than
/// minting a secret it cannot seal.
#[allow(clippy::result_large_err)]
fn require_webhook(state: &AppState, trace: Uuid) -> std::result::Result<&WebhookState, Response> {
    state.webhook.as_ref().ok_or_else(|| {
        Problem::of(
            "webhooks-disabled",
            "webhook subscriptions are not enabled on this deployment",
        )
        .into_response_with(&state.config.problem_type_base, trace)
    })
}

/// `POST /api/v1/webhooks` — register an account-scoped subscription.
///
/// Requires `webhooks:write`. Validates the URL through the SSRF guard, validates
/// the event filter against the published wire vocabulary, mints + seals a signing
/// secret, and returns the secret exactly once (201). The created body carries the
/// row metadata plus the one-time `secret`.
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let trace = guard::new_trace_id();
    let base = state.config.problem_type_base.clone();

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_WEBHOOKS_WRITE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let webhook = match require_webhook(&state, trace) {
        Ok(w) => w,
        Err(resp) => return finish(resp, &decision),
    };

    let parsed: CreateBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => {
            return finish(
                Problem::of(
                    "invalid-body",
                    format!("request body is not valid JSON: {e}"),
                )
                .into_response_with(&base, trace),
                &decision,
            )
        }
    };

    let scope = EndpointScope::Account(viewer.account_id);
    let input = match parsed.validate(scope, webhook).await {
        Ok(input) => input,
        Err(problem) => return finish(problem.into_response_with(&base, trace), &decision),
    };

    let created =
        match registration::create_endpoint(&state.pool, webhook.secret_wrap(), &input).await {
            Ok(Some(created)) => created,
            Ok(None) => {
                return finish(
                    webhook_wire::too_many().into_response_with(&base, trace),
                    &decision,
                )
            }
            Err(e) => {
                return finish(
                    Problem::of("service-unavailable", "could not register the subscription")
                        .caused_by(&e)
                        .into_response_with(&base, trace),
                    &decision,
                )
            }
        };

    let body = webhook_wire::created_json(&created);
    let response = (
        StatusCode::CREATED,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
    )
        .into_response();
    finish(response, &decision)
}

/// `GET /api/v1/webhooks` — list the account's subscriptions.
///
/// Requires `webhooks:read`. Returns the metadata view of each subscription
/// (fingerprint only, never the secret), newest first.
pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let trace = guard::new_trace_id();
    let base = state.config.problem_type_base.clone();

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_WEBHOOKS_READ, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if let Err(resp) = require_webhook(&state, trace) {
        return finish(resp, &decision);
    }

    let views =
        match registration::list_endpoints(&state.pool, EndpointScope::Account(viewer.account_id))
            .await
        {
            Ok(v) => v,
            Err(e) => {
                return finish(
                    Problem::of("service-unavailable", "could not list subscriptions")
                        .caused_by(&e)
                        .into_response_with(&base, trace),
                    &decision,
                )
            }
        };

    let items: Vec<Value> = views.iter().map(webhook_wire::view_json).collect();
    let body = json!({ "items": items });
    let response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
    )
        .into_response();
    finish(response, &decision)
}

/// `GET /api/v1/webhooks/{id}` — read one subscription owned by the account.
///
/// Requires `webhooks:read`. A row owned by another account, soft-deleted, or
/// absent reports 404 identically, so a caller cannot probe for another tenant's
/// endpoints.
pub async fn get_one(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = state.config.problem_type_base.clone();

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_WEBHOOKS_READ, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if let Err(resp) = require_webhook(&state, trace) {
        return finish(resp, &decision);
    }
    let id = match parse_id(&id, &base, trace) {
        Ok(id) => id,
        Err(resp) => return finish(resp, &decision),
    };

    match registration::get_endpoint(&state.pool, EndpointScope::Account(viewer.account_id), id)
        .await
    {
        Ok(Some(view)) => {
            let body = webhook_wire::view_json(&view);
            let response = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
            )
                .into_response();
            finish(response, &decision)
        }
        Ok(None) => finish(not_found(&base, trace), &decision),
        Err(e) => finish(
            Problem::of("service-unavailable", "could not read the subscription")
                .caused_by(&e)
                .into_response_with(&base, trace),
            &decision,
        ),
    }
}

/// `PATCH /api/v1/webhooks/{id}` — update a subscription owned by the account.
///
/// Requires `webhooks:write`. A data-plane caller may move `status` between
/// `active` and `paused` (re-activating resets the auto-disable counter), replace
/// the URL (re-validated through the SSRF guard) or event filter, and set/clear the
/// label. `disabled` is server-only and rejected here.
pub async fn patch(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let trace = guard::new_trace_id();
    let base = state.config.problem_type_base.clone();

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_WEBHOOKS_WRITE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let webhook = match require_webhook(&state, trace) {
        Ok(w) => w,
        Err(resp) => return finish(resp, &decision),
    };
    let id = match parse_id(&id, &base, trace) {
        Ok(id) => id,
        Err(resp) => return finish(resp, &decision),
    };

    let parsed: PatchBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => {
            return finish(
                Problem::of(
                    "invalid-body",
                    format!("request body is not valid JSON: {e}"),
                )
                .into_response_with(&base, trace),
                &decision,
            )
        }
    };

    let patch = match parsed.validate(webhook).await {
        Ok(patch) => patch,
        Err(problem) => return finish(problem.into_response_with(&base, trace), &decision),
    };

    match registration::patch_endpoint(
        &state.pool,
        EndpointScope::Account(viewer.account_id),
        id,
        &patch,
    )
    .await
    {
        Ok(EndpointChange::Changed) => {
            // Re-read so the response reflects the persisted state, including the
            // counters the patch may have reset.
            match registration::get_endpoint(
                &state.pool,
                EndpointScope::Account(viewer.account_id),
                id,
            )
            .await
            {
                Ok(Some(view)) => {
                    let body = webhook_wire::view_json(&view);
                    let response = (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
                    )
                        .into_response();
                    finish(response, &decision)
                }
                _ => finish(not_found(&base, trace), &decision),
            }
        }
        Ok(EndpointChange::NotFound) => finish(not_found(&base, trace), &decision),
        Err(e) => finish(
            Problem::of("service-unavailable", "could not update the subscription")
                .caused_by(&e)
                .into_response_with(&base, trace),
            &decision,
        ),
    }
}

/// `DELETE /api/v1/webhooks/{id}` — soft-delete a subscription owned by the
/// account.
///
/// Requires `webhooks:write`. Returns 204 on a delete that took effect, 404 if no
/// such row exists for this account (including an already-deleted row).
pub async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = state.config.problem_type_base.clone();

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_WEBHOOKS_WRITE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if let Err(resp) = require_webhook(&state, trace) {
        return finish(resp, &decision);
    }
    let id = match parse_id(&id, &base, trace) {
        Ok(id) => id,
        Err(resp) => return finish(resp, &decision),
    };

    match registration::soft_delete_endpoint(
        &state.pool,
        EndpointScope::Account(viewer.account_id),
        id,
    )
    .await
    {
        Ok(EndpointChange::Changed) => {
            let response = StatusCode::NO_CONTENT.into_response();
            finish(response, &decision)
        }
        Ok(EndpointChange::NotFound) => finish(not_found(&base, trace), &decision),
        Err(e) => finish(
            Problem::of("service-unavailable", "could not delete the subscription")
                .caused_by(&e)
                .into_response_with(&base, trace),
            &decision,
        ),
    }
}

/// `GET /api/v1/webhooks/{id}/deliveries` — list a subscription's deliveries.
///
/// Requires `webhooks:read`. This is the dead-letter view: newest first, in every state
/// (`pending`, `delivered`, `failed`) or the one that `state` names, so a subscriber sees
/// both what is in flight and what was dropped after exhausting attempts. The endpoint is the single ownership gate — a foreign, soft-deleted, or absent
/// endpoint reports 404 identically, so a caller cannot reach another tenant's
/// deliveries.
pub async fn deliveries(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    query: std::result::Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = state.config.problem_type_base.clone();

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_WEBHOOKS_READ, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if let Err(resp) = require_webhook(&state, trace) {
        return finish(resp, &decision);
    }
    let id = match parse_id(&id, &base, trace) {
        Ok(id) => id,
        Err(resp) => return finish(resp, &decision),
    };
    let query = match guard::valid_query(query) {
        Ok(query) => query,
        Err(problem) => return finish(problem.into_response_with(&base, trace), &decision),
    };
    let limit = query.limit.unwrap_or(DEFAULT_DELIVERY_LIMIT);
    let page = match query.cursor.as_deref().map(Uuid::parse_str).transpose() {
        Ok(after) => Page {
            limit: i64::from(limit.clamp(1, MAX_DELIVERY_LIMIT)),
            after,
        },
        Err(_) => {
            let problem = Problem::of(
                "invalid-cursor",
                "the pagination cursor could not be decoded",
            );
            return finish(problem.into_response_with(&base, trace), &decision);
        }
    };

    match registration::list_deliveries(
        &state.pool,
        EndpointScope::Account(viewer.account_id),
        id,
        query.state,
        page,
    )
    .await
    {
        Ok(Some(deliveries)) => {
            let items: Vec<Value> = deliveries
                .rows
                .iter()
                .map(webhook_wire::delivery_json)
                .collect();
            let body = json!({
                "items": items,
                "has_more": deliveries.next.is_some(),
                "next_cursor": deliveries.next,
            });
            let response = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
            )
                .into_response();
            finish(response, &decision)
        }
        Ok(None) => finish(not_found(&base, trace), &decision),
        Err(e) => finish(
            Problem::of("service-unavailable", "could not list deliveries")
                .caused_by(&e)
                .into_response_with(&base, trace),
            &decision,
        ),
    }
}

/// `POST /api/v1/webhooks/{id}/deliveries/{delivery_id}/retry` — redrive a failed
/// delivery.
///
/// Requires `webhooks:write`. Re-arms a `failed` (dead-letter) delivery to
/// `pending` with an immediate `next_attempt_at`, leaving `attempts` so the prior
/// failures stand in the audit trail and the redelivery reuses the same `Webhook-Id`
/// and body. A delivery that is not under an owned endpoint is 404; one that exists
/// but is not `failed` (still pending or already delivered) is 409.
pub async fn retry_delivery(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, delivery_id)): Path<(String, String)>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = state.config.problem_type_base.clone();

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_WEBHOOKS_WRITE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if let Err(resp) = require_webhook(&state, trace) {
        return finish(resp, &decision);
    }
    let id = match parse_id(&id, &base, trace) {
        Ok(id) => id,
        Err(resp) => return finish(resp, &decision),
    };
    let delivery_id = match parse_id(&delivery_id, &base, trace) {
        Ok(id) => id,
        Err(resp) => return finish(resp, &decision),
    };

    match registration::retry_delivery(
        &state.pool,
        EndpointScope::Account(viewer.account_id),
        id,
        delivery_id,
    )
    .await
    {
        Ok(RedriveOutcome::Redriven) => {
            let body = json!({ "id": delivery_id.to_string(), "state": "pending" });
            let response = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
            )
                .into_response();
            finish(response, &decision)
        }
        Ok(RedriveOutcome::NotFound) => finish(not_found(&base, trace), &decision),
        Ok(RedriveOutcome::NotFailed) => finish(
            Problem::of(
                "validation-failed",
                "only a failed delivery can be redriven",
            )
            .into_response_with(&base, trace),
            &decision,
        ),
        Err(e) => finish(
            Problem::of("service-unavailable", "could not redrive the delivery")
                .caused_by(&e)
                .into_response_with(&base, trace),
            &decision,
        ),
    }
}

/// `POST /api/v1/webhooks/{id}/rotate-secret` — open a secret rotation window.
///
/// Requires `webhooks:write`. Mints a successor signing secret, seals it at rest,
/// and returns the plaintext exactly once (like create). While the window is open
/// the delivery worker dual-signs (one MAC per active secret), so a receiver
/// validates with either; the subscriber commits once its fleet is cut over.
pub async fn rotate_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = state.config.problem_type_base.clone();

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_WEBHOOKS_WRITE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let webhook = match require_webhook(&state, trace) {
        Ok(w) => w,
        Err(resp) => return finish(resp, &decision),
    };
    let id = match parse_id(&id, &base, trace) {
        Ok(id) => id,
        Err(resp) => return finish(resp, &decision),
    };

    // The successor is sealed under the ROW's recorded wrap key, not the process-active
    // one, so the two ciphertexts on a row always share a key. A row recorded under a
    // wrap key this instance does not hold is a server-side custody condition (Err ->
    // 503), never a 404 that would tell the subscriber its live endpoint is absent.
    match registration::rotate_secret(
        &state.pool,
        webhook.secret_wrap(),
        EndpointScope::Account(viewer.account_id),
        id,
    )
    .await
    {
        Ok(Some(rotated)) => {
            let body = webhook_wire::rotated_json(&rotated);
            let response = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
            )
                .into_response();
            finish(response, &decision)
        }
        Ok(None) => finish(not_found(&base, trace), &decision),
        Err(e) => finish(
            Problem::of("service-unavailable", "could not rotate the secret")
                .caused_by(&e)
                .into_response_with(&base, trace),
            &decision,
        ),
    }
}

/// `POST /api/v1/webhooks/{id}/rotate-secret/commit` — close a rotation window.
///
/// Requires `webhooks:write`. Promotes the successor secret to primary and clears
/// the successor, so the delivery worker drops back to a single `v1`. Explicit so a
/// multi-instance receiver is never cut over before its fleet is ready. A commit
/// with no open window is 404 (nothing to promote), so a redundant commit never
/// clears the only secret.
pub async fn commit_rotation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = state.config.problem_type_base.clone();

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_WEBHOOKS_WRITE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if let Err(resp) = require_webhook(&state, trace) {
        return finish(resp, &decision);
    }
    let id = match parse_id(&id, &base, trace) {
        Ok(id) => id,
        Err(resp) => return finish(resp, &decision),
    };

    match registration::commit_rotation(&state.pool, EndpointScope::Account(viewer.account_id), id)
        .await
    {
        Ok(EndpointChange::Changed) => {
            // Re-read so the response reflects the closed window (one fingerprint).
            match registration::get_endpoint(
                &state.pool,
                EndpointScope::Account(viewer.account_id),
                id,
            )
            .await
            {
                Ok(Some(view)) => {
                    let body = webhook_wire::view_json(&view);
                    let response = (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
                    )
                        .into_response();
                    finish(response, &decision)
                }
                _ => finish(not_found(&base, trace), &decision),
            }
        }
        Ok(EndpointChange::NotFound) => finish(not_found(&base, trace), &decision),
        Err(e) => finish(
            Problem::of("service-unavailable", "could not commit the rotation")
                .caused_by(&e)
                .into_response_with(&base, trace),
            &decision,
        ),
    }
}

// ---------------------------------------------------------------------------
// Query parameters.
// ---------------------------------------------------------------------------

/// The default page size for the deliveries list.
const DEFAULT_DELIVERY_LIMIT: u32 = 50;

/// The maximum page size a caller may request for the deliveries list.
const MAX_DELIVERY_LIMIT: u32 = 200;

/// The query parameters of the deliveries list.
#[derive(Debug, Default, Deserialize)]
pub struct ListQuery {
    /// The page size, clamped to `[1, MAX_DELIVERY_LIMIT]`.
    limit: Option<u32>,
    /// The `next_cursor` of the page before.
    cursor: Option<String>,
    /// Constrain to the deliveries in one state.
    state: Option<DeliveryState>,
}

// ---------------------------------------------------------------------------
// Shared outcomes.
// ---------------------------------------------------------------------------

/// Parse a `{id}` path segment to a UUID, mapping a malformed value to a 404 (the
/// same outcome as an unknown id, so a malformed probe is indistinguishable from a
/// miss).
#[allow(clippy::result_large_err)]
fn parse_id(raw: &str, base: &str, trace: Uuid) -> std::result::Result<Uuid, Response> {
    Uuid::parse_str(raw).map_err(|_| not_found(base, trace))
}

/// The shared 404 for an absent / cross-tenant / soft-deleted subscription.
fn not_found(base: &str, trace: Uuid) -> Response {
    Problem::of("not-found", "no such webhook subscription").into_response_with(base, trace)
}

/// Stamp the rate-limit headers onto a finished response.
fn finish(
    mut response: Response,
    decision: &crate::api::middleware::rate_limit::RateDecision,
) -> Response {
    guard::apply_rate_headers(&mut response, decision);
    response
}
