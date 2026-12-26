//! The control-plane route handlers and the router factory.
//!
//! [`build`] assembles every control-plane route over a [`ControlState`] into one
//! axum [`Router`], with each resource path written ONCE as a bare suffix (e.g.
//! `/accounts`, `/wallets`). The version segment is applied in exactly one place —
//! [`crate::api::control::router`] nests this router under `/control/v1` — so the
//! served surface is `/control/v1/*` while the route declarations stay
//! version-free. The control surface is operator-only (token / account
//! provisioning, wallet registration, balance adjustment, the audit read); a small
//! account-level subset (own keys, own token) accepts an account token acting on
//! itself. Every mutation appends an [`audit`] row carrying the actor, the
//! before/after state, and the request id. The money and credential mutations
//! commit that row in the SAME transaction as the mutation, so the two land or
//! roll back together; the multi-step / provider-I/O paths, which cannot share
//! one transaction, append it after their own commit through
//! `record_audit_best_effort`, where a failure is logged, never dropped.
//!
//! The handlers project engine state onto JSON list/object envelopes and surface
//! errors as the same RFC 7807 problems the data plane uses.

use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::control::audit::{self, ActorKind, AuditEntry, AuditQuery};
use crate::api::control::credential::{
    commit_root_rotation, mint_account_token, mint_operator_token, revoke_access_token,
    revoke_credential, rotate_root_credential, AccountTokenMint, CredentialRevocation,
    RootRotation,
};
use crate::api::control::guard::{
    authorize_account_scope, authorize_operator, authorize_root, enforce_grantable, new_trace_id,
};
use crate::api::control::keys::KeyError;
use crate::api::control::ledger_adjust::{
    apply_adjustment, clamp_debit, AdjustmentOutcome, ClampedDebitResult,
};
use crate::api::control::principal::Principal;
use crate::api::control::queries;
use crate::api::control::state::{ControlState, ControlStorage};
use crate::api::control::{keys, ControlConfig};
use crate::api::middleware::scope::{self, SCOPE_ACCOUNT_READ, SCOPE_KEYS_MANAGE};
use crate::api::problem::Problem;
use crate::api::state::WebhookState;
use crate::api::webhook_wire;
use crate::chain::replace::{list_stuck, replace_stuck_in_tx, ReplaceOutcome, StuckTransaction};
use crate::ledger::account::{
    account_belongs_to_operator, create_account, disable_account, enable_account, ScopedChange,
    ScopedTransition,
};
use crate::ledger::journal::InsertOutcome;
use crate::page::{Listed, Page};
use crate::pricing::margin_override::{
    clear_margin_override, set_margin_override, MarginOverrideOutcome,
};
use crate::storage::{
    advance_topup, authorize_owner_topup, begin_draining_source, close_unsettled,
    issue_grant as issue_storage_grant, list_all_sources, list_operator_topups, list_sources,
    list_unsettled, load_topup_for_operator, register_source, revoke_grant as revoke_storage_grant,
    start_topup, transfer_grants, ArweaveNodeClient, CloseOutcome, DrainOutcome,
    IssueOutcome as StorageIssueOutcome, RegisterSourceOutcome,
    RevokeOutcome as StorageRevokeOutcome, SourceStatus, SourceSummary, StorageGrantScope,
    TopUpRecord, TopUpStart, TransferOutcome, TurboPaymentClient, TurboWincProvider,
    UnsettledUpload, WincBalanceProvider,
};
use crate::wallet::config::Network;
use crate::wallet::grant::{issue_grant, revoke_grant, GrantScope, IssueOutcome, RevokeOutcome};
use crate::wallet::operator::{
    begin_draining, reactivate, register_wallet_and_grant, RegisterAndGrantOutcome,
};
use crate::wallet::utxo::KoiosUtxoSource;
use crate::webhook::registration::{
    self, DeliveryState, EndpointChange, EndpointScope, RedriveOutcome,
};

routes! {
    /// The routes of the control plane, as `(method, path)` pairs with bare paths: the
    /// version prefix is applied once, by the caller ([`crate::api::control::router`]).
    pub const SERVED_CONTROL_ROUTES, fn served() -> Router<ControlState>;
    get "/openapi.json" => control_openapi;
    get "/docs" => control_docs;
    get "/docs/scalar.js" => control_docs_scalar_js;
    post "/operator/token" => operator_token;
    post "/operator/root/rotate" => rotate_root_route;
    post "/operator/root/rotate/commit" => commit_root_rotation_route;
    get "/credentials" => list_credentials_route;
    post "/credentials/{credential_id}/revoke" => revoke_credential_route;
    get "/scopes" => list_scopes_route;
    get "/tokens" => list_tokens_route;
    post "/tokens/{token_id}/revoke" => revoke_token_route;
    post "/accounts" => create_account_route;
    get "/accounts" => list_accounts_route;
    post "/accounts/{account_id}/disable" => disable_account_route;
    post "/accounts/{account_id}/enable" => enable_account_route;
    get "/accounts/{account_id}/usage" => account_usage_route;
    post "/accounts/{account_id}/ledger-adjustment" => ledger_adjustment_route;
    post "/accounts/{account_id}/ledger-clamp-debit" => ledger_clamp_debit_route;
    put "/accounts/{account_id}/margin" => set_margin_route;
    delete "/accounts/{account_id}/margin" => clear_margin_route;
    post "/accounts/{account_id}/token" => account_token_route;
    post "/accounts/{account_id}/keys" => create_key_route;
    get "/accounts/{account_id}/keys" => list_keys_route;
    post "/accounts/{account_id}/keys/{key_id}/revoke" => revoke_key_route;
    post "/accounts/{account_id}/keys/{key_id}/relabel" => relabel_key_route;
    post "/wallets" => register_wallet_route;
    get "/wallets" => list_wallets_route;
    get "/wallets/operator-balance" => wallet_operator_balance_route;
    post "/wallets/{wallet_id}/drain" => drain_wallet_route;
    post "/wallets/{wallet_id}/reactivate" => reactivate_wallet_route;
    post "/wallets/{wallet_id}/grants" => issue_grant_route;
    post "/wallets/{wallet_id}/grants/{grant_id}/revoke" => revoke_grant_route;
    post "/storage/sources" => register_source_route;
    get "/storage/sources" => list_sources_route;
    post "/storage/sources/{source_id}/drain" => drain_source_route;
    post "/storage/sources/{source_id}/transfer" => transfer_source_route;
    post "/storage/sources/{source_id}/grants" => issue_source_grant_route;
    post "/storage/sources/{source_id}/grants/{grant_id}/revoke" => revoke_source_grant_route;
    get "/storage/funding" => storage_funding_route;
    get "/storage/operator-balance" => storage_operator_balance_route;
    post "/storage/top-up" => storage_topup_route;
    get "/storage/top-ups" => list_storage_topups_route;
    post "/storage/top-ups/{topup_id}/register" => register_storage_topup_route;
    get "/storage/uploads/unsettled" => list_unsettled_uploads_route;
    post "/storage/uploads/{attempt_id}/close" => close_upload_route;
    get "/chain/provider-usage" => chain_provider_usage_route;
    get "/chain/transactions/stuck" => list_stuck_transactions_route;
    post "/chain/transactions/{attempt_id}/replace" => replace_transaction_route;
    get "/pricing/fx" => pricing_fx_route;
    get "/webhooks/health" => webhook_health_route;
    post "/webhooks" => create_webhook_route;
    get "/webhooks" => list_webhooks_route;
    get "/webhooks/{id}" => get_webhook_route;
    patch "/webhooks/{id}" => patch_webhook_route;
    delete "/webhooks/{id}" => delete_webhook_route;
    post "/webhooks/{id}/rotate-secret" => rotate_webhook_secret_route;
    post "/webhooks/{id}/rotate-secret/commit" => commit_webhook_rotation_route;
    get "/webhooks/{id}/deliveries" => webhook_deliveries_route;
    post "/webhooks/{id}/deliveries/{delivery_id}/retry" => retry_webhook_delivery_route;
    get "/audit" => list_audit_route;
}

/// The default page size for a control list endpoint.
const DEFAULT_LIST_LIMIT: i64 = 100;

/// The maximum page size a caller may request.
const MAX_LIST_LIMIT: i64 = 500;

/// Bounded concurrency for the wallet-balance route's live Koios reads: high
/// enough to keep the realistic small signing pool fast, low enough not to burst
/// the public Koios tier into rate-limiting.
const WALLET_BALANCE_READ_CONCURRENCY: usize = 8;

/// Build the control-plane router over a resolved [`ControlState`].
pub fn build(state: ControlState) -> Router {
    served()
        .route_layer(from_fn_with_state(state.clone(), no_query_on_a_change))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Shared helpers.
// ---------------------------------------------------------------------------

/// The status that tells whoever repeats a request whether it was this one that did it.
fn created_or_ok(created: bool) -> StatusCode {
    if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    }
}

/// Render a JSON object response with a status and the trace id echoed in
/// `X-Request-Id`.
fn json_response(status: StatusCode, trace_id: Uuid, body: Value) -> Response {
    let mut response = (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
    )
        .into_response();
    if let Ok(v) = header::HeaderValue::from_str(&trace_id.to_string()) {
        response.headers_mut().insert("x-request-id", v);
    }
    response
}

/// The envelope of a list that is always served whole.
fn list_envelope(status: StatusCode, trace_id: Uuid, data: Vec<Value>) -> Response {
    json_response(
        status,
        trace_id,
        json!({ "object": "list", "data": data, "count": data.len() }),
    )
}

/// The envelope of one page of a list, with the cursor of the page that follows.
fn page_envelope(trace_id: Uuid, page: Listed<Value>) -> Response {
    json_response(
        StatusCode::OK,
        trace_id,
        json!({
            "object": "list",
            "data": page.rows,
            "count": page.rows.len(),
            "has_more": page.next.is_some(),
            "next_cursor": page.next,
        }),
    )
}

/// The page size to serve: what was asked for, within the allowed range.
fn clamp_limit(requested: Option<i64>) -> i64 {
    requested
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT)
}

/// Where a list goes on from, or the problem with a cursor that no page has handed out.
#[allow(clippy::result_large_err)]
fn parse_cursor(
    config: &ControlConfig,
    trace_id: Uuid,
    cursor: Option<&str>,
) -> std::result::Result<Option<Uuid>, Response> {
    cursor.map(Uuid::parse_str).transpose().map_err(|_| {
        Problem::of(
            "invalid-cursor",
            "the pagination cursor could not be decoded",
        )
        .into_response_with(&config.problem_type_base, trace_id)
    })
}

/// Map an engine [`crate::Error`] onto a control problem response. A config /
/// validation error surfaces as a 422; anything else as a 500.
fn engine_error(config: &ControlConfig, trace_id: Uuid, err: &crate::Error) -> Response {
    let base = &config.problem_type_base;
    match err {
        crate::Error::Config(detail) => {
            Problem::of("validation-failed", detail.clone()).into_response_with(base, trace_id)
        }
        // Nothing the caller could act on, so what it was is for the log alone.
        _ => Problem::of("internal-error", "an unexpected error occurred")
            .caused_by(err)
            .into_response_with(base, trace_id),
    }
}

/// A JSON request body the caller may leave out.
///
/// Only an EMPTY body counts as absent, whatever its `Content-Type`. A body that
/// carries bytes is always parsed, and refused when it is not declared as JSON or
/// does not match `T`: axum's own `Option<Json<T>>` reads a body with no
/// `Content-Type` as `None`, which silently drops what the caller sent.
///
/// The bodies themselves refuse a field they do not know. A misspelled optional field
/// would otherwise be dropped, and the request carried out as if it had not been there.
struct OptionalJson<T>(Option<T>);

impl<T: serde::de::DeserializeOwned> FromRequest<ControlState> for OptionalJson<T> {
    type Rejection = Response;

    async fn from_request(
        req: Request,
        state: &ControlState,
    ) -> std::result::Result<Self, Response> {
        let refuse = |code, detail: String| {
            Problem::of(code, detail)
                .into_response_with(&state.config.problem_type_base, new_trace_id())
        };
        let (parts, body) = req.into_parts();
        let bytes = Bytes::from_request(Request::from_parts(parts.clone(), body), state)
            .await
            .map_err(|rejection| refuse("invalid-body", rejection.body_text()))?;
        if bytes.is_empty() {
            return Ok(Self(None));
        }
        // The fields of an array would be taken by their order, and not by their names.
        if bytes.trim_ascii_start().starts_with(b"[") {
            return Err(refuse(
                "validation-failed",
                "the body must be a JSON object".into(),
            ));
        }
        // A NUL is valid in JSON, and in no text column.
        if escapes_nul(&bytes) {
            return Err(refuse(
                "validation-failed",
                "a string has a NUL character".into(),
            ));
        }
        Json::<T>::from_request(Request::from_parts(parts, bytes.into()), state)
            .await
            .map(|Json(value)| Self(Some(value)))
            .map_err(|rejection| match &rejection {
                JsonRejection::JsonDataError(_) => {
                    refuse("validation-failed", rejection.body_text())
                }
                _ => refuse("invalid-body", rejection.body_text()),
            })
    }
}

/// Whether a string in this JSON has a NUL, which can only be there as an escape.
fn escapes_nul(json: &[u8]) -> bool {
    let mut rest = json;
    while let Some(at) = rest.iter().position(|byte| *byte == b'\\') {
        if rest[at + 1..].starts_with(b"u0000") {
            return true;
        }
        // The byte after a backslash belongs to it, a second backslash too.
        rest = rest.get(at + 2..).unwrap_or_default();
    }
    false
}

/// The query of a request. One that does not parse is answered with a problem, like
/// everything else that is wrong with a request, and so is a parameter nobody knows: a filter
/// that is misspelled must not come back as an unfiltered list.
struct Params<T>(T);

impl<T: serde::de::DeserializeOwned> FromRequestParts<ControlState> for Params<T> {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ControlState,
    ) -> std::result::Result<Self, Response> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(params)| Self(params))
            .map_err(|rejection| {
                Problem::of("validation-failed", rejection.body_text())
                    .into_response_with(&state.config.problem_type_base, new_trace_id())
            })
    }
}

/// Refuse a change that comes with a query. A change is told all it needs in its path and its
/// body, so what the query says would be left out without a word: a scope, for one.
async fn no_query_on_a_change(
    State(state): State<ControlState>,
    request: Request,
    next: Next,
) -> Response {
    if request.method().is_safe() || request.uri().query().is_none_or(str::is_empty) {
        return next.run(request).await;
    }
    Problem::of("validation-failed", "this request takes no query")
        .into_response_with(&state.config.problem_type_base, new_trace_id())
}

/// Parse a UUID path segment, or a 404 (the resource cannot exist).
///
/// Returns the ready-to-return problem response in the `Err` arm, matching the
/// guard idiom used across both planes (a guard returns either the resolved value
/// or a finished response). The error type is an axum `Response`, which is large;
/// that is the deliberate, uniform shape of every per-request guard here, so the
/// large-error lint is allowed for this helper.
#[allow(clippy::result_large_err)]
fn parse_id(
    config: &ControlConfig,
    trace_id: Uuid,
    raw: &str,
) -> std::result::Result<Uuid, Response> {
    Uuid::parse_str(raw).map_err(|_| {
        Problem::of("not-found", "no such resource")
            .into_response_with(&config.problem_type_base, trace_id)
    })
}

/// The 404 a control route returns for a resource the caller's operator does not
/// own.
///
/// Tenancy isolation deliberately collapses "the resource does not exist" and
/// "the resource exists but belongs to another operator" into ONE response: a
/// 404. A 403 would leak existence (a probe could distinguish a real id under
/// another tenant from a random one), so a cross-tenant access is shaped exactly
/// like a missing one. Applied uniformly to every account / wallet / key the
/// control plane addresses by a path id.
fn not_found(config: &ControlConfig, trace_id: Uuid) -> Response {
    Problem::of("not-found", "no such resource")
        .into_response_with(&config.problem_type_base, trace_id)
}

/// Commit a change together with the audit row that describes it: neither lands without the
/// other. The error is the ready response, and the change is rolled back.
#[allow(clippy::result_large_err)]
async fn commit_audited(
    state: &ControlState,
    trace_id: Uuid,
    mut txn: sqlx::Transaction<'_, sqlx::Postgres>,
    entry: &AuditEntry,
) -> std::result::Result<(), Response> {
    let recorded = match audit::record(&mut *txn, entry).await {
        Ok(_) => txn.commit().await.map_err(crate::Error::from),
        Err(e) => Err(e),
    };
    recorded.map_err(|e| engine_error(&state.config, trace_id, &e))
}

// ---------------------------------------------------------------------------
// Meta.
// ---------------------------------------------------------------------------

/// `GET /control/v1/openapi.json` — the frozen control-plane OpenAPI 3.1
/// document.
///
/// Served verbatim from the embedded asset; public like the data-plane document
/// (no auth gate), so an integrator can read the contract before holding any
/// credential. The control route-coverage test asserts the served routes match
/// this document in both directions.
async fn control_openapi() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        crate::api::control::OPENAPI_CONTROL_JSON,
    )
        .into_response()
}

/// `GET /control/v1/docs` — the interactive reference UI for the control plane.
///
/// The same vendored, offline renderer the data plane serves, pointed at this
/// plane's sibling `openapi.json`. Public — the SAME posture as `openapi.json`
/// above (the contract it renders is already public, and the page is static HTML
/// that embeds no secret); an operator still needs a token to CALL any endpoint.
async fn control_docs() -> Response {
    crate::api::docs::reference_page("Control plane API reference")
}

/// `GET /control/v1/docs/scalar.js` — the vendored renderer bundle the control-plane
/// docs page loads, served from the binary so the page never reaches a public CDN.
async fn control_docs_scalar_js() -> Response {
    crate::api::docs::scalar_js()
}

// ---------------------------------------------------------------------------
// Token minting.
// ---------------------------------------------------------------------------

/// `POST /control/v1/operator/token` — mint a short-lived operator token.
///
/// Authenticated by the operator ROOT credential (only the root may mint operator
/// tokens). The token carries no account binding and authorizes the operator
/// control surface for the configured TTL.
async fn operator_token(State(state): State<ControlState>, headers: HeaderMap) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_root(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let Principal::OperatorRoot {
        operator_id,
        credential_id,
    } = principal
    else {
        // authorize_root guarantees this variant; defensive only.
        return Problem::of("internal-error", "unexpected principal")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let minted = match mint_operator_token(
        &mut *txn,
        operator_id,
        &state.config.secret_prefix,
        state.config.operator_token_ttl,
        credential_id,
    )
    .await
    {
        Ok(m) => m,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };

    if let Err(e) = audit::record(
        &mut *txn,
        &AuditEntry::by(
            &principal,
            trace_id,
            "operator_token.mint",
            "access_token",
            minted.minted.id,
        )
        .after(json!({ "kind": "operator", "expires_at": minted.expires_at })),
    )
    .await
    {
        return engine_error(&state.config, trace_id, &e);
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }

    json_response(
        StatusCode::CREATED,
        trace_id,
        json!({
            "token": minted.minted.secret,
            "token_id": minted.minted.id,
            "expires_at": minted.expires_at,
        }),
    )
}

/// `POST /control/v1/accounts/{account_id}/token` — mint an account-scoped token.
///
/// The dogfood bridge: an operator (or the account itself) mints a short-lived
/// token that authenticates the data plane AS the account, carrying the requested
/// data-plane scopes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountTokenBody {
    /// The data-plane scopes the minted token carries.
    #[serde(default)]
    scopes: Vec<String>,
    /// An OPTIONAL per-minute request budget the data-plane limiter meters this
    /// token against. Omitted, the token meters against the data-plane default
    /// budget (the same fallback an api key minted without one uses).
    #[serde(default)]
    rate_limit_per_min: Option<i32>,
}

async fn account_token_route(
    State(state): State<ControlState>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<AccountTokenBody>,
) -> Response {
    let trace_id = new_trace_id();
    let account_id = match parse_id(&state.config, trace_id, &account_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let principal =
        match authorize_account_scope(&state, &headers, trace_id, account_id, SCOPE_KEYS_MANAGE)
            .await
        {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    let operator_id = principal.operator_id();
    let (scopes, rate_limit_per_min) = body
        .map(|b| (b.scopes, b.rate_limit_per_min))
        .unwrap_or_default();

    // A self-service caller may not mint a token broader than itself.
    if let Err(resp) = enforce_grantable(&state, trace_id, &principal, &scopes, rate_limit_per_min)
    {
        return resp;
    }

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let minted = match mint_account_token(
        &mut *txn,
        operator_id,
        account_id,
        &scopes,
        rate_limit_per_min,
        &state.config.secret_prefix,
        state.config.account_token_ttl,
        // The mint lineage: the row id of the credential that authenticated this
        // call (an operator token, the root, or the account's own token / key
        // acting self-service), NOT the actor's operator/account id. Revoking
        // that exact credential is what invalidates this token at resolve time.
        principal.credential_row_id(),
    )
    .await
    {
        Ok(AccountTokenMint::Minted(m)) => m,
        Ok(AccountTokenMint::AccountNotFound) => return not_found(&state.config, trace_id),
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };

    if let Err(e) = audit::record(
        &mut *txn,
        &AuditEntry::by(
            &principal,
            trace_id,
            "account_token.mint",
            "access_token",
            minted.minted.id,
        )
        .after(json!({
            "account_id": account_id,
            "scopes": scopes,
            "rate_limit_per_min": rate_limit_per_min,
            "expires_at": minted.expires_at,
        })),
    )
    .await
    {
        return engine_error(&state.config, trace_id, &e);
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }

    json_response(
        StatusCode::CREATED,
        trace_id,
        json!({
            "token": minted.minted.secret,
            "token_id": minted.minted.id,
            "account_id": account_id,
            "scopes": scopes,
            "rate_limit_per_min": rate_limit_per_min,
            "expires_at": minted.expires_at,
        }),
    )
}

// ---------------------------------------------------------------------------
// Credential lifecycle: rotation and revocation.
// ---------------------------------------------------------------------------

/// `POST /control/v1/operator/root/rotate` — mint the successor of the presented root.
///
/// Root-gated: the successor replaces the exact credential that authenticated the call, and
/// not before it commits the rotation itself. Until then both are live, so an answer that
/// never arrives is made good by rotating again. The successor's plaintext secret is
/// returned exactly once, like bootstrap's.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateRootBody {
    /// An optional label for the successor. Omitted, the old root's label
    /// carries over.
    #[serde(default)]
    label: Option<String>,
}

async fn rotate_root_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<RotateRootBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_root(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let Principal::OperatorRoot {
        operator_id,
        credential_id,
    } = principal
    else {
        // authorize_root guarantees this variant; defensive only.
        return Problem::of("internal-error", "unexpected principal")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };
    let label = body.and_then(|b| b.label);

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let successor = match rotate_root_credential(
        &mut *txn,
        operator_id,
        credential_id,
        &state.config.secret_prefix,
        label.as_deref(),
    )
    .await
    {
        Ok(RootRotation::Opened(successor)) => successor,
        Ok(RootRotation::PresentedRootRevoked) => {
            // The presented root lost its liveness between the guard and the
            // rotation transaction (a concurrent revocation). Nothing was
            // minted; the caller no longer holds a live credential.
            return Problem::of(
                "unauthorized",
                "the presented root credential is no longer live",
            )
            .into_response_with(&state.config.problem_type_base, trace_id);
        }
        Ok(RootRotation::PresentedRootNotCommitted) => {
            return Problem::of(
                "rotation-not-committed",
                "the presented root has yet to take over from the one before it; commit that \
                 rotation first (POST /operator/root/rotate/commit)",
            )
            .into_response_with(&state.config.problem_type_base, trace_id);
        }
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };

    if let Err(e) = audit::record(
        &mut *txn,
        &AuditEntry::by(
            &principal,
            trace_id,
            "root_credential.rotate",
            "control_credential",
            successor.minted.id,
        )
        .before(json!({
            "withdrawn_credential_id": successor.withdrawn_credential_id,
        }))
        .after(json!({
            "credential_id": successor.minted.id,
            "takes_over_from": credential_id,
            "label_set": label.is_some(),
        })),
    )
    .await
    {
        return engine_error(&state.config, trace_id, &e);
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }

    json_response(
        StatusCode::CREATED,
        trace_id,
        json!({
            "credential_id": successor.minted.id,
            "secret": successor.minted.secret,
            "takes_over_from": credential_id,
            "withdrawn_credential_id": successor.withdrawn_credential_id,
            "operator_id": operator_id,
        }),
    )
}

/// `POST /control/v1/operator/root/rotate/commit` — the presented successor takes over.
///
/// Authenticated by the successor, which proves that its secret has arrived. The root it
/// replaces is revoked, and with it every token of its mint lineage. Repeating the call
/// changes nothing and says so (`committed: false`), and so does presenting a root that is
/// not waiting to take over.
async fn commit_root_rotation_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_root(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let Principal::OperatorRoot {
        operator_id,
        credential_id,
    } = principal
    else {
        // authorize_root guarantees this variant; defensive only.
        return Problem::of("internal-error", "unexpected principal")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let replaced = match commit_root_rotation(&mut *txn, operator_id, credential_id).await {
        Ok(replaced) => replaced,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    if let Some(replaced) = replaced {
        if let Err(e) = audit::record(
            &mut *txn,
            &AuditEntry::by(
                &principal,
                trace_id,
                "root_credential.rotate_commit",
                "control_credential",
                credential_id,
            )
            .before(json!({ "takes_over_from": replaced }))
            .after(json!({ "revoked_credential_id": replaced })),
        )
        .await
        {
            return engine_error(&state.config, trace_id, &e);
        }
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }

    json_response(
        StatusCode::OK,
        trace_id,
        json!({
            "credential_id": credential_id,
            "committed": replaced.is_some(),
            "revoked_credential_id": replaced,
        }),
    )
}

/// `GET /control/v1/credentials` — the operator's control-credential roster.
///
/// Ids and lifecycle only (a stored secret is unrecoverable by design): the
/// enumeration an operator needs to pick a rotation / revocation target.
/// Revoked credentials stay listed, so the roster doubles as rotation history.
async fn list_credentials_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Params(params): Params<ListParams>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let page = match params.page(&state.config, trace_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };

    let credentials = match queries::list_credentials(&state.pool, operator_id, page).await {
        Ok(c) => c,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let page = credentials.map(|c| {
        json!({
            "credential_id": c.credential_id,
            "kind": c.kind,
            "label": c.label,
            "takes_over_from": c.takes_over_from,
            "created_at": c.created_at,
            "revoked_at": c.revoked_at,
        })
    });
    page_envelope(trace_id, page)
}

/// `POST /control/v1/credentials/{credential_id}/revoke` — revoke a control
/// credential.
///
/// Root-gated: a control credential is instance-level authority, so only the
/// root retires one. Revocation cascades at resolve time to every token minted
/// under the credential. The operator's LAST live root is refused (409
/// `last-live-root`): revoking it would leave the tenant without any, and a rotation
/// replaces it instead. Idempotent; a cross-tenant id is
/// an oracle-safe 404.
async fn revoke_credential_route(
    State(state): State<ControlState>,
    Path(credential_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_root(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let credential_id = match parse_id(&state.config, trace_id, &credential_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let revoked = match revoke_credential(&mut *txn, operator_id, credential_id).await {
        Ok(CredentialRevocation::NotFound) => return not_found(&state.config, trace_id),
        Ok(CredentialRevocation::LastLiveRoot) => {
            return Problem::of(
                "last-live-root",
                "this is the operator's only live root credential; rotate it instead \
                 (POST /operator/root/rotate), or provision an additional root first",
            )
            .into_response_with(&state.config.problem_type_base, trace_id);
        }
        Ok(CredentialRevocation::Revoked) => true,
        Ok(CredentialRevocation::AlreadyRevoked) => false,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    if revoked {
        if let Err(e) = audit::record(
            &mut *txn,
            &AuditEntry::by(
                &principal,
                trace_id,
                "credential.revoke",
                "control_credential",
                credential_id,
            )
            .before(json!({ "revoked_at": Value::Null }))
            .after(json!({ "revoked": true })),
        )
        .await
        {
            return engine_error(&state.config, trace_id, &e);
        }
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "credential_id": credential_id, "revoked": revoked }),
    )
}

/// `GET /control/v1/tokens` — the operator's access-token roster.
///
/// Ids and lifecycle only (a token secret is unrecoverable by design): the
/// enumeration an operator needs to pick a targeted revocation. Expired and
/// revoked tokens stay listed within the page as recent history.
async fn list_tokens_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Params(params): Params<ListParams>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let page = match params.page(&state.config, trace_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };

    let tokens = match queries::list_access_tokens(&state.pool, operator_id, page).await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let page = tokens.map(|t| {
        json!({
            "token_id": t.token_id,
            "account_id": t.account_id,
            "scopes": t.scopes,
            "minted_by": t.minted_by,
            "expires_at": t.expires_at,
            "created_at": t.created_at,
            "revoked_at": t.revoked_at,
        })
    });
    page_envelope(trace_id, page)
}

/// `POST /control/v1/tokens/{token_id}/revoke` — revoke one access token.
///
/// The targeted kill switch for a single leaked token, without a full rotation.
/// Operator-gated rather than root-gated: an operator token can already MINT
/// tokens, and revocation is strictly destructive (it cannot escalate), so
/// requiring the cold-stored root for a routine token kill would only push
/// operators toward keeping the root warm. Revoking a token also invalidates
/// any token minted UNDER it (the mint lineage), so killing a leaked operator
/// token takes down the account tokens an attacker minted with it. Idempotent;
/// a cross-tenant id is an oracle-safe 404.
async fn revoke_token_route(
    State(state): State<ControlState>,
    Path(token_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let token_id = match parse_id(&state.config, trace_id, &token_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let change = match revoke_access_token(&mut *txn, operator_id, token_id).await {
        Ok(c) => c,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let revoked = match change {
        ScopedChange::NotFound => return not_found(&state.config, trace_id),
        ScopedChange::Changed => true,
        ScopedChange::Unchanged => false,
    };
    if revoked {
        if let Err(e) = audit::record(
            &mut *txn,
            &AuditEntry::by(
                &principal,
                trace_id,
                "access_token.revoke",
                "access_token",
                token_id,
            )
            .before(json!({ "revoked_at": Value::Null }))
            .after(json!({ "revoked": true })),
        )
        .await
        {
            return engine_error(&state.config, trace_id, &e);
        }
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "token_id": token_id, "revoked": revoked }),
    )
}

// ---------------------------------------------------------------------------
// Accounts.
// ---------------------------------------------------------------------------

/// `POST /control/v1/accounts` — create an account under the operator.
///
/// Body (optional): `{ "idempotency_key": "<string>" }`. With a key the create is
/// idempotent per operator: the first call mints the account (201) and every
/// later call with the same key returns that same account (200) instead of
/// minting another, so a caller that lost the response, or crashed before
/// recording the id, retries into the account it already has. A natural key is
/// the caller's own id for the user the account belongs to. Without a body (or a
/// key) every call mints a fresh account. An unknown field and a `null` key are
/// refused: a misspelled or unset key would otherwise cost the caller the
/// idempotency it asked for.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateAccountBody {
    #[serde(default, deserialize_with = "present_string")]
    idempotency_key: Option<String>,
}

/// Deserialize a field that may be left out but not sent as `null`.
fn present_string<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

async fn create_account_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<CreateAccountBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let idempotency_key = body.and_then(|b| b.idempotency_key);

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let creation = match create_account(&mut *txn, operator_id, idempotency_key.as_deref()).await {
        Ok(c) => c,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };

    // Only a create that minted an account is audited: a same-key replay changed
    // nothing.
    if creation.created {
        if let Err(resp) = commit_audited(
            &state,
            trace_id,
            txn,
            &AuditEntry::by(
                &principal,
                trace_id,
                "account.create",
                "account",
                creation.account_id,
            )
            .after(json!({
                "operator_id": operator_id,
                "status": creation.status.as_str(),
                "idempotency_key": idempotency_key,
            })),
        )
        .await
        {
            return resp;
        }
    }

    json_response(
        created_or_ok(creation.created),
        trace_id,
        json!({ "account_id": creation.account_id, "status": creation.status.as_str() }),
    )
}

/// Query parameters shared by the list endpoints.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    limit: Option<i64>,
    cursor: Option<String>,
}

impl ListParams {
    /// The page that is asked for.
    #[allow(clippy::result_large_err)]
    fn page(&self, config: &ControlConfig, trace_id: Uuid) -> std::result::Result<Page, Response> {
        Ok(Page {
            limit: clamp_limit(self.limit),
            after: parse_cursor(config, trace_id, self.cursor.as_deref())?,
        })
    }
}

/// `GET /control/v1/scopes` — the scopes a key or an account token can be issued with. The
/// registry belongs to the deployment: a vendor adds scopes of its own to the core ones.
async fn list_scopes_route(State(state): State<ControlState>, headers: HeaderMap) -> Response {
    let trace_id = new_trace_id();
    if let Err(resp) = authorize_operator(&state, &headers, trace_id).await {
        return resp;
    }
    match scope::registered(&state.pool).await {
        Ok(scopes) => list_envelope(
            StatusCode::OK,
            trace_id,
            scopes.into_iter().map(|scope| json!(scope)).collect(),
        ),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

/// `GET /control/v1/accounts` — list the operator's accounts.
async fn list_accounts_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Params(params): Params<ListParams>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let page = match params.page(&state.config, trace_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };

    let accounts = match queries::list_accounts(&state.pool, operator_id, page).await {
        Ok(a) => a,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let page = accounts.map(|a| {
        json!({
            "account_id": a.account_id,
            "operator_id": a.operator_id,
            "status": a.status,
            "balance_usd_micros": a.balance_micros,
            "created_at": a.created_at,
        })
    });
    page_envelope(trace_id, page)
}

/// A body carrying an operator's free-text reason for a mutation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReasonBody {
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /control/v1/accounts/{account_id}/disable` — administratively disable.
async fn disable_account_route(
    State(state): State<ControlState>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<ReasonBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let account_id = match parse_id(&state.config, trace_id, &account_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let reason = body.and_then(|b| b.reason);

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let change = match disable_account(&mut *txn, operator_id, account_id).await {
        Ok(c) => c,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let (changed, status) = match change {
        ScopedTransition::NotFound => return not_found(&state.config, trace_id),
        ScopedTransition::Changed { from, to } => {
            if let Err(resp) = commit_audited(
                &state,
                trace_id,
                txn,
                &AuditEntry::by(
                    &principal,
                    trace_id,
                    "account.disable",
                    "account",
                    account_id,
                )
                .before(json!({ "status": from.as_str() }))
                .after(json!({ "status": to.as_str(), "reason": reason })),
            )
            .await
            {
                return resp;
            }
            (true, to)
        }
        ScopedTransition::Unchanged { status } => (false, status),
    };
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "account_id": account_id, "status": status.as_str(), "changed": changed }),
    )
}

/// `POST /control/v1/accounts/{account_id}/enable` — re-enable a disabled account.
async fn enable_account_route(
    State(state): State<ControlState>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<ReasonBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let account_id = match parse_id(&state.config, trace_id, &account_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let reason = body.and_then(|b| b.reason);

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let change = match enable_account(&mut *txn, operator_id, account_id).await {
        Ok(c) => c,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let (changed, status) = match change {
        ScopedTransition::NotFound => return not_found(&state.config, trace_id),
        ScopedTransition::Changed { from, to } => {
            if let Err(resp) = commit_audited(
                &state,
                trace_id,
                txn,
                &AuditEntry::by(
                    &principal,
                    trace_id,
                    "account.enable",
                    "account",
                    account_id,
                )
                .before(json!({ "status": from.as_str() }))
                .after(json!({ "status": to.as_str(), "reason": reason })),
            )
            .await
            {
                return resp;
            }
            (true, to)
        }
        ScopedTransition::Unchanged { status } => (false, status),
    };
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "account_id": account_id, "status": status.as_str(), "changed": changed }),
    )
}

/// `GET /control/v1/accounts/{account_id}/usage` — the account's usage counters.
async fn account_usage_route(
    State(state): State<ControlState>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let account_id = match parse_id(&state.config, trace_id, &account_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let principal =
        match authorize_account_scope(&state, &headers, trace_id, account_id, SCOPE_ACCOUNT_READ)
            .await
        {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    let operator_id = principal.operator_id();
    let usage = match queries::account_usage(&state.pool, operator_id, account_id).await {
        Ok(Some(u)) => u,
        Ok(None) => return not_found(&state.config, trace_id),
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    json_response(
        StatusCode::OK,
        trace_id,
        json!({
            "account_id": account_id,
            "status": usage.status,
            "balance_usd_micros": usage.balance_micros,
            "ledger_entry_count": usage.ledger_entry_count,
            "quote_count": usage.quote_count,
            "publish_count": usage.publish_count,
        }),
    )
}

/// `POST /control/v1/accounts/{account_id}/ledger-adjustment` — adjust a balance.
///
/// `ref` names the originating event (a payment, a welcome grant keyed by account id, ...)
/// and is the entry's `(kind, ref)` idempotency key, so a call repeated after a lost answer
/// collapses to a no-op rather than a second balance move.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdjustmentBody {
    amount_usd_micros: i64,
    reason: String,
    r#ref: String,
}

async fn ledger_adjustment_route(
    State(state): State<ControlState>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<AdjustmentBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let account_id = match parse_id(&state.config, trace_id, &account_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let Some(body) = body else {
        return Problem::of("invalid-body", "an adjustment body is required")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };

    // The mutation and its audit row commit in ONE transaction: `cw_core.
    // admin_audit`'s invariant is exactly one row per landed mutation, and a
    // separately committed audit append could silently fail after the balance
    // already moved. An early-return arm below just returns — dropping the
    // transaction rolls back whatever the refused mutation touched.
    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let outcome = match apply_adjustment(
        &mut *txn,
        operator_id,
        account_id,
        body.amount_usd_micros,
        &body.reason,
        state.config.adjustment_cap_usd_micros,
        &body.r#ref,
        Some(trace_id),
    )
    .await
    {
        Ok(AdjustmentOutcome::Applied(o)) => o,
        Ok(AdjustmentOutcome::AccountNotFound) => return not_found(&state.config, trace_id),
        Ok(AdjustmentOutcome::AccountNotActive) => {
            // The credit was refused atomically because the account is not active
            // (no ledger row written). A distinct, machine-readable code so a
            // caller can tell this apart from a 404 (account absent) or a 422
            // (malformed request) and act on it (retry until re-enabled, or stop).
            return Problem::of(
                "account-not-active",
                "the account is not active; a credit cannot be applied to it",
            )
            .into_response_with(&state.config.problem_type_base, trace_id);
        }
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };

    // Only a mutation that actually landed is journalled: an idempotent replay
    // must not double-write an audit row.
    if outcome == InsertOutcome::Inserted {
        if let Err(e) = audit::record(
            &mut *txn,
            &AuditEntry::by(&principal, trace_id, "ledger.adjust", "ledger", account_id).after(
                json!({
                    "amount_usd_micros": body.amount_usd_micros,
                    "reason": body.reason,
                    "ref": body.r#ref,
                }),
            ),
        )
        .await
        {
            return engine_error(&state.config, trace_id, &e);
        }
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }

    json_response(
        StatusCode::OK,
        trace_id,
        json!({
            "account_id": account_id,
            "amount_usd_micros": body.amount_usd_micros,
            "applied": outcome == InsertOutcome::Inserted,
        }),
    )
}

/// `POST /control/v1/accounts/{account_id}/ledger-clamp-debit` — debit a balance
/// toward zero by up to an amount, clamped at the available balance.
///
/// The clawback primitive: it removes only what the balance can cover and
/// returns `debited_usd_micros` (the amount actually taken), so the caller
/// carries `amount − debited` as its own arrears without a stamp-time balance
/// split that goes stale before the debit lands. `ref` is required (the
/// originating clawback id); a redelivery returns the same debited amount with
/// `applied = false`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClampDebitBody {
    amount_usd_micros: i64,
    reason: String,
    r#ref: String,
}

async fn ledger_clamp_debit_route(
    State(state): State<ControlState>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<ClampDebitBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let account_id = match parse_id(&state.config, trace_id, &account_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let Some(body) = body else {
        return Problem::of("invalid-body", "a clamp-debit body is required")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let outcome = match clamp_debit(
        &mut *txn,
        operator_id,
        account_id,
        body.amount_usd_micros,
        &body.reason,
        state.config.adjustment_cap_usd_micros,
        &body.r#ref,
        Some(trace_id),
    )
    .await
    {
        Ok(ClampedDebitResult::Applied(o)) => o,
        Ok(ClampedDebitResult::AccountNotFound) => return not_found(&state.config, trace_id),
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };

    if outcome.newly_applied {
        if let Err(e) = audit::record(
            &mut *txn,
            &AuditEntry::by(
                &principal,
                trace_id,
                "ledger.clamp_debit",
                "ledger",
                account_id,
            )
            .after(json!({
                "requested_usd_micros": body.amount_usd_micros,
                "debited_usd_micros": outcome.debited_micros,
                "reason": body.reason,
                "ref": body.r#ref,
            })),
        )
        .await
        {
            return engine_error(&state.config, trace_id, &e);
        }
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }

    json_response(
        StatusCode::OK,
        trace_id,
        json!({
            "account_id": account_id,
            "debited_usd_micros": outcome.debited_micros,
            "applied": outcome.newly_applied,
        }),
    )
}

/// `PUT /control/v1/accounts/{account_id}/margin` — set the account's markup
/// override.
///
/// The base plane keeps pricing policy minimal: it knows only an
/// operator-default margin and, optionally, this single per-account override. A
/// control plane that runs its own policy (tiers, delegation, loyalty) computes
/// an effective fraction and PUSHES it here; the engine never models the policy.
/// `margin_pct` is a non-negative fraction (e.g. `0.25` = 25%). The upsert is
/// idempotent. A target the operator does not own is an oracle-safe 404.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MarginBody {
    margin_pct: rust_decimal::Decimal,
}

async fn set_margin_route(
    State(state): State<ControlState>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<MarginBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let account_id = match parse_id(&state.config, trace_id, &account_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let Some(body) = body else {
        return Problem::of("invalid-body", "a margin body is required")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let outcome =
        match set_margin_override(&mut *txn, operator_id, account_id, body.margin_pct).await {
            Ok(o) => o,
            Err(e) => return engine_error(&state.config, trace_id, &e),
        };
    match outcome {
        MarginOverrideOutcome::AccountNotFound => return not_found(&state.config, trace_id),
        MarginOverrideOutcome::Set => {
            if let Err(resp) = commit_audited(
                &state,
                trace_id,
                txn,
                &AuditEntry::by(
                    &principal,
                    trace_id,
                    "account.margin.set",
                    "account",
                    account_id,
                )
                .after(json!({ "margin_pct": body.margin_pct.to_string() })),
            )
            .await
            {
                return resp;
            }
        }
        // set_margin_override never reports Cleared / NotPresent.
        MarginOverrideOutcome::Cleared | MarginOverrideOutcome::NotPresent => {}
    }

    json_response(
        StatusCode::OK,
        trace_id,
        json!({
            "account_id": account_id,
            "margin_pct": rust_decimal::prelude::ToPrimitive::to_f64(&body.margin_pct),
            "margin_source": "account-override",
        }),
    )
}

/// `DELETE /control/v1/accounts/{account_id}/margin` — clear the account's
/// markup override, reverting it to the operator-default margin.
///
/// Idempotent: a clear with no override present succeeds with `cleared: false`. A
/// target the operator does not own is an oracle-safe 404.
async fn clear_margin_route(
    State(state): State<ControlState>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let account_id = match parse_id(&state.config, trace_id, &account_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let outcome = match clear_margin_override(&mut *txn, operator_id, account_id).await {
        Ok(o) => o,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let cleared = match outcome {
        MarginOverrideOutcome::AccountNotFound => return not_found(&state.config, trace_id),
        MarginOverrideOutcome::Cleared => true,
        MarginOverrideOutcome::NotPresent => false,
        // clear_margin_override never reports Set.
        MarginOverrideOutcome::Set => true,
    };
    if cleared {
        if let Err(resp) = commit_audited(
            &state,
            trace_id,
            txn,
            &AuditEntry::by(
                &principal,
                trace_id,
                "account.margin.clear",
                "account",
                account_id,
            )
            .after(json!({ "cleared": true })),
        )
        .await
        {
            return resp;
        }
    }

    json_response(
        StatusCode::OK,
        trace_id,
        json!({
            "account_id": account_id,
            "cleared": cleared,
            "margin_source": "operator-default",
        }),
    )
}

// ---------------------------------------------------------------------------
// Api keys.
// ---------------------------------------------------------------------------

/// `POST /control/v1/accounts/{account_id}/keys` — create an api key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateKeyBody {
    /// The data-plane scopes the key carries. Must be non-empty and registered
    /// in the scope registry.
    scopes: Vec<String>,
    /// An OPTIONAL per-minute request budget the data-plane limiter meters this
    /// key against. Omitted, the key meters against the data-plane default
    /// budget (the same fallback an account token minted without one uses).
    #[serde(default)]
    rate_limit_per_min: Option<i32>,
    /// An optional human label for the key.
    #[serde(default)]
    label: Option<String>,
}

async fn create_key_route(
    State(state): State<ControlState>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<CreateKeyBody>,
) -> Response {
    let trace_id = new_trace_id();
    let account_id = match parse_id(&state.config, trace_id, &account_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let principal =
        match authorize_account_scope(&state, &headers, trace_id, account_id, SCOPE_KEYS_MANAGE)
            .await
        {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    let operator_id = principal.operator_id();
    let Some(body) = body else {
        return Problem::of("invalid-body", "a key body is required")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };

    // A self-service caller may not issue a key broader than itself.
    if let Err(resp) = enforce_grantable(
        &state,
        trace_id,
        &principal,
        &body.scopes,
        body.rate_limit_per_min,
    ) {
        return resp;
    }

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let created = match keys::create_key(
        &mut *txn,
        operator_id,
        account_id,
        &state.config.secret_prefix,
        &body.scopes,
        body.rate_limit_per_min,
        body.label.as_deref(),
        principal.credential_row_id(),
    )
    .await
    {
        Ok(c) => c,
        Err(KeyError::AccountNotFound) => return not_found(&state.config, trace_id),
        Err(KeyError::Engine(e)) => return engine_error(&state.config, trace_id, &e),
    };

    if let Err(e) = audit::record(
        &mut *txn,
        &AuditEntry::by(
            &principal,
            trace_id,
            "key.create",
            "api_key",
            created.key_id,
        )
        .after(json!({
            "account_id": account_id,
            "prefix": created.prefix,
            "scopes": created.scopes,
            "rate_limit_per_min": created.rate_limit_per_min,
            "label_set": body.label.is_some(),
        })),
    )
    .await
    {
        return engine_error(&state.config, trace_id, &e);
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }

    json_response(
        StatusCode::CREATED,
        trace_id,
        json!({
            "key_id": created.key_id,
            "secret": created.secret,
            "prefix": created.prefix,
            "scopes": created.scopes,
            "rate_limit_per_min": created.rate_limit_per_min,
            "issued_by": principal.credential_row_id(),
            "created_at": created.created_at,
        }),
    )
}

/// `GET /control/v1/accounts/{account_id}/keys` — list an account's keys.
async fn list_keys_route(
    State(state): State<ControlState>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
    Params(params): Params<ListParams>,
) -> Response {
    let trace_id = new_trace_id();
    let account_id = match parse_id(&state.config, trace_id, &account_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let principal =
        match authorize_account_scope(&state, &headers, trace_id, account_id, SCOPE_KEYS_MANAGE)
            .await
        {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    let operator_id = principal.operator_id();
    let page = match params.page(&state.config, trace_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };
    let keys = match queries::list_account_keys(&state.pool, operator_id, account_id, page).await {
        Ok(Some(k)) => k,
        Ok(None) => return not_found(&state.config, trace_id),
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let page = keys.map(|k| {
        json!({
            "key_id": k.key_id,
            "prefix": k.prefix,
            "scopes": k.scopes,
            "rate_limit_per_min": k.rate_limit_per_min,
            "label": k.label,
            "issued_by": k.issued_by,
            "created_at": k.created_at,
            "last_used_at": k.last_used_at,
            "revoked_at": k.revoked_at,
        })
    });
    page_envelope(trace_id, page)
}

/// `POST .../keys/{key_id}/revoke` — revoke an account's key.
async fn revoke_key_route(
    State(state): State<ControlState>,
    Path((account_id, key_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let account_id = match parse_id(&state.config, trace_id, &account_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let key_id = match parse_id(&state.config, trace_id, &key_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let principal =
        match authorize_account_scope(&state, &headers, trace_id, account_id, SCOPE_KEYS_MANAGE)
            .await
        {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    let operator_id = principal.operator_id();

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let change = match keys::revoke_key(&mut *txn, operator_id, account_id, key_id).await {
        Ok(c) => c,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let changed = match change {
        ScopedChange::NotFound => return not_found(&state.config, trace_id),
        ScopedChange::Changed => true,
        ScopedChange::Unchanged => false,
    };
    if changed {
        if let Err(e) = audit::record(
            &mut *txn,
            &AuditEntry::by(&principal, trace_id, "key.revoke", "api_key", key_id)
                .before(json!({ "revoked_at": Value::Null }))
                .after(json!({ "revoked": true })),
        )
        .await
        {
            return engine_error(&state.config, trace_id, &e);
        }
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "key_id": key_id, "revoked": changed }),
    )
}

/// `POST .../keys/{key_id}/relabel` — rename an account's key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelabelBody {
    #[serde(default)]
    label: Option<String>,
}

async fn relabel_key_route(
    State(state): State<ControlState>,
    Path((account_id, key_id)): Path<(String, String)>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<RelabelBody>,
) -> Response {
    let trace_id = new_trace_id();
    let account_id = match parse_id(&state.config, trace_id, &account_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let key_id = match parse_id(&state.config, trace_id, &key_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let principal =
        match authorize_account_scope(&state, &headers, trace_id, account_id, SCOPE_KEYS_MANAGE)
            .await
        {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    let operator_id = principal.operator_id();
    let label = body.and_then(|b| b.label);

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let change =
        match keys::relabel_key(&mut *txn, operator_id, account_id, key_id, label.as_deref()).await
        {
            Ok(c) => c,
            Err(e) => return engine_error(&state.config, trace_id, &e),
        };
    let relabeled = match change {
        ScopedChange::NotFound => return not_found(&state.config, trace_id),
        // A relabel is not gated on a value change: an owned key always matches.
        ScopedChange::Changed | ScopedChange::Unchanged => true,
    };
    if let Err(e) = audit::record(
        &mut *txn,
        &AuditEntry::by(&principal, trace_id, "key.relabel", "api_key", key_id)
            .after(json!({ "label_set": label.is_some() })),
    )
    .await
    {
        return engine_error(&state.config, trace_id, &e);
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "key_id": key_id, "relabeled": relabeled }),
    )
}

// ---------------------------------------------------------------------------
// Wallets.
// ---------------------------------------------------------------------------

/// `POST /control/v1/wallets` — register a wallet from a keyring entry.
///
/// Requires the operator ROOT credential. Registration binds a keyring Cardano
/// signing key to an owning operator, and the keyring is shared across every
/// operator on the instance; an ordinary operator token must not be able to claim
/// a key it merely shares custody of, which would let a second tenant register
/// another tenant's wallet address and spend its funds. Key custody is an
/// instance-level responsibility, so the root decides which operator owns a key.
/// Grants on an already-owned wallet stay operator-manageable (the owner-only
/// grant routes).
///
/// `address` must be a verified Cardano payment address the instance physically
/// holds a signer for (the keyring derived it from the signing key at unlock): a
/// row is never written for an address no signer can back, so a wallet the submit
/// path can never sign is unrepresentable. Registering an unsignable wallet would
/// auto-grant it, let externally-funded UTxOs be ingested for it, and let the
/// scheduler pick it, only for every submit to then fail at signing.
///
/// `scope` is the spend scope the registration grants. Omitted, it defaults to
/// the instance's `default_wallet_scope`. `service` makes the wallet usable by
/// every operator/account; `operator` pins it to the registrar only; `account`
/// pins it to a named account the registrar owns (requires `scope_account_id`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterWalletBody {
    label: String,
    address: String,
    network: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    scope_account_id: Option<String>,
}

async fn register_wallet_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<RegisterWalletBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_root(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let Some(body) = body else {
        return Problem::of("invalid-body", "a wallet body is required")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };
    let network = match Network::parse(&body.network) {
        Ok(n) => n,
        Err(e) => {
            return Problem::of(
                "validation-failed",
                "network must be mainnet, preprod, or preview",
            )
            .caused_by(&e)
            .into_response_with(&state.config.problem_type_base, trace_id)
        }
    };

    // Confirm the instance physically holds a verified signer for this address
    // BEFORE writing a row. The keyring already derived the address from the signing
    // key at unlock, so a match here proves the key -> address binding without
    // re-deriving it; an address no signer backs is refused so the submit path can
    // never resolve an unsignable wallet. Without this gate a registered-but-
    // unsignable wallet is auto-granted, has externally-funded UTxOs ingested for
    // it, and is pickable by the scheduler, only for every submit to fail at
    // signing.
    let held = state
        .wallet_keys
        .iter()
        .find(|key| key.address == body.address);
    let refusal = match held {
        None => Some(
            "no verified Cardano signing key for this address is held by this instance".to_string(),
        ),
        // Nothing would ever be published from it here.
        Some(key) if key.network != network => Some(format!(
            "this instance publishes on {}, not on {}",
            key.network.as_str(),
            network.as_str()
        )),
        Some(_) => None,
    };
    if let Some(refusal) = refusal {
        return Problem::of("validation-failed", refusal)
            .into_response_with(&state.config.problem_type_base, trace_id);
    }

    // Resolve the spend scope the registration grants: the body's `scope` when
    // present, else the instance default. An `account` scope must name an account
    // the registrar owns (a cross-operator account grant is forbidden).
    let default = state.config.default_wallet_scope.as_str();
    let scope = match named_scope(
        &state,
        operator_id,
        body.scope.as_deref().unwrap_or(default),
        body.scope_account_id.as_deref(),
        "scope_account_id",
        trace_id,
    )
    .await
    {
        Ok(scope) => scope.of_wallet(operator_id),
        Err(resp) => return resp,
    };

    // Register the wallet, auto-grant the resolved scope, and enqueue a targeted
    // replenish in ONE transaction so the wallet row, its spend grant, and the
    // grooming that makes it spendable all commit together. Without the in-transaction
    // enqueue a freshly registered wallet would have no canonical UTxOs until the
    // periodic replenish cron next ticks; the targeted enqueue grooms exactly this
    // wallet on the next worker tick instead. The grant id is returned so the caller
    // can revoke this auto-issued grant without a second list call (mirrors the
    // storage source register response).
    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let (registered, grant_id) = match register_wallet_and_grant(
        &mut *txn,
        operator_id,
        &body.label,
        &body.address,
        network,
        scope,
    )
    .await
    {
        Ok(RegisterAndGrantOutcome::Registered { wallet, grant_id }) => (wallet, grant_id),
        // The address is already a wallet under a DIFFERENT operator. A global
        // identity cannot be re-registered by a second tenant; the right
        // expression of a shared key is the registrar issuing an operator grant.
        Ok(RegisterAndGrantOutcome::AddressTaken { .. }) => {
            return Problem::of(
                "address-already-registered",
                "this address is already registered as a wallet by another operator",
            )
            .into_response_with(&state.config.problem_type_base, trace_id)
        }
        // The wallet vanished between the register and the grant (a concurrent
        // delete), or its account scope no longer resolves: report it as a transient
        // not-found rather than a half-registered wallet.
        Ok(RegisterAndGrantOutcome::GrantUnresolved) => return not_found(&state.config, trace_id),
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };

    if let Err(resp) = commit_audited(
        &state,
        trace_id,
        txn,
        &AuditEntry::by(
            &principal,
            trace_id,
            "wallet.register",
            "operator_wallet",
            registered.wallet_id,
        )
        .after(json!({
            "label": body.label,
            "address": body.address,
            "network": network.as_str(),
            "inserted": registered.inserted,
            "scope": grant_scope_kind(scope),
            "grant_id": grant_id,
        })),
    )
    .await
    {
        return resp;
    }

    json_response(
        created_or_ok(registered.inserted),
        trace_id,
        json!({
            "wallet_id": registered.wallet_id,
            "created": registered.inserted,
            "grant_id": grant_id,
        }),
    )
}

/// Whom a registration or a grant lets spend from a wallet or a storage source.
#[derive(Clone, Copy)]
enum NamedScope {
    Service,
    /// The operator that asks. It names no other one.
    Operator,
    Account(Uuid),
}

impl NamedScope {
    fn of_wallet(self, operator_id: Uuid) -> GrantScope {
        match self {
            Self::Service => GrantScope::Service,
            Self::Operator => GrantScope::Operator { operator_id },
            Self::Account(account_id) => GrantScope::Account { account_id },
        }
    }

    fn of_source(self, operator_id: Uuid) -> StorageGrantScope {
        match self {
            Self::Service => StorageGrantScope::Service,
            Self::Operator => StorageGrantScope::Operator { operator_id },
            Self::Account(account_id) => StorageGrantScope::Account { account_id },
        }
    }
}

/// The scope that a request names, or a ready problem response.
///
/// `account` goes with the account it is for, which `account_field` names, and with no other
/// scope: a request that names an account is not carried out for more than that one. The
/// account must be one of the operator's own, and is not found otherwise.
#[allow(clippy::result_large_err)]
async fn named_scope(
    state: &ControlState,
    operator_id: Uuid,
    scope: &str,
    account_id: Option<&str>,
    account_field: &str,
    trace_id: Uuid,
) -> std::result::Result<NamedScope, Response> {
    let refuse = |detail: String| {
        Err(Problem::of("validation-failed", detail)
            .into_response_with(&state.config.problem_type_base, trace_id))
    };
    let named = match scope {
        "service" => NamedScope::Service,
        "operator" => NamedScope::Operator,
        "account" => {
            let Some(raw) = account_id else {
                return refuse(format!("an account scope requires {account_field}"));
            };
            let account_id = parse_id(&state.config, trace_id, raw)?;
            return match account_belongs_to_operator(&state.pool, operator_id, account_id).await {
                Ok(true) => Ok(NamedScope::Account(account_id)),
                Ok(false) => Err(not_found(&state.config, trace_id)),
                Err(e) => Err(engine_error(&state.config, trace_id, &e)),
            };
        }
        _ => return refuse("scope must be service, operator, or account".into()),
    };
    if account_id.is_some() {
        return refuse(format!("{account_field} goes with an account scope only"));
    }
    Ok(named)
}

/// The wire token a [`GrantScope`] records on its audit row.
fn grant_scope_kind(scope: GrantScope) -> &'static str {
    match scope {
        GrantScope::Service => "service",
        GrantScope::Operator { .. } => "operator",
        GrantScope::Account { .. } => "account",
    }
}

/// `GET /control/v1/wallets` — list the operator's wallets with UTxO statistics.
async fn list_wallets_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Params(params): Params<ListParams>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let page = match params.page(&state.config, trace_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };

    let wallets = match queries::list_wallets(&state.pool, operator_id, page).await {
        Ok(w) => w,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let page = wallets.map(|w| {
        json!({
            "wallet_id": w.wallet_id,
            "operator_id": w.registrar_operator_id,
            "label": w.label,
            "address": w.address,
            "network": w.network.as_str(),
            "status": w.status.as_str(),
            "available_utxos": w.available_utxos,
            "canonical_utxos": w.canonical_utxos,
            "available_lovelace": w.available_lovelace,
            "canonical_lovelace": w.canonical_lovelace,
            "split_fees_lovelace": w.split_fees_lovelace,
            "created_at": w.created_at,
        })
    });
    page_envelope(trace_id, page)
}

/// `GET /control/v1/wallets/operator-balance` — the operator's live on-chain ADA
/// balance per Cardano signing wallet, as a pure overlay keyed by wallet id.
///
/// Unlike the quote-path UTxO reads, this is a LIVE chain read by design: it backs
/// an explicit operator refresh in an admin console so the operator can see how
/// much ADA each signing wallet holds and decide whether to top it up — exactly the
/// posture [`storage_operator_balance_route`] takes for the Arweave side. The
/// per-wallet balance is the total lovelace across every UTxO at the wallet's
/// address (asset-bearing outputs included, since their locked ADA is still the
/// operator's funds), summed from the same Koios `/address_utxos` read the coin
/// selector uses.
///
/// This is a balance OVERLAY, not a second roster: the identity fields (label,
/// address, status, UTxO counts) stay owned by `GET /wallets`, so the console
/// joins this onto that roster by `wallet_id`. Degrades gracefully rather than
/// erroring: a deployment with no chain seam wired reports `chain_configured:
/// false`; an unreachable provider lands as a per-wallet error string while every
/// other wallet's balance still serves.
async fn wallet_operator_balance_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Params(params): Params<ListParams>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let page = match params.page(&state.config, trace_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };

    let wallets = match queries::list_wallets(&state.pool, operator_id, page).await {
        Ok(w) => w,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let (wallets, next) = (wallets.rows, wallets.next);

    let Some(chain) = state.chain.clone() else {
        // No chain seam wired (the test constructors): emit the wallet ids with the
        // balance reported unavailable rather than inventing a figure.
        let balances: Vec<Value> = wallets
            .into_iter()
            .map(|w| balance_overlay_json(w.wallet_id, None, None))
            .collect();
        return json_response(
            StatusCode::OK,
            trace_id,
            json!({
                "chain_configured": false,
                "fetched_at": chrono::Utc::now(),
                "balances": balances,
                "has_more": next.is_some(),
                "next_cursor": next,
            }),
        );
    };

    // One HTTP client shared across the per-wallet reads, built with the same
    // request timeout the engine's other Koios clients use so a hung connection
    // bounds the admin request instead of stalling it; each wallet is then
    // addressed at its own network's Koios base URL so a single seam serves all.
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return engine_error(
                &state.config,
                trace_id,
                &crate::Error::ChainProvider(format!("building HTTP client: {e}")),
            )
        }
    };
    // Read each wallet's balance with bounded concurrency, then collect under an
    // overall wall-clock budget.
    // Snapshot the fields each read needs as owned values so the concurrent futures
    // borrow nothing from the roster (a borrowed `&WalletSummary` can't satisfy the
    // handler's lifetime bound through the stream).
    let read_inputs: Vec<(usize, String, crate::chain::params::Network)> = wallets
        .iter()
        .enumerate()
        .map(|(idx, w)| (idx, w.address.clone(), w.network.to_params_network()))
        .collect();
    let reads =
        futures_util::stream::iter(read_inputs.into_iter().map(|(idx, address, network)| {
            let client = client.clone();
            let koios = chain.koios.clone();
            let egress = chain.egress.clone();
            async move {
                let source = KoiosUtxoSource::with_client(
                    client,
                    koios.base_url_for(network),
                    koios.api_key.clone(),
                    egress,
                );
                let outcome = match source.address_lovelace(&address).await {
                    Ok(total) => (Some(total.to_string()), None),
                    Err(e) => (None, Some(e.to_string())),
                };
                (idx, outcome)
            }
        }))
        .buffer_unordered(WALLET_BALANCE_READ_CONCURRENCY);

    // Drain into roster order. Any wallet still unread when the time is up stays `None`
    // and is surfaced as a deadline error: during an outage of the provider each read can
    // stall for as long as its client waits.
    let mut outcomes: Vec<Option<(Option<String>, Option<String>)>> = vec![None; wallets.len()];
    let deadline = tokio::time::Instant::now() + chain.balance_read_budget;
    let mut reads = reads;
    while let Ok(Some((idx, outcome))) = tokio::time::timeout_at(deadline, reads.next()).await {
        outcomes[idx] = Some(outcome);
    }

    let balances: Vec<Value> = wallets
        .iter()
        .zip(outcomes)
        .map(|(wallet, outcome)| {
            let (balance, error) =
                outcome.unwrap_or_else(|| (None, Some("balance read budget exceeded".to_string())));
            balance_overlay_json(wallet.wallet_id, balance, error)
        })
        .collect();

    json_response(
        StatusCode::OK,
        trace_id,
        json!({
            "chain_configured": true,
            "fetched_at": chrono::Utc::now(),
            "balances": balances,
            "has_more": next.is_some(),
            "next_cursor": next,
        }),
    )
}

/// One wallet's balance overlay row: the wallet id plus its live total lovelace
/// (`balance_lovelace` as a decimal string to survive a JSON-unsafe magnitude, or
/// `balance_error` when the live read failed).
fn balance_overlay_json(
    wallet_id: Uuid,
    balance_lovelace: Option<String>,
    balance_error: Option<String>,
) -> Value {
    json!({
        "wallet_id": wallet_id,
        "balance_lovelace": balance_lovelace,
        "balance_error": balance_error,
    })
}

/// `POST /control/v1/wallets/{wallet_id}/drain` — transition active -> draining.
async fn drain_wallet_route(
    State(state): State<ControlState>,
    Path(wallet_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<ReasonBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let wallet_id = match parse_id(&state.config, trace_id, &wallet_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let reason = body.and_then(|b| b.reason);

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let change = match begin_draining(&mut *txn, operator_id, wallet_id).await {
        Ok(c) => c,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let (changed, status) = match change {
        ScopedTransition::NotFound => return not_found(&state.config, trace_id),
        ScopedTransition::Changed { from, to } => {
            if let Err(e) = audit::record(
                &mut *txn,
                &AuditEntry::by(
                    &principal,
                    trace_id,
                    "wallet.drain",
                    "operator_wallet",
                    wallet_id,
                )
                .before(json!({ "status": from.as_str() }))
                .after(json!({ "status": to.as_str(), "reason": reason })),
            )
            .await
            {
                return engine_error(&state.config, trace_id, &e);
            }
            (true, to)
        }
        ScopedTransition::Unchanged { status } => (false, status),
    };
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "wallet_id": wallet_id, "status": status.as_str(), "changed": changed }),
    )
}

/// `POST /control/v1/wallets/{wallet_id}/reactivate` — draining -> active.
async fn reactivate_wallet_route(
    State(state): State<ControlState>,
    Path(wallet_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<ReasonBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let wallet_id = match parse_id(&state.config, trace_id, &wallet_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let reason = body.and_then(|b| b.reason);

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let change = match reactivate(&mut *txn, operator_id, wallet_id).await {
        Ok(c) => c,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let (changed, status) = match change {
        ScopedTransition::NotFound => return not_found(&state.config, trace_id),
        ScopedTransition::Changed { from, to } => {
            if let Err(e) = audit::record(
                &mut *txn,
                &AuditEntry::by(
                    &principal,
                    trace_id,
                    "wallet.reactivate",
                    "operator_wallet",
                    wallet_id,
                )
                .before(json!({ "status": from.as_str() }))
                .after(json!({ "status": to.as_str(), "reason": reason })),
            )
            .await
            {
                return engine_error(&state.config, trace_id, &e);
            }
            (true, to)
        }
        ScopedTransition::Unchanged { status } => (false, status),
    };
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "wallet_id": wallet_id, "status": status.as_str(), "changed": changed }),
    )
}

// ---------------------------------------------------------------------------
// Wallet grants.
// ---------------------------------------------------------------------------

/// `POST /control/v1/wallets/{wallet_id}/grants` — issue a spend grant.
///
/// Only the wallet's registrar may grant on it (a foreign or missing wallet is a
/// 404, no cross-tenant existence oracle). The `scope` is `service` (everyone),
/// `operator` (the registrar), or `account` (a named account the registrar
/// owns). Issuing is idempotent per scope subject.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueGrantBody {
    scope: String,
    #[serde(default)]
    account_id: Option<String>,
}

async fn issue_grant_route(
    State(state): State<ControlState>,
    Path(wallet_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<IssueGrantBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let wallet_id = match parse_id(&state.config, trace_id, &wallet_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let Some(body) = body else {
        return Problem::of("invalid-body", "a grant body is required")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };

    // Resolve the scope. `operator` always names the registering operator (a
    // registrar cannot mint a grant for some other operator through this route;
    // cross-operator sharing is the registrar issuing an operator grant for a
    // grantee it explicitly names, which is out of this slice's scope and would
    // be a distinct, audited capability). `account` must name an account the
    // registrar owns.
    let scope = match named_scope(
        &state,
        operator_id,
        &body.scope,
        body.account_id.as_deref(),
        "account_id",
        trace_id,
    )
    .await
    {
        Ok(scope) => scope.of_wallet(operator_id),
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let outcome = match issue_grant(&mut *txn, operator_id, wallet_id, scope).await {
        Ok(Some(o)) => o,
        // The wallet is absent or registered by another operator.
        Ok(None) => return not_found(&state.config, trace_id),
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let (grant_id, issued) = match outcome {
        IssueOutcome::Issued { grant_id } => (grant_id, true),
        IssueOutcome::AlreadyGranted { grant_id } => (grant_id, false),
    };
    if issued {
        if let Err(e) = audit::record(
            &mut *txn,
            &AuditEntry::by(
                &principal,
                trace_id,
                "wallet.grant.issue",
                "wallet_grant",
                grant_id,
            )
            .after(json!({
                "wallet_id": wallet_id,
                "scope": grant_scope_kind(scope),
            })),
        )
        .await
        {
            return engine_error(&state.config, trace_id, &e);
        }
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        created_or_ok(issued),
        trace_id,
        json!({ "grant_id": grant_id, "wallet_id": wallet_id, "issued": issued }),
    )
}

/// `POST /control/v1/wallets/{wallet_id}/grants/{grant_id}/revoke` — revoke a
/// spend grant.
///
/// Only the wallet's registrar may revoke a grant on its own wallet (a grant on a
/// foreign or missing wallet is a 404). Revocation gates NEW picks only; an
/// in-flight submit keys on the wallet id and still settles.
async fn revoke_grant_route(
    State(state): State<ControlState>,
    Path((wallet_id, grant_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let wallet_id = match parse_id(&state.config, trace_id, &wallet_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let grant_id = match parse_id(&state.config, trace_id, &grant_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let outcome = match revoke_grant(&mut *txn, operator_id, wallet_id, grant_id).await {
        Ok(Some(o)) => o,
        Ok(None) => return not_found(&state.config, trace_id),
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let revoked = match outcome {
        RevokeOutcome::Revoked => true,
        RevokeOutcome::AlreadyRevoked => false,
    };
    if revoked {
        if let Err(e) = audit::record(
            &mut *txn,
            &AuditEntry::by(
                &principal,
                trace_id,
                "wallet.grant.revoke",
                "wallet_grant",
                grant_id,
            )
            .before(json!({ "revoked_at": Value::Null }))
            .after(json!({ "wallet_id": wallet_id, "revoked": true })),
        )
        .await
        {
            return engine_error(&state.config, trace_id, &e);
        }
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "grant_id": grant_id, "wallet_id": wallet_id, "revoked": revoked }),
    )
}

// ---------------------------------------------------------------------------
// Storage funding sources.
// ---------------------------------------------------------------------------

/// The canonical persisted backend identifier for a source registration.
///
/// One source per backend per address; the persisted backend is normalized to its
/// canonical hyphen form so credit, grant, and receipt rows never split on a name
/// variant. Config-level aliasing (`direct_arweave`) is the binary's concern; the
/// control wire accepts only the canonical tokens.
fn normalize_backend(raw: &str) -> Option<&'static str> {
    match raw {
        "turbo" => Some("turbo"),
        "direct-arweave" | "direct_arweave" => Some("direct-arweave"),
        "arlocal" => Some("arlocal"),
        _ => None,
    }
}

/// `POST /control/v1/storage/sources` — register a funding source from a keyring
/// Arweave entry.
///
/// Requires the operator ROOT credential. Registration binds a keyring Arweave key
/// to an owning operator, and the keyring is shared across every operator on the
/// instance; an ordinary operator token must not be able to claim a key it merely
/// shares custody of, which would let a second tenant register another tenant's
/// funding address and draw its prepaid winc. Key custody is an instance-level
/// responsibility, so the root decides which operator owns a key. Grants on an
/// already-owned source stay operator-manageable (the owner-only grant routes).
///
/// `address` must be a verified Arweave address the instance physically holds a
/// signer for (the keyring derived it from the JWK at unlock): a row is never
/// written for an address no signer can back, so a source the upload path can never
/// sign is unrepresentable. `scope` is the draw scope the registration confers;
/// omitted, it defaults to the instance's `default_storage_scope`. The resolved
/// scope is auto-issued as a grant, so the common case (register and use) needs no
/// second call. When another source of the operator serves that scope, this one is
/// registered without a grant and the response names the other: that is how a rotation
/// starts, and [`transfer_source_route`] is what moves the uploads over.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterSourceBody {
    label: String,
    backend: String,
    address: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    scope_account_id: Option<String>,
}

async fn register_source_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<RegisterSourceBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_root(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let Some(body) = body else {
        return Problem::of("invalid-body", "a funding source body is required")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };

    let Some(backend) = normalize_backend(&body.backend) else {
        return Problem::of(
            "validation-failed",
            "backend must be turbo, direct-arweave, or arlocal",
        )
        .into_response_with(&state.config.problem_type_base, trace_id);
    };

    // Confirm the instance physically holds a verified signer for this address
    // BEFORE writing a row. The keyring already derived the address from the JWK at
    // unlock, so a match here proves the JWK -> address binding without re-deriving
    // it; an address no signer backs is refused so the upload path can never resolve
    // an unsignable source. The address doubles as the source's key_ref, since the
    // keyring resolves an Arweave signer by address.
    if !state.funding_keys.iter().any(|k| k.address == body.address) {
        return Problem::of(
            "validation-failed",
            "no verified Arweave signing key for this address is held by this instance",
        )
        .into_response_with(&state.config.problem_type_base, trace_id);
    }
    let key_ref = body.address.clone();

    // Resolve the draw scope the registration grants: the body's `scope` when
    // present, else the instance default. An `account` scope must name an account
    // the registrar owns (a cross-operator account grant is forbidden).
    let default = state.config.default_storage_scope.as_str();
    let scope = match named_scope(
        &state,
        operator_id,
        body.scope.as_deref().unwrap_or(default),
        body.scope_account_id.as_deref(),
        "scope_account_id",
        trace_id,
    )
    .await
    {
        Ok(scope) => scope.of_source(operator_id),
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let outcome = match register_source(
        &mut *txn,
        operator_id,
        &body.label,
        backend,
        &body.address,
        &key_ref,
    )
    .await
    {
        Ok(o) => o,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let registered = match outcome {
        RegisterSourceOutcome::Registered(r) => r,
        // The address is already a source under a DIFFERENT operator. A global credit
        // pool cannot be re-registered by a second tenant; the right expression of a
        // shared key is the owner issuing a grant.
        RegisterSourceOutcome::AddressTaken { .. } => {
            return Problem::of(
                "address-already-registered",
                "this address is already registered as a funding source by another operator",
            )
            .into_response_with(&state.config.problem_type_base, trace_id)
        }
    };

    // Auto-grant the resolved scope so the common case (register and use) needs no
    // second call. Idempotent per `(backend, scope subject)`: re-registering an
    // existing source re-asserts the grant rather than duplicating it.
    let (grant_id, serving_source_id) =
        match issue_storage_grant(&mut *txn, operator_id, registered.source_id, scope).await {
            Ok(Some(
                StorageIssueOutcome::Issued { grant_id }
                | StorageIssueOutcome::AlreadyGranted { grant_id },
            )) => (Some(grant_id), Some(registered.source_id)),
            Ok(Some(StorageIssueOutcome::HeldByOwnSource { source_id })) => (None, Some(source_id)),
            // A source that was drained before is renamed, and stays out of service.
            Ok(Some(StorageIssueOutcome::SourceNotActive)) => (None, None),
            // The backend's service default is already held by another operator. The
            // per-backend single-source rule allows exactly one live service grant, so
            // a second operator cannot register a second service default. Report the
            // conflict WITHOUT the foreign grant id (it belongs to another tenant).
            Ok(Some(StorageIssueOutcome::ServiceDefaultHeldByOtherOwner)) => {
                return Problem::of(
                    "address-already-registered",
                    "the service default for this backend is already held by another operator; a backend carries one shared service funding default",
                )
                .into_response_with(&state.config.problem_type_base, trace_id)
            }
            // The source vanished between the register and the grant (a concurrent
            // delete), or its account scope no longer resolves: report it as a transient
            // not-found rather than a half-registered source.
            Ok(None) => return not_found(&state.config, trace_id),
            Err(e) => return engine_error(&state.config, trace_id, &e),
        };

    if let Err(resp) = commit_audited(
        &state,
        trace_id,
        txn,
        &AuditEntry::by(
            &principal,
            trace_id,
            "storage.register",
            "storage_funding_source",
            registered.source_id,
        )
        .after(json!({
            "label": body.label,
            "backend": backend,
            "address": body.address,
            "inserted": registered.inserted,
            "scope": storage_grant_scope_kind(scope),
            "grant_id": grant_id,
        })),
    )
    .await
    {
        return resp;
    }

    json_response(
        created_or_ok(registered.inserted),
        trace_id,
        json!({
            "source_id": registered.source_id,
            "created": registered.inserted,
            "grant_id": grant_id,
            "serving_source_id": serving_source_id,
        }),
    )
}

/// The wire token a [`StorageGrantScope`] records on its audit row.
fn storage_grant_scope_kind(scope: StorageGrantScope) -> &'static str {
    match scope {
        StorageGrantScope::Service => "service",
        StorageGrantScope::Operator { .. } => "operator",
        StorageGrantScope::Account { .. } => "account",
    }
}

/// `GET /control/v1/storage/sources` — list the operator's funding sources with
/// their cached credit diagnostics and a low-credit flag.
async fn list_sources_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Params(params): Params<ListParams>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let page = match params.page(&state.config, trace_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };

    let sources = match list_sources(&state.pool, operator_id, page).await {
        Ok(s) => s,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let page = sources.map(|s| {
        json!({
            "source_id": s.source_id,
            "operator_id": s.owner_operator_id,
            "label": s.label,
            "backend": s.backend,
            "arweave_address": s.arweave_address,
            "status": s.status.as_str(),
            "live_grants": s.live_grants,
            "unsettled_uploads": s.unsettled_uploads,
            "winc_balance": s.winc_balance.map(|w| w.to_string()),
            "fundable_bytes": s.fundable_bytes,
            "last_reconciled_at": s.last_reconciled_at,
            "last_error": s.last_error,
            // The cached balance is stale when a refresh failed; surface it so an
            // operator does not read an unreconciled or errored balance as fresh.
            "stale": s.last_error.is_some() || s.last_reconciled_at.is_none(),
        })
    });
    page_envelope(trace_id, page)
}

/// `POST /control/v1/storage/sources/{source_id}/drain` — transition active ->
/// draining (take no new charges; in-flight uploads settle by source id).
async fn drain_source_route(
    State(state): State<ControlState>,
    Path(source_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<ReasonBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let source_id = match parse_id(&state.config, trace_id, &source_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let reason = body.and_then(|b| b.reason);

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let change = match begin_draining_source(&mut *txn, operator_id, source_id).await {
        Ok(c) => c,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let (changed, status) = match change {
        DrainOutcome::NotFound => return not_found(&state.config, trace_id),
        DrainOutcome::InUse => {
            return Problem::of(
                "source-in-use",
                "uploads draw from this source; transfer its grants to another source first, or revoke them",
            )
            .into_response_with(&state.config.problem_type_base, trace_id)
        }
        DrainOutcome::Drained => {
            let to = SourceStatus::Draining;
            if let Err(e) = audit::record(
                &mut *txn,
                &AuditEntry::by(&principal, trace_id, "storage.drain", "storage_funding_source", source_id).before(json!({ "status": SourceStatus::Active.as_str() })).after(json!({ "status": to.as_str(), "reason": reason })),
            )
            .await
            {
                return engine_error(&state.config, trace_id, &e);
            }
            (true, to)
        }
        DrainOutcome::Unchanged { status } => (false, status),
    };
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "source_id": source_id, "status": status.as_str(), "changed": changed }),
    )
}

/// `POST /control/v1/storage/sources/{source_id}/transfer` — move the uploads that draw from
/// this source to another one: all its live grants, at once.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferSourceBody {
    to_source_id: String,
}

async fn transfer_source_route(
    State(state): State<ControlState>,
    Path(source_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<TransferSourceBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let source_id = match parse_id(&state.config, trace_id, &source_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let refused = |code: &str, detail: &str| {
        Problem::of(code, detail).into_response_with(&state.config.problem_type_base, trace_id)
    };
    let Some(body) = body else {
        return refused("invalid-body", "a body with to_source_id is required");
    };
    let to_source_id = match parse_id(&state.config, trace_id, &body.to_source_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let grants = match transfer_grants(&mut *txn, operator_id, source_id, to_source_id).await {
        Ok(Some(TransferOutcome::Transferred { grants })) => grants,
        Ok(Some(TransferOutcome::TargetNotActive)) => {
            return refused(
                "source-not-active",
                "the source to transfer to is draining or retired",
            )
        }
        Ok(Some(TransferOutcome::Incompatible)) => {
            return refused(
                "validation-failed",
                "to_source_id must name another source of the same backend",
            )
        }
        Ok(None) => return not_found(&state.config, trace_id),
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    if grants > 0 {
        if let Err(e) = audit::record(
            &mut *txn,
            &AuditEntry::by(
                &principal,
                trace_id,
                "storage.transfer",
                "storage_funding_source",
                source_id,
            )
            .after(json!({ "to_source_id": to_source_id, "grants": grants })),
        )
        .await
        {
            return engine_error(&state.config, trace_id, &e);
        }
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "source_id": source_id, "to_source_id": to_source_id, "grants": grants }),
    )
}

/// `POST /control/v1/storage/sources/{source_id}/grants` — issue a draw grant.
///
/// Only the source's owner may grant on it (a foreign or missing source is a 404, no
/// cross-tenant existence oracle). The `scope` is `service` (every account),
/// `operator` (the registrar), or `account` (a named account the registrar owns).
/// Issuing is idempotent. A scope that another source serves is a conflict.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueSourceGrantBody {
    scope: String,
    #[serde(default)]
    account_id: Option<String>,
}

async fn issue_source_grant_route(
    State(state): State<ControlState>,
    Path(source_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<IssueSourceGrantBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let source_id = match parse_id(&state.config, trace_id, &source_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let Some(body) = body else {
        return Problem::of("invalid-body", "a grant body is required")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };

    // Resolve the scope. `operator` always names the registering operator (a
    // registrar cannot mint a grant for some other operator through this route).
    // `account` must name an account the registrar owns; the engine `issue_grant`
    // re-checks ownership, so this is a fast pre-check, not the only gate.
    let scope = match named_scope(
        &state,
        operator_id,
        &body.scope,
        body.account_id.as_deref(),
        "account_id",
        trace_id,
    )
    .await
    {
        Ok(scope) => scope.of_source(operator_id),
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let outcome = match issue_storage_grant(&mut *txn, operator_id, source_id, scope).await {
        Ok(Some(o)) => o,
        // The source is absent or owned by another operator.
        Ok(None) => return not_found(&state.config, trace_id),
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let (grant_id, issued) = match outcome {
        StorageIssueOutcome::Issued { grant_id } => (grant_id, true),
        StorageIssueOutcome::AlreadyGranted { grant_id } => (grant_id, false),
        StorageIssueOutcome::HeldByOwnSource { source_id } => {
            return Problem::of(
                "grant-held-by-another-source",
                format!("source {source_id} serves this scope; transfer its grants or revoke this one there"),
            )
            .into_response_with(&state.config.problem_type_base, trace_id)
        }
        StorageIssueOutcome::SourceNotActive => {
            return Problem::of("source-not-active", "the source is draining or retired")
                .into_response_with(&state.config.problem_type_base, trace_id)
        }
        // The backend's service default is already held by another operator. The
        // single-source rule allows exactly one live service grant per backend;
        // report the conflict WITHOUT the foreign grant id (it belongs to another
        // tenant), never the caller's AlreadyGranted carrying a leaked id.
        StorageIssueOutcome::ServiceDefaultHeldByOtherOwner => {
            return Problem::of(
                "address-already-registered",
                "the service default for this backend is already held by another operator; a backend carries one shared service funding default",
            )
            .into_response_with(&state.config.problem_type_base, trace_id)
        }
    };
    if issued {
        if let Err(e) = audit::record(
            &mut *txn,
            &AuditEntry::by(
                &principal,
                trace_id,
                "storage.grant",
                "storage_grant",
                grant_id,
            )
            .after(json!({
                "source_id": source_id,
                "scope": storage_grant_scope_kind(scope),
            })),
        )
        .await
        {
            return engine_error(&state.config, trace_id, &e);
        }
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        created_or_ok(issued),
        trace_id,
        json!({ "grant_id": grant_id, "source_id": source_id, "issued": issued }),
    )
}

/// `POST /control/v1/storage/sources/{source_id}/grants/{grant_id}/revoke` —
/// revoke a draw grant.
///
/// A soft revoke (it sets `revoked_at` and is idempotent, not a resource delete),
/// so it mirrors the wallet grant-revoke verb and shape: `POST .../revoke`
/// returning `200 { grant_id, source_id, revoked }`. Only the source's owner may
/// revoke a grant on its own source (a grant on a foreign or missing source is a
/// 404). Revocation gates NEW charges only; an in-flight upload settles by
/// `funding_source_id` and is never stranded.
async fn revoke_source_grant_route(
    State(state): State<ControlState>,
    Path((source_id, grant_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let source_id = match parse_id(&state.config, trace_id, &source_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let grant_id = match parse_id(&state.config, trace_id, &grant_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let outcome = match revoke_storage_grant(&mut *txn, operator_id, source_id, grant_id).await {
        Ok(Some(o)) => o,
        Ok(None) => return not_found(&state.config, trace_id),
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let revoked = match outcome {
        StorageRevokeOutcome::Revoked => true,
        StorageRevokeOutcome::AlreadyRevoked => false,
    };
    if revoked {
        if let Err(e) = audit::record(
            &mut *txn,
            &AuditEntry::by(
                &principal,
                trace_id,
                "storage.revoke",
                "storage_grant",
                grant_id,
            )
            .before(json!({ "revoked_at": Value::Null }))
            .after(json!({ "source_id": source_id, "revoked": true })),
        )
        .await
        {
            return engine_error(&state.config, trace_id, &e);
        }
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "grant_id": grant_id, "source_id": source_id, "revoked": revoked }),
    )
}

/// `GET /control/v1/storage/funding` — the aggregate funding status across the
/// operator's sources: total believed winc, total fundable bytes, and a low-credit
/// roll-up.
///
/// This is the visibility surface the per-source list rolls up: it sums the cached
/// believed winc across every source the operator owns, sums the provider-reported
/// fundable bytes where present, and flags whether any source is stale (no reconcile
/// or a refresh error). It reads only cached rows; no provider call is made.
async fn storage_funding_route(State(state): State<ControlState>, headers: HeaderMap) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();

    // Aggregate across every source the operator owns (not just `active`: a draining
    // source still carries credit an operator must see), over the cached rows.
    let sources = match list_all_sources(&state.pool, operator_id).await {
        Ok(s) => s,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };

    let mut total_winc = rust_decimal::Decimal::ZERO;
    let mut total_fundable_bytes: i64 = 0;
    let mut source_count: usize = 0;
    let mut stale_count: usize = 0;
    for s in &sources {
        source_count += 1;
        if let Some(w) = s.winc_balance {
            total_winc += w;
        }
        if let Some(b) = s.fundable_bytes {
            total_fundable_bytes = total_fundable_bytes.saturating_add(b);
        }
        if s.last_error.is_some() || s.last_reconciled_at.is_none() {
            stale_count += 1;
        }
    }

    json_response(
        StatusCode::OK,
        trace_id,
        json!({
            "source_count": source_count,
            "total_winc_balance": total_winc.to_string(),
            "total_fundable_bytes": total_fundable_bytes,
            "stale_source_count": stale_count,
        }),
    )
}

// ---------------------------------------------------------------------------
// The storage funding console: live operator balances + the AR -> credit top-up.
// ---------------------------------------------------------------------------

/// The machine-readable reason a Turbo-rail feature is unavailable on this
/// deployment: the configured backend has no payment service (ArLocal / direct
/// Arweave), so there is no winc balance to read and nothing to top up.
const TURBO_NOT_ACTIVE: &str = "turbo-not-active";

/// The machine-readable reason the funding console is empty: the deployment
/// configures no `[storage]` at all (a hash-only gateway).
const STORAGE_NOT_CONFIGURED: &str = "storage-not-configured";

/// The machine-readable reason a top-up cannot be issued yet: the operator owns
/// no active funding source on this backend.
const NO_FUNDING_SOURCE: &str = "no-funding-source";

/// How many recent top-ups the operator-balance response carries.
const RECENT_TOPUP_LIMIT: i64 = 10;

/// `GET /control/v1/storage/operator-balance` — the operator's live storage
/// funding position: for every funding wallet, the on-chain AR balance read from
/// the configured Arweave node and (on the Turbo backend) the live prepaid winc
/// balance read from the payment service, plus the cached reconcile diagnostics
/// and the recent top-ups.
///
/// Unlike every quote-path read, this is a LIVE provider read by design: it backs
/// an explicit operator refresh in an admin console, not request-path traffic.
/// The wallets listed are the operator's own sources on the configured backend,
/// plus any keyring funding key no source row claims yet (so a fresh deployment
/// sees the address derived from its JWK before bootstrap). A key claimed by
/// ANOTHER operator's source is omitted entirely — the shared keyring must not
/// become a cross-tenant balance oracle.
///
/// Degrades gracefully rather than erroring: a deployment with no `[storage]`
/// reports `storage_configured: false`; a backend with no payment service marks
/// the Turbo fields unavailable with the machine-readable reason
/// `turbo-not-active`; an unreachable provider lands as a per-field error string
/// while the rest of the response still serves.
async fn storage_operator_balance_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();

    // The recent conversions are pure database rows, served regardless of the
    // storage configuration (the journal outlives a config change).
    let recent =
        match list_operator_topups(&state.pool, operator_id, Page::first(RECENT_TOPUP_LIMIT)).await
        {
            Ok(rows) => rows,
            Err(e) => return engine_error(&state.config, trace_id, &e),
        };
    let recent_json: Vec<Value> = recent.rows.iter().map(topup_json).collect();

    let Some(storage) = state.storage.clone() else {
        return json_response(
            StatusCode::OK,
            trace_id,
            json!({
                "storage_configured": false,
                "backend": Value::Null,
                "fetched_at": chrono::Utc::now(),
                "wallets": [],
                "top_up": { "enabled": false, "reason": STORAGE_NOT_CONFIGURED },
                "recent_top_ups": recent_json,
            }),
        );
    };

    // The operator's own sources on this deployment's backend, with their cached
    // reconcile diagnostics.
    let sources = match list_all_sources(&state.pool, operator_id).await {
        Ok(s) => s,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let sources: Vec<SourceSummary> = sources
        .into_iter()
        .filter(|s| s.backend == storage.backend)
        .collect();

    // Keyring funding keys no source row claims on this backend: visible so a
    // fresh deployment sees its JWK-derived address before bootstrap. Keys
    // claimed by another operator are excluded (no cross-tenant balance oracle).
    let claimed: Vec<String> = match sqlx::query_scalar(
        "SELECT arweave_address FROM cw_core.storage_funding_source WHERE backend = $1",
    )
    .bind(&storage.backend)
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let unclaimed_keys: Vec<_> = state
        .funding_keys
        .iter()
        .filter(|k| !claimed.contains(&k.address))
        .cloned()
        .collect();

    let node = match ArweaveNodeClient::new(storage.node_url.clone()) {
        Ok(node) => node,
        Err(e) => {
            return engine_error(
                &state.config,
                trace_id,
                &crate::Error::Config(e.to_string()),
            )
        }
    };
    let winc_provider = match &storage.payment_url {
        Some(url) => match TurboWincProvider::new(url.clone()) {
            Ok(p) => Some(p),
            Err(e) => {
                return engine_error(
                    &state.config,
                    trace_id,
                    &crate::Error::Config(e.to_string()),
                )
            }
        },
        None => None,
    };

    let mut wallets: Vec<Value> = Vec::new();
    for entry in sources
        .iter()
        .map(|s| (s.arweave_address.clone(), Some(s)))
        .chain(unclaimed_keys.iter().map(|k| (k.address.clone(), None)))
    {
        let (address, source) = entry;
        let key_label = state
            .funding_keys
            .iter()
            .find(|k| k.address == address)
            .map(|k| k.label.clone());

        // The live on-chain AR balance. An unreachable node lands as a per-field
        // error so the rest of the console still renders.
        let (ar_balance, ar_error) = match node.wallet_balance_winston(&address).await {
            Ok(winston) => (Some(winston.to_string()), None),
            Err(e) => (None, Some(e.to_string())),
        };

        // The live prepaid winc balance, only meaningful on a payment-service
        // backend; otherwise unavailable with the machine-readable reason.
        let turbo = match &winc_provider {
            Some(provider) => match provider.get_winc_balance(&address).await {
                Ok(balance) => json!({
                    "available": true,
                    "winc": balance.winc.to_string(),
                    "fundable_bytes": balance.price.bytes_for(balance.winc),
                }),
                Err(e) => json!({
                    "available": false,
                    "reason": "provider-unavailable",
                    "detail": e.to_string(),
                }),
            },
            None => json!({ "available": false, "reason": TURBO_NOT_ACTIVE }),
        };

        wallets.push(json!({
            "arweave_address": address,
            "key_label": key_label,
            "key_held": key_label.is_some(),
            "source": source.map(|s| json!({
                "source_id": s.source_id,
                "label": s.label,
                "status": s.status.as_str(),
                "winc_balance": s.winc_balance.map(|w| w.to_string()),
                "fundable_bytes": s.fundable_bytes,
                "last_reconciled_at": s.last_reconciled_at,
                "last_error": s.last_error,
            })),
            "ar_balance_winston": ar_balance,
            "ar_balance_error": ar_error,
            "turbo": turbo,
        }));
    }

    // Whether a top-up can be issued right now, with the blocking reason when
    // not, so the console renders the disabled state without re-deriving it.
    let has_active_source = sources
        .iter()
        .any(|s| s.status == crate::storage::SourceStatus::Active);
    let top_up = if storage.payment_url.is_none() {
        json!({ "enabled": false, "reason": TURBO_NOT_ACTIVE })
    } else if !has_active_source {
        json!({ "enabled": false, "reason": NO_FUNDING_SOURCE })
    } else {
        json!({ "enabled": true })
    };

    json_response(
        StatusCode::OK,
        trace_id,
        json!({
            "storage_configured": true,
            "backend": storage.backend,
            "fetched_at": chrono::Utc::now(),
            "wallets": wallets,
            "top_up": top_up,
            "recent_top_ups": recent_json,
        }),
    )
}

/// `POST /control/v1/storage/top-up` — convert AR from the operator's funding
/// wallet into prepaid provider credits.
///
/// Body: `{ "ar_amount_winston": "<decimal string>", "idempotency_key":
/// "<string>", "funding_source_id": "<uuid>" }`, the source optional when the
/// operator owns exactly one active source on the backend. The amount is a
/// STRING because winston amounts overflow a JSON-safe integer; a JSON integer
/// is accepted for small values.
///
/// The idempotency key is REQUIRED: the conversion is an irreversible
/// fund movement, so a create whose response is lost must be retryable
/// without signing a second transfer. A repeat call with the same key (and
/// the same source + amount) replays the existing conversion — converged
/// forward, never re-signed — as a 200; only a genuinely new key signs and
/// returns 201. Reusing a key with a different source or amount is refused.
///
/// Owner-only: the source must be owned by the calling operator and `active`
/// (a top-up spends the wallet behind the source, which no draw grant
/// entitles). The conversion is irreversible, so the route never retries a
/// failure by re-signing; a failed broadcast/registration is recorded on the
/// returned record and retried forward via the register route.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TopUpBody {
    ar_amount_winston: Value,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    funding_source_id: Option<String>,
}

async fn storage_topup_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<TopUpBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let Some(body) = body else {
        return Problem::of("invalid-body", "a top-up body is required")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };

    let (storage, node, payment) = match turbo_rail(&state, trace_id) {
        Ok(rail) => rail,
        Err(resp) => return resp,
    };

    let Some(amount) = parse_winston_amount(&body.ar_amount_winston) else {
        return Problem::of(
            "validation-failed",
            "ar_amount_winston must be a positive winston amount (as a decimal string)",
        )
        .into_response_with(&state.config.problem_type_base, trace_id);
    };

    // The conversion is irreversible, so the create is idempotent on a
    // REQUIRED caller-supplied key — a lost response is retried with the same
    // key and replays the journalled conversion instead of signing again.
    let idempotency_key = match body.idempotency_key.as_deref() {
        Some(key)
            if !key.trim().is_empty() && key.len() <= crate::storage::MAX_IDEMPOTENCY_KEY_LEN =>
        {
            key
        }
        _ => {
            return Problem::of(
                "validation-failed",
                "idempotency_key is required: a non-empty string (at most 200 characters) \
                 naming this conversion, so a retry replays it instead of signing a second \
                 irreversible transfer",
            )
            .into_response_with(&state.config.problem_type_base, trace_id)
        }
    };

    // Resolve the source being funded: the named one, or the operator's single
    // active source on this backend when unambiguous.
    let sources = match list_all_sources(&state.pool, operator_id).await {
        Ok(s) => s,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let source_id = match body.funding_source_id.as_deref() {
        Some(raw) => {
            let id = match parse_id(&state.config, trace_id, raw) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
            // The transfer goes to the provider of this backend, which would not credit it to a
            // source of another one.
            let foreign = |s: &&SourceSummary| s.source_id == id && s.backend != storage.backend;
            if let Some(source) = sources.iter().find(foreign) {
                return Problem::of(
                    "validation-failed",
                    format!(
                        "the funding source is on {}, and a top-up buys credits of {}",
                        source.backend, storage.backend
                    ),
                )
                .into_response_with(&state.config.problem_type_base, trace_id);
            }
            id
        }
        None => {
            let mut active = sources.into_iter().filter(|s| {
                s.backend == storage.backend && s.status == crate::storage::SourceStatus::Active
            });
            match (active.next(), active.next()) {
                (Some(only), None) => only.source_id,
                (None, _) => {
                    return Problem::of(
                        NO_FUNDING_SOURCE,
                        "the operator owns no active funding source on this backend",
                    )
                    .into_response_with(&state.config.problem_type_base, trace_id)
                }
                (Some(_), Some(_)) => {
                    return Problem::of(
                        "validation-failed",
                        "the operator owns several active funding sources; name one as funding_source_id",
                    )
                    .into_response_with(&state.config.problem_type_base, trace_id)
                }
            }
        }
    };

    // The owner-only capability: a missing, foreign, or non-active source is a
    // 404 (no cross-tenant existence oracle).
    let funding = match authorize_owner_topup(&state.pool, operator_id, source_id).await {
        Ok(Some(funding)) => funding,
        Ok(None) => return not_found(&state.config, trace_id),
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };

    let start = match start_topup(
        &state.pool,
        &storage.keyring,
        &node,
        &payment,
        &funding,
        operator_id,
        amount,
        idempotency_key,
    )
    .await
    {
        Ok(start) => start,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };

    // One conversion, one `storage.topup` audit row, written with the transfer before it is
    // sent: a same-key replay is its own action, so the trail counts real transfers exactly.
    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let (topup, created) = match start {
        TopUpStart::Known(topup) => (topup, false),
        TopUpStart::Signed(signed) => match signed.record(&mut txn).await {
            Ok(recorded) => recorded,
            Err(e) => return engine_error(&state.config, trace_id, &e),
        },
    };
    let entry = |action| AuditEntry::by(&principal, trace_id, action, "storage_topup", topup.id);
    let entry = if created {
        entry("storage.topup").after(topup_json(&topup))
    } else {
        entry("storage.topup_replay").before(topup_json(&topup))
    };
    if let Err(resp) = commit_audited(&state, trace_id, txn, &entry).await {
        return resp;
    }

    match advance_topup(&state.pool, &node, &payment, topup).await {
        Ok(topup) => json_response(created_or_ok(created), trace_id, topup_json(&topup)),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

/// `GET /control/v1/storage/top-ups` — the operator's conversion journal,
/// newest-first.
async fn list_storage_topups_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Params(params): Params<ListParams>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let page = match params.page(&state.config, trace_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };

    match list_operator_topups(&state.pool, operator_id, page).await {
        Ok(topups) => page_envelope(trace_id, topups.map(|topup| topup_json(&topup))),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

/// `POST /control/v1/storage/top-ups/{topup_id}/register` — retry an unfinished
/// top-up FORWARD: re-broadcast the persisted, byte-identical transfer when its
/// broadcast is unconfirmed, then re-register the same transaction id with the
/// payment service. Never re-signs (a re-sign would mint a second transfer and
/// move the funds twice). Idempotent for an already-registered top-up.
async fn register_storage_topup_route(
    State(state): State<ControlState>,
    Path(topup_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let topup_id = match parse_id(&state.config, trace_id, &topup_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let (_storage, node, payment) = match turbo_rail(&state, trace_id) {
        Ok(rail) => rail,
        Err(resp) => return resp,
    };

    let topup = match load_topup_for_operator(&state.pool, operator_id, topup_id).await {
        Ok(Some(topup)) => topup,
        Ok(None) => return not_found(&state.config, trace_id),
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let entry = AuditEntry::by(
        &principal,
        trace_id,
        "storage.topup_register",
        "storage_topup",
        topup.id,
    )
    .before(topup_json(&topup));
    if let Err(resp) = commit_audited(&state, trace_id, txn, &entry).await {
        return resp;
    }

    match advance_topup(&state.pool, &node, &payment, topup).await {
        Ok(topup) => json_response(StatusCode::OK, trace_id, topup_json(&topup)),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

/// Resolve the Turbo token-funding rail (the storage seam plus its node and
/// payment clients), or the ready problem response when the deployment cannot
/// top up: no `[storage]` at all, or a backend with no payment service.
#[allow(clippy::result_large_err)]
fn turbo_rail(
    state: &ControlState,
    trace_id: Uuid,
) -> std::result::Result<(ControlStorage, ArweaveNodeClient, TurboPaymentClient), Response> {
    let base = &state.config.problem_type_base;
    let Some(storage) = state.storage.clone() else {
        return Err(Problem::of(
            STORAGE_NOT_CONFIGURED,
            "this deployment configures no content storage",
        )
        .into_response_with(base, trace_id));
    };
    let Some(payment_url) = storage.payment_url.clone() else {
        return Err(Problem::of(
            TURBO_NOT_ACTIVE,
            "the configured storage backend has no payment service, so prepaid credits cannot be topped up",
        )
        .into_response_with(base, trace_id));
    };
    let node = ArweaveNodeClient::new(storage.node_url.clone()).map_err(|e| {
        engine_error(
            &state.config,
            trace_id,
            &crate::Error::Config(e.to_string()),
        )
    })?;
    let payment = TurboPaymentClient::new(payment_url).map_err(|e| {
        engine_error(
            &state.config,
            trace_id,
            &crate::Error::Config(e.to_string()),
        )
    })?;
    Ok((storage, node, payment))
}

/// Parse the wire `ar_amount_winston` (a decimal string, or a JSON integer for
/// small values) into winston. `None` for anything non-positive or malformed.
fn parse_winston_amount(value: &Value) -> Option<u128> {
    let amount = match value {
        Value::String(s) => s.trim().parse::<u128>().ok()?,
        Value::Number(n) => u128::from(n.as_u64()?),
        _ => return None,
    };
    (amount > 0).then_some(amount)
}

/// The wire projection of one top-up journal row.
fn topup_json(t: &TopUpRecord) -> Value {
    json!({
        "topup_id": t.id,
        "funding_source_id": t.funding_source_id,
        "ar_amount_winston": t.ar_amount_winston.to_string(),
        "fee_winston": t.fee_winston.to_string(),
        "target_address": t.target_address,
        "tx_id": t.tx_id,
        "idempotency_key": t.idempotency_key,
        "status": t.status.as_str(),
        "last_error": t.last_error,
        "registered_winc": t.registered_winc.map(|w| w.to_string()),
        "credited_at": t.credited_at,
        "created_at": t.created_at,
        "updated_at": t.updated_at,
    })
}

// ---------------------------------------------------------------------------
// Chain-provider request usage.
// ---------------------------------------------------------------------------

/// Query parameters for the provider-usage window.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderUsageParams {
    /// How many trailing UTC days to return (today inclusive). Defaults to 7,
    /// clamped to 1..=90.
    days: Option<i64>,
}

/// `GET /control/v1/chain/provider-usage` — the per-day chain-provider request
/// counts the egress gate records.
///
/// Instance-level diagnostics: the chain providers (and their daily quotas) are
/// shared infrastructure, so the rows carry no per-account or per-operator data
/// and any operator on the instance may read them. Each row is one
/// `(provider, network, UTC day)` bucket with the requests issued to the
/// provider and the requests the local egress budget denied. A non-zero denied
/// count means the runaway backstop fired and is itself worth investigating. A
/// pure cached read: no provider is called.
async fn chain_provider_usage_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Params(params): Params<ProviderUsageParams>,
) -> Response {
    let trace_id = new_trace_id();
    if let Err(resp) = authorize_operator(&state, &headers, trace_id).await {
        return resp;
    }

    let days = params.days.unwrap_or(7).clamp(1, 90);
    let rows: Vec<(String, String, chrono::NaiveDate, i64, i64)> = match sqlx::query_as(
        "SELECT provider, network, day, request_count, denied_count \
         FROM cw_core.chain_provider_request_day \
         WHERE day > (now() AT TIME ZONE 'utc')::date - $1::int \
         ORDER BY day DESC, provider, network",
    )
    .bind(days)
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };

    let data: Vec<Value> = rows
        .into_iter()
        .map(|(provider, network, day, request_count, denied_count)| {
            json!({
                "provider": provider,
                "network": network,
                "day": day.to_string(),
                "request_count": request_count,
                "denied_count": denied_count,
            })
        })
        .collect();
    list_envelope(StatusCode::OK, trace_id, data)
}

/// `GET /control/v1/chain/transactions/stuck` — the transactions of the operator's
/// wallets that are not on chain and show no sign of getting there, oldest first.
async fn list_stuck_transactions_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Params(params): Params<ListParams>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let page = match params.page(&state.config, trace_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };
    match list_stuck(&state.pool, operator_id, page).await {
        Ok(stuck) => page_envelope(trace_id, stuck.map(|tx| stuck_transaction_json(&tx))),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

/// The JSON projection of a stuck transaction.
fn stuck_transaction_json(stuck: &StuckTransaction) -> Value {
    json!({
        "attempt_id": stuck.attempt_id,
        "poe_id": stuck.record_id.map(crate::api::ids::encode_poe_id),
        "kind": stuck.kind,
        "status": stuck.status,
        "wallet_id": stuck.wallet_id,
        "tx_hash": hex::encode(&stuck.tx_hash),
        "fee_lovelace": stuck.fee_lovelace,
        "created_at": stuck.created_at.to_rfc3339(),
        "sent_at": stuck.mempool_entered_at.map(|t| t.to_rfc3339()),
        "replacement_pending": stuck.replacement_pending,
    })
}

/// `POST /control/v1/chain/transactions/{attempt_id}/replace` — publish the record of a
/// stuck transaction by another transaction that spends one of the same inputs, so that
/// at most one of the two can land. Moves no money.
async fn replace_transaction_route(
    State(state): State<ControlState>,
    Path(attempt_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<ReasonBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let attempt_id = match parse_id(&state.config, trace_id, &attempt_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let reason = body.and_then(|b| b.reason);

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let refused = |detail: &str| {
        Problem::of("transaction-not-replaceable", detail)
            .into_response_with(&state.config.problem_type_base, trace_id)
    };
    let poe_id = match replace_stuck_in_tx(&mut txn, operator_id, attempt_id).await {
        Ok(ReplaceOutcome::Enqueued { record_id }) => crate::api::ids::encode_poe_id(record_id),
        Ok(ReplaceOutcome::AlreadyPending) => {
            return refused("a replacement of this transaction has been asked for already")
        }
        Ok(ReplaceOutcome::NoRecord) => {
            return refused("this transaction splits the wallet's funds and publishes no record")
        }
        Ok(ReplaceOutcome::NotStuck) => {
            return refused("no stuck transaction of your wallets has this id")
        }
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    if let Err(e) = audit::record(
        &mut *txn,
        &AuditEntry::by(
            &principal,
            trace_id,
            "transaction.replace",
            "chain_attempt",
            attempt_id,
        )
        .after(json!({ "poe_id": poe_id, "reason": reason })),
    )
    .await
    {
        return engine_error(&state.config, trace_id, &e);
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        StatusCode::ACCEPTED,
        trace_id,
        json!({ "attempt_id": attempt_id, "poe_id": poe_id, "replacement_pending": true }),
    )
}

// ---------------------------------------------------------------------------
// Unsettled uploads.
// ---------------------------------------------------------------------------

/// `GET /control/v1/storage/uploads/unsettled` — the uploads of the operator's accounts that
/// are neither stored nor given up on, oldest first.
async fn list_unsettled_uploads_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Params(params): Params<ListParams>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let page = match params.page(&state.config, trace_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };
    match list_unsettled(&state.pool, operator_id, page).await {
        Ok(unsettled) => page_envelope(
            trace_id,
            unsettled.map(|upload| unsettled_upload_json(&upload)),
        ),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

/// The JSON projection of an unsettled upload.
fn unsettled_upload_json(upload: &UnsettledUpload) -> Value {
    json!({
        "attempt_id": upload.attempt_id,
        "account_id": upload.account_id,
        "backend": upload.backend,
        "sha256": hex::encode(&upload.sha256),
        "bytes": upload.bytes,
        "held_usd_micros": upload.held_usd_micros,
        "data_item_id": upload.data_item_id,
        "created_at": upload.created_at.to_rfc3339(),
        "sending": upload.sending,
        "sends": upload.sends,
        "next_send_at": upload.next_send_at.map(|t| t.to_rfc3339()),
        "last_error": upload.last_error,
    })
}

/// `POST /control/v1/storage/uploads/{attempt_id}/close` — end an unsettled upload and return
/// what was held for it.
async fn close_upload_route(
    State(state): State<ControlState>,
    Path(attempt_id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<ReasonBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let attempt_id = match parse_id(&state.config, trace_id, &attempt_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let reason = body.and_then(|b| b.reason);

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let refused = |detail: &str| {
        Problem::of("upload-not-closable", detail)
            .into_response_with(&state.config.problem_type_base, trace_id)
    };
    let returned_usd_micros = match close_unsettled(&mut txn, operator_id, attempt_id).await {
        Ok(CloseOutcome::Closed {
            returned_usd_micros,
        }) => returned_usd_micros,
        Ok(CloseOutcome::Sending) => {
            return refused("the content is being sent right now and may be stored any moment")
        }
        Ok(CloseOutcome::NotUnsettled) => {
            return refused("no unsettled upload of your accounts has this id")
        }
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    if let Err(e) = audit::record(
        &mut *txn,
        &AuditEntry::by(
            &principal,
            trace_id,
            "upload.close",
            "storage_upload_attempt",
            attempt_id,
        )
        .after(json!({ "returned_usd_micros": returned_usd_micros, "reason": reason })),
    )
    .await
    {
        return engine_error(&state.config, trace_id, &e);
    }
    if let Err(e) = txn.commit().await {
        return engine_error(&state.config, trace_id, &e.into());
    }
    json_response(
        StatusCode::OK,
        trace_id,
        json!({ "attempt_id": attempt_id, "returned_usd_micros": returned_usd_micros }),
    )
}

// ---------------------------------------------------------------------------
// Live FX snapshot.
// ---------------------------------------------------------------------------

/// The number of bytes in a mebibyte, the unit the per-MiB storage price is shown
/// in: a per-byte price is too small to read, while a per-MiB price lands in the
/// human-legible cents-to-dollars range.
const BYTES_PER_MIB: i64 = 1_048_576;

/// `GET /control/v1/pricing/fx` — the live FX snapshot the gateway prices every
/// publish from, plus how fresh it is.
///
/// Surfaces the newest `cw_core.fx_rate` row (the FX refresh loop is the only
/// writer), or the rates that the configuration of a test network fixes, so an operator can see the conversion rates a quote is built on and
/// catch a stale or wrong oracle BEFORE it mis-prices users. The staleness verdict
/// uses the SAME freshness ceiling the live pricing seam refuses a quote past, so
/// the console and the quote path agree on when a snapshot has gone stale.
///
/// A pure cached-row read: no provider or network call is made (the refresh loop is
/// the only oracle caller). When no snapshot exists yet (cold start, before the
/// refresh loop has written its first row) the response reports `available: false`
/// with `stale: true` rather than erroring — the absence is itself the operator
/// signal that pricing is not yet live.
async fn pricing_fx_route(State(state): State<ControlState>, headers: HeaderMap) -> Response {
    let trace_id = new_trace_id();
    if let Err(resp) = authorize_operator(&state, &headers, trace_id).await {
        return resp;
    }

    let ceiling = state.config.fx_freshness_ceiling_seconds;
    let margin_pct = state.config.operator_default_margin_pct;

    // What the configuration fixes holds now. Else it is the newest snapshot, or none on a
    // cold start before the refresh loop has written its first row. A pure cached read; no
    // oracle is consulted.
    let row: Option<(i64, i64, chrono::DateTime<chrono::Utc>, String)> =
        if let Some(fixed) = &state.config.fixed_rates {
            let source = fixed.source.clone();
            let (ada, ar) = (fixed.ada_usd_micros, fixed.ar_usd_per_byte_femto);
            Some((ada, ar, chrono::Utc::now(), source))
        } else {
            match sqlx::query_as(
                "SELECT ada_usd_micros, ar_usd_per_byte_femto, fetched_at, source \
                 FROM cw_core.fx_rate ORDER BY id DESC LIMIT 1",
            )
            .fetch_optional(&state.pool)
            .await
            {
                Ok(row) => row,
                Err(e) => return engine_error(&state.config, trace_id, &e.into()),
            }
        };

    let Some((ada_usd_micros, ar_usd_per_byte_femto, fetched_at, source)) = row else {
        // No snapshot yet: report unavailable rather than 500. The absence is the
        // operator signal that live pricing has not started; treat it as maximally
        // stale so the console flags it red.
        return json_response(
            StatusCode::OK,
            trace_id,
            json!({
                "available": false,
                "stale": true,
                "freshness_ceiling_seconds": ceiling,
                "operator_default_margin_pct": margin_pct.to_string(),
            }),
        );
    };

    // The age of the snapshot, clamped at zero so a clock skew never reports a
    // negative age. The staleness verdict uses the same ceiling the quote path
    // refuses past, so the console and the pricing seam agree.
    let age_seconds = (chrono::Utc::now() - fetched_at).num_seconds().max(0);
    let stale = age_seconds > ceiling;

    // The per-MiB storage price, derived from the stored femto-per-byte value
    // (USD x 1e15 per byte): femto * BYTES_PER_MIB / 1e15. Computed in Decimal so the
    // displayed dollar figure is exact, not float-rounded. Formatted to six decimal
    // places — enough to show a sub-cent per-MiB storage price without trailing noise.
    let ar_usd_per_mib = (rust_decimal::Decimal::from(ar_usd_per_byte_femto)
        * rust_decimal::Decimal::from(BYTES_PER_MIB)
        / rust_decimal::Decimal::from(1_000_000_000_000_000_i64))
    .round_dp(6)
    .to_string();

    json_response(
        StatusCode::OK,
        trace_id,
        json!({
            "available": true,
            "ada_usd_micros": ada_usd_micros,
            "ar_usd_per_byte_femto": ar_usd_per_byte_femto,
            "ar_usd_per_mib": ar_usd_per_mib,
            "fetched_at": fetched_at,
            "age_seconds": age_seconds,
            "source": source,
            "freshness_ceiling_seconds": ceiling,
            "stale": stale,
            "operator_default_margin_pct": margin_pct.to_string(),
        }),
    )
}

// ---------------------------------------------------------------------------
// Webhook health.
// ---------------------------------------------------------------------------

/// `GET /control/v1/webhooks/health` — the per-endpoint webhook health summary
/// across every subscription under the operator.
///
/// Operator-scoped: it covers the operator's own firehose subscriptions and every
/// account-scoped subscription under an account the operator owns. For each it
/// surfaces the failure population (dead/pending deliveries, the oldest pending
/// instants, the auto-disable accumulator, the last success) so a degrading or dead
/// endpoint is observable without scanning its deliveries list. A read of the live
/// `webhook_health` view: no delivery is attempted.
async fn webhook_health_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Params(params): Params<ListParams>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let page = match params.page(&state.config, trace_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };

    let summaries = match queries::webhook_health(&state.pool, operator_id, page).await {
        Ok(s) => s,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let page = summaries.map(|h| {
        json!({
            "endpoint_id": h.endpoint_id,
            "scope_kind": h.scope_kind,
            "status": h.status,
            "consecutive_failures": h.consecutive_failures,
            "last_success_at": h.last_success_at,
            "dead_deliveries": h.dead_deliveries,
            "pending_deliveries": h.pending_deliveries,
            "oldest_pending_due": h.oldest_pending_due,
            "oldest_pending_at": h.oldest_pending_at,
        })
    });
    page_envelope(trace_id, page)
}

// ---------------------------------------------------------------------------
// Webhook firehose (operator-scoped subscriptions).
// ---------------------------------------------------------------------------

/// The default page size for the operator deliveries list.
const DEFAULT_DELIVERY_LIMIT: i64 = 50;

/// The maximum page size a caller may request for the deliveries list.
const MAX_DELIVERY_LIMIT: i64 = 200;

/// Resolve the webhook seam or return the feature-unavailable problem.
///
/// A deployment that has not enabled webhooks (no secret-wrap data key) leaves the
/// seam `None`; the operator firehose routes then report `webhooks-disabled` rather
/// than minting a secret they cannot seal. Mirrors the data plane's gate so both
/// arms behave identically when webhooks are off.
#[allow(clippy::result_large_err)]
fn require_webhook(
    state: &ControlState,
    trace_id: Uuid,
) -> std::result::Result<&WebhookState, Response> {
    state.webhook.as_ref().ok_or_else(|| {
        Problem::of(
            "webhooks-disabled",
            "webhook subscriptions are not enabled on this deployment",
        )
        .into_response_with(&state.config.problem_type_base, trace_id)
    })
}

/// The query parameters of the operator deliveries list (page size only).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveryListParams {
    limit: Option<i64>,
    cursor: Option<String>,
    /// Constrain to the deliveries in one state.
    state: Option<DeliveryState>,
}

/// The 404 a webhook firehose route returns for an absent / cross-operator /
/// soft-deleted subscription, shaped like every other control not-found so a caller
/// cannot probe for another operator's endpoints.
fn webhook_not_found(config: &ControlConfig, trace_id: Uuid) -> Response {
    Problem::of("not-found", "no such webhook subscription")
        .into_response_with(&config.problem_type_base, trace_id)
}

/// `POST /control/v1/webhooks` — register an operator-scoped firehose subscription.
///
/// Requires operator authority. Validates the URL through the SSRF guard and the
/// event filter against the published wire vocabulary, mints + seals a signing
/// secret, and returns the secret exactly once (201). The firehose receives every
/// event under the operator (across all its accounts plus its operator-plane-only
/// subjects), so this is the wrapper's drive-everything subscription.
async fn create_webhook_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<webhook_wire::CreateBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let webhook = match require_webhook(&state, trace_id) {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let Some(body) = body else {
        return Problem::of("invalid-body", "a webhook body is required")
            .into_response_with(&state.config.problem_type_base, trace_id);
    };

    let scope = EndpointScope::Operator(operator_id);
    let input = match body.validate(scope, webhook).await {
        Ok(input) => input,
        Err(problem) => {
            return problem.into_response_with(&state.config.problem_type_base, trace_id)
        }
    };
    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    let created =
        match registration::create_endpoint(&mut *txn, webhook.secret_wrap(), &input).await {
            Ok(Some(created)) => created,
            Ok(None) => {
                return webhook_wire::too_many()
                    .into_response_with(&state.config.problem_type_base, trace_id)
            }
            Err(e) => return engine_error(&state.config, trace_id, &e),
        };

    if let Err(resp) = commit_audited(
        &state,
        trace_id,
        txn,
        &AuditEntry::by(
            &principal,
            trace_id,
            "webhook.create",
            "webhook_endpoint",
            created.id,
        )
        .after(json!({
            "scope": "operator",
            "origin": webhook_wire::origin(&created.url),
            "enabled_events": created.enabled_events,
        })),
    )
    .await
    {
        return resp;
    }

    json_response(
        StatusCode::CREATED,
        trace_id,
        webhook_wire::created_json(&created),
    )
}

/// `GET /control/v1/webhooks` — list the operator's firehose subscriptions.
///
/// Requires operator authority. Returns the metadata view of each firehose
/// subscription (fingerprint only, never the secret), newest first.
async fn list_webhooks_route(State(state): State<ControlState>, headers: HeaderMap) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    if let Err(resp) = require_webhook(&state, trace_id) {
        return resp;
    }

    let views =
        match registration::list_endpoints(&state.pool, EndpointScope::Operator(operator_id)).await
        {
            Ok(v) => v,
            Err(e) => return engine_error(&state.config, trace_id, &e),
        };
    let data = views.iter().map(webhook_wire::view_json).collect();
    list_envelope(StatusCode::OK, trace_id, data)
}

/// `GET /control/v1/webhooks/{id}` — read one of the operator's firehose
/// subscriptions.
///
/// Requires operator authority. A subscription owned by another operator,
/// soft-deleted, or absent returns 404 identically (no cross-operator existence
/// oracle).
async fn get_webhook_route(
    State(state): State<ControlState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    if let Err(resp) = require_webhook(&state, trace_id) {
        return resp;
    }
    let id = match parse_id(&state.config, trace_id, &id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    match registration::get_endpoint(&state.pool, EndpointScope::Operator(operator_id), id).await {
        Ok(Some(view)) => json_response(StatusCode::OK, trace_id, webhook_wire::view_json(&view)),
        Ok(None) => webhook_not_found(&state.config, trace_id),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

/// What a patch sets, for the audit row. A field that it leaves alone is absent, and of the
/// URL only the origin is told.
fn patch_json(patch: &registration::EndpointPatch) -> Value {
    let mut set = serde_json::Map::new();
    if let Some(status) = patch.status {
        set.insert("status".into(), json!(status.as_str()));
    }
    if let Some(url) = &patch.url {
        set.insert("origin".into(), json!(webhook_wire::origin(url)));
    }
    if let Some(events) = &patch.enabled_events {
        set.insert("enabled_events".into(), json!(events));
    }
    if let Some(label) = &patch.label {
        set.insert("label".into(), json!(label));
    }
    Value::Object(set)
}

/// `PATCH /control/v1/webhooks/{id}` — update one of the operator's firehose
/// subscriptions.
///
/// Requires operator authority. Move `status` between `active` and `paused`
/// (re-activating resets the auto-disable counter), replace the URL (re-validated
/// through the SSRF guard) or the event filter, and set/clear the label. `disabled`
/// is server-only and rejected here.
async fn patch_webhook_route(
    State(state): State<ControlState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    OptionalJson(body): OptionalJson<webhook_wire::PatchBody>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let webhook = match require_webhook(&state, trace_id) {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let id = match parse_id(&state.config, trace_id, &id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let patch = match body.unwrap_or_default().validate(webhook).await {
        Ok(patch) => patch,
        Err(problem) => {
            return problem.into_response_with(&state.config.problem_type_base, trace_id)
        }
    };
    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    match registration::patch_endpoint(&mut *txn, EndpointScope::Operator(operator_id), id, &patch)
        .await
    {
        Ok(EndpointChange::Changed) => {
            if let Err(resp) = commit_audited(
                &state,
                trace_id,
                txn,
                &AuditEntry::by(
                    &principal,
                    trace_id,
                    "webhook.patch",
                    "webhook_endpoint",
                    id,
                )
                .after(patch_json(&patch)),
            )
            .await
            {
                return resp;
            }
            // Re-read so the response reflects the persisted state.
            match registration::get_endpoint(&state.pool, EndpointScope::Operator(operator_id), id)
                .await
            {
                Ok(Some(view)) => {
                    json_response(StatusCode::OK, trace_id, webhook_wire::view_json(&view))
                }
                _ => webhook_not_found(&state.config, trace_id),
            }
        }
        Ok(EndpointChange::NotFound) => webhook_not_found(&state.config, trace_id),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

/// `DELETE /control/v1/webhooks/{id}` — soft-delete one of the operator's firehose
/// subscriptions.
///
/// Requires operator authority. Returns 204 on a delete that took effect, 404 if no
/// such row exists for this operator (including an already-deleted row).
async fn delete_webhook_route(
    State(state): State<ControlState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    if let Err(resp) = require_webhook(&state, trace_id) {
        return resp;
    }
    let id = match parse_id(&state.config, trace_id, &id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    match registration::soft_delete_endpoint(&mut *txn, EndpointScope::Operator(operator_id), id)
        .await
    {
        Ok(EndpointChange::Changed) => {
            if let Err(resp) = commit_audited(
                &state,
                trace_id,
                txn,
                &AuditEntry::by(
                    &principal,
                    trace_id,
                    "webhook.delete",
                    "webhook_endpoint",
                    id,
                )
                .after(json!({ "deleted": true })),
            )
            .await
            {
                return resp;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(EndpointChange::NotFound) => webhook_not_found(&state.config, trace_id),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

/// `POST /control/v1/webhooks/{id}/rotate-secret` — open a secret rotation window.
///
/// Requires operator authority. Mints a successor signing secret, seals it at rest,
/// and returns the plaintext exactly once. While the window is open the delivery
/// worker dual-signs (one MAC per active secret), so a receiver validates with
/// either; the operator commits once its fleet is cut over.
async fn rotate_webhook_secret_route(
    State(state): State<ControlState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    let webhook = match require_webhook(&state, trace_id) {
        Ok(w) => w,
        Err(resp) => return resp,
    };
    let id = match parse_id(&state.config, trace_id, &id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    match registration::rotate_secret(
        &mut *txn,
        webhook.secret_wrap(),
        EndpointScope::Operator(operator_id),
        id,
    )
    .await
    {
        Ok(Some(rotated)) => {
            if let Err(resp) = commit_audited(
                &state,
                trace_id,
                txn,
                &AuditEntry::by(
                    &principal,
                    trace_id,
                    "webhook.rotate-secret",
                    "webhook_endpoint",
                    id,
                )
                .after(json!({ "rotation_window": "open" })),
            )
            .await
            {
                return resp;
            }
            json_response(
                StatusCode::OK,
                trace_id,
                webhook_wire::rotated_json(&rotated),
            )
        }
        Ok(None) => webhook_not_found(&state.config, trace_id),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

/// `POST /control/v1/webhooks/{id}/rotate-secret/commit` — close a rotation window.
///
/// Requires operator authority. Promotes the successor secret to primary and clears
/// the successor, so the delivery worker drops back to a single `v1`. A commit with
/// no open window is 404 (nothing to promote), so a redundant commit never clears
/// the only secret.
async fn commit_webhook_rotation_route(
    State(state): State<ControlState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    if let Err(resp) = require_webhook(&state, trace_id) {
        return resp;
    }
    let id = match parse_id(&state.config, trace_id, &id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    match registration::commit_rotation(&mut *txn, EndpointScope::Operator(operator_id), id).await {
        Ok(EndpointChange::Changed) => {
            if let Err(resp) = commit_audited(
                &state,
                trace_id,
                txn,
                &AuditEntry::by(
                    &principal,
                    trace_id,
                    "webhook.rotate-secret.commit",
                    "webhook_endpoint",
                    id,
                )
                .before(json!({ "rotation_window": "open" }))
                .after(json!({ "rotation_window": "closed" })),
            )
            .await
            {
                return resp;
            }
            match registration::get_endpoint(&state.pool, EndpointScope::Operator(operator_id), id)
                .await
            {
                Ok(Some(view)) => {
                    json_response(StatusCode::OK, trace_id, webhook_wire::view_json(&view))
                }
                _ => webhook_not_found(&state.config, trace_id),
            }
        }
        Ok(EndpointChange::NotFound) => webhook_not_found(&state.config, trace_id),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

/// `GET /control/v1/webhooks/{id}/deliveries` — list a firehose subscription's
/// deliveries (the dead-letter view).
///
/// Requires operator authority. Newest first, in every state (`pending`, `delivered`,
/// `failed`) or the one that `state` names, so the operator sees both what is in flight
/// and what was dropped after exhausting attempts. The endpoint is the single
/// ownership gate: a foreign, soft-deleted, or absent endpoint reports 404
/// identically.
async fn webhook_deliveries_route(
    State(state): State<ControlState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Params(params): Params<DeliveryListParams>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    if let Err(resp) = require_webhook(&state, trace_id) {
        return resp;
    }
    let id = match parse_id(&state.config, trace_id, &id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let limit = params.limit.unwrap_or(DEFAULT_DELIVERY_LIMIT);
    let page = match parse_cursor(&state.config, trace_id, params.cursor.as_deref()) {
        Ok(after) => Page {
            limit: limit.clamp(1, MAX_DELIVERY_LIMIT),
            after,
        },
        Err(resp) => return resp,
    };

    match registration::list_deliveries(
        &state.pool,
        EndpointScope::Operator(operator_id),
        id,
        params.state,
        page,
    )
    .await
    {
        Ok(Some(deliveries)) => page_envelope(
            trace_id,
            deliveries.map(|delivery| webhook_wire::delivery_json(&delivery)),
        ),
        Ok(None) => webhook_not_found(&state.config, trace_id),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

/// `POST /control/v1/webhooks/{id}/deliveries/{delivery_id}/retry` — redrive a
/// failed firehose delivery.
///
/// Requires operator authority. Re-arms a `failed` (dead-letter) delivery to
/// `pending` with an immediate `next_attempt_at`, leaving `attempts` so the prior
/// failures stand and the redelivery reuses the same `Webhook-Id` and body. A
/// delivery not under an owned endpoint is 404; one that exists but is not `failed`
/// is 422.
async fn retry_webhook_delivery_route(
    State(state): State<ControlState>,
    Path((id, delivery_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();
    if let Err(resp) = require_webhook(&state, trace_id) {
        return resp;
    }
    let id = match parse_id(&state.config, trace_id, &id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let delivery_id = match parse_id(&state.config, trace_id, &delivery_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let mut txn = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return engine_error(&state.config, trace_id, &e.into()),
    };
    match registration::retry_delivery(
        &mut *txn,
        EndpointScope::Operator(operator_id),
        id,
        delivery_id,
    )
    .await
    {
        Ok(RedriveOutcome::Redriven) => {
            if let Err(resp) = commit_audited(
                &state,
                trace_id,
                txn,
                &AuditEntry::by(
                    &principal,
                    trace_id,
                    "webhook.delivery.redrive",
                    "webhook_delivery",
                    delivery_id,
                )
                .before(json!({ "state": "failed" }))
                .after(json!({ "state": "pending" })),
            )
            .await
            {
                return resp;
            }
            json_response(
                StatusCode::OK,
                trace_id,
                json!({ "id": delivery_id.to_string(), "state": "pending" }),
            )
        }
        Ok(RedriveOutcome::NotFound) => webhook_not_found(&state.config, trace_id),
        Ok(RedriveOutcome::NotFailed) => Problem::of(
            "validation-failed",
            "only a failed delivery can be redriven",
        )
        .into_response_with(&state.config.problem_type_base, trace_id),
        Err(e) => engine_error(&state.config, trace_id, &e),
    }
}

// ---------------------------------------------------------------------------
// Audit.
// ---------------------------------------------------------------------------

/// Query parameters for the audit read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditParams {
    actor_kind: Option<String>,
    action: Option<String>,
    target_type: Option<String>,
    target_id: Option<String>,
    credential_id: Option<String>,
    limit: Option<i64>,
    cursor: Option<String>,
}

/// `GET /control/v1/audit` — the filterable administrative audit log.
async fn list_audit_route(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Params(params): Params<AuditParams>,
) -> Response {
    let trace_id = new_trace_id();
    let principal = match authorize_operator(&state, &headers, trace_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let operator_id = principal.operator_id();

    let actor_kind = match params.actor_kind.as_deref() {
        None => None,
        Some("operator") => Some(ActorKind::Operator),
        Some("account") => Some(ActorKind::Account),
        Some("system") => Some(ActorKind::System),
        Some(_) => {
            return Problem::of(
                "validation-failed",
                "actor_kind must be operator, account, or system",
            )
            .into_response_with(&state.config.problem_type_base, trace_id)
        }
    };

    let credential_id = match params.credential_id.as_deref() {
        None => None,
        Some(raw) => match parse_id(&state.config, trace_id, raw) {
            Ok(id) => Some(id),
            Err(resp) => return resp,
        },
    };

    let after = match parse_cursor(&state.config, trace_id, params.cursor.as_deref()) {
        Ok(after) => after,
        Err(resp) => return resp,
    };

    let query = AuditQuery {
        operator_id,
        actor_kind,
        action: params.action,
        target_type: params.target_type,
        target_id: params.target_id,
        credential_id,
        page: Page {
            limit: clamp_limit(params.limit),
            after,
        },
    };

    let rows = match audit::list(&state.pool, &query).await {
        Ok(r) => r,
        Err(e) => return engine_error(&state.config, trace_id, &e),
    };
    let page = rows.map(|r| {
        json!({
            "id": r.id,
            "actor_kind": r.actor_kind,
            "actor_id": r.actor_id,
            "credential_id": r.credential_id,
            "action": r.action,
            "target_type": r.target_type,
            "target_id": r.target_id,
            "prev_state": r.prev_state,
            "new_state": r.new_state,
            "request_id": r.request_id,
            "occurred_at": r.occurred_at,
        })
    });
    page_envelope(trace_id, page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_limit_bounds_the_page_size() {
        assert_eq!(clamp_limit(None), DEFAULT_LIST_LIMIT);
        assert_eq!(clamp_limit(Some(0)), 1);
        assert_eq!(clamp_limit(Some(10_000)), MAX_LIST_LIMIT);
        assert_eq!(clamp_limit(Some(50)), 50);
    }
}
