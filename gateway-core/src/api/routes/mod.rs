//! The data-plane route handlers and the router factory.
//!
//! [`build`] assembles every data-plane route over an [`AppState`] into one axum
//! [`Router`], with each resource path written ONCE as a bare suffix (e.g.
//! `/poe/quote`, `/records`). The version segment is not written here: it is
//! applied in exactly one place — [`crate::api::router`] nests this router under
//! `/api/v1` — so the served surface is `/api/v1/*` while the route declarations
//! stay version-free. A Tier-2 embedder merges the nested router, and the binary
//! serves it directly.
//!
//! Routes are grouped by resource:
//!
//! - [`meta`] — health, the error registry, the OpenAPI document, the docs page.
//! - [`quote`] — the publish-cost quote.
//! - [`publish`] — single and batch publish.
//! - [`uploads`] — streamed content uploads to the storage backend.
//! - [`records`] — the indexer read surface (list, count, single-record read).
//! - [`account`] — the balance read and the ledger history list.
//! - SSE streams (PoE events, balance events) live in [`crate::api::sse`].
//!
//! The handlers project engine state onto the byte-stable wire shapes via
//! [`crate::api::wire`] and surface errors as RFC 7807 problems via
//! [`crate::api::problem`].

use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;
use axum::Router;
use tower_http::timeout::RequestBodyTimeoutLayer;

use crate::api::middleware::answer::{as_problem, in_time, Answers};
use crate::api::state::AppState;

pub mod account;
pub mod guard;
pub mod meta;
pub mod publish;
pub mod quote;
pub mod records;
pub mod sessions;
pub mod uploads;
pub mod webhooks;

routes! {
    /// The uploads whose body is a whole batch of files.
    const BATCH_UPLOAD, fn batch_upload() -> Router<AppState>;
    post "/poe/uploads" => uploads::uploads;
}

routes! {
    /// The uploads whose body is a piece of a file.
    const CHUNK_UPLOAD, fn chunk_upload() -> Router<AppState>;
    put "/poe/uploads/sessions/{sid}/chunks/{index}" => sessions::put_chunk;
}

routes! {
    /// The other routes that run for longer than a request should.
    const LONG_LIVED, fn long_lived() -> Router<AppState>;
    post "/poe/uploads/sessions/{sid}/complete" => sessions::complete;
    get "/poe/events/{poe_id}" => crate::api::sse::poe_events;
    get "/account/balance/events" => crate::api::sse::balance_events;
}

routes! {
    /// The ordinary exchanges of a request and a response.
    const TIMED, fn timed() -> Router<AppState>;
    // Public, unauthenticated.
    get "/health" => meta::health;
    get "/errors" => meta::errors;
    get "/docs" => meta::docs;
    get "/docs/scalar.js" => meta::docs_scalar_js;
    get "/openapi.json" => meta::openapi;
    // Creating records (poe:create).
    post "/poe/quote" => quote::create;
    post "/poe/publish" => publish::publish_one;
    post "/poe/publish-batch" => publish::publish_batch;
    get "/poe/uploads/attempts/{attempt_id}" => uploads::attempt_status;
    post "/poe/uploads/sessions" => sessions::create;
    get "/poe/uploads/sessions/{sid}" => sessions::status;
    delete "/poe/uploads/sessions/{sid}" => sessions::abandon;
    // Reading records (poe:read or anonymous).
    get "/records" => records::list;
    get "/records/count" => records::count;
    get "/records/{tx_hash}" => records::get_one;
    // The account (account:read).
    get "/account/balance" => account::balance;
    get "/account/ledger" => account::ledger;
    // Webhook subscriptions (webhooks:read, webhooks:write).
    post "/webhooks" => webhooks::create;
    get "/webhooks" => webhooks::list;
    get "/webhooks/{id}" => webhooks::get_one;
    patch "/webhooks/{id}" => webhooks::patch;
    delete "/webhooks/{id}" => webhooks::delete;
    get "/webhooks/{id}/deliveries" => webhooks::deliveries;
    post "/webhooks/{id}/deliveries/{delivery_id}/retry" => webhooks::retry_delivery;
    post "/webhooks/{id}/rotate-secret" => webhooks::rotate_secret;
    post "/webhooks/{id}/rotate-secret/commit" => webhooks::commit_rotation;
}

/// The routes of the data plane, as `(method, path)` pairs with bare paths: the version
/// prefix is applied once, by the caller ([`crate::api::router`]).
pub fn served_routes() -> impl Iterator<Item = (&'static str, &'static str)> {
    [BATCH_UPLOAD, CHUNK_UPLOAD, LONG_LIVED, TIMED]
        .concat()
        .into_iter()
}

/// Build the data-plane router over a resolved [`AppState`].
pub fn build(state: AppState) -> Router {
    // The content-ingress routes carry multi-gigabyte bodies by design (content is
    // billed per byte; the only size caps are the operator-tunable DoS backstops in
    // the upload limits). axum ships a built-in 2 MiB default body limit on every
    // body-buffering extractor — including the `Multipart` the single-shot route
    // uses — which would silently override the gateway's own ceilings, so those
    // routes install an explicit limit derived from the configured ceilings. Every
    // other route keeps the framework default: their bodies are small JSON/CBOR
    // declarations for which 2 MiB is already generous.
    let uploads_body_limit = state.config.upload_limits.request_body_limit();
    let chunk_body_limit = state
        .config
        .upload_session_limits
        .chunk_request_body_limit();
    let upload_idle_timeout = RequestBodyTimeoutLayer::new(state.config.upload_idle_timeout);

    // The streaming surfaces, exempt from the global request timeout. Each is
    // long-lived (or long-running) BY DESIGN and carries its own bound, so a
    // wall-clock ceiling sized for a quick handler would cut it off mid-work:
    //
    // - The two SSE streams live until the client disconnects; their concurrency
    //   is bounded by the live-stream caps, not a duration.
    // - The single-shot upload and the chunk PUT ingest bodies whose only size
    //   caps are the multi-GiB operator backstops — a legitimate client on a slow
    //   link streams for far longer than any sane request ceiling. The bytes are
    //   bounded by the body limits, the wait for the next one by
    //   `upload_idle_timeout`, and the send to the provider by the backend itself.
    // - Session `complete` hashes a file of up to the per-file ceiling and runs
    //   the send to the provider, which goes on for as long as it moves.
    let streaming = long_lived()
        .merge(batch_upload().layer((
            upload_idle_timeout.clone(),
            DefaultBodyLimit::max(uploads_body_limit),
        )))
        .merge(
            chunk_upload().layer((upload_idle_timeout, DefaultBodyLimit::max(chunk_body_limit))),
        );

    // Every other route is an ordinary request/response exchange and runs under
    // the global request timeout, so a drip-fed body, a wedged dependency, or a
    // pathological read frees its connection at the ceiling (a 408) instead of
    // pinning it for the client's lifetime.
    let answers = Answers::new(
        &state.config.problem_type_base,
        state.config.request_timeout,
    );
    let timed = timed().layer(from_fn_with_state(answers.clone(), in_time));

    timed
        .merge(streaming)
        .layer(from_fn_with_state(answers, as_problem))
        .with_state(state)
}
