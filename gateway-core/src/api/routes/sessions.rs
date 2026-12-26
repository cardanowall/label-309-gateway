//! The resumable / chunked upload session sub-resource.
//!
//! A file too large for a single `multipart/form-data` POST (a CDN caps a single
//! request body) is uploaded as a session: create, PUT each chunk, complete. The
//! session assembles the chunks into one durable file and hands it, unchanged, into
//! the SAME `store_one` the single-shot route uses, so a logical file is signed
//! once, deduped once, and charged exactly once regardless of how its bytes arrived.
//!
//! The session is a PRECURSOR to the upload attempt, never the attempt: chunks carry
//! ZERO ledger side effects. The only billing event is the attempt reserve reached
//! exactly once at `complete`. The free window is netted once over the assembled
//! byte count, never per chunk.
//!
//! All five operations require `poe:create` and are account-scoped: a session the
//! caller does not own returns `404` indistinguishably from a non-existent one, the
//! same non-oracle rule the attempt poll uses.

use std::path::PathBuf;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::time::Instant;
use uuid::Uuid;

use crate::api::middleware::scope;
use crate::api::problem::Problem;
use crate::api::routes::guard;
use crate::api::routes::uploads::{
    checked_content_type, refuse_uncovered_charge, staging_problem, store_one, StoreOutcome,
    UploadContext, RECEIPT_MISSING,
};
use crate::api::state::{AppState, StorageState, UploadSigning};
use crate::ledger::account::operator_for_account;
use crate::ledger::charge::chargeable_bytes;
use crate::storage::{
    abandon_session, assembling_path, chunk_count_for, create_assembling_file, create_session,
    discard_session_file, ingest_chunk, load_attempt, load_live_attempt, load_session_for_account,
    lookup_receipt, record_chunk, recorded_chunk_digest, AttemptState, ChunkIngestError,
    Completion, CompletionClaim, CompletionEnd, CreateSessionOutcome, CreateSessionSpec,
    RecordOutcome, SessionDisposition, SessionState, StagedFile, StoredContent, UploadSession,
};

/// The JSON body of a session-create request.
#[derive(Debug, Deserialize)]
struct CreateRequest {
    /// The storage target (absent or `arweave`; any other value is rejected, the
    /// same enum as the single-shot route).
    #[serde(default)]
    target: Option<String>,
    /// The declared whole-file content digest, 64 lowercase hex.
    sha256: String,
    /// The declared total file size.
    total_bytes: u64,
    /// The client's intended chunk size; the server clamps it to its ceiling.
    #[serde(default)]
    chunk_bytes: Option<u64>,
    /// The content type recorded for the data-item Content-Type tag.
    #[serde(default)]
    content_type: Option<String>,
}

/// `POST /api/v1/poe/uploads/sessions` — create a chunked upload session.
///
/// Two no-bytes-flowing short-circuits at create preserve the single-shot billing
/// invariants: a dedup hit returns the existing `ar://` URI with NO session row, and
/// an unaffordable upload returns `402` with the same problem codes the billed path
/// emits, also with NO session row. Otherwise it creates the session row plus the
/// durable assembling file and returns the authoritative chunk grid.
pub async fn create(State(state): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    let trace = guard::new_trace_id();
    let base = &state.config.problem_type_base;

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_POE_CREATE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let Some(storage) = state.storage.as_ref() else {
        return problem(
            base,
            trace,
            "service-unavailable",
            "content storage is not configured",
        );
    };
    let Some(staging) = storage.signing().map(UploadSigning::staging) else {
        return problem(
            base,
            trace,
            "service-unavailable",
            "the upload signing seam is not configured for this deployment",
        );
    };

    let req: CreateRequest = match read_json(body).await {
        Ok(r) => r,
        Err(detail) => return problem(base, trace, "invalid-body", detail),
    };

    // Validate the declared target against the same enum the single-shot route uses.
    if let Some(target) = req.target.as_deref() {
        if !target.is_empty() && target != "arweave" {
            return problem(
                base,
                trace,
                "unsupported-storage-target",
                format!("storage target {target:?} is not supported; use \"arweave\""),
            );
        }
    }

    let Some(sha256) = parse_hex32(&req.sha256) else {
        return problem(
            base,
            trace,
            "validation-failed",
            "sha256 must be 64 lowercase hex characters",
        );
    };

    let content_type =
        match checked_content_type(req.content_type.as_deref().unwrap_or_default().as_bytes()) {
            Ok(content_type) => content_type,
            Err(p) => return p.into_response_with(base, trace),
        };

    let limits = state.config.upload_limits;
    if req.total_bytes > limits.max_file_bytes {
        return problem(
            base,
            trace,
            "envelope-too-large",
            format!(
                "the declared total {} bytes exceeds the {} byte per-file ceiling",
                req.total_bytes, limits.max_file_bytes
            ),
        );
    }

    let backend = storage.backend_name();
    let account_id = viewer.account_id;

    // Short-circuit 1: dedup at create. If these exact bytes are already a committed
    // receipt for this account+backend, return them with no session and no upload,
    // identical to the single-shot dedup fast path.
    match lookup_receipt(&state.pool, account_id, backend, &sha256).await {
        Ok(Some(existing)) => {
            let body = json!({
                "deduplicated": true,
                "uri": existing.uri,
                "sha256": existing.sha256_hex(),
                "bytes": existing.bytes,
                "charged_usd_micros": 0,
            });
            return ok_json(body, &decision);
        }
        Ok(None) => {}
        Err(e) => return failure(base, trace, "the upload dedup lookup failed", &e),
    }

    // Resolve the funding/pricing context (the same seam the single-shot route
    // resolves). This is also where a not-provisioned account or a missing pricing
    // seam surfaces as a 503.
    let ctx = match UploadContext::resolve(&state, account_id).await {
        Ok(ctx) => ctx,
        Err(p) => return p.into_response_with(base, trace),
    };

    // Short-circuit 2: affordability at create. A chargeable upload that no funding
    // source entitles, that the operator's storage credit cannot carry, or that the
    // account's own balance does not cover is rejected before the first chunk, with
    // the same problem codes the billed path emits. Nothing is asked for a free-window
    // upload, nor for content already being stored: that attempt holds what it costs, and
    // this session will end with it.
    let under_way = match load_live_attempt(&state.pool, account_id, backend, &sha256).await {
        Ok(attempt) => attempt.is_some(),
        Err(e) => return failure(base, trace, "the upload attempt lookup failed", &e),
    };
    let chargeable = chargeable_bytes(req.total_bytes, state.config.free_storage_bytes);
    if chargeable > 0 && !under_way {
        if let Some(p) = check_affordability(&state, storage, &ctx, req.total_bytes).await {
            return p.into_response_with(base, trace);
        }
    }

    // Refuse now what could not be received anyway. Nothing is set aside for the
    // session: every chunk asks again when it arrives.
    if let Err(refused) = staging.admit(req.total_bytes) {
        return staging_problem(&refused).into_response_with(base, trace);
    }

    // The per-account backpressure caps are enforced ATOMICALLY inside create_session
    // (check + insert under one per-account lock), so two concurrent creates cannot both
    // pass the check and overshoot them. The values are read here and carried into the
    // spec.
    let session_limits = state.config.upload_session_limits;

    // Resolve the authoritative, server-clamped chunk size (into the configured
    // [min, max] band) and the chunk grid. The grid is CHECKED before anything is
    // sized from it: a total that would imply more than the hard chunk ceiling is
    // a validation rejection here — before the assembling file, the bitmap row, or
    // any other per-chunk structure exists — never a saturated or clamped-degenerate
    // count. The rejection names the smallest workable chunk size for the declared
    // total, so a client (or an operator who raised `max_file_bytes`) can act on it.
    let chunk_bytes = session_limits.resolve_chunk_bytes(req.chunk_bytes);
    let Some(chunk_count) = chunk_count_for(req.total_bytes, chunk_bytes) else {
        let max_chunks = crate::storage::MAX_SESSION_CHUNKS;
        return problem(
            base,
            trace,
            "validation-failed",
            format!(
                "the {} byte total at {chunk_bytes} byte chunks implies more than the {max_chunks} \
                 chunk ceiling; use chunk_bytes of at least {}",
                req.total_bytes,
                req.total_bytes.div_ceil(u64::from(max_chunks)),
            ),
        );
    };

    let operator_id = match operator_for_account(&state.pool, account_id).await {
        Ok(Some(id)) => id,
        _ => {
            return problem(
                base,
                trace,
                "service-unavailable",
                "the account is not provisioned under an operator",
            )
        }
    };

    let session_id = Uuid::now_v7();
    let assembling = assembling_path(staging.dir(), session_id);
    let assembling_str = assembling.to_string_lossy().into_owned();

    let spec = CreateSessionSpec {
        id: session_id,
        account_id,
        operator_id,
        backend,
        sha256,
        total_bytes: req.total_bytes,
        chunk_bytes,
        chunk_count,
        content_type: &content_type,
        assembling_path: &assembling_str,
        ttl_secs: session_limits.session_ttl_secs,
        max_open_sessions: session_limits.max_open_sessions_per_account,
        max_open_bytes: staging.limits().max_bytes_per_account,
    };
    match create_session(&state.pool, &spec).await {
        Ok(CreateSessionOutcome::Created) => {}
        Ok(CreateSessionOutcome::CapExceeded { open }) => {
            // The backpressure cap was hit (checked atomically with the insert).
            return problem(
                base,
                trace,
                "too-many-open-sessions",
                format!(
                    "this account already has {open} open upload sessions (max {})",
                    session_limits.max_open_sessions_per_account
                ),
            );
        }
        Ok(CreateSessionOutcome::BytesExceeded { open_bytes }) => {
            return problem(
                base,
                trace,
                "too-many-open-sessions",
                format!(
                    "this account's open upload sessions already hold {open_bytes} bytes, and \
                     {} more would exceed the {} byte limit",
                    req.total_bytes,
                    staging.limits().max_bytes_per_account
                ),
            );
        }
        Err(e) => {
            return failure(base, trace, "the session could not be created", &e);
        }
    }

    // The row exists before the file it names, so the janitor never meets a file without
    // an owner while its session is being created. The client learns the session id only
    // from the response below, so nobody can use the session until its file is there.
    if let Err(e) = create_assembling_file(&assembling, req.total_bytes).await {
        let _ = abandon_session(&state.pool, session_id, account_id).await;
        return failure(base, trace, "the assembling file could not be created", &e);
    }

    // Read the created row back so the response carries the authoritative expires_at.
    let session = match load_session_for_account(&state.pool, session_id, account_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return failure(base, trace, VANISHED, &"no such row"),
        Err(e) => return failure(base, trace, "the session lookup failed", &e),
    };

    let body = json!({
        "session_id": session_id.to_string(),
        "chunk_bytes": chunk_bytes,
        "chunk_count": chunk_count,
        "received": Vec::<u32>::new(),
        "expires_at": session.expires_at.to_rfc3339(),
        "max_chunk_bytes": session_limits.max_chunk_bytes,
    });
    let mut response = (
        StatusCode::CREATED,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
    )
        .into_response();
    guard::apply_rate_headers(&mut response, &decision);
    response
}

/// `PUT /api/v1/poe/uploads/sessions/{sid}/chunks/{index}` — send one chunk.
///
/// The raw `application/octet-stream` body is streamed to the chunk's deterministic
/// offset through a rolling SHA-256 (as a single-call upload is) and `fsync`ed
/// BEFORE the received bit is flipped (the crash-safe ordering, guardrail 3). A
/// `Content-Length` over the per-chunk ceiling is `413` before the body is read; a
/// length not equal to the implied range is `400 chunk-size-mismatch`; a digest
/// mismatch is `400 chunk-digest-mismatch`; a re-PUT with a differing digest is
/// `409 chunk-conflict`; a matching re-PUT is an idempotent `200`.
pub async fn put_chunk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((sid, index)): Path<(String, u32)>,
    body: Body,
) -> Response {
    let trace = guard::new_trace_id();
    let base = &state.config.problem_type_base;

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_POE_CREATE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let signing = state.storage.as_ref().and_then(StorageState::signing);
    let Some(staging) = signing.map(UploadSigning::staging) else {
        return problem(
            base,
            trace,
            "service-unavailable",
            "content storage is not configured",
        );
    };

    let Ok(session_id) = Uuid::parse_str(&sid) else {
        return problem(base, trace, "not-found", "no such upload session");
    };

    // The per-chunk ceiling is a cheap early-out, BEFORE the body is read: a chunk
    // whose declared length exceeds the ceiling is refused outright.
    let max_chunk_bytes = state.config.upload_session_limits.max_chunk_bytes;
    if let Some(declared) = content_length(&headers) {
        if declared > max_chunk_bytes {
            return problem(
                base,
                trace,
                "envelope-too-large",
                format!(
                    "the chunk Content-Length {declared} exceeds the {max_chunk_bytes} ceiling"
                ),
            );
        }
    }

    // The required RFC 9530 per-chunk digest. A missing or malformed header is a
    // hard 400 before the body is read.
    let declared_digest = match parse_digest_header(&headers) {
        Ok(d) => d,
        Err(detail) => return problem(base, trace, "chunk-digest-mismatch", detail),
    };

    let session = match load_session_for_account(&state.pool, session_id, viewer.account_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return problem(base, trace, "not-found", "no such upload session"),
        Err(e) => return failure(base, trace, "the session lookup failed", &e),
    };

    // A non-open session takes no more chunks; report a stable terminal signal.
    if session.state != SessionState::Open {
        return session_not_open(base, trace, &session);
    }

    let Some((offset, end)) = session.chunk_range(index) else {
        return problem(
            base,
            trace,
            "validation-failed",
            format!(
                "chunk index {index} is out of range 0..{}",
                session.chunk_count
            ),
        );
    };
    let expected_len = end - offset;

    // The Content-Length, when present, must equal the implied range length. (The
    // streaming ingest re-checks the actual streamed length regardless, so a body
    // that lies about or omits its length is still caught.)
    if let Some(declared) = content_length(&headers) {
        if declared != expected_len {
            return problem(
                base,
                trace,
                "chunk-size-mismatch",
                format!(
                    "chunk {index} Content-Length {declared} does not equal the implied length {expected_len}"
                ),
            );
        }
    }

    let Some(assembling) = session.assembling_path.as_deref() else {
        return problem(
            base,
            trace,
            "internal-error",
            "the session has no assembling file",
        );
    };

    // A re-PUT of an already-received index is resolved from the recorded digest
    // WITHOUT writing the body: the bytes for this offset are already durable, so a
    // matching digest is an idempotent no-op and a differing one is a conflict. This
    // is the guard that keeps a contradicting re-PUT from overwriting the good bytes
    // on disk (the positional write would otherwise scribble the rejected bytes over a
    // chunk already received). The first-arrival path still writes-then-flips (the
    // crash-safe ordering); a concurrent first-PUT race is decided by the record CAS
    // below, with the complete-time whole-file hash as the final backstop.
    if session.is_received(index) {
        return match recorded_chunk_digest(&state.pool, session_id, index).await {
            Ok(Some(recorded)) if recorded == declared_digest => {
                received_chunk_ok(
                    &state,
                    viewer.account_id,
                    session_id,
                    index,
                    &decision,
                    trace,
                )
                .await
            }
            Ok(_) => problem(
                base,
                trace,
                "chunk-conflict",
                format!("chunk {index} was already received with a different digest"),
            ),
            Err(e) => failure(base, trace, "the chunk lookup failed", &e),
        };
    }

    // Stream the body to the chunk's offset, hashing as we go, and fsync BEFORE any
    // received bit is flipped. The bytes are durable on disk first; only then is the
    // index claimed.
    let stream = body.into_data_stream();
    match ingest_chunk(
        staging,
        std::path::Path::new(assembling),
        offset,
        expected_len,
        &declared_digest,
        stream,
    )
    .await
    {
        Ok(()) => {}
        Err(ChunkIngestError::DigestMismatch) => {
            return problem(
                base,
                trace,
                "chunk-digest-mismatch",
                "the chunk bytes do not match the declared Digest",
            );
        }
        Err(ChunkIngestError::LengthMismatch { expected, actual }) => {
            return problem(
                base,
                trace,
                "chunk-size-mismatch",
                format!("chunk {index} carried {actual} bytes, expected {expected}"),
            );
        }
        Err(ChunkIngestError::Stream(detail)) => {
            return problem(
                base,
                trace,
                "invalid-body",
                format!("the chunk stream was truncated or malformed: {detail}"),
            );
        }
        Err(ChunkIngestError::Disk(refused)) => {
            return staging_problem(&refused).into_response_with(base, trace);
        }
        Err(ChunkIngestError::Io(detail)) => {
            return failure(base, trace, "the chunk could not be written", &detail);
        }
    }

    // Bytes are durable; NOW flip the received bit + record the digest under the CAS.
    match record_chunk(
        &state.pool,
        session_id,
        index,
        &declared_digest,
        expected_len,
    )
    .await
    {
        Ok(RecordOutcome::Recorded) | Ok(RecordOutcome::AlreadyMatches) => {}
        Ok(RecordOutcome::Conflict) => {
            return problem(
                base,
                trace,
                "chunk-conflict",
                format!("chunk {index} was already received with a different digest"),
            );
        }
        Ok(RecordOutcome::NotOpen) => {
            // The session settled or expired between the load and the CAS; re-read it
            // for the precise terminal signal.
            return match load_session_for_account(&state.pool, session_id, viewer.account_id).await
            {
                Ok(Some(s)) => session_not_open(base, trace, &s),
                Ok(None) => problem(base, trace, "not-found", "no such upload session"),
                Err(e) => failure(base, trace, "the session lookup failed", &e),
            };
        }
        Err(e) => return failure(base, trace, "recording the chunk failed", &e),
    }

    // Read back the authoritative received set for the response.
    received_chunk_ok(
        &state,
        viewer.account_id,
        session_id,
        index,
        &decision,
        trace,
    )
    .await
}

/// `GET /api/v1/poe/uploads/sessions/{sid}` — the resume contract.
pub async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(sid): Path<String>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = &state.config.problem_type_base;

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_POE_CREATE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if state.storage.is_none() {
        return problem(
            base,
            trace,
            "service-unavailable",
            "content storage is not configured",
        );
    }

    let Ok(session_id) = Uuid::parse_str(&sid) else {
        return problem(base, trace, "not-found", "no such upload session");
    };
    let session = match load_session_for_account(&state.pool, session_id, viewer.account_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return problem(base, trace, "not-found", "no such upload session"),
        Err(e) => return failure(base, trace, "the session lookup failed", &e),
    };

    // The `received`/`missing` sets are materialized per read, but they are
    // BOUNDED: the create path admits no grid over `MAX_SESSION_CHUNKS` (16,384),
    // so the two arrays together never exceed one index per chunk of that ceiling.
    // The wire shape (explicit index arrays) is the published resume contract the
    // SDKs parse; the grid bound is what keeps it safe, not a representation trick.
    let body = json!({
        "session_id": session.id.to_string(),
        "state": session.state.as_str(),
        "sha256": session.sha256_hex(),
        "total_bytes": session.total_bytes,
        "chunk_bytes": session.chunk_bytes,
        "chunk_count": session.chunk_count,
        "received": session.received_indices(),
        "missing": session.missing_indices(),
        "expires_at": session.expires_at.to_rfc3339(),
        "attempt_id": session.attempt_id.map(|a| a.to_string()),
        "uri": session.uri,
    });
    ok_json(body, &decision)
}

/// `POST /api/v1/poe/uploads/sessions/{sid}/complete` — finalise the session.
///
/// Requires every chunk received (else `409 incomplete-upload` with the missing indices).
/// The assembled file is verified against the declared SHA-256 (else `400 sha256-mismatch`,
/// with no attempt and no charge) and handed to the `store_one` of the single-shot route, whose
/// per-file disposition the response mirrors.
///
/// The session itself says what a repeated request gets, so it can be repeated at will: a
/// settled session answers with its outcome, and one being completed by another request is
/// waited for.
pub async fn complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(sid): Path<String>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = &state.config.problem_type_base;

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_POE_CREATE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let Ok(session_id) = Uuid::parse_str(&sid) else {
        return problem(base, trace, "not-found", "no such upload session");
    };
    match conclude(&state, session_id, viewer.account_id).await {
        Ok(Concluded::Stored {
            uri,
            sha256,
            bytes,
            charged_usd_micros,
        }) => ok_json(
            json!({
                "ok": true,
                "uri": uri,
                "sha256": hex::encode(sha256),
                "bytes": bytes,
                "charged_usd_micros": charged_usd_micros,
            }),
            &decision,
        ),
        Ok(Concluded::UnderWay(attempt_id)) => ok_json(
            json!({ "accepted": true, "attempt_id": attempt_id.to_string() }),
            &decision,
        ),
        Err(problem) => problem.into_response_with(base, trace),
    }
}

/// How long a request waits for another one that is completing the same session. Once the file
/// is read and signed the attempt is known, and the request is answered with that.
const COMPLETION_WAIT: Duration = Duration::from_secs(20);
const COMPLETION_POLL: Duration = Duration::from_millis(250);

/// What a session came to.
enum Concluded {
    /// The content is stored.
    Stored {
        uri: String,
        sha256: [u8; 32],
        bytes: u64,
        charged_usd_micros: i64,
    },
    /// The upload is under way and is finished without the session. The caller polls the
    /// attempt.
    UnderWay(Uuid),
}

/// Complete the session, or find out how it was completed.
async fn conclude(
    state: &AppState,
    session_id: Uuid,
    account_id: Uuid,
) -> Result<Concluded, Problem> {
    let Some(storage) = state.storage.as_ref() else {
        return Err(Problem::of(
            "service-unavailable",
            "content storage is not configured",
        ));
    };
    let Some(signing) = storage.signing() else {
        return Err(Problem::of(
            "service-unavailable",
            "the upload signing seam is not configured for this deployment",
        ));
    };
    let lookup_failed =
        |e| Problem::of("internal-error", "the session lookup failed").caused_by(&e);
    let gives_up_at = Instant::now() + COMPLETION_WAIT;
    loop {
        let session = load_session_for_account(&state.pool, session_id, account_id)
            .await
            .map_err(lookup_failed)?
            .ok_or_else(|| Problem::of("not-found", "no such upload session"))?;
        if let Some(concluded) = recorded(state, &session).await? {
            return Ok(concluded);
        }
        if !session.is_complete() {
            return Err(
                Problem::of("incomplete-upload", "not every chunk has been received")
                    .with_extension("missing", json!(session.missing_indices())),
            );
        }
        let completion = Completion::begin(
            &state.pool,
            session_id,
            signing.upload_claim_lease_ttl(),
            state.config.upload_session_limits.session_ttl_secs,
        )
        .await
        .map_err(|e| {
            Problem::of("internal-error", "the session transition failed").caused_by(&e)
        })?;
        if let Some(completion) = completion {
            // A task of its own: storing a large file takes longer than a connection lasts on
            // its way through a proxy, and what was begun is finished whether or not anyone
            // still waits for the answer.
            let work = tokio::spawn(finish(state.clone(), storage.clone(), session, completion));
            return work
                .await
                .unwrap_or_else(|e| Err(being_finalised().caused_by(&e)));
        }
        if Instant::now() >= gives_up_at {
            return Err(being_finalised());
        }
        tokio::time::sleep(COMPLETION_POLL).await;
    }
}

/// How the session ended, or the attempt it has come to. `None` while it is still to be
/// completed, or before whoever completes it has got that far.
async fn recorded(state: &AppState, session: &UploadSession) -> Result<Option<Concluded>, Problem> {
    match (session.state, session.settled_disposition) {
        (SessionState::Open, _) => Ok(None),
        (SessionState::Failed, _) => Err(Problem::of(
            "sha256-mismatch",
            session
                .failure_reason
                .clone()
                .unwrap_or_else(|| "the session previously failed".to_string()),
        )),
        (SessionState::Expired, _) => Err(Problem::of(
            "session-expired",
            "the upload session has expired",
        )),
        (SessionState::Completed, Some(disposition))
            if disposition != SessionDisposition::Accepted =>
        {
            let uri = session.uri.clone().ok_or_else(|| {
                Problem::of("internal-error", RECEIPT_MISSING).caused_by(&"the session has no uri")
            })?;
            Ok(Some(Concluded::Stored {
                uri,
                sha256: session.sha256,
                bytes: session.total_bytes,
                charged_usd_micros: session.charged_usd_micros.unwrap_or(0),
            }))
        }
        (SessionState::Completed | SessionState::Assembling, _) => match session.attempt_id {
            Some(attempt_id) => outcome_of(state, attempt_id).await.map(Some),
            None => Ok(None),
        },
    }
}

/// What has become of an attempt: stored, or still for the caller to follow.
async fn outcome_of(state: &AppState, attempt_id: Uuid) -> Result<Concluded, Problem> {
    let under_way = Ok(Concluded::UnderWay(attempt_id));
    let Ok(Some(attempt)) = load_attempt(&state.pool, attempt_id).await else {
        return under_way;
    };
    let Some(charged_usd_micros) = attempt.settled_charge_usd_micros else {
        return under_way;
    };
    if attempt.state != AttemptState::Committed {
        return under_way;
    }
    let (account_id, sha256) = (attempt.account_id, attempt.sha256);
    match lookup_receipt(&state.pool, account_id, &attempt.backend, &sha256).await {
        Ok(Some(receipt)) => Ok(Concluded::Stored {
            uri: receipt.uri,
            sha256,
            bytes: receipt.bytes,
            charged_usd_micros,
        }),
        Ok(None) => Err(Problem::of("internal-error", RECEIPT_MISSING)
            .caused_by(&"the attempt is committed and has no receipt")),
        Err(_) => under_way,
    }
}

/// Complete a session and record how it ended.
async fn finish(
    state: AppState,
    storage: StorageState,
    session: UploadSession,
    completion: Completion,
) -> Result<Concluded, Problem> {
    let Some(file) = session.assembling_path.clone().map(PathBuf::from) else {
        let _ = completion.end(CompletionEnd::ContentLost).await;
        return Err(Problem::of(
            "session-expired",
            "the assembled file is gone; start a new session",
        ));
    };
    let work = store_assembled(&state, &storage, &session, &file, completion.claim());
    // Without the lease someone else is completing the session, or it is about to be given
    // back to its client.
    let outcome = match completion.hold(work).await {
        Ok(Some(outcome)) => outcome,
        Ok(None) => return Err(being_finalised()),
        Err(e) => return Err(being_finalised().caused_by(&e)),
    };
    let (end, answer) = match outcome {
        Err(problem) => (CompletionEnd::Reopened, Err(problem)),
        Ok(StoreOutcome::Mismatch) => (
            CompletionEnd::Failed("sha256_mismatch"),
            Err(Problem::of(
                "sha256-mismatch",
                "the assembled file does not match the declared sha256",
            )),
        ),
        Ok(StoreOutcome::Ok {
            upload,
            charged_usd_micros,
        }) => (
            CompletionEnd::Stored(StoredContent {
                attempt_id: upload.attempt_id,
                uri: upload.uri.clone(),
                charged_usd_micros,
            }),
            Ok(Concluded::Stored {
                uri: upload.uri,
                sha256: upload.sha256,
                bytes: upload.bytes,
                charged_usd_micros: charged_usd_micros.unwrap_or(0),
            }),
        ),
        Ok(StoreOutcome::Accepted { attempt_id }) => (
            CompletionEnd::UnderWay(attempt_id),
            Ok(Concluded::UnderWay(attempt_id)),
        ),
        Ok(StoreOutcome::Error {
            code,
            detail,
            extensions,
        }) => {
            let problem = extensions
                .into_iter()
                .fold(Problem::of(&code, detail), |p, (name, value)| {
                    p.with_extension(name, value)
                });
            let (account_id, backend) = (session.account_id, storage.backend_name());
            match load_live_attempt(&state.pool, account_id, backend, &session.sha256).await {
                // The attempt could not be released, so it is still to be settled.
                Ok(Some(live)) => (
                    CompletionEnd::UnderWay(live.id),
                    Ok(Concluded::UnderWay(live.id)),
                ),
                Ok(None) if tokio::fs::try_exists(&file).await.unwrap_or(true) => {
                    (CompletionEnd::Reopened, Err(problem))
                }
                Ok(None) => (CompletionEnd::ContentLost, Err(problem)),
                Err(e) => return Err(being_finalised().caused_by(&e)),
            }
        }
    };
    let keeps_file = matches!(end, CompletionEnd::Reopened);
    match completion.end(end).await {
        Ok(true) if !keeps_file => {
            discard_session_file(&state.pool, session.id, &file).await;
        }
        Ok(true) => {}
        // The answer stands either way: what is stored and charged is recorded with the
        // attempt. The session janitor closes the session, and its file goes with that.
        Ok(false) => {
            tracing::warn!(session_id = %session.id, "an upload session was taken over while it was completed");
        }
        Err(e) => {
            tracing::warn!(session_id = %session.id, error = %e, "the end of an upload session could not be recorded");
        }
    }
    answer
}

/// Store the assembled file, or say why that cannot be tried now.
async fn store_assembled(
    state: &AppState,
    storage: &StorageState,
    session: &UploadSession,
    file: &std::path::Path,
    claim: CompletionClaim,
) -> Result<StoreOutcome, Problem> {
    let ctx = UploadContext::resolve(state, session.account_id).await?;
    // Where the file came from makes no difference from here on.
    let staged = StagedFile::adopt_durable(file.into(), session.sha256, session.total_bytes);
    let content_type = &session.content_type;
    Ok(store_one(state, storage, &ctx, content_type, staged, Some(claim)).await)
}

/// The answer while the session is being completed and nothing can be said about it yet: ask
/// again.
fn being_finalised() -> Problem {
    Problem::of(
        "service-unavailable",
        "the upload is being finalised; retry complete",
    )
}

/// `DELETE /api/v1/poe/uploads/sessions/{sid}` — abandon a session.
pub async fn abandon(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(sid): Path<String>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = &state.config.problem_type_base;

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_POE_CREATE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if state.storage.is_none() {
        return problem(
            base,
            trace,
            "service-unavailable",
            "content storage is not configured",
        );
    }

    let Ok(session_id) = Uuid::parse_str(&sid) else {
        return problem(base, trace, "not-found", "no such upload session");
    };
    let account_id = viewer.account_id;
    match abandon_session(&state.pool, session_id, account_id).await {
        Ok(true) => {}
        Ok(false) => {
            return match load_session_for_account(&state.pool, session_id, account_id).await {
                Ok(Some(_)) => problem(
                    base,
                    trace,
                    "validation-failed",
                    "the upload has gone to storage and can no longer be abandoned",
                ),
                Ok(None) => problem(base, trace, "not-found", "no such upload session"),
                Err(e) => failure(base, trace, "the session lookup failed", &e),
            };
        }
        Err(e) => return failure(base, trace, "the session could not be abandoned", &e),
    }

    let mut response = StatusCode::NO_CONTENT.into_response();
    guard::apply_rate_headers(&mut response, &decision);
    response
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

/// Run the same cached-credit affordability check the billed path runs, returning a
/// problem when the entitled account cannot fund `bytes` of content.
async fn check_affordability(
    state: &AppState,
    storage: &StorageState,
    ctx: &UploadContext,
    bytes: u64,
) -> Option<Problem> {
    let funding = match ctx.funding(&state.pool, storage).await {
        Ok(funding) => funding,
        Err((code, detail)) => return Some(Problem::of(code, detail)),
    };
    match storage.backend().credit_cost(&funding, &[bytes]).await {
        Ok(_) => {
            let chargeable = chargeable_bytes(bytes, state.config.free_storage_bytes);
            refuse_uncovered_charge(state, ctx, chargeable).await
        }
        Err(crate::storage::StorageError::InsufficientCredit) => Some(Problem::of(
            "insufficient-storage-credit",
            "the storage funding source cannot fund content of this size",
        )),
        Err(e) => Some(
            Problem::of(
                "service-unavailable",
                "content storage could not be checked",
            )
            .caused_by(&e),
        ),
    }
}

/// A stable terminal signal for a chunk PUT against a non-open session.
fn session_not_open(base: &str, trace: Uuid, session: &UploadSession) -> Response {
    match session.state {
        SessionState::Expired => problem(
            base,
            trace,
            "session-expired",
            "the upload session has expired",
        ),
        SessionState::Completed => problem(
            base,
            trace,
            "validation-failed",
            "the session is already complete; no more chunks are accepted",
        ),
        SessionState::Failed => problem(
            base,
            trace,
            "sha256-mismatch",
            session
                .failure_reason
                .clone()
                .unwrap_or_else(|| "the session previously failed".to_string()),
        ),
        SessionState::Assembling => problem(
            base,
            trace,
            "validation-failed",
            "the session is being finalised; no more chunks are accepted",
        ),
        SessionState::Open => {
            // Unreachable for this helper, but render a benign signal rather than panic.
            problem(
                base,
                trace,
                "internal-error",
                "unexpected open session state",
            )
        }
    }
}

/// Build a problem response from a code and detail.
fn problem(base: &str, trace: Uuid, code: &str, detail: impl Into<String>) -> Response {
    Problem::of(code, detail).into_response_with(base, trace)
}

const VANISHED: &str = "the session is gone from under the request";

/// The answer when a step of the gateway's own did not work.
fn failure(base: &str, trace: Uuid, detail: &str, cause: &dyn std::fmt::Display) -> Response {
    Problem::of("internal-error", detail)
        .caused_by(cause)
        .into_response_with(base, trace)
}

/// Read back a session's authoritative received set and render the chunk-PUT 200
/// body. Shared by the first-arrival path and the idempotent re-PUT path so both
/// report the same `received`/`remaining`/`complete` shape from the same source.
async fn received_chunk_ok(
    state: &AppState,
    account_id: Uuid,
    session_id: Uuid,
    index: u32,
    decision: &crate::api::middleware::rate_limit::RateDecision,
    trace: Uuid,
) -> Response {
    let base = &state.config.problem_type_base;
    let session = match load_session_for_account(&state.pool, session_id, account_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return failure(base, trace, VANISHED, &"no such row"),
        Err(e) => return failure(base, trace, "the session lookup failed", &e),
    };
    let body = json!({
        "index": index,
        "received": session.received_indices(),
        "remaining": session.chunk_count.saturating_sub(session.received_count),
        "complete": session.is_complete(),
    });
    ok_json(body, decision)
}

/// Render a 200 JSON body and stamp the rate headers.
fn ok_json(body: Value, decision: &crate::api::middleware::rate_limit::RateDecision) -> Response {
    let mut response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
    )
        .into_response();
    guard::apply_rate_headers(&mut response, decision);
    response
}

/// Read the whole request body and parse it as the create JSON. The create body is
/// small (a declaration, never content), so buffering it is fine.
async fn read_json(body: Body) -> std::result::Result<CreateRequest, String> {
    let bytes = axum::body::to_bytes(body, 64 * 1024)
        .await
        .map_err(|e| format!("the request body could not be read: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("the request body was not valid JSON: {e}"))
}

/// Parse a 64-lowercase-hex string into a 32-byte digest.
fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return None;
    }
    let raw = hex::decode(s).ok()?;
    raw.try_into().ok()
}

/// The declared request `Content-Length`, when present and parseable.
fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
}

/// Parse the required RFC 9530 `Digest: sha-256=<base64>` header into a 32-byte
/// digest. The header value is a structured-field dictionary; this reads the
/// `sha-256` member's base64 byte-sequence value. A missing header, an absent
/// `sha-256` member, or a non-32-byte value is an error.
fn parse_digest_header(headers: &HeaderMap) -> std::result::Result<[u8; 32], String> {
    let raw = headers
        .get("digest")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| "the required Digest header is missing".to_string())?;

    for member in raw.split(',') {
        let member = member.trim();
        let Some((alg, value)) = member.split_once('=') else {
            continue;
        };
        if !alg.trim().eq_ignore_ascii_case("sha-256") {
            continue;
        }
        // RFC 9530 wraps the byte-sequence value in colons (`:<base64>:`); accept it
        // with or without the wrapping colons for client leniency.
        let value = value.trim().trim_matches(':');
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(value)
            .map_err(|_| "the Digest sha-256 value is not valid base64".to_string())?;
        return decoded
            .try_into()
            .map_err(|_| "the Digest sha-256 value is not 32 bytes".to_string());
    }
    Err("the Digest header does not carry a sha-256 member".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex32_accepts_lowercase_64_hex_only() {
        let hex = "ab".repeat(32);
        assert!(parse_hex32(&hex).is_some());
        // Wrong length.
        assert!(parse_hex32("abcd").is_none());
        // Uppercase is rejected (the wire form is lowercase).
        assert!(parse_hex32(&"AB".repeat(32)).is_none());
        // Non-hex.
        assert!(parse_hex32(&"zz".repeat(32)).is_none());
    }

    #[test]
    fn parse_digest_header_reads_the_sha256_member() {
        let digest = [0x11u8; 32];
        let b64 = base64::engine::general_purpose::STANDARD.encode(digest);

        // Bare form.
        let mut headers = HeaderMap::new();
        headers.insert("digest", format!("sha-256={b64}").parse().unwrap());
        assert_eq!(parse_digest_header(&headers).unwrap(), digest);

        // RFC 9530 colon-wrapped byte-sequence form.
        let mut wrapped = HeaderMap::new();
        wrapped.insert("digest", format!("sha-256=:{b64}:").parse().unwrap());
        assert_eq!(parse_digest_header(&wrapped).unwrap(), digest);

        // Case-insensitive algorithm token, with other members present.
        let mut mixed = HeaderMap::new();
        mixed.insert(
            "digest",
            format!("md5=xxxx, SHA-256={b64}").parse().unwrap(),
        );
        assert_eq!(parse_digest_header(&mixed).unwrap(), digest);
    }

    #[test]
    fn parse_digest_header_rejects_missing_or_malformed() {
        let empty = HeaderMap::new();
        assert!(parse_digest_header(&empty).is_err());

        let mut wrong_len = HeaderMap::new();
        let short = base64::engine::general_purpose::STANDARD.encode([0u8; 16]);
        wrong_len.insert("digest", format!("sha-256={short}").parse().unwrap());
        assert!(parse_digest_header(&wrong_len).is_err());

        let mut no_member = HeaderMap::new();
        no_member.insert("digest", "md5=abcd".parse().unwrap());
        assert!(parse_digest_header(&no_member).is_err());
    }
}
