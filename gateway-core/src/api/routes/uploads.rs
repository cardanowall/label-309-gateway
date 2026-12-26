//! The content-upload surface: streamed multipart staging, sign-once-in-route,
//! a durable pre-upload reservation, and a success-gated storage charge.
//!
//! `POST /api/v1/poe/uploads` accepts a `multipart/form-data` body whose `file*`
//! parts each carry a content blob. Each part is streamed to a tmpfs staging file
//! with a rolling SHA-256 and a byte ceiling (the smaller of the per-file limit
//! and what is left of the batch budget), so a multi-gigabyte blob is never
//! buffered in memory. The whole body is received and checked before anything in it is
//! stored: a request that is refused has cost nothing.
//!
//! A staged file is then deduped by `(account, sha256)` — re-uploading identical
//! bytes converges on the prior receipt rather than paying the provider twice. For a
//! fresh file the route signs the ANS-104 data item once (the randomised PSS signature,
//! and so the item id, is fixed before the first POST), writes a durable reservation plus
//! a USD hold and a believed winc charge BEFORE the provider is paid, claims the
//! single-POST lease, streams the reconstructed bytes to the backend, and on a 2xx commits
//! the receipt and the final charge — all keyed on the attempt id so the upload is
//! charged exactly once even under a concurrent retry or a crash. A file within the free
//! window goes the same way; there is only nothing to hold or to charge.
//!
//! The route returns 200 with a per-file ok/accepted/error result even when
//! individual files failed; a concurrent retry of the same in-flight bytes attaches
//! to the existing attempt and returns its `attempt_id` (the client reads the
//! terminal outcome through [`attempt_status`]). A crossed batch ceiling, too many
//! files, an over-declared `Content-Length`, an unknown `target`, or a malformed
//! multipart frame are hard problem responses.

use std::sync::Arc;

use axum::extract::{Multipart, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use rust_decimal::Decimal;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::middleware::idempotency::{self, Claim, Renewal, Settled};
use crate::api::middleware::scope;
use crate::api::problem::Problem;
use crate::api::routes::guard;
use crate::api::state::{AppState, StorageState, UploadSigning};
use crate::ledger::account::operator_for_account;
use crate::ledger::charge::{chargeable_bytes, Charge};
use crate::ledger::journal::load_balance_micros;
use crate::storage::{
    authorize_charge, load_attempt, lookup_receipt, reserve_attempt, Attempt, AttemptState,
    AuthorizedFunding, CompletionClaim, CreditCost, PersistedUpload, PromotedFile, ReleaseReason,
    ReserveOutcome, ReserveSpec, Sent, StagedFile, StagingError, StorageChargePrincipal,
    StorageError,
};

/// The multipart field prefix marking a content file part. Any other field name
/// (e.g. the `target` selector) is read by the staging loop.
const FILE_FIELD_PREFIX: &str = "file";

/// The multipart field naming the storage backend target.
const TARGET_FIELD: &str = "target";

/// `POST /api/v1/poe/uploads` — stream content to the storage backend.
///
/// Requires `poe:create`. See the module docs for the streaming, dedup, billing,
/// and per-file-result semantics. An `Idempotency-Key` header makes the whole batch
/// body replayable after it commits. The key is bound to the files, by content and type.
pub async fn uploads(
    State(state): State<AppState>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Response {
    let trace = guard::new_trace_id();
    let base = &state.config.problem_type_base;

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_POE_CREATE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    let Some(storage) = state.storage.as_ref() else {
        return Problem::of(
            "service-unavailable",
            "content storage is not configured for this deployment",
        )
        .into_response_with(base, trace);
    };

    let limits = state.config.upload_limits;
    // Cheap early-out: reject an honestly-declared over-large request before
    // streaming a byte. An under-declared length is still caught by the streaming
    // ceilings in the file loop.
    if let Some(declared) = content_length(&headers) {
        if limits.rejects_declared_length(declared) {
            return Problem::of(
                "envelope-too-large",
                format!(
                    "the declared request size {declared} bytes exceeds the {} byte batch ceiling",
                    limits.max_batch_bytes
                ),
            )
            .into_response_with(base, trace);
        }
    }

    let files = match receive_batch(&state, storage, viewer.account_id, multipart).await {
        Ok(files) => files,
        Err(problem) => return problem.into_response_with(base, trace),
    };

    // Whole-request replay (request-replay layer): a same-key retry that arrives
    // AFTER the first request stored its committed batch response replays the body
    // verbatim and stores nothing. The key is claimed once the files are here, because they
    // are what tells two requests apart.
    let path = "/api/v1/poe/uploads";
    let account = viewer.account_id;
    let same = fingerprint(&files);
    let claim = match idempotency::claim(&state, account, &headers, path, &same, trace).await {
        Ok(claim) => claim,
        Err(answer) => return answer,
    };

    let batch = match UploadContext::resolve(&state, account).await {
        Ok(ctx) => store_batch(&state, storage, &ctx, files, claim.as_ref()).await,
        Err(problem) => {
            if let Some(claim) = claim {
                claim.settle(Settled::Nothing).await;
            }
            return problem.into_response_with(base, trace);
        }
    };

    let payload = serde_json::to_string(&batch.body).unwrap_or_else(|_| "{}".into());
    let mut response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        payload.clone(),
    )
        .into_response();

    // Store the batch body for replay under the idempotency key, if one was supplied and no
    // file is worth another try. Otherwise a retry under the same key runs again: the files
    // already stored deduplicate against their receipts.
    if let Some(claim) = claim {
        let settled = match (batch.settled, batch.begun) {
            (true, _) => Settled::Whole(StatusCode::OK, &payload),
            (false, true) => Settled::InPart,
            (false, false) => Settled::Nothing,
        };
        claim.settle(settled).await;
    }

    guard::apply_rate_headers(&mut response, &decision);
    response
}

/// The per-request funding/signing context resolved once before the file loop.
///
/// Resolved once for a single-shot batch and once per resumable-upload `complete`,
/// so both ingress surfaces price and fund a stored file through the same seam.
#[derive(Clone)]
pub(crate) struct UploadContext {
    account_id: Uuid,
    operator_id: Uuid,
    /// The per-byte storage price (femto-USD) and the account's markup, resolved from the
    /// pricing seam: the ones a quote issued now would be priced with.
    ar_usd_per_byte_femto: i64,
    margin_pct: Decimal,
}

impl UploadContext {
    /// The source that pays for what this caller stores, or why none does.
    ///
    /// Asked for each file once its content is here: receiving it can take hours, in which
    /// the operator may have replaced the source.
    pub(crate) async fn funding(
        &self,
        pool: &sqlx::PgPool,
        storage: &StorageState,
    ) -> Result<AuthorizedFunding, (&'static str, &'static str)> {
        let principal = StorageChargePrincipal::Account {
            operator_id: self.operator_id,
            account_id: self.account_id,
        };
        match authorize_charge(pool, storage.backend_name(), principal).await {
            Ok(Some(funding)) => Ok(funding),
            Ok(None) => Err((
                "no-funding-grant",
                "no storage funding source entitles this account to store content",
            )),
            Err(e) => {
                tracing::error!(account_id = %self.account_id, error = %e, "a funding source could not be looked up");
                Err((
                    "service-unavailable",
                    "content storage funding could not be resolved",
                ))
            }
        }
    }

    /// What storing `chargeable_bytes` of one file is charged.
    fn price(&self, chargeable_bytes: u64) -> crate::Result<Charge> {
        Charge::storage(
            chargeable_bytes,
            self.ar_usd_per_byte_femto,
            self.margin_pct,
        )
    }

    /// Resolve the operator and the storage price. A missing pricing seam or operator is a
    /// retryable 503.
    pub(crate) async fn resolve(state: &AppState, account_id: Uuid) -> Result<Self, Problem> {
        let operator_id = match operator_for_account(&state.pool, account_id).await {
            Ok(Some(operator_id)) => operator_id,
            Ok(None) => {
                return Err(Problem::of(
                    "service-unavailable",
                    "the account is not provisioned under an operator",
                ))
            }
            Err(e) => {
                return Err(Problem::of(
                    "service-unavailable",
                    "content storage could not be resolved",
                )
                .caused_by(&e))
            }
        };

        // Resolve the storage price once for the batch. The pricing seam supplies the
        // FX the engine prices bytes at; without it the route cannot price a paid
        // upload, so report the dependency unavailable.
        let Some(pricing) = state.pricing.as_ref() else {
            return Err(Problem::of(
                "service-unavailable",
                "the pricing dependency is unavailable",
            ));
        };
        let inputs = match pricing.resolve_dyn(account_id, 0, 0, 0).await {
            Ok(inputs) => inputs,
            Err(e) => {
                return Err(Problem::of(
                    "service-unavailable",
                    "the pricing dependency is unavailable",
                )
                .caused_by(&e))
            }
        };

        Ok(Self {
            account_id,
            operator_id,
            ar_usd_per_byte_femto: inputs.fx.ar_usd_per_byte_femto,
            margin_pct: inputs.margin.margin_pct,
        })
    }
}

/// One file of a batch, received and not stored yet.
struct ReceivedFile {
    content_type: String,
    staged: StagedFile,
}

/// Receive the body of a batch: check its `target` and put each `file*` part on the staging
/// disk. What is wrong with any part of the request refuses all of it, and the files received
/// so far are gone with their handles.
async fn receive_batch(
    state: &AppState,
    storage: &StorageState,
    account_id: Uuid,
    mut multipart: Multipart,
) -> Result<Vec<ReceivedFile>, Problem> {
    let limits = state.config.upload_limits;
    let malformed = |e: axum::extract::multipart::MultipartError| {
        Problem::of(
            "invalid-body",
            format!("the multipart body could not be parsed: {e}"),
        )
    };
    let Some(staging) = storage.signing().map(UploadSigning::staging) else {
        return Err(Problem::of(
            "service-unavailable",
            "the upload signing seam is not configured for this deployment",
        ));
    };

    let mut files: Vec<ReceivedFile> = Vec::new();
    let mut staged_total: u64 = 0;
    while let Some(field) = multipart.next_field().await.map_err(malformed)? {
        let name = field.name().unwrap_or("").to_string();

        // The `target` selector is a validated enum: absent or `arweave` is accepted,
        // an explicit unknown value is rejected for the whole request (the backend
        // dispatch is keyed on it). Other non-file fields are drained and skipped so
        // the parser advances.
        //
        // Non-file fields are NEVER buffered whole: the route's body limit is sized
        // for multi-gigabyte file parts, so a metadata field read on trust would let
        // one hostile part allocate the whole batch ceiling in memory. `target` is
        // read through a tiny bounded collector; anything else is discarded
        // chunk-by-chunk.
        if name == TARGET_FIELD {
            let value = read_bounded_text(field, MAX_METADATA_FIELD_BYTES)
                .await
                .map_err(|detail| Problem::of("invalid-body", detail))?;
            if !value.is_empty() && value != "arweave" {
                return Err(Problem::of(
                    "unsupported-storage-target",
                    format!("storage target {value:?} is not supported; use \"arweave\""),
                ));
            }
            continue;
        }
        if !name.starts_with(FILE_FIELD_PREFIX) {
            drain_field(field).await.map_err(malformed)?;
            continue;
        }

        if files.len() == limits.max_files {
            return Err(Problem::of(
                "envelope-too-large",
                format!("an upload carries at most {} files", limits.max_files),
            ));
        }

        // As it was sent: the parsed one is absent when it could not be parsed.
        let declared = field.headers().get(header::CONTENT_TYPE);
        let content_type = checked_content_type(declared.map_or(b"", |value| value.as_bytes()))?;
        let remaining = limits.remaining_batch_budget(staged_total);
        let ceiling = limits.max_file_bytes.min(remaining);
        let staged = staging
            .stage(account_id, ceiling, field)
            .await
            .map_err(|refused| staging_problem(&refused))?;
        staged_total = staged_total.saturating_add(staged.bytes);
        files.push(ReceivedFile {
            content_type,
            staged,
        });
    }
    Ok(files)
}

/// The longest content type taken. It is stored as a tag of the data item, whose tags have
/// 4096 bytes together.
const MAX_CONTENT_TYPE_BYTES: usize = 1024;

/// The content type a file is stored under: the declared one, or for an empty one that of plain
/// bytes.
/// Refused before the content is received when it could not be stored with it.
pub(crate) fn checked_content_type(declared: &[u8]) -> Result<String, Problem> {
    if declared.is_empty() {
        return Ok("application/octet-stream".into());
    }
    let printable = declared.iter().all(|b| (b' '..=b'~').contains(b));
    if printable && declared.len() <= MAX_CONTENT_TYPE_BYTES {
        return Ok(declared.iter().copied().map(char::from).collect());
    }
    Err(Problem::of(
        "validation-failed",
        format!("a content type is printable ASCII of at most {MAX_CONTENT_TYPE_BYTES} characters"),
    ))
}

/// What tells one batch from another: its files in their order, each by content and type.
fn fingerprint(files: &[ReceivedFile]) -> Vec<u8> {
    let mut same = Vec::new();
    for file in files {
        same.extend_from_slice(&file.staged.sha256);
        same.extend_from_slice(&(file.content_type.len() as u64).to_be_bytes());
        same.extend_from_slice(file.content_type.as_bytes());
    }
    same
}

/// Store the files of a batch one after the other, returning the batch wire body.
async fn store_batch(
    state: &AppState,
    storage: &StorageState,
    ctx: &UploadContext,
    files: Vec<ReceivedFile>,
    claim: Option<&Claim>,
) -> BatchOutcome {
    let mut results: Vec<Value> = Vec::new();
    let mut settled = true;
    let mut begun = false;
    for (idx, file) in files.into_iter().enumerate() {
        let outcome = store_to_the_end(state, storage, ctx, file, claim.map(Claim::renewal)).await;
        settled &= outcome.is_settled();
        begun |= matches!(
            outcome,
            StoreOutcome::Ok { .. } | StoreOutcome::Accepted { .. }
        );
        results.push(outcome.into_batch_value(idx));
    }
    BatchOutcome {
        body: json!({ "uploads": results }),
        settled,
        begun,
    }
}

const STAGING_FAILED: &str = "the upload could not be written to the staging disk";

/// The problem that answers a refusal to take an upload's bytes.
pub(crate) fn staging_problem(refused: &StagingError) -> Problem {
    match refused {
        StagingError::TooLarge { .. } => Problem::of(
            "envelope-too-large",
            "an uploaded file exceeded the size ceiling",
        ),
        StagingError::Stream(detail) => Problem::of(
            "invalid-body",
            format!("the upload stream was truncated or malformed: {detail}"),
        ),
        StagingError::DiskFull => Problem::of(
            "service-unavailable",
            "the gateway is short of disk space for uploads, retry later",
        ),
        StagingError::AccountOverLimit { limit } => Problem::of(
            "too-many-open-sessions",
            format!("this account may have at most {limit} bytes of uploads under way"),
        ),
        StagingError::Io(detail) => Problem::of("internal-error", STAGING_FAILED).caused_by(detail),
    }
}

/// The result of driving the multipart batch.
struct BatchOutcome {
    /// The wire body.
    body: Value,
    /// Whether sending the same batch again would change nothing for any of its files.
    settled: bool,
    /// Whether any of its files is stored, or on its way.
    begun: bool,
}

/// The disposition of storing one logical file, independent of the wire shape it is
/// rendered onto.
///
/// `store_one` produces this so both ingress surfaces — the single-shot multipart
/// batch and the resumable-upload `complete` — share one pipeline yet render their
/// own contract. The batch path keys it on a per-file `idx`
/// ([`StoreOutcome::into_batch_value`]); the session path renders the single-file
/// `ok`/`accepted`/dedup shape directly.
#[derive(Debug, Clone)]
pub(crate) enum StoreOutcome {
    /// A committed (or deduped) upload. `charged_usd_micros` is `None` for a
    /// pre-POST dedup hit (the prior receipt is the source of truth) and `Some` for
    /// a fresh or settled upload (`0` on a free-window or deduped commit). `upload`
    /// is the committed receipt itself, never values assembled from the provider's
    /// response: on a deduped commit the two name different artifacts.
    Ok {
        upload: PersistedUpload,
        charged_usd_micros: Option<i64>,
    },
    /// The upload is under way and will be finished without this request: a concurrent one
    /// is sending the same content, or the provider left open whether it has it. The caller
    /// polls the attempt for the terminal outcome.
    Accepted { attempt_id: Uuid },
    /// Nothing was stored: the content is not what its digest says.
    Mismatch,
    /// Nothing was stored, and nothing is under way.
    Error {
        code: String,
        detail: String,
        /// The members the problem body carries beyond the code and the detail.
        extensions: Vec<(&'static str, Value)>,
    },
}

impl StoreOutcome {
    fn stored(upload: PersistedUpload, charged_usd_micros: Option<i64>) -> Self {
        StoreOutcome::Ok {
            upload,
            charged_usd_micros,
        }
    }

    fn error(code: &str, detail: impl Into<String>) -> Self {
        StoreOutcome::Error {
            code: code.to_string(),
            detail: detail.into(),
            extensions: Vec::new(),
        }
    }

    /// A file that could not be stored because a step of the gateway's own did not work.
    fn failed(code: &str, detail: &str, cause: &dyn std::fmt::Display) -> Self {
        tracing::error!(code, detail, cause = %cause, "a file of an upload failed");
        StoreOutcome::error(code, detail)
    }

    /// An attempt whose end this request does not get to see. The recovery sweep settles it.
    fn left_to_the_sweep(attempt_id: Uuid, cause: &crate::Error) -> Self {
        tracing::warn!(%attempt_id, error = %cause, "an upload attempt is left to the recovery sweep");
        StoreOutcome::Accepted { attempt_id }
    }

    fn insufficient_funds(balance_micros: i64, required_micros: i64) -> Self {
        StoreOutcome::Error {
            code: INSUFFICIENT_FUNDS.to_string(),
            detail: INSUFFICIENT_FUNDS_DETAIL.to_string(),
            extensions: funds_extensions(balance_micros, required_micros),
        }
    }

    fn insufficient_credit() -> Self {
        Self::error(
            "insufficient-storage-credit",
            "the storage funding source cannot fund content of this size",
        )
    }

    fn from_storage_error(error: &StorageError) -> Self {
        let (code, detail) = storage_error_parts(error);
        StoreOutcome::Error {
            code,
            detail,
            extensions: Vec::new(),
        }
    }

    /// Whether uploading the same content again would change nothing: it is stored, or the
    /// provider will not have it. An upload under way may still fail, and every other failure
    /// may pass, by itself or once the account is topped up.
    fn is_settled(&self) -> bool {
        match self {
            StoreOutcome::Ok { .. } => true,
            StoreOutcome::Accepted { .. } | StoreOutcome::Mismatch => false,
            StoreOutcome::Error { code, .. } => code == STORAGE_REJECTED,
        }
    }

    /// Project onto the per-file batch wire shape, keyed on the file's `idx`.
    fn into_batch_value(self, idx: usize) -> Value {
        match self {
            StoreOutcome::Ok {
                upload,
                charged_usd_micros,
            } => upload_ok(
                idx,
                &upload.uri,
                &upload.sha256_hex(),
                upload.bytes,
                charged_usd_micros,
            ),
            StoreOutcome::Accepted { attempt_id } => json!({
                "idx": idx,
                "accepted": true,
                "attempt_id": attempt_id.to_string(),
            }),
            StoreOutcome::Mismatch => {
                upload_error(idx, "sha256-mismatch", "the file does not match its sha256")
            }
            StoreOutcome::Error { code, detail, .. } => upload_error(idx, &code, &detail),
        }
    }
}

const STORAGE_REJECTED: &str = "storage-rejected";
const INSUFFICIENT_FUNDS: &str = "insufficient-funds";
const INSUFFICIENT_FUNDS_DETAIL: &str = "the account balance does not cover the storage charge";

/// The members an `insufficient-funds` problem carries, so a client can tell the
/// person how much is missing.
fn funds_extensions(balance_micros: i64, required_micros: i64) -> Vec<(&'static str, Value)> {
    vec![
        ("balance_usd_micros", json!(balance_micros.to_string())),
        ("required_usd_micros", json!(required_micros.to_string())),
    ]
}

const CHARGE_FAILED: &str = "the charge for the upload could not be worked out";

/// Refuse an upload the account's balance does not cover, before any byte is sent.
///
/// This is an early answer, not the authority: nothing is held, and
/// [`reserve_attempt`] checks again under the locked balance when the bytes are
/// there. It spares a client a multi-gigabyte upload that could only end in a 402.
pub(crate) async fn refuse_uncovered_charge(
    state: &AppState,
    ctx: &UploadContext,
    chargeable_bytes: u64,
) -> Option<Problem> {
    let required = match ctx.price(chargeable_bytes) {
        Ok(charge) => charge.total_usd_micros(),
        Err(e) => return Some(Problem::of("internal-error", CHARGE_FAILED).caused_by(&e)),
    };
    let balance = match load_balance_micros(&state.pool, ctx.account_id).await {
        Ok(balance) => balance,
        Err(e) => {
            return Some(
                Problem::of("internal-error", "the account balance could not be read")
                    .caused_by(&e),
            )
        }
    };
    if balance >= required {
        return None;
    }
    let refusal = Problem::of(INSUFFICIENT_FUNDS, INSUFFICIENT_FUNDS_DETAIL);
    Some(
        funds_extensions(balance, required)
            .into_iter()
            .fold(refusal, |p, (name, value)| p.with_extension(name, value)),
    )
}

/// [`store_one`] as a task of its own, so that an upload once begun is finished even when the
/// client hangs up in the middle of it. The key of the request stays bound until then.
async fn store_to_the_end(
    state: &AppState,
    storage: &StorageState,
    ctx: &UploadContext,
    file: ReceivedFile,
    key: Option<Arc<Renewal>>,
) -> StoreOutcome {
    let (state, storage, ctx) = (state.clone(), storage.clone(), ctx.clone());
    let work = tokio::spawn(async move {
        let _key = key;
        let ReceivedFile {
            content_type,
            staged,
        } = file;
        store_one(&state, &storage, &ctx, &content_type, staged, None).await
    });
    work.await
        .unwrap_or_else(|e| StoreOutcome::failed("internal-error", "the upload broke off", &e))
}

/// Store one staged file: dedup, then the reservation -> POST -> commit saga.
///
/// Whether the file is within the free window makes no difference to the way it is stored,
/// only to what is held and charged for it: nothing.
///
/// The source of the staged file (single-shot tmpfs scratch, or a resumable-upload
/// assembled durable file adopted via [`StagedFile::adopt_durable`]) is invisible
/// here: this is the single billing/dedup entry point both ingress surfaces converge on,
/// so a logical file is charged exactly once regardless of how its bytes arrived. `session` is
/// the resumable upload they came through.
pub(crate) async fn store_one(
    state: &AppState,
    storage: &StorageState,
    ctx: &UploadContext,
    content_type: &str,
    staged: StagedFile,
    session: Option<CompletionClaim>,
) -> StoreOutcome {
    let pool = &state.pool;
    let account_id = ctx.account_id;
    let backend = storage.backend_name();

    // Dedup BEFORE any work: an account re-uploading identical bytes to this backend
    // converges on the prior receipt and the provider is never paid twice. The same
    // bytes on a different backend are a separate artifact, so the backend is part of
    // the dedup key.
    match lookup_receipt(pool, account_id, backend, &staged.sha256).await {
        Ok(Some(existing)) => return StoreOutcome::stored(existing, None),
        Ok(None) => {}
        Err(e) => {
            return StoreOutcome::failed("internal-error", "the upload dedup lookup failed", &e)
        }
    }

    let chargeable_bytes = chargeable_bytes(staged.bytes, state.config.free_storage_bytes);

    let Some(signing) = storage.signing() else {
        return StoreOutcome::error(
            "service-unavailable",
            "the upload signing seam is not configured for this deployment",
        );
    };

    // Fast-path attach: if an in-flight attempt for these exact bytes already exists,
    // attach to it without signing. This is a cheap optimisation; the authoritative
    // claim is the ON CONFLICT insert in reserve_attempt.
    match crate::storage::load_live_attempt(pool, account_id, backend, &staged.sha256).await {
        Ok(Some(live)) => return attach_outcome(&live),
        Ok(None) => {}
        Err(e) => {
            return StoreOutcome::failed("internal-error", "the upload attach lookup failed", &e)
        }
    }

    let funding = match ctx.funding(pool, storage).await {
        Ok(funding) => funding,
        Err((code, detail)) => return StoreOutcome::error(code, detail),
    };
    let funding = &funding;

    // What the provider will take, from the cached operator credit (no provider call).
    let credit_cost = if chargeable_bytes == 0 {
        CreditCost::NOTHING
    } else {
        match storage
            .backend()
            .credit_cost(funding, &[staged.bytes])
            .await
        {
            Ok(cost) => cost,
            Err(StorageError::InsufficientCredit) => return StoreOutcome::insufficient_credit(),
            Err(e) => {
                return StoreOutcome::failed(
                    "service-unavailable",
                    "content storage could not be checked",
                    &e,
                )
            }
        }
    };

    // Sign ONCE. The randomised PSS signature, and so the item id, is fixed here.
    let envelope = match sign_staged(signing, funding, content_type, &staged).await {
        Ok(Some(envelope)) => envelope,
        Ok(None) => return StoreOutcome::Mismatch,
        Err(detail) => {
            return StoreOutcome::failed(
                "internal-error",
                "the upload could not be signed",
                &detail,
            )
        }
    };
    let owner = match signing.keyring().arweave_signer_for(funding) {
        Some(signer) => signer.owner(),
        None => {
            return StoreOutcome::error(
                "service-unavailable",
                "this instance does not hold the funding key for the resolved source",
            )
        }
    };

    // The deterministic user-facing USD charge, markup included: the calculation a quote
    // makes for a file of this size.
    let charge = match ctx.price(chargeable_bytes) {
        Ok(charge) => charge,
        Err(e) => return StoreOutcome::failed("internal-error", CHARGE_FAILED, &e),
    };

    let sha256 = staged.sha256;
    let bytes = staged.bytes;

    // Mint the attempt id ONCE: it names the row and, through the recorded path, the
    // content of a single-shot upload. That file moves only after the row exists, so a
    // refused reservation leaves the bytes with whoever staged them, and a file under an
    // attempt's name always has the row that owns it.
    let attempt_id = Uuid::now_v7();
    let staging = signing.staging();
    let staged_path = staging
        .content_path(&staged, attempt_id)
        .to_string_lossy()
        .into_owned();

    let spec = ReserveSpec {
        id: attempt_id,
        account_id,
        operator_id: ctx.operator_id,
        funding_source_id: funding.funding_source_id(),
        backend,
        sha256,
        bytes,
        chargeable_bytes,
        charge,
        margin_pct: ctx.margin_pct,
        credit_cost,
        data_item_id: &envelope.id_b64url,
        data_item_signature: &envelope.signature,
        data_item_anchor: envelope.anchor.as_ref().map(|a| a.as_slice()),
        data_item_tag_bytes: &envelope.tag_bytes,
        staged_path: &staged_path,
        request_id: None,
        session,
        lease_ttl: signing.upload_claim_lease_ttl(),
    };

    let lease = match reserve_attempt(pool, &spec).await {
        Ok(ReserveOutcome::Claimed(lease)) => lease,
        // Lost the live-slot race: a contender owns the logical upload. Drop the
        // wasted signature and attach to the winner.
        Ok(ReserveOutcome::Attached(winner)) => return attach_outcome(&winner),
        // A contender has stored these exact bytes in the meantime: its receipt is a dedup
        // hit (no charge).
        Ok(ReserveOutcome::Deduplicated(existing)) => return StoreOutcome::stored(existing, None),
        Ok(ReserveOutcome::InsufficientFunds { balance_micros }) => {
            return StoreOutcome::insufficient_funds(balance_micros, charge.total_usd_micros())
        }
        Ok(ReserveOutcome::InsufficientCredit) => return StoreOutcome::insufficient_credit(),
        Ok(ReserveOutcome::SourceNotActive) => {
            return StoreOutcome::error(
                "service-unavailable",
                "the storage funding source has just been replaced, retry",
            )
        }
        Ok(ReserveOutcome::SessionTakenOver) => {
            return StoreOutcome::error(
                "service-unavailable",
                "the upload session was abandoned or taken over",
            )
        }
        Err(e) => {
            return StoreOutcome::failed("internal-error", "the upload reservation failed", &e)
        }
    };

    // The attempt owns the content from here: a crash after the POST is recoverable
    // from the row and this file. Syncing a large file may take longer than the lease lasts,
    // and the sweep would take content that is not in place yet for lost.
    let content = match lease.hold(staging.promote(staged, attempt_id)).await {
        Ok(Some(Ok(content))) => content,
        Ok(Some(Err(e))) => {
            let _ = lease
                .give_up(ReleaseReason::UnrecoverableStagedContentLost)
                .await;
            return StoreOutcome::failed("internal-error", STAGING_FAILED, &e);
        }
        Ok(None) => return StoreOutcome::Accepted { attempt_id },
        Err(e) => return StoreOutcome::left_to_the_sweep(attempt_id, &e),
    };

    let sent = lease
        .send(
            &**storage.backend(),
            funding,
            &envelope,
            &owner,
            content.path(),
        )
        .await;
    match sent {
        // The reported charge is the amount the settlement ACTUALLY debited, not the
        // reserve-time estimate: a deduped commit (the bytes were already stored for this
        // account on this backend) charges nothing, so it reports `0` and returns the
        // existing receipt's URI.
        Ok(Sent::Committed { charged_usd_micros }) => {
            let _ = content.discard().await;
            committed_outcome(
                pool,
                account_id,
                backend,
                &sha256,
                attempt_id,
                charged_usd_micros,
            )
            .await
        }
        Ok(Sent::Failed(e @ StorageError::Unavailable(_))) => {
            // Ambiguous: the POST may have been accepted before the connection dropped. The
            // attempt stays reserved, and the recovery sweep finds out and sends it again.
            // So the upload is under way, not failed: the client learns from the attempt how
            // it ends.
            let _ = lease.put_off(&e).await;
            StoreOutcome::Accepted { attempt_id }
        }
        Ok(Sent::Failed(e)) => {
            // Definite failure (a refusal, or a fault before any bytes were sent):
            // the bytes never landed. Release the hold and refund the believed winc, and
            // only then part with the content: whoever took the attempt over needs it.
            match lease.give_up(ReleaseReason::ProviderRejected).await {
                Ok(true) => {
                    let _ = content.give_back().await;
                    StoreOutcome::from_storage_error(&e)
                }
                Ok(false) => taken_over(pool, attempt_id, content).await,
                Err(e) => StoreOutcome::left_to_the_sweep(attempt_id, &e),
            }
        }
        Ok(Sent::TakenOver) => taken_over(pool, attempt_id, content).await,
        Err(e) => StoreOutcome::left_to_the_sweep(attempt_id, &e),
    }
}

/// The outcome of an attempt another worker took over from this one.
///
/// The lease lapses when this process is paused or cannot reach the database for too long.
/// A recovery sweep then has the attempt: it sends these bytes itself, or has settled the
/// attempt already.
async fn taken_over(pool: &sqlx::PgPool, attempt_id: Uuid, content: PromotedFile) -> StoreOutcome {
    let attempt = match load_attempt(pool, attempt_id).await {
        Ok(Some(attempt)) => attempt,
        Ok(None) => return StoreOutcome::Accepted { attempt_id },
        Err(e) => return StoreOutcome::left_to_the_sweep(attempt_id, &e),
    };
    match (attempt.state, attempt.settled_charge_usd_micros) {
        (AttemptState::Committed, Some(charged_usd_micros)) => {
            committed_outcome(
                pool,
                attempt.account_id,
                &attempt.backend,
                &attempt.sha256,
                attempt_id,
                charged_usd_micros,
            )
            .await
        }
        (AttemptState::Released, _) => {
            let _ = content.give_back().await;
            StoreOutcome::error(
                "service-unavailable",
                "the upload was not sent in time, retry",
            )
        }
        // Still being sent: polling the attempt tells how it ends.
        _ => StoreOutcome::Accepted { attempt_id },
    }
}

/// The outcome of a committed attempt, read from the receipt the commit left.
///
/// The receipt is the authority on what is stored: on a deduped commit it names the
/// artifact an earlier upload stored, not the one the provider just returned. When it
/// cannot be read the upload is reported `accepted` against its attempt, so the
/// caller polls the committed outcome instead of being handed a URI that a later
/// lookup would contradict.
async fn committed_outcome(
    pool: &sqlx::PgPool,
    account_id: Uuid,
    backend: &str,
    sha256: &[u8; 32],
    attempt_id: Uuid,
    charged_usd_micros: i64,
) -> StoreOutcome {
    match lookup_receipt(pool, account_id, backend, sha256).await {
        Ok(Some(upload)) => StoreOutcome::stored(upload, Some(charged_usd_micros)),
        Ok(None) => StoreOutcome::Accepted { attempt_id },
        Err(e) => {
            tracing::warn!(%attempt_id, error = %e, "the receipt of a stored file could not be read");
            StoreOutcome::Accepted { attempt_id }
        }
    }
}

/// The answer about content that is stored when nothing says where.
pub(crate) const RECEIPT_MISSING: &str = "the receipt of the stored content is missing";

/// `GET /api/v1/poe/uploads/attempts/{attempt_id}` — the authoritative terminal
/// outcome of an upload attempt.
///
/// A client that attached to an in-flight attempt (or whose original connection
/// dropped) polls this for the result: `reserved` (still in flight), `committed`
/// (success, with the `uri` and `charged_usd_micros`), or `released` (failure, with
/// the `reason`). The row is read POST-CAS, so it never dangles. An attempt the
/// caller does not own returns 404 indistinguishably from a non-existent one.
pub async fn attempt_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(attempt_id): Path<String>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = &state.config.problem_type_base;

    let (viewer, decision) =
        match guard::authorize(&state, &headers, scope::SCOPE_POE_CREATE, 1, trace).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    if state.storage.is_none() {
        return Problem::of(
            "service-unavailable",
            "content storage is not configured for this deployment",
        )
        .into_response_with(base, trace);
    }

    let Ok(attempt_id) = Uuid::parse_str(&attempt_id) else {
        return Problem::of("not-found", "no such upload attempt").into_response_with(base, trace);
    };

    let attempt = match load_attempt(&state.pool, attempt_id).await {
        Ok(Some(attempt)) => attempt,
        Ok(None) => {
            return Problem::of("not-found", "no such upload attempt")
                .into_response_with(base, trace)
        }
        Err(e) => {
            return Problem::of(
                "service-unavailable",
                "the upload attempt could not be read",
            )
            .caused_by(&e)
            .into_response_with(base, trace)
        }
    };

    // Ownership: an attempt the caller does not own is indistinguishable from a
    // non-existent one (no cross-account existence oracle).
    if attempt.account_id != viewer.account_id {
        return Problem::of("not-found", "no such upload attempt").into_response_with(base, trace);
    }

    let body = match attempt.state {
        AttemptState::Reserved => {
            let mut body = json!({
                "attempt_id": attempt.id.to_string(),
                "state": "reserved",
                "sha256": attempt.sha256_hex(),
                "bytes": attempt.bytes,
                "backend": attempt.backend,
            });
            if let Some(at) = attempt.next_send_at.filter(|at| *at > chrono::Utc::now()) {
                body["next_send_at"] = json!(at.to_rfc3339());
            }
            body
        }
        AttemptState::Committed => {
            // Join the committed receipt for the URI; the charge is what the
            // settlement ACTUALLY debited, which is 0 for a deduped commit (the bytes
            // were already stored) and the held amount for a fresh receipt. A failed
            // receipt read is a 503 the client retries, never a committed outcome
            // with an empty URI.
            let receipt = match lookup_receipt(
                &state.pool,
                attempt.account_id,
                &attempt.backend,
                &attempt.sha256,
            )
            .await
            {
                Ok(Some(receipt)) => receipt,
                Ok(None) => {
                    tracing::error!(attempt_id = %attempt.id, "a stored upload has no receipt");
                    return Problem::of("internal-error", RECEIPT_MISSING)
                        .into_response_with(base, trace);
                }
                Err(e) => {
                    return Problem::of(
                        "service-unavailable",
                        "the upload receipt could not be read",
                    )
                    .caused_by(&e)
                    .into_response_with(base, trace)
                }
            };
            json!({
                "attempt_id": attempt.id.to_string(),
                "state": "committed",
                "sha256": attempt.sha256_hex(),
                "bytes": attempt.bytes,
                "backend": attempt.backend,
                "uri": receipt.uri,
                "charged_usd_micros": attempt.settled_charge_usd_micros.unwrap_or(0),
            })
        }
        AttemptState::Released => json!({
            "attempt_id": attempt.id.to_string(),
            "state": "released",
            "sha256": attempt.sha256_hex(),
            "bytes": attempt.bytes,
            "backend": attempt.backend,
            "reason": attempt
                .release_reason
                .map(|r| r.as_str())
                .unwrap_or("provider_rejected"),
        }),
    };

    let mut response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
    )
        .into_response();
    guard::apply_rate_headers(&mut response, &decision);
    response
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

/// Sign a staged file's data item once, streaming the content through the deep-hash
/// so a multi-GB body is never buffered. `None` when the content is not what its digest says.
///
/// The digest is taken of the very bytes that are signed. The assembling file of a session
/// can still be written to by a late chunk after any earlier look at it, and what changes
/// after the signature the provider refuses.
///
/// The signer is resolved INSIDE the blocking task from the shared keyring and the
/// funding capability, so the secret never crosses the await boundary and the
/// synchronous `std::io::Read`-based streaming sign never stalls the async runtime.
/// A funding source whose key this instance does not hold is an error here, not a
/// silent miss.
async fn sign_staged(
    signing: &UploadSigning,
    funding: &AuthorizedFunding,
    content_type: &str,
    staged: &StagedFile,
) -> Result<Option<ans104::SignedEnvelope>, String> {
    let path = staged.path().to_path_buf();
    let declared = staged.sha256;
    let data_len = staged.bytes;
    let content_type = content_type.to_string();
    let keyring = signing.keyring().clone();
    let funding = funding.clone();
    tokio::task::spawn_blocking(move || {
        let signer = keyring
            .arweave_signer_for(&funding)
            .ok_or_else(|| "this instance does not hold the funding key".to_string())?;
        let file = std::fs::File::open(&path)
            .map_err(|e| format!("opening staged file for signing: {e}"))?;
        let mut content = HashedReader {
            inner: file,
            sha256: Sha256::new(),
        };
        let tags = vec![ans104::Tag::new("Content-Type", content_type.into_bytes())];
        let envelope = signer
            .sign_streaming_envelope(None, None, &tags, &mut content, data_len)
            .map_err(|e| format!("signing the data item: {e}"))?;
        let signed: [u8; 32] = content.sha256.finalize().into();
        Ok((signed == declared).then_some(envelope))
    })
    .await
    .map_err(|e| format!("the signing task panicked: {e}"))?
}

/// Folds everything read through it into a SHA-256.
struct HashedReader<R> {
    inner: R,
    sha256: Sha256,
}

impl<R: std::io::Read> std::io::Read for HashedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.sha256.update(&buf[..read]);
        Ok(read)
    }
}

/// The declared request `Content-Length`, when present and parseable.
fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
}

/// The ceiling on a non-file metadata field's value (the `target` selector). The
/// longest valid value is a short backend name; 256 bytes leaves headroom without
/// letting a metadata part allocate anything worth attacking.
const MAX_METADATA_FIELD_BYTES: usize = 256;

/// Collect a small text field, refusing it the instant it crosses `cap` bytes.
/// Used instead of `Field::text()` for metadata fields, because the route's body
/// limit is sized for multi-gigabyte file parts and a whole-field read on trust
/// would buffer up to that limit into memory.
async fn read_bounded_text(
    mut field: axum::extract::multipart::Field<'_>,
    cap: usize,
) -> Result<String, String> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|e| format!("the multipart body could not be parsed: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > cap {
            return Err(format!("a metadata field exceeded the {cap} byte ceiling"));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|_| "a metadata field was not valid UTF-8".to_string())
}

/// Discard an unrecognised field chunk-by-chunk so the parser advances without
/// buffering it (the streaming counterpart of `Field::bytes()`).
async fn drain_field(
    mut field: axum::extract::multipart::Field<'_>,
) -> Result<(), axum::extract::multipart::MultipartError> {
    while field.chunk().await?.is_some() {}
    Ok(())
}

/// Project an attached winner onto a store outcome: the caller polls the winner's
/// attempt for the terminal result. A reserved winner is still in flight; a settled
/// winner (committed/released) has its committed dedup as the source of truth, but
/// either way the disposition is `accepted` keyed to the same attempt id.
fn attach_outcome(winner: &Attempt) -> StoreOutcome {
    StoreOutcome::Accepted {
        attempt_id: winner.id,
    }
}

/// A successful per-file upload result, optionally carrying the storage charge.
fn upload_ok(
    idx: usize,
    uri: &str,
    sha256_hex: &str,
    bytes: u64,
    charged_usd_micros: Option<i64>,
) -> Value {
    let mut v = json!({
        "idx": idx,
        "ok": true,
        "uri": uri,
        "sha256": sha256_hex,
        "bytes": bytes,
    });
    if let Some(charge) = charged_usd_micros {
        v["charged_usd_micros"] = json!(charge);
    }
    v
}

/// A failed per-file upload result.
fn upload_error(idx: usize, code: &str, detail: &str) -> Value {
    json!({
        "idx": idx,
        "ok": false,
        "error": { "code": code, "detail": detail },
    })
}

/// Map a storage-backend error to a stable problem code and human detail, shared by
/// the batch per-file result and the session-complete disposition.
fn storage_error_parts(error: &StorageError) -> (String, String) {
    match error {
        StorageError::InsufficientCredit => (
            "insufficient-storage-credit".to_string(),
            "the storage backend has insufficient credit to store this content".to_string(),
        ),
        StorageError::Rejected(d) => (
            STORAGE_REJECTED.to_string(),
            format!("the storage provider refused this content: {d}"),
        ),
        StorageError::Unavailable(_) | StorageError::Misconfigured(_) => (
            "service-unavailable".to_string(),
            "the storage backend cannot take content now".to_string(),
        ),
        StorageError::Build(_) | StorageError::Io(_) => (
            "internal-error".to_string(),
            "the content could not be prepared for the storage backend".to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_ok_carries_the_wire_shape_and_optional_charge() {
        let v = upload_ok(2, "ar://abc", "ff00", 42, Some(1_000));
        assert_eq!(v["idx"], 2);
        assert_eq!(v["ok"], true);
        assert_eq!(v["uri"], "ar://abc");
        assert_eq!(v["sha256"], "ff00");
        assert_eq!(v["bytes"], 42);
        assert_eq!(v["charged_usd_micros"], 1_000);

        // The free path omits the charge field entirely (not present, not null).
        let free = upload_ok(0, "ar://x", "00", 1, None);
        assert!(free.get("charged_usd_micros").is_none());
    }

    #[test]
    fn upload_error_carries_a_code_and_detail() {
        let v = upload_error(0, "internal-error", "boom");
        assert_eq!(v["idx"], 0);
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["code"], "internal-error");
        assert_eq!(v["error"]["detail"], "boom");
    }

    #[test]
    fn storage_error_maps_to_a_stable_code() {
        let (code, _) = storage_error_parts(&StorageError::InsufficientCredit);
        assert_eq!(code, "insufficient-storage-credit");

        let (code, _) = storage_error_parts(&StorageError::Unavailable("429".to_string()));
        assert_eq!(code, "service-unavailable");

        let (code, _) = storage_error_parts(&StorageError::Build("sign".to_string()));
        assert_eq!(code, "internal-error");
    }

    #[test]
    fn store_outcome_renders_the_batch_dispositions() {
        let upload = PersistedUpload {
            id: Uuid::nil(),
            uri: "ar://abc".to_string(),
            data_item_id: "abc".to_string(),
            sha256: [0xff; 32],
            bytes: 42,
            attempt_id: None,
        };
        let ok = StoreOutcome::stored(upload, Some(7)).into_batch_value(2);
        assert_eq!(ok["idx"], 2);
        assert_eq!(ok["ok"], true);
        assert_eq!(ok["uri"], "ar://abc");
        assert_eq!(ok["charged_usd_micros"], 7);

        let attempt_id = Uuid::now_v7();
        let accepted = StoreOutcome::Accepted { attempt_id }.into_batch_value(3);
        assert_eq!(accepted["idx"], 3);
        assert_eq!(accepted["accepted"], true);
        assert_eq!(accepted["attempt_id"], attempt_id.to_string());

        let err = StoreOutcome::error("internal-error", "boom").into_batch_value(0);
        assert_eq!(err["ok"], false);
        assert_eq!(err["error"]["code"], "internal-error");
    }

    #[test]
    fn attach_outcome_is_accepted_keyed_to_the_winner() {
        let attempt = Attempt {
            id: Uuid::now_v7(),
            account_id: Uuid::now_v7(),
            funding_source_id: Uuid::now_v7(),
            backend: "turbo".into(),
            sha256: [0u8; 32],
            bytes: 1,
            chargeable_bytes: 0,
            charged_usd_micros: 0,
            settled_charge_usd_micros: None,
            data_item_id: "id".into(),
            state: AttemptState::Reserved,
            release_reason: None,
            next_send_at: None,
        };
        match attach_outcome(&attempt) {
            StoreOutcome::Accepted { attempt_id } => assert_eq!(attempt_id, attempt.id),
            other => panic!("expected an accepted attach, got {other:?}"),
        }
    }
}
