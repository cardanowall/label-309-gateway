//! Content storage backends for the data plane.
//!
//! A publish that carries content bytes uploads them to a storage backend before
//! the record is anchored. This module defines the backend-neutral
//! [`StorageBackend`] trait and the receipt it returns, plus the concrete
//! backends: Turbo (the default, an ANS-104 data item signed with the operator
//! JWK and POSTed to a Turbo upload service), direct Arweave (a fallback), and
//! ArLocal (a dev backend that refuses to run in production).
//!
//! The trait and its types are the stable seam; the backends are selected by the
//! deployment's configuration. The uploads route streams each part to a
//! staging file with a rolling hash and a byte ceiling ([`StagingArea::stage`]), hands
//! the staged file to the configured backend, and writes the resulting receipt to
//! the `cw_core.storage_upload` ledger ([`commit_attempt`]).
//!
//! Who may draw charges against a funding source is a scope-bound capability
//! ([`AuthorizedFunding`]); the keyring's Arweave signer is reachable only through
//! it, the storage twin of the wallet spend capability.
//!
//! A funding source carries a prepaid remote credit balance (`winc`) at the
//! provider. The operator's append-only winc ledger, the cached-balance
//! affordability read the request path uses ([`credit_covers`]), and the reconcile loop
//! that keeps the cached balance in step with the provider
//! ([`CreditReconcileHandler`]) live in the `credit` module. That ledger is the
//! operator's, distinct from the user's USD balance ledger; the two never share a
//! row.

mod arlocal;
mod attempt;
mod backend;
mod body;
mod bootstrap;
mod credit;
mod direct;
mod funding;
mod lease;
mod limits;
mod node;
mod persist;
mod reconcile;
mod send;
mod session;
mod source;
mod staging;
mod topup;
mod turbo;
mod unsettled;

pub use arlocal::ArLocalBackend;
#[cfg(any(test, feature = "testsupport"))]
pub use attempt::race_window;
pub use attempt::{
    commit_attempt, load_attempt, load_live_attempt, reserve_attempt, Attempt, AttemptState,
    ReleaseReason, ReserveOutcome, ReserveSpec, SettleOutcome, STORAGE_UPLOAD_FAILED_EVENT,
};
pub use backend::{
    CreditCost, DataItemStatus, StorageBackend, StorageBackendExt, StorageError, StorageReceipt,
};
pub use bootstrap::{bootstrap_service_source, BootstrapOutcome};
pub use credit::{
    credit_covers, credit_reconcile_policy, credit_reconcile_schedule, insert_credit_entry,
    load_credit, mark_reconcile_unavailable, reconcile_source, reconciled_sources, run_reconcile,
    CreditCover, CreditEntry, CreditKind, CreditOutcome, CreditReconcileHandler, CreditRemote,
    ReconcileConfig, ReconcileSummary, ReconciledSource, SourceReconcileOutcome, StorageCredit,
    StoragePrice, TurboWincProvider, WincBalance, WincBalanceProvider, CREDIT_DRIFT_EVENT,
    CREDIT_LOW_EVENT, CREDIT_RECONCILE_QUEUE, DEFAULT_RECONCILE_SCHEDULE,
    FUNDING_SOURCE_SUBJECT_KIND,
};
pub use direct::DirectArweaveBackend;
pub use funding::{
    authorize_charge, authorize_owner_topup, issue_grant, resolve_committed_upload, revoke_grant,
    transfer_grants, AuthorizedFunding, IssueOutcome, RevokeOutcome, StorageChargePrincipal,
    StorageGrantScope, TransferOutcome,
};
pub use limits::{
    StagingLimits, UploadLimits, UploadSessionLimits, DEFAULT_CHUNK_BYTES, DEFAULT_MAX_BATCH_BYTES,
    DEFAULT_MAX_CHUNK_BYTES, DEFAULT_MAX_FILES, DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_OPEN_SESSIONS_PER_ACCOUNT, DEFAULT_MAX_STAGED_BYTES_PER_ACCOUNT,
    DEFAULT_MIN_CHUNK_BYTES, DEFAULT_MIN_FREE_DISK_BYTES, DEFAULT_SESSION_TTL_SECS,
    DEFAULT_UPLOAD_IDLE_TIMEOUT_SECS, MAX_SESSION_CHUNKS,
};
pub use node::ArweaveNodeClient;
pub use persist::{lookup_receipt, PersistedUpload};
pub use reconcile::{
    attempt_recovery_policy, attempt_sweep_policy, attempt_sweep_schedule, due_attempts,
    AttemptRecoveryHandler, AttemptSweepHandler, Recovery, ATTEMPT_RECOVERY_QUEUE,
    ATTEMPT_STUCK_EVENT, ATTEMPT_SWEEP_QUEUE, DEFAULT_ATTEMPT_SWEEP_SCHEDULE, MAX_SENDS,
};
pub use send::{PostLease, Sent};
pub use session::{
    abandon_session, assembling_path, bitmap_get, bitmap_len, chunk_count_for,
    create_assembling_file, create_session, discard_session_file, ingest_chunk, load_session,
    load_session_for_account, record_chunk, recorded_chunk_digest, session_janitor_policy,
    sweep_abandoned_sessions, ChunkIngestError, Completion, CompletionClaim, CompletionEnd,
    CreateSessionOutcome, CreateSessionSpec, RecordOutcome, SessionDisposition, SessionJanitor,
    SessionJanitorSummary, SessionState, StoredContent, UploadSession, SESSION_JANITOR_QUEUE,
};
pub use source::{
    begin_draining_source, list_all_sources, list_sources, register_source, DrainOutcome,
    RegisterSourceOutcome, RegisteredSource, SourceStatus, SourceSummary,
};
pub use topup::{
    advance_topup, list_operator_topups, load_topup_for_operator, settle_topups, start_topup,
    FundTxAck, FundTxRegistrar, SignedTopUp, TopUpRecord, TopUpStart, TopUpStatus,
    TurboPaymentClient, MAX_IDEMPOTENCY_KEY_LEN,
};

pub use staging::{
    delete_durable, discard_file, durable_staged_path, staging_janitor_policy,
    sweep_orphan_durable_files, PromotedFile, StagedFile, StagingArea, StagingError,
    StagingJanitor, StagingJanitorSummary, SCRATCH_ABANDONED_AFTER, STAGING_JANITOR_QUEUE,
};
pub use turbo::TurboBackend;
pub use unsettled::{close_unsettled, list_unsettled, CloseOutcome, UnsettledUpload};
