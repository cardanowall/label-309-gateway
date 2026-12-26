//! The crash-recovery sweep over interrupted upload attempts against a real
//! Postgres.
//!
//! These suites seed a real `reserved` attempt (the USD hold + the believed winc
//! charge placed by `reserve_attempt`, the data item signed once by the fixture
//! keyring, the content promoted to a durable staged file) and drive the recovery
//! through a scripted stub backend that controls the provider data-item status
//! and counts every POST. They assert the converged terminal state, the net ledger
//! effect, and the emitted events for every (provider-status, staged-file,
//! contender) cell:
//!
//!   - a crash after a provider 2xx (kill before commit) → `Present` → commit, ONE
//!     net charge, no re-POST;
//!   - a never-posted attempt whose staged file survived → `Absent`+present →
//!     re-POST then commit, ONE net charge, exactly ONE POST;
//!   - a never-posted attempt whose staged file is gone → `Absent`+gone → release +
//!     ONE terminal `storage.upload.failed` event + a winc refund, and the hold is
//!     returned (zero net charge), and nothing is re-signed;
//!   - a provider lookup that is down → `Unavailable` → the attempt stays `reserved`
//!     (hold intact), and `storage.attempt.stuck` alerts after N consecutive passes;
//!   - a fresh (within-horizon) attempt is NEVER swept;
//!   - a sweep that races a live handler's commit settles exactly ONCE (the CAS);
//!   - two sweep workers on one `Absent`+staged attempt issue exactly ONE re-POST
//!     (the claim-lease admits one);
//!   - content that never gets through is sent less and less often, and then given up on.
//!
//! Gated behind `pg-tests` so the default `cargo test` never needs a database.

#![cfg(feature = "pg-tests")]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use age::secrecy::SecretString;
use ans104::{Ans104Signer, ArweaveJwkSigner, SignedEnvelope, Tag};
use gateway_core::ledger::charge::Charge;
use gateway_core::runtime::enqueue::{enqueue, EnqueueOptions};
use gateway_core::runtime::Runtime;
use gateway_core::storage::{
    attempt_recovery_policy, attempt_sweep_policy, due_attempts, insert_credit_entry, load_attempt,
    reserve_attempt, AttemptRecoveryHandler, AttemptState, AttemptSweepHandler, AuthorizedFunding,
    CreditCost, CreditEntry, CreditKind, DataItemStatus, Recovery, ReleaseReason, ReserveOutcome,
    ReserveSpec, StorageBackendExt, StorageError, StorageReceipt, ATTEMPT_RECOVERY_QUEUE,
    ATTEMPT_STUCK_EVENT, ATTEMPT_SWEEP_QUEUE, MAX_SENDS, STORAGE_UPLOAD_FAILED_EVENT,
};
use gateway_core::testsupport::{stage, staging_area, TestDb};
use gateway_core::wallet::config::Network;
use gateway_core::wallet::keyring::{arweave_address, unlock, UnlockedKeyring};
use rust_decimal::Decimal;
use uuid::Uuid;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Fixtures: the funding key, the keyring, and the storage backend.
// ---------------------------------------------------------------------------

const BACKEND: &str = "turbo";

/// The throwaway Arweave JWK every keyring in this suite signs with.
const TEST_JWK_JSON: &str = include_str!("../../ans104/tests/vectors/test-jwk.json");

/// A low scrypt work factor so the in-test keyring envelope encrypts/decrypts fast.
const TEST_SCRYPT_LOG_N: u8 = 4;

fn fixture_arweave_address() -> String {
    let signer = ArweaveJwkSigner::from_jwk_json(TEST_JWK_JSON).expect("fixture jwk parses");
    arweave_address(&signer.owner())
}

/// Build an unlocked keyring holding the fixture Arweave funding key, so the sweep
/// resolves the owner key for a re-POST and the test can sign the same way the route
/// does.
fn unlocked_keyring() -> Arc<UnlockedKeyring> {
    let json = serde_json::json!({
        "version": 1,
        "entries": [
            {
                "kind": "arweave-rsa",
                "label": "storage",
                "address": fixture_arweave_address(),
                "secret": TEST_JWK_JSON,
            }
        ]
    })
    .to_string();
    let mut recipient = age::scrypt::Recipient::new(SecretString::from("test-pass".to_string()));
    recipient.set_work_factor(TEST_SCRYPT_LOG_N);
    let ciphertext = age::encrypt(&recipient, json.as_bytes()).expect("encrypt keyring");
    let keyring = unlock(
        &ciphertext,
        Zeroizing::new("test-pass".to_string()),
        Network::Mainnet,
    )
    .expect("the fixture keyring unlocks");
    Arc::new(keyring)
}

/// What the stub backend reports for a `lookup_data_item` call.
#[derive(Debug, Clone, Copy)]
enum LookupReply {
    Present,
    Absent,
    Unavailable,
}

/// What the stub backend does on a re-POST.
#[derive(Debug, Clone, Copy)]
enum UploadReply {
    /// Return a deterministic receipt keyed on the signed item id.
    Ok,
    /// A definite refusal (a 402), the bytes never landed.
    Definite,
    /// An ambiguous transport failure (the POST may have been accepted).
    Ambiguous,
    /// A fault of this instance: it could not read the staged file.
    LocalFault,
}

/// A scripted storage backend: it answers `lookup_data_item` with a fixed reply,
/// performs a scripted re-POST, and counts every POST so a test can prove the
/// claim-lease admits exactly one re-POST among contenders.
struct StubBackend {
    lookup: LookupReply,
    upload: UploadReply,
    posts: AtomicUsize,
    /// When set, the re-POST sleeps this long, so two concurrent sweep passes
    /// overlap on the same attempt and the lease (not timing) is what serializes the
    /// POST.
    delay: Option<Duration>,
    /// Whether the first POST never ends.
    first_hangs: bool,
}

impl StubBackend {
    fn new(lookup: LookupReply, upload: UploadReply) -> Self {
        Self {
            lookup,
            upload,
            posts: AtomicUsize::new(0),
            delay: None,
            first_hangs: false,
        }
    }

    fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = Some(delay);
        self
    }

    fn first_one_hangs(mut self) -> Self {
        self.first_hangs = true;
        self
    }

    fn post_count(&self) -> usize {
        self.posts.load(Ordering::SeqCst)
    }
}

impl StorageBackendExt for StubBackend {
    fn name(&self) -> &'static str {
        BACKEND
    }

    async fn upload(
        &self,
        _funding: &AuthorizedFunding,
        envelope: &SignedEnvelope,
        _owner: &[u8],
        _staged_path: &Path,
    ) -> Result<StorageReceipt, StorageError> {
        let earlier = self.posts.fetch_add(1, Ordering::SeqCst);
        if self.first_hangs && earlier == 0 {
            std::future::pending::<()>().await;
        }
        if let Some(delay) = self.delay {
            tokio::time::sleep(delay).await;
        }
        match self.upload {
            UploadReply::Ok => {
                let data_item_id = envelope.id_b64url.clone();
                Ok(StorageReceipt {
                    uri: format!("ar://{data_item_id}"),
                    data_item_id,
                    raw_receipt: serde_json::json!({ "backend": "stub" }),
                    root_tx_id: None,
                    winc: None,
                })
            }
            UploadReply::Definite => Err(StorageError::InsufficientCredit),
            UploadReply::Ambiguous => Err(StorageError::Unavailable("connection reset".into())),
            UploadReply::LocalFault => Err(StorageError::Io("too many open files".into())),
        }
    }

    async fn lookup_data_item(
        &self,
        _funding: &AuthorizedFunding,
        _data_item_id: &str,
    ) -> Result<DataItemStatus, StorageError> {
        Ok(match self.lookup {
            LookupReply::Present => DataItemStatus::Present,
            LookupReply::Absent => DataItemStatus::Absent,
            LookupReply::Unavailable => DataItemStatus::Unavailable,
        })
    }
}

// ---------------------------------------------------------------------------
// Seeding.
// ---------------------------------------------------------------------------

/// Seed an operator + account; return both ids.
async fn seed_account(pool: &sqlx::PgPool) -> (Uuid, Uuid) {
    let operator_id = Uuid::now_v7();
    let account_id = Uuid::now_v7();
    sqlx::query("INSERT INTO cw_core.operator (id, label) VALUES ($1, 'test')")
        .bind(operator_id)
        .execute(pool)
        .await
        .expect("insert operator");
    sqlx::query("INSERT INTO cw_api.account (id) VALUES ($1)")
        .bind(account_id)
        .execute(pool)
        .await
        .expect("insert account anchor");
    sqlx::query(
        "INSERT INTO cw_core.account_detail (account_id, operator_id, status) \
         VALUES ($1, $2, 'active')",
    )
    .bind(account_id)
    .bind(operator_id)
    .execute(pool)
    .await
    .expect("insert account detail");
    (operator_id, account_id)
}

/// Register a funding source owned by `operator` at the fixture address + a live
/// service grant. The address is the JWK's derived address, so the sweep's keyring
/// resolves a signer for it.
async fn seed_funded_source(pool: &sqlx::PgPool, operator: Uuid) -> Uuid {
    let source_id = Uuid::now_v7();
    let address = fixture_arweave_address();
    sqlx::query(
        "INSERT INTO cw_core.storage_funding_source \
           (id, owner_operator_id, label, backend, arweave_address, key_ref) \
         VALUES ($1, $2, 'primary', $3, $4, $4)",
    )
    .bind(source_id)
    .bind(operator)
    .bind(BACKEND)
    .bind(&address)
    .execute(pool)
    .await
    .expect("seed funding source");
    source_id
}

/// Stamp a believed winc balance on a source so the credit ledger can refund it on a
/// release without going negative in a confusing way; the balance is not read by the
/// sweep, but the `charge`/`refund` pair must net cleanly.
async fn fund_credit(pool: &sqlx::PgPool, source: Uuid, winc: i64) {
    insert_credit_entry(
        pool,
        &CreditEntry {
            funding_source_id: source,
            kind: CreditKind::Refund,
            winc_delta: Decimal::from(winc),
            r#ref: Some(format!("seed-{}", Uuid::now_v7())),
        },
    )
    .await
    .expect("seed winc balance");
}

/// Credit the account's USD balance so the storage hold does not overdraw.
async fn fund_balance(pool: &sqlx::PgPool, account_id: Uuid, micros: i64) {
    gateway_core::ledger::journal::register_kind(pool, "test_topup", true, "test")
        .await
        .expect("register topup kind");
    gateway_core::ledger::journal::insert_ledger_entry(
        pool,
        &gateway_core::ledger::journal::LedgerEntry {
            account_id,
            kind: "test_topup".to_string(),
            amount_micros: micros,
            r#ref: Some(format!("topup-{}", Uuid::now_v7())),
            quote_id: None,
            metadata: serde_json::json!({}),
            request_id: None,
        },
    )
    .await
    .expect("seed balance");
}

/// A durable staging directory kept alive for the test by the returned `TempDir`.
struct StagedAttempt {
    attempt_id: Uuid,
    #[allow(dead_code)]
    sha256: [u8; 32],
    charged_usd_micros: i64,
    // Holds the promoted staged file the recovery sweep re-POSTs from.
    durable: tempfile::TempDir,
}

/// Build a real `reserved` attempt for `content`: stage the bytes, sign the data
/// item once with the fixture keyring (so the persisted envelope reconstructs a
/// byte-identical body the stub can re-POST), promote the staged file to durable
/// disk, and call `reserve_attempt` so the USD hold and the believed winc charge are
/// real ledger rows. Returns the staged-attempt handle (the durable dir kept alive).
async fn reserve(
    pool: &sqlx::PgPool,
    keyring: &UnlockedKeyring,
    operator: Uuid,
    account: Uuid,
    source: Uuid,
    content: &[u8],
) -> StagedAttempt {
    let durable = tempfile::tempdir().expect("durable dir");
    let area = staging_area(durable.path());
    let staged = stage(&area, content).await;
    let sha256 = staged.sha256;
    let bytes = staged.bytes;

    // Sign the data item once through the keyring, exactly as the route does.
    let funding = AuthorizedFunding::for_tests(source, fixture_arweave_address());
    let signer = keyring
        .arweave_signer_for(&funding)
        .expect("the keyring holds the fixture funding key");
    let tags = vec![Tag::new(
        "Content-Type",
        b"application/octet-stream".to_vec(),
    )];
    let mut file = std::fs::File::open(staged.path()).expect("open staged for signing");
    let envelope = signer
        .sign_streaming_envelope(None, None, &tags, &mut file, bytes)
        .expect("sign the data item once");

    // Mint the attempt id ONCE and name the durable file by it, then carry the same
    // id into the reservation so the row and its content file share one id (the sweep
    // still reads the stored `staged_path`, but the name now equals the row id, which
    // is what the orphan janitor and operator debugging rely on).
    let attempt_id = Uuid::now_v7();
    let staged_path = area
        .promote(staged, attempt_id)
        .await
        .expect("promote staged to durable")
        .path()
        .to_path_buf();
    let staged_path_str = staged_path.to_string_lossy().into_owned();

    // chargeable bytes = the whole content here (no free window in this seed); price
    // it at one micro-USD per byte so the hold is a real, non-zero reservation.
    let charged_usd_micros = i64::try_from(bytes).expect("bytes fit i64");
    let spec = ReserveSpec {
        id: attempt_id,
        account_id: account,
        operator_id: operator,
        funding_source_id: source,
        backend: BACKEND,
        sha256,
        bytes,
        chargeable_bytes: bytes,
        charge: Charge {
            cost_usd_micros: charged_usd_micros,
            service_usd_micros: 0,
        },
        margin_pct: Decimal::ZERO,
        credit_cost: CreditCost {
            winc: Decimal::from(bytes),
            floor: None,
        },
        data_item_id: &envelope.id_b64url,
        data_item_signature: &envelope.signature,
        data_item_anchor: envelope.anchor.as_ref().map(|a| a.as_slice()),
        data_item_tag_bytes: &envelope.tag_bytes,
        staged_path: &staged_path_str,
        request_id: None,
        session: None,
        // The test takes the lease itself.
        lease_ttl: Duration::ZERO,
    };

    match reserve_attempt(pool, &spec).await.expect("reserve") {
        // The reservation uses the id the spec carries, so the claimed attempt id is
        // the one that named the durable file.
        ReserveOutcome::Claimed(lease) => assert_eq!(lease.attempt_id(), attempt_id),
        other => panic!("a fresh reservation must claim, got {other:?}"),
    };

    StagedAttempt {
        attempt_id,
        sha256,
        charged_usd_micros,
        durable,
    }
}

// ---------------------------------------------------------------------------
// Ledger / state readers.
// ---------------------------------------------------------------------------

async fn attempt_state(pool: &sqlx::PgPool, attempt_id: Uuid) -> AttemptState {
    load_attempt(pool, attempt_id)
        .await
        .expect("load attempt")
        .expect("attempt exists")
        .state
}

/// The net USD charged to the account: every storage ledger kind summed. A committed
/// upload nets to exactly `-charged` (hold + release + final debit); a released one
/// nets to zero (hold + release).
async fn net_storage_micros(pool: &sqlx::PgPool, account_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT coalesce(sum(amount_micros), 0)::bigint FROM cw_core.balance_ledger \
         WHERE account_id = $1 AND kind LIKE 'storage%'",
    )
    .bind(account_id)
    .fetch_one(pool)
    .await
    .expect("net storage micros")
}

async fn account_events(pool: &sqlx::PgPool, account_id: Uuid) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT event_type FROM cw_core.subject_event \
         WHERE subject_kind = 'account' AND subject_id = $1 ORDER BY subject_seq",
    )
    .bind(account_id.to_string())
    .fetch_all(pool)
    .await
    .expect("read account events")
}

async fn funding_events(pool: &sqlx::PgPool, source: Uuid) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT event_type FROM cw_core.subject_event \
         WHERE subject_kind = 'storage_funding_source' AND subject_id = $1 ORDER BY subject_seq",
    )
    .bind(source.to_string())
    .fetch_all(pool)
    .await
    .expect("read funding events")
}

/// Count the receipt rows for an account (the committed `storage_upload` ledger).
async fn receipt_count(pool: &sqlx::PgPool, account_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM cw_core.storage_upload WHERE account_id = $1")
        .bind(account_id)
        .fetch_one(pool)
        .await
        .expect("count receipts")
}

/// The recovery as the gateway runs it, minus the job queue between its two halves.
struct Sweeper {
    pool: sqlx::PgPool,
    horizon: Duration,
    recovery: AttemptRecoveryHandler<StubBackend>,
}

impl Sweeper {
    /// A zero horizon makes a freshly-inserted attempt due at once.
    fn new(pool: &sqlx::PgPool, backend: &Arc<StubBackend>) -> Self {
        Self::with(pool, backend, Duration::from_secs(60), 12)
    }

    fn with(
        pool: &sqlx::PgPool,
        backend: &Arc<StubBackend>,
        lease_ttl: Duration,
        stuck_passes: u32,
    ) -> Self {
        Self {
            pool: pool.clone(),
            horizon: Duration::ZERO,
            recovery: AttemptRecoveryHandler::new(
                pool.clone(),
                backend.clone(),
                unlocked_keyring(),
                lease_ttl,
                stuck_passes,
            ),
        }
    }

    /// One pass over every attempt that is due.
    async fn sweep(&self) -> Vec<Recovery> {
        let mut outcomes = Vec::new();
        for attempt_id in due_attempts(&self.pool, self.horizon).await.expect("due") {
            outcomes.push(self.recovery.recover(attempt_id).await.expect("a pass"));
        }
        outcomes
    }
}

/// Skip the wait before the next send.
async fn end_wait(pool: &sqlx::PgPool, attempt_id: Uuid) {
    sqlx::query("UPDATE cw_core.storage_upload_attempt SET next_send_at = now() WHERE id = $1")
        .bind(attempt_id)
        .execute(pool)
        .await
        .expect("end the wait");
}

// ---------------------------------------------------------------------------
// Present: a crash after a provider 2xx converges to one charge, no re-POST.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn present_commits_with_one_charge_and_no_repost() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();

    let seeded = reserve(&db.pool, &keyring, op, account, source, b"present payload").await;

    let backend = Arc::new(StubBackend::new(LookupReply::Present, UploadReply::Ok));
    let h = Sweeper::new(&db.pool, &backend);
    assert_eq!(h.sweep().await, [Recovery::Committed]);
    assert_eq!(
        backend.post_count(),
        0,
        "a present attempt is committed WITHOUT a re-POST"
    );
    assert_eq!(
        attempt_state(&db.pool, seeded.attempt_id).await,
        AttemptState::Committed
    );

    // One net charge: hold (-c) + release (+c) + storage_upload (-c) = -c.
    assert_eq!(
        net_storage_micros(&db.pool, account).await,
        -seeded.charged_usd_micros,
        "the committed upload nets to exactly one storage charge"
    );
    assert_eq!(
        receipt_count(&db.pool, account).await,
        1,
        "one receipt landed"
    );
}

/// A file that costs nothing is recovered like any other, whichever way it ends, and moves
/// no money on the way. An empty one has nothing beyond the free window.
#[tokio::test]
async fn a_free_file_is_recovered_without_moving_money() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    let keyring = unlocked_keyring();

    let refused = reserve(&db.pool, &keyring, op, account, source, b"").await;
    let backend = StubBackend::new(LookupReply::Absent, UploadReply::Definite);
    let h = Sweeper::new(&db.pool, &Arc::new(backend));
    let rejected = Recovery::Released(ReleaseReason::ProviderRejected);
    assert_eq!(h.sweep().await, [rejected]);
    assert_eq!(
        attempt_state(&db.pool, refused.attempt_id).await,
        AttemptState::Released
    );

    let stored = reserve(&db.pool, &keyring, op, account, source, b"").await;
    let backend = StubBackend::new(LookupReply::Absent, UploadReply::Ok);
    let h = Sweeper::new(&db.pool, &Arc::new(backend));
    assert_eq!(h.sweep().await, [Recovery::Resent]);
    assert_eq!(
        attempt_state(&db.pool, stored.attempt_id).await,
        AttemptState::Committed
    );
    assert_eq!(receipt_count(&db.pool, account).await, 1);

    let moved: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM cw_core.balance_ledger) \
              + (SELECT count(*) FROM cw_core.storage_credit_ledger)",
    )
    .fetch_one(&db.pool)
    .await
    .expect("count the movements");
    assert_eq!(moved, 0);
}

// ---------------------------------------------------------------------------
// Absent + staged present: re-POST then commit, exactly one POST, one charge.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn absent_with_staged_content_reposts_then_commits() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();

    let seeded = reserve(
        &db.pool,
        &keyring,
        op,
        account,
        source,
        b"recoverable payload",
    )
    .await;

    let backend = Arc::new(StubBackend::new(LookupReply::Absent, UploadReply::Ok));
    let h = Sweeper::new(&db.pool, &backend);
    assert_eq!(h.sweep().await, [Recovery::Resent]);
    assert_eq!(
        backend.post_count(),
        1,
        "exactly one re-POST of the byte-identical reconstruction"
    );
    assert_eq!(
        attempt_state(&db.pool, seeded.attempt_id).await,
        AttemptState::Committed
    );
    assert_eq!(
        net_storage_micros(&db.pool, account).await,
        -seeded.charged_usd_micros,
        "the re-POSTed upload nets to exactly one storage charge"
    );
    assert_eq!(receipt_count(&db.pool, account).await, 1);
}

// ---------------------------------------------------------------------------
// Absent + staged gone: release + one upload-failed event, zero net charge.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn absent_with_staged_content_gone_releases_unrecoverable() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();

    let seeded = reserve(&db.pool, &keyring, op, account, source, b"lost payload").await;

    // Simulate the staged content not surviving the crash: delete the durable file.
    let staged_path: String =
        sqlx::query_scalar("SELECT staged_path FROM cw_core.storage_upload_attempt WHERE id = $1")
            .bind(seeded.attempt_id)
            .fetch_one(&db.pool)
            .await
            .expect("read staged path");
    tokio::fs::remove_file(&staged_path)
        .await
        .expect("delete the staged file");

    let backend = Arc::new(StubBackend::new(LookupReply::Absent, UploadReply::Ok));
    let h = Sweeper::new(&db.pool, &backend);
    assert_eq!(
        h.sweep().await,
        [Recovery::Released(
            ReleaseReason::UnrecoverableStagedContentLost
        )]
    );
    assert_eq!(
        backend.post_count(),
        0,
        "an unrecoverable attempt is NEVER re-POSTed (no content to reconstruct)"
    );
    assert_eq!(
        attempt_state(&db.pool, seeded.attempt_id).await,
        AttemptState::Released
    );

    // The hold was returned: zero net charge.
    assert_eq!(
        net_storage_micros(&db.pool, account).await,
        0,
        "the released attempt charges the user nothing"
    );
    assert_eq!(
        receipt_count(&db.pool, account).await,
        0,
        "no receipt landed"
    );

    // Exactly one terminal client-facing failure event on the account subject.
    let events = account_events(&db.pool, account).await;
    let failures = events
        .iter()
        .filter(|e| *e == STORAGE_UPLOAD_FAILED_EVENT)
        .count();
    assert_eq!(
        failures, 1,
        "exactly one storage.upload.failed event, got {events:?}"
    );

    // A winc refund compensated the believed charge.
    let refunds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.storage_credit_ledger \
         WHERE funding_source_id = $1 AND kind = 'refund' AND ref = $2",
    )
    .bind(source)
    .bind(seeded.attempt_id.to_string())
    .fetch_one(&db.pool)
    .await
    .expect("count winc refunds");
    assert_eq!(refunds, 1, "the believed winc charge was refunded");
}

// ---------------------------------------------------------------------------
// Unavailable: stay reserved; alert after N consecutive passes.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_unreachable_provider_never_ends_an_upload_and_alerts_once() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();

    let seeded = reserve(&db.pool, &keyring, op, account, source, b"stuck payload").await;

    let backend = Arc::new(StubBackend::new(LookupReply::Unavailable, UploadReply::Ok));
    let h = Sweeper::with(&db.pool, &backend, Duration::from_secs(60), 3);
    let alerts = || async {
        let events = funding_events(&db.pool, source).await;
        events.iter().filter(|e| *e == ATTEMPT_STUCK_EVENT).count()
    };
    // Even an attempt that has used up its sends: the provider may hold the bytes.
    sqlx::query("UPDATE cw_core.storage_upload_attempt SET sends = $1")
        .bind(MAX_SENDS)
        .execute(&db.pool)
        .await
        .expect("use up the sends");

    for alerted in [0, 0, 1, 1] {
        assert_eq!(h.sweep().await, [Recovery::Unsettled]);
        assert_eq!(alerts().await, alerted, "one alert, on the third pass");
        assert_eq!(
            attempt_state(&db.pool, seeded.attempt_id).await,
            AttemptState::Reserved,
            "the hold stays in place while the provider is down"
        );
    }

    // The hold is never leaked: it remains held while reserved.
    assert_eq!(
        net_storage_micros(&db.pool, account).await,
        -seeded.charged_usd_micros,
        "the hold is still in place (returned only on a terminal settlement)"
    );
}

/// A lease that lapsed says that whoever was sending the content is gone. The attempt is taken
/// up then, however young it is: its client is waiting.
#[tokio::test]
async fn an_attempt_whose_sender_is_gone_is_due_at_once() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();
    let seeded = reserve(&db.pool, &keyring, op, account, source, b"left behind").await;
    let held = async |until: &str| {
        let hold = format!(
            "UPDATE cw_core.storage_upload_attempt SET sends = 1, \
                    upload_claim_token = gen_random_uuid(), \
                    upload_claim_expires_at = now() + interval '{until}'"
        );
        sqlx::query(sqlx::AssertSqlSafe(hold))
            .execute(&db.pool)
            .await
            .expect("hold the lease");
        let horizon = Duration::from_secs(3600);
        due_attempts(&db.pool, horizon).await.expect("due")
    };
    assert!(held("1 minute").await.is_empty());
    assert_eq!(held("-1 second").await, [seeded.attempt_id]);
}

// ---------------------------------------------------------------------------
// Horizon: a fresh (within-horizon) attempt is NEVER swept.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_attempt_within_the_horizon_is_never_swept() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();

    let seeded = reserve(
        &db.pool,
        &keyring,
        op,
        account,
        source,
        b"in-flight payload",
    )
    .await;
    // Its handler has given the lease back, and nothing says when the next send is due.
    sqlx::query(
        "UPDATE cw_core.storage_upload_attempt \
            SET upload_claim_token = NULL, upload_claim_expires_at = NULL",
    )
    .execute(&db.pool)
    .await
    .expect("give the lease back");

    // The attempt is younger than the horizon, so it is left alone.
    let backend = Arc::new(StubBackend::new(LookupReply::Absent, UploadReply::Ok));
    let mut h = Sweeper::new(&db.pool, &backend);
    h.horizon = Duration::from_secs(3600);
    assert_eq!(h.sweep().await, []);
    assert_eq!(
        backend.post_count(),
        0,
        "a within-horizon attempt is not POSTed"
    );
    assert_eq!(
        attempt_state(&db.pool, seeded.attempt_id).await,
        AttemptState::Reserved
    );
}

// ---------------------------------------------------------------------------
// Race: a sweep that loses the settlement CAS produces exactly one charge.
// ---------------------------------------------------------------------------

/// A live handler commits the attempt out from under the sweep (the sweep reads it
/// as `reserved`, then the live handler commits before the sweep's CAS). The sweep's
/// commit CAS finds no `reserved` row and no-ops, so the net effect is exactly ONE
/// charge, not two.
#[tokio::test]
async fn a_sweep_that_races_a_committed_attempt_settles_once() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();

    let seeded = reserve(&db.pool, &keyring, op, account, source, b"raced payload").await;

    // The live handler already committed the attempt (the bytes landed and the
    // receipt + final charge were written).
    let receipt = StorageReceipt {
        uri: "ar://raced-id".into(),
        data_item_id: "raced-id".into(),
        raw_receipt: serde_json::json!({ "by": "live-handler" }),
        root_tx_id: None,
        winc: None,
    };
    let settle = gateway_core::storage::commit_attempt(&db.pool, seeded.attempt_id, &receipt, None)
        .await
        .expect("live handler commit");
    assert_eq!(
        settle,
        gateway_core::storage::SettleOutcome::Settled {
            charged_usd_micros: seeded.charged_usd_micros,
        },
        "the live handler won the CAS and debited the held amount"
    );

    // Now the sweep runs, reading the attempt as already committed (it is no longer
    // reserved, so the horizon scan does not even pick it up). Either way it must not
    // double-charge.
    let backend = Arc::new(StubBackend::new(LookupReply::Present, UploadReply::Ok));
    assert_eq!(Sweeper::new(&db.pool, &backend).sweep().await, []);

    assert_eq!(
        net_storage_micros(&db.pool, account).await,
        -seeded.charged_usd_micros,
        "the raced attempt is charged exactly once (the CAS is single-winner)"
    );
    assert_eq!(
        receipt_count(&db.pool, account).await,
        1,
        "one receipt only"
    );
}

// ---------------------------------------------------------------------------
// Two sweep workers on one Absent+staged attempt: exactly one re-POST.
// ---------------------------------------------------------------------------

/// Two sweep workers run the same pass concurrently against one `Absent`+staged
/// attempt. The claim-lease admits exactly one to the POST window, so the stub
/// provider sees exactly ONE re-POST and the attempt commits once. The stub's POST
/// sleeps, so both passes genuinely overlap and the lease (not timing) is what
/// serializes them.
#[tokio::test]
async fn two_sweep_workers_issue_exactly_one_repost() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();

    let seeded = reserve(
        &db.pool,
        &keyring,
        op,
        account,
        source,
        b"contended payload",
    )
    .await;

    // One shared backend so both workers count POSTs against the same counter; the
    // POST sleeps so the two passes overlap on the same attempt.
    let backend = Arc::new(
        StubBackend::new(LookupReply::Absent, UploadReply::Ok)
            .with_delay(Duration::from_millis(200)),
    );
    let first = Sweeper::new(&db.pool, &backend);
    let second = Sweeper::new(&db.pool, &backend);
    let (mut outcomes, others) = tokio::join!(first.sweep(), second.sweep());
    outcomes.extend(others);

    assert_eq!(
        backend.post_count(),
        1,
        "the claim-lease admits exactly ONE re-POST among the two sweep workers"
    );
    let resent = outcomes.iter().filter(|o| **o == Recovery::Resent).count();
    assert_eq!(resent, 1, "exactly one worker performed the re-POST");

    assert_eq!(
        attempt_state(&db.pool, seeded.attempt_id).await,
        AttemptState::Committed
    );
    assert_eq!(
        net_storage_micros(&db.pool, account).await,
        -seeded.charged_usd_micros,
        "the contended attempt is charged exactly once"
    );
    assert_eq!(receipt_count(&db.pool, account).await, 1);
}

/// A send that takes longer than its lease lasts is still one send: a pass that starts in
/// the middle of it leaves the attempt alone.
#[tokio::test]
async fn a_repost_that_outlasts_its_lease_is_not_repeated() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let seeded = reserve(
        &db.pool,
        &unlocked_keyring(),
        op,
        account,
        source,
        b"a large file",
    )
    .await;

    let backend = Arc::new(
        StubBackend::new(LookupReply::Absent, UploadReply::Ok).with_delay(Duration::from_secs(3)),
    );
    let short_lease = || Sweeper::with(&db.pool, &backend, Duration::from_secs(1), 12);
    let (first, second) = (short_lease(), short_lease());
    let (first, second) = tokio::join!(first.sweep(), async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        second.sweep().await
    });

    assert_eq!(first, [Recovery::Resent]);
    assert_eq!(second, []);
    assert_eq!(backend.post_count(), 1);
    assert_eq!(
        net_storage_micros(&db.pool, account).await,
        -seeded.charged_usd_micros
    );
}

// ---------------------------------------------------------------------------
// Absent + staged present, but the re-POST is definitively refused: release as a
// provider rejection, zero net charge, and tell the client, whose request was answered
// long ago.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_definitely_refused_repost_releases_as_provider_rejected() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();

    let seeded = reserve(&db.pool, &keyring, op, account, source, b"refused payload").await;

    let backend = Arc::new(StubBackend::new(LookupReply::Absent, UploadReply::Definite));
    let h = Sweeper::new(&db.pool, &backend);
    assert_eq!(
        h.sweep().await,
        [Recovery::Released(ReleaseReason::ProviderRejected)]
    );
    assert_eq!(backend.post_count(), 1, "it did re-POST once");
    let attempt = load_attempt(&db.pool, seeded.attempt_id)
        .await
        .expect("load")
        .expect("exists");
    assert_eq!(attempt.state, AttemptState::Released);
    assert_eq!(
        attempt.release_reason,
        Some(ReleaseReason::ProviderRejected),
        "a definite re-POST refusal is a provider rejection, not unrecoverable"
    );
    assert_eq!(
        net_storage_micros(&db.pool, account).await,
        0,
        "the released attempt charges nothing"
    );
    let events = account_events(&db.pool, account).await;
    assert!(events.contains(&STORAGE_UPLOAD_FAILED_EVENT.to_string()));
}

// ---------------------------------------------------------------------------
// Absent + staged present, but the re-POST is ambiguous: leave reserved.
// ---------------------------------------------------------------------------

/// A fault of this instance is no verdict on the content. The hold and the file are kept
/// for a pass that can send it.
#[tokio::test]
async fn a_local_fault_does_not_end_the_upload() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let seeded = reserve(
        &db.pool,
        &unlocked_keyring(),
        op,
        account,
        source,
        b"kept content",
    )
    .await;

    let backend = Arc::new(StubBackend::new(
        LookupReply::Absent,
        UploadReply::LocalFault,
    ));
    assert_eq!(
        Sweeper::new(&db.pool, &backend).sweep().await,
        [Recovery::Unsettled]
    );
    assert_eq!(
        attempt_state(&db.pool, seeded.attempt_id).await,
        AttemptState::Reserved
    );
    let kept = seeded.durable.path().read_dir().expect("staging").count();
    assert_eq!(kept, 1, "the content is still there to send");
}

/// A disk that cannot be read says nothing about whether the content is still on it.
#[tokio::test]
async fn content_that_cannot_be_looked_at_is_not_taken_for_lost() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let seeded = reserve(
        &db.pool,
        &unlocked_keyring(),
        op,
        account,
        source,
        b"out of sight",
    )
    .await;
    let not_a_directory = seeded.durable.path().join("file");
    std::fs::write(&not_a_directory, b"").expect("write a file");
    sqlx::query("UPDATE cw_core.storage_upload_attempt SET staged_path = $1")
        .bind(not_a_directory.join("content").to_string_lossy())
        .execute(&db.pool)
        .await
        .expect("move the content out of reach");

    let backend = Arc::new(StubBackend::new(LookupReply::Absent, UploadReply::Ok));
    let h = Sweeper::new(&db.pool, &backend);
    assert_eq!(h.sweep().await, [Recovery::Unsettled]);
    assert_eq!(
        attempt_state(&db.pool, seeded.attempt_id).await,
        AttemptState::Reserved
    );
    assert_eq!(h.sweep().await, [Recovery::Unsettled], "the lease is free");
}

/// Content that does not get through is sent again after a wait that grows each time, and a
/// limited number of times. Then the money goes back and the client is told.
#[tokio::test]
async fn content_that_never_gets_through_is_given_up_on() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let seeded = reserve(
        &db.pool,
        &unlocked_keyring(),
        op,
        account,
        source,
        b"never through",
    )
    .await;
    let backend = Arc::new(StubBackend::new(
        LookupReply::Absent,
        UploadReply::Ambiguous,
    ));
    let h = Sweeper::new(&db.pool, &backend);

    let mut waits = Vec::new();
    for sent in 1..=MAX_SENDS {
        assert_eq!(h.sweep().await, [Recovery::Unsettled]);
        assert_eq!(backend.post_count(), sent as usize);
        assert_eq!(h.sweep().await, [], "nothing is due during the wait");
        let (wait, error): (f64, String) = sqlx::query_as(
            "SELECT extract(epoch FROM next_send_at - now())::float8, last_error \
             FROM cw_core.storage_upload_attempt",
        )
        .fetch_one(&db.pool)
        .await
        .expect("read the wait");
        waits.push((wait / 60.0).ceil() as i32);
        assert!(error.contains("connection reset"), "{error}");
        // The bytes may have landed, so the money stays held.
        assert_eq!(
            net_storage_micros(&db.pool, account).await,
            -seeded.charged_usd_micros
        );
        end_wait(&db.pool, seeded.attempt_id).await;
    }
    assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60, 60, 60]);

    assert_eq!(
        h.sweep().await,
        [Recovery::Released(ReleaseReason::SendsExhausted)]
    );
    assert_eq!(backend.post_count(), MAX_SENDS as usize);
    assert_eq!(net_storage_micros(&db.pool, account).await, 0);
    let kept = seeded.durable.path().read_dir().expect("staging").count();
    assert_eq!(kept, 0, "nobody needs the content any more");
    let told: serde_json::Value = sqlx::query_scalar(
        "SELECT payload FROM cw_core.subject_event WHERE event_type = $1 AND subject_id = $2",
    )
    .bind(STORAGE_UPLOAD_FAILED_EVENT)
    .bind(account.to_string())
    .fetch_one(&db.pool)
    .await
    .expect("one event");
    assert_eq!(told["reason"], "sends_exhausted");
    assert_eq!(told["sha256"], hex::encode(seeded.sha256));
}

/// A process that died while sending says nothing about the provider, which may still be
/// putting the item together. So the last send gets its wait too before the money goes back.
#[tokio::test]
async fn an_interrupted_last_send_is_waited_for_before_the_upload_is_given_up_on() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();
    let seeded = reserve(&db.pool, &keyring, op, account, source, b"cut short").await;
    sqlx::query(
        "UPDATE cw_core.storage_upload_attempt \
            SET sends = $1, next_send_at = now() - interval '1 hour', \
                upload_claim_token = gen_random_uuid(), \
                upload_claim_expires_at = now() - interval '1 second'",
    )
    .bind(MAX_SENDS)
    .execute(&db.pool)
    .await
    .expect("leave a lapsed lease behind");
    let backend = Arc::new(StubBackend::new(LookupReply::Absent, UploadReply::Ok));
    let h = Sweeper::new(&db.pool, &backend);

    assert_eq!(h.sweep().await, [Recovery::Unsettled]);
    assert_eq!(h.sweep().await, [], "nothing is due during the wait");
    assert_eq!(
        net_storage_micros(&db.pool, account).await,
        -seeded.charged_usd_micros
    );
    end_wait(&db.pool, seeded.attempt_id).await;
    assert_eq!(
        h.sweep().await,
        [Recovery::Released(ReleaseReason::SendsExhausted)]
    );
    assert_eq!(backend.post_count(), 0);
}

/// The sweep names the attempts that are due, and the pass over one of them may come much
/// later, after another one put the attempt off.
#[tokio::test]
async fn a_pass_that_comes_late_does_not_cut_the_wait_short() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();
    let seeded = reserve(&db.pool, &keyring, op, account, source, b"put off").await;
    let backend = Arc::new(StubBackend::new(
        LookupReply::Absent,
        UploadReply::Ambiguous,
    ));
    let h = Sweeper::new(&db.pool, &backend);

    assert_eq!(h.sweep().await, [Recovery::Unsettled]);
    let late = h.recovery.recover(seeded.attempt_id).await.expect("a pass");
    assert_eq!(late, Recovery::NotOurs);
    assert_eq!(backend.post_count(), 1);
}

/// An operator who moves a database to another storage backend must not have the unfinished
/// uploads of the old one sent to the new one, nor its word taken for whether they are stored.
#[tokio::test]
async fn an_upload_is_recovered_through_its_own_backend_only() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();
    let seeded = reserve(&db.pool, &keyring, op, account, source, b"emulated").await;
    for table in ["storage_funding_source", "storage_upload_attempt"] {
        let moved = format!("UPDATE cw_core.{table} SET backend = 'arlocal'");
        sqlx::query(sqlx::AssertSqlSafe(moved))
            .execute(&db.pool)
            .await
            .expect("make it another backend's");
    }
    for lookup in [LookupReply::Absent, LookupReply::Present] {
        let backend = Arc::new(StubBackend::new(lookup, UploadReply::Ok));
        let outcomes = Sweeper::new(&db.pool, &backend).sweep().await;
        assert_eq!(outcomes, [Recovery::Unsettled], "{lookup:?}");
        assert_eq!(backend.post_count(), 0);
    }
    assert_eq!(
        attempt_state(&db.pool, seeded.attempt_id).await,
        AttemptState::Reserved
    );
}

/// The sweep hands every due attempt to a job of its own, so a large file that takes long to
/// send does not keep the others waiting.
#[tokio::test]
async fn a_long_send_does_not_hold_up_the_other_uploads() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();
    let mut seeded = Vec::new();
    for n in 0..6 {
        let content = format!("file {n}");
        seeded.push(reserve(&db.pool, &keyring, op, account, source, content.as_bytes()).await);
    }

    // The first send never ends while the test looks.
    let backend =
        Arc::new(StubBackend::new(LookupReply::Absent, UploadReply::Ok).first_one_hangs());
    let runtime = Arc::new(
        Runtime::builder(db.pool.clone())
            .worker_id("worker")
            .queue_policy(attempt_sweep_policy())
            .handler(
                ATTEMPT_SWEEP_QUEUE,
                AttemptSweepHandler::new(db.pool.clone(), Duration::ZERO),
            )
            .queue_policy(attempt_recovery_policy())
            .handler(
                ATTEMPT_RECOVERY_QUEUE,
                Sweeper::new(&db.pool, &backend).recovery,
            )
            .poll_interval(Duration::from_millis(50))
            .build()
            .await
            .expect("build the runtime"),
    );
    enqueue(
        &db.pool,
        ATTEMPT_SWEEP_QUEUE,
        &serde_json::Value::Null,
        EnqueueOptions::default(),
    )
    .await
    .expect("enqueue a sweep");
    let running = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.run().await }
    });
    let done = async {
        while receipt_count(&db.pool, account).await < 5 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), done)
        .await
        .expect("the other five are stored");
    assert_eq!(backend.post_count(), 6);
    running.abort();
}
