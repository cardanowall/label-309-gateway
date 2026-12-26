//! Lease-fencing and lost-slot convergence for the upload-attempt state machine,
//! against a real Postgres.
//!
//! Two contracts are pinned here:
//!
//!   - The lease on sending belongs to one holder at a time. It lasts as long as the
//!     send, however long that is; a holder that lost it stops sending and cannot touch
//!     its successor's.
//!   - The lost-then-vanished reserve race CONVERGES: when a reserve loses the
//!     live-slot race to a contender that has already committed the bytes, the
//!     reservation returns a dedup success carrying the committed receipt, never an
//!     opaque error.
//!
//! Gated behind `pg-tests` so the default `cargo test` never needs a database.

#![cfg(feature = "pg-tests")]

use std::time::Duration;

use age::secrecy::SecretString;
use ans104::{Ans104Signer, ArweaveJwkSigner, Tag};
use gateway_core::ledger::charge::Charge;
use gateway_core::page::Page;
use gateway_core::storage::{
    commit_attempt, insert_credit_entry, list_all_sources, list_unsettled, load_attempt,
    race_window, reserve_attempt, AttemptState, AuthorizedFunding, CreditCost, CreditEntry,
    CreditKind, PostLease, ReleaseReason, ReserveOutcome, ReserveSpec, StorageError,
    StorageReceipt,
};
use gateway_core::testsupport::{stage, staging_area, TestDb};
use gateway_core::wallet::config::Network;
use gateway_core::wallet::keyring::{arweave_address, unlock, UnlockedKeyring};
use rust_decimal::Decimal;
use uuid::Uuid;
use zeroize::Zeroizing;

const BACKEND: &str = "turbo";

/// The throwaway Arweave JWK every keyring in this suite signs with.
const TEST_JWK_JSON: &str = include_str!("../../ans104/tests/vectors/test-jwk.json");

/// A low scrypt work factor so the in-test keyring envelope encrypts/decrypts fast.
const TEST_SCRYPT_LOG_N: u8 = 4;

fn fixture_arweave_address() -> String {
    let signer = ArweaveJwkSigner::from_jwk_json(TEST_JWK_JSON).expect("fixture jwk parses");
    arweave_address(&signer.owner())
}

fn unlocked_keyring() -> UnlockedKeyring {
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
    unlock(
        &ciphertext,
        Zeroizing::new("test-pass".to_string()),
        Network::Mainnet,
    )
    .expect("the fixture keyring unlocks")
}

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

/// A reserved attempt plus the temp dir keeping its durable staged file alive.
struct Reserved {
    attempt_id: Uuid,
    sha256: [u8; 32],
    #[allow(dead_code)]
    durable: tempfile::TempDir,
}

/// Sign, stage, and `reserve_attempt` real bytes for `content`, returning the
/// claimed attempt id (the same path the live route takes).
async fn reserve(
    pool: &sqlx::PgPool,
    keyring: &UnlockedKeyring,
    operator: Uuid,
    account: Uuid,
    source: Uuid,
    content: &[u8],
) -> Reserved {
    let durable = tempfile::tempdir().expect("durable dir");
    let area = staging_area(durable.path());
    let staged = stage(&area, content).await;
    let sha256 = staged.sha256;
    let bytes = staged.bytes;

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

    let attempt_id = Uuid::now_v7();
    let staged_path = area
        .promote(staged, attempt_id)
        .await
        .expect("promote staged to durable")
        .path()
        .to_path_buf();
    let staged_path_str = staged_path.to_string_lossy().into_owned();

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
            winc: Decimal::from(bytes.max(1)),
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
        ReserveOutcome::Claimed(lease) => assert_eq!(lease.attempt_id(), attempt_id),
        other => panic!("a fresh reservation must claim, got {other:?}"),
    };

    Reserved {
        attempt_id,
        sha256,
        durable,
    }
}

/// The current lease token on an attempt row, if any.
async fn lease_token(pool: &sqlx::PgPool, attempt_id: Uuid) -> Option<Uuid> {
    sqlx::query_scalar(
        "SELECT upload_claim_token FROM cw_core.storage_upload_attempt WHERE id = $1",
    )
    .bind(attempt_id)
    .fetch_one(pool)
    .await
    .expect("read lease token")
}

/// Force the attempt's lease to read as lapsed so a fresh claim can take it,
/// simulating the prior owner dying mid-POST.
async fn expire_lease(pool: &sqlx::PgPool, attempt_id: Uuid) {
    sqlx::query(
        "UPDATE cw_core.storage_upload_attempt \
            SET upload_claim_expires_at = now() - make_interval(secs => 1) \
          WHERE id = $1",
    )
    .bind(attempt_id)
    .execute(pool)
    .await
    .expect("expire the lease");
}

// ---------------------------------------------------------------------------
// The lease on sending.
// ---------------------------------------------------------------------------

const LEASE: Duration = Duration::from_secs(60);

/// A reserved attempt over a fresh database, with the handles that keep it alive.
async fn reserved_attempt(db: &TestDb) -> Reserved {
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    reserve(
        &db.pool,
        &unlocked_keyring(),
        op,
        account,
        source,
        b"leased payload",
    )
    .await
}

async fn claim(pool: &sqlx::PgPool, reserved: &Reserved, ttl: Duration) -> Option<PostLease> {
    PostLease::claim(pool, reserved.attempt_id, ttl)
        .await
        .expect("claim")
}

/// Whoever makes a reservation holds the lease on it from the start: a sweep that comes by
/// before the content is in its place must not take it for lost.
#[tokio::test]
async fn a_reservation_comes_with_its_lease() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let (spec, _, _durable) = make_spec(&unlocked_keyring(), op, account, source, b"content").await;
    let spec = ReserveSpec {
        lease_ttl: LEASE,
        ..spec.borrow()
    };
    let outcome = reserve_attempt(&db.pool, &spec).await.expect("reserve");
    let ReserveOutcome::Claimed(lease) = outcome else {
        panic!("a fresh reservation must claim, got {outcome:?}");
    };

    let second = PostLease::claim(&db.pool, spec.id, LEASE).await;
    assert!(second.expect("claim").is_none(), "it is held");
    lease.release().await.expect("release");
    let second = PostLease::claim(&db.pool, spec.id, LEASE).await;
    assert!(second.expect("claim").is_some());
}

/// Whoever found an attempt due may come to it after another send has been put off. The wait
/// after that one is kept.
#[tokio::test]
async fn an_attempt_that_was_put_off_is_not_taken_before_it_is_due() {
    let db = TestDb::fresh().await.expect("fresh db");
    let reserved = reserved_attempt(&db).await;
    let lease = claim(&db.pool, &reserved, LEASE).await.expect("granted");
    let unclear = StorageError::Unavailable("no answer".into());
    lease.put_off(&unclear).await.expect("put off");

    assert!(claim(&db.pool, &reserved, LEASE).await.is_none());
    sqlx::query("UPDATE cw_core.storage_upload_attempt SET next_send_at = now()")
        .execute(&db.pool)
        .await
        .expect("let the wait pass");
    assert!(claim(&db.pool, &reserved, LEASE).await.is_some());
}

/// A handler whose lease lapsed and was taken over can neither send nor free the lease of
/// its successor; the successor's own release frees it.
#[tokio::test]
async fn a_lease_that_was_taken_over_is_out_of_its_old_holders_hands() {
    let db = TestDb::fresh().await.expect("fresh db");
    let reserved = reserved_attempt(&db).await;

    let stalled = claim(&db.pool, &reserved, LEASE).await.expect("granted");
    assert!(claim(&db.pool, &reserved, LEASE).await.is_none());
    expire_lease(&db.pool, reserved.attempt_id).await;
    let successor = claim(&db.pool, &reserved, LEASE).await.expect("lapsed");
    let held = lease_token(&db.pool, reserved.attempt_id).await;

    let sent = stalled
        .hold(async { panic!("nothing is sent without the lease") })
        .await
        .expect("hold");
    assert_eq!(sent, None::<()>);
    stalled
        .release()
        .await
        .expect("a stale release is no error");
    assert_eq!(lease_token(&db.pool, reserved.attempt_id).await, held);

    successor.release().await.expect("release");
    assert_eq!(lease_token(&db.pool, reserved.attempt_id).await, None);
}

/// A handler that finds out late that its send failed must not return the money for content
/// somebody else is sending by then.
#[tokio::test]
async fn only_the_holder_of_the_lease_can_give_an_attempt_up() {
    let db = TestDb::fresh().await.expect("fresh db");
    let reserved = reserved_attempt(&db).await;
    let stalled = claim(&db.pool, &reserved, LEASE).await.expect("granted");
    expire_lease(&db.pool, reserved.attempt_id).await;
    let successor = claim(&db.pool, &reserved, LEASE).await.expect("lapsed");

    let refused = ReleaseReason::ProviderRejected;
    assert!(!stalled.give_up(refused).await.expect("give up"));
    let state = || async {
        let attempt = load_attempt(&db.pool, reserved.attempt_id).await;
        attempt.expect("load").expect("exists").state
    };
    assert_eq!(state().await, AttemptState::Reserved);

    assert!(successor.give_up(refused).await.expect("give up"));
    assert_eq!(state().await, AttemptState::Released);
}

/// A large file takes longer than any lease. Nobody else may start sending it meanwhile.
#[tokio::test]
async fn a_send_keeps_its_lease_however_long_it_takes() {
    let db = TestDb::fresh().await.expect("fresh db");
    let reserved = reserved_attempt(&db).await;
    let lease = claim(&db.pool, &reserved, Duration::from_secs(1))
        .await
        .expect("granted");

    let send = async {
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(claim(&db.pool, &reserved, LEASE).await.is_none());
        }
        "sent"
    };
    assert_eq!(lease.hold(send).await.expect("hold"), Some("sent"));
}

/// Once the lease is someone else's, going on would send the content twice.
#[tokio::test]
async fn a_send_stops_when_its_lease_is_lost() {
    let db = TestDb::fresh().await.expect("fresh db");
    let reserved = reserved_attempt(&db).await;
    let ttl = Duration::from_secs(1);
    let lease = claim(&db.pool, &reserved, ttl).await.expect("granted");

    let send = async {
        expire_lease(&db.pool, reserved.attempt_id).await;
        assert!(claim(&db.pool, &reserved, LEASE).await.is_some());
        std::future::pending::<()>().await;
    };
    let sent = tokio::time::timeout(Duration::from_secs(10), lease.hold(send)).await;
    assert_eq!(sent.expect("the send is stopped").expect("hold"), None);
}

/// A holder that cannot reach the database cannot tell whether it still has the lease, so
/// it stops by the time the lease runs out.
#[tokio::test]
async fn a_send_stops_when_its_lease_cannot_be_renewed() {
    let db = TestDb::fresh().await.expect("fresh db");
    let reserved = reserved_attempt(&db).await;
    let ttl = Duration::from_secs(2);
    let lease = claim(&db.pool, &reserved, ttl).await.expect("granted");

    let started = std::time::Instant::now();
    let send = async {
        db.pool.close().await;
        std::future::pending::<()>().await;
    };
    let sent = tokio::time::timeout(Duration::from_secs(10), lease.hold(send)).await;
    assert_eq!(sent.expect("the send is stopped").expect("hold"), None);
    let took = started.elapsed();
    assert!(
        took >= ttl / 2,
        "a passing fault is ridden out, took {took:?}"
    );
    assert!(took < ttl * 2, "it stops with the lease, took {took:?}");
}

// ---------------------------------------------------------------------------
// THE OPERATOR'S CREDIT: uploads at once do not spend the same credit.
// ---------------------------------------------------------------------------

/// Uploads that all found the credit sufficient when they asked for the price share what
/// there is when they reserve it. One that finds too little left holds nothing.
#[tokio::test]
async fn uploads_at_once_do_not_overdraw_the_credit() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 100).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let keyring = unlocked_keyring();

    let uploads = (0..5_u8).map(|content| {
        let (pool, keyring) = (&db.pool, &keyring);
        async move {
            let (upload, _, _durable) = make_spec(keyring, op, account, source, &[content]).await;
            let spec = ReserveSpec {
                credit_cost: CreditCost {
                    winc: Decimal::from(30),
                    floor: Some(Decimal::from(35)),
                },
                ..upload.borrow()
            };
            reserve_attempt(pool, &spec).await.expect("reserve")
        }
    });
    let outcomes = futures_util::future::join_all(uploads).await;
    let refused = |outcome: &&ReserveOutcome| matches!(outcome, ReserveOutcome::InsufficientCredit);
    assert_eq!(outcomes.iter().filter(refused).count(), 3, "{outcomes:?}");

    let held: (i64, Decimal, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM cw_core.storage_upload_attempt), \
                (SELECT winc_balance FROM cw_core.storage_credit), \
                (SELECT balance_micros FROM cw_core.balance)",
    )
    .fetch_one(&db.pool)
    .await
    .expect("what is held");
    assert_eq!(held, (2, Decimal::from(40), 1_000_000 - 2 * 2));
}

// ---------------------------------------------------------------------------
// CONVERGENCE: a reserve that loses the slot to a committed winner deduplicates.
// ---------------------------------------------------------------------------

/// An owned copy of the borrowed `ReserveSpec` fields, so a spec can outlive the
/// signing scope and be lent to `reserve_attempt` in a concurrent task.
struct OwnedSpec {
    id: Uuid,
    account_id: Uuid,
    operator_id: Uuid,
    funding_source_id: Uuid,
    sha256: [u8; 32],
    bytes: u64,
    charged_usd_micros: i64,
    data_item_id: String,
    data_item_signature: Vec<u8>,
    data_item_anchor: Option<Vec<u8>>,
    data_item_tag_bytes: Vec<u8>,
    staged_path: String,
}

impl OwnedSpec {
    fn borrow(&self) -> ReserveSpec<'_> {
        ReserveSpec {
            id: self.id,
            account_id: self.account_id,
            operator_id: self.operator_id,
            funding_source_id: self.funding_source_id,
            backend: BACKEND,
            sha256: self.sha256,
            bytes: self.bytes,
            chargeable_bytes: self.bytes,
            charge: Charge {
                cost_usd_micros: self.charged_usd_micros,
                service_usd_micros: 0,
            },
            margin_pct: Decimal::ZERO,
            credit_cost: CreditCost {
                winc: Decimal::from(self.bytes.max(1)),
                floor: None,
            },
            data_item_id: &self.data_item_id,
            data_item_signature: &self.data_item_signature,
            data_item_anchor: self.data_item_anchor.as_deref(),
            data_item_tag_bytes: &self.data_item_tag_bytes,
            staged_path: &self.staged_path,
            request_id: None,
            session: None,
            // The test takes the lease itself.
            lease_ttl: Duration::ZERO,
        }
    }
}

/// Sign + stage `content` and return an owned [`ReserveSpec`] (plus the temp dirs
/// keeping the durable staged file alive for the call). Re-signing the same bytes
/// yields the same logical-upload key `(account, backend, sha256)`.
async fn make_spec(
    keyring: &UnlockedKeyring,
    operator: Uuid,
    account: Uuid,
    source: Uuid,
    content: &[u8],
) -> (OwnedSpec, [u8; 32], tempfile::TempDir) {
    let durable = tempfile::tempdir().expect("durable");
    let area = staging_area(durable.path());
    let staged = stage(&area, content).await;
    let sha256 = staged.sha256;
    let bytes = staged.bytes;

    let funding = AuthorizedFunding::for_tests(source, fixture_arweave_address());
    let signer = keyring.arweave_signer_for(&funding).expect("signer");
    let tags = vec![Tag::new(
        "Content-Type",
        b"application/octet-stream".to_vec(),
    )];
    let mut file = std::fs::File::open(staged.path()).expect("open staged");
    let envelope = signer
        .sign_streaming_envelope(None, None, &tags, &mut file, bytes)
        .expect("sign");

    let id = Uuid::now_v7();
    let staged_path = area
        .promote(staged, id)
        .await
        .expect("promote")
        .path()
        .to_path_buf();
    let owned = OwnedSpec {
        id,
        account_id: account,
        operator_id: operator,
        funding_source_id: source,
        sha256,
        bytes,
        charged_usd_micros: i64::try_from(bytes).expect("fits") + 1,
        data_item_id: envelope.id_b64url,
        data_item_signature: envelope.signature,
        data_item_anchor: envelope.anchor.map(|a| a.to_vec()),
        data_item_tag_bytes: envelope.tag_bytes,
        staged_path: staged_path.to_string_lossy().into_owned(),
    };
    (owned, sha256, durable)
}

/// Two reservers race the same logical upload: the winner commits the receipt while
/// the loser is mid-reserve. Two properties are pinned:
///
///   1. The conflict-then-vanish window converges to a dedup success. The window
///      (the loser's insert conflicts, then the winner commits before the loser's
///      attach read) spans microseconds, so instead of racing tasks and hoping the
///      scheduler produces it, the loser is parked INSIDE the window by the
///      `race_window` test gate; the winner then commits, and the released loser
///      must return the winner's receipt (the prior behaviour was a hard
///      `internal-error` from exactly this interleaving).
///   2. Under an unconstrained race the loser must NEVER error or claim: whatever the
///      scheduler does, it converges to a dedup or an attach to the still-live winner.
#[tokio::test]
async fn a_reserve_racing_a_committing_winner_never_errors_and_can_dedup() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000_000).await;
    fund_balance(&db.pool, account, 1_000_000_000).await;
    let keyring = unlocked_keyring();

    // Property 1 — the deterministic window. The gate parks the loser after its
    // conflicting insert and before its attach read; the winner settles inside
    // that pause.
    {
        let content = b"converge payload deterministic".to_vec();
        let winner = reserve(&db.pool, &keyring, op, account, source, &content).await;
        let (loser_spec, loser_sha, _durable) =
            make_spec(&keyring, op, account, source, &content).await;
        assert_eq!(loser_sha, winner.sha256, "same logical upload");

        let mut window = race_window::arm(loser_sha);
        let pool_l = db.pool.clone();
        let loser =
            tokio::spawn(async move { reserve_attempt(&pool_l, &loser_spec.borrow()).await });

        window.entered().await;
        let receipt = StorageReceipt {
            uri: "ar://winner-deterministic".to_string(),
            data_item_id: "winner-deterministic".to_string(),
            raw_receipt: serde_json::json!({ "by": "winner" }),
            root_tx_id: None,
            winc: None,
        };
        commit_attempt(&db.pool, winner.attempt_id, &receipt, None)
            .await
            .expect("winner commit");
        window.release();

        let outcome = loser
            .await
            .expect("loser task")
            .expect("the loser's reserve never errors");
        match outcome {
            ReserveOutcome::Deduplicated(existing) => {
                assert_eq!(
                    existing.uri, "ar://winner-deterministic",
                    "dedup converged on the winner's receipt"
                );
            }
            other => panic!("the vanished-winner window must dedup, got {other:?}"),
        }
    }

    // Property 2 — unconstrained races. Every convergence is legal; an error never
    // is. A handful of trials suffices since the window itself is pinned above.
    for trial in 0..8u32 {
        // A distinct logical upload per trial, so each trial is independent and no
        // stale receipt short-circuits the next.
        let content = format!("converge payload {trial}").into_bytes();

        // The winner reserves and holds the live slot.
        let winner = reserve(&db.pool, &keyring, op, account, source, &content).await;

        // The loser's spec for the SAME content (same logical upload).
        let (loser_spec, loser_sha, _durable) =
            make_spec(&keyring, op, account, source, &content).await;
        assert_eq!(loser_sha, winner.sha256, "same logical upload");
        let loser_id = loser_spec.id;

        let receipt = StorageReceipt {
            uri: format!("ar://winner-{trial}"),
            data_item_id: format!("winner-{trial}"),
            raw_receipt: serde_json::json!({ "by": "winner" }),
            root_tx_id: None,
            winc: None,
        };

        // Concurrently: the winner commits its receipt (leaving 'reserved'), while
        // the loser runs its full reserve loop. Whichever side wins the scheduler,
        // the loser must converge without erroring.
        let pool_w = db.pool.clone();
        let pool_l = db.pool.clone();
        let winner_attempt = winner.attempt_id;
        let (commit_res, reserve_res) = tokio::join!(
            async move { commit_attempt(&pool_w, winner_attempt, &receipt, None).await },
            async move { reserve_attempt(&pool_l, &loser_spec.borrow()).await },
        );
        let _ = commit_res.expect("winner commit");
        let outcome = reserve_res.expect("the loser's reserve never errors");

        match outcome {
            ReserveOutcome::Deduplicated(existing) => {
                assert!(
                    existing.uri.starts_with("ar://winner-"),
                    "dedup converged on the winner's receipt"
                );
            }
            // The loser's insert ran before the winner left 'reserved': it attached
            // to the still-live winner. Acceptable convergence, no second charge.
            ReserveOutcome::Attached(att) => {
                assert_ne!(att.id, loser_id, "attached to the winner, not itself");
            }
            other => panic!("the winner has the slot or a receipt, got {other:?}"),
        }
    }
}

/// An upload that wins the slot after the same bytes have been stored reserves nothing. Were
/// there an attempt for a moment, a crash in it would leave it to the recovery pass, and that
/// one would pay the provider for the bytes again.
#[tokio::test]
async fn a_reserve_against_an_already_committed_upload_answers_with_its_receipt() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000_000).await;
    fund_balance(&db.pool, account, 1_000_000_000).await;
    let keyring = unlocked_keyring();

    let content = b"focused convergence";
    let winner = reserve(&db.pool, &keyring, op, account, source, content).await;
    let receipt = StorageReceipt {
        uri: "ar://focused-winner".into(),
        data_item_id: "focused-winner".into(),
        raw_receipt: serde_json::json!({ "by": "winner" }),
        root_tx_id: None,
        winc: None,
    };
    commit_attempt(&db.pool, winner.attempt_id, &receipt, None)
        .await
        .expect("winner commit");

    let (late, _, _durable) = make_spec(&keyring, op, account, source, content).await;
    match reserve_attempt(&db.pool, &late.borrow())
        .await
        .expect("reserve")
    {
        ReserveOutcome::Deduplicated(existing) => assert_eq!(existing.uri, "ar://focused-winner"),
        other => panic!("the bytes are stored already, got {other:?}"),
    }
    let attempt = load_attempt(&db.pool, late.id).await.expect("read");
    assert!(attempt.is_none(), "nothing for a recovery pass to send");
}

/// A drained source is charged nothing new, also by an upload that was entitled to it a
/// moment earlier: the operator is about to take its key away.
#[tokio::test]
async fn a_reservation_and_a_drain_at_the_same_time_leave_no_charge_behind() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (op, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, op).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let (spec, _sha, _durable) =
        make_spec(&unlocked_keyring(), op, account, source, b"too late").await;

    let mut drain = db.pool.begin().await.expect("begin");
    sqlx::query("UPDATE cw_core.storage_funding_source SET status = 'draining'")
        .execute(&mut *drain)
        .await
        .expect("drain");
    let pool = db.pool.clone();
    let reserving = tokio::spawn(async move { reserve_attempt(&pool, &spec.borrow()).await });
    db.until_a_query_waits().await;
    drain.commit().await.expect("commit");

    let outcome = reserving.await.expect("join").expect("reserve");
    assert!(
        matches!(outcome, ReserveOutcome::SourceNotActive),
        "got {outcome:?}"
    );
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM cw_core.storage_upload_attempt")
        .fetch_one(&db.pool)
        .await
        .expect("count attempts");
    assert_eq!(held, 0);
}

/// The owner of a source learns from the source itself whether its key is still needed. The
/// uploads may be of another operator's accounts, whom only that operator can list.
#[tokio::test]
async fn a_source_counts_the_unsettled_uploads_of_every_operator() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (owner, _) = seed_account(&db.pool).await;
    let (guest, account) = seed_account(&db.pool).await;
    let source = seed_funded_source(&db.pool, owner).await;
    fund_credit(&db.pool, source, 1_000_000).await;
    fund_balance(&db.pool, account, 1_000_000).await;
    let unsettled = || async {
        let sources = list_all_sources(&db.pool, owner).await.expect("sources");
        sources[0].unsettled_uploads
    };
    assert_eq!(unsettled().await, 0);
    let reserved = reserve(
        &db.pool,
        &unlocked_keyring(),
        guest,
        account,
        source,
        b"a guest's upload",
    )
    .await;
    assert_eq!(unsettled().await, 1);
    let own = list_unsettled(&db.pool, owner, Page::first(10))
        .await
        .expect("list")
        .rows;
    assert!(own.is_empty(), "it is not the owner's to look at");

    let lease = claim(&db.pool, &reserved, LEASE).await.expect("a lease");
    lease
        .give_up(ReleaseReason::ProviderRejected)
        .await
        .expect("give up");
    assert_eq!(unsettled().await, 0);
}
