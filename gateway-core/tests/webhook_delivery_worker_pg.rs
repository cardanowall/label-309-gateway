//! Integration tests for the webhook fan-out drain and the delivery worker.
//!
//! These pin the delivery contract end to end:
//!
//!   - fan-out explodes an outbox row into one delivery row per matching live
//!     subscription, exactly once even across a crash between the per-subscription
//!     inserts and the `fanned_out_at` stamp;
//!   - the mid-stream cutoff is presence-based: an event fanned out before a
//!     subscription exists is never delivered to it (no backlog replay), and one
//!     fanned out after it exists is (no miss);
//!   - the events of a subject reach a subscription in order, an exhausted delivery
//!     unblocks the next one, and neither a subject nor an endpoint that has trouble holds
//!     up another;
//!   - a failing endpoint is paused, retried, and in the end disabled, emitting a
//!     `webhook.endpoint_disabled` event; one that was merely quiet is not;
//!   - the delivery worker signs and POSTs a real receiver, forgets the failures on a 2xx,
//!     and re-schedules a failure with the capped backoff.
//!
//! Gated behind `pg-tests` so the default `cargo test` never needs a database.

#![cfg(feature = "pg-tests")]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use chrono::{Duration, Utc};
use serde_json::json;
use uuid::Uuid;

use gateway_core::events::append_subject_event;
use gateway_core::runtime::{JobContext, JobHandler, JobOutcome};
use gateway_core::testsupport::TestDb;
use gateway_core::wallet::keyring::{UnlockedKeyring, WebhookWrapKey};
use gateway_core::webhook::delivery::{
    claim_endpoints, explode_outbox_row, ClaimedDelivery, DeliveryPolicy, EndpointLease,
};
use gateway_core::webhook::egress::EgressConfig;
use gateway_core::webhook::fanout::claim_unfanned;
use gateway_core::webhook::{
    patch_endpoint, DeliveryHandler, EndpointPatch, EndpointScope, EndpointStatus, FanoutHandler,
};

// ---------------------------------------------------------------------------
// Seed helpers (operator / account / poe_record / endpoint).
// ---------------------------------------------------------------------------

async fn seed_operator(pool: &sqlx::PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO cw_core.operator (id, label) VALUES ($1, 'op')")
        .bind(id)
        .execute(pool)
        .await
        .expect("seed operator");
    id
}

async fn seed_account(pool: &sqlx::PgPool, operator_id: Uuid) -> Uuid {
    let account_id = Uuid::now_v7();
    sqlx::query("INSERT INTO cw_api.account (id) VALUES ($1)")
        .bind(account_id)
        .execute(pool)
        .await
        .expect("seed account anchor");
    sqlx::query("INSERT INTO cw_core.account_detail (account_id, operator_id) VALUES ($1, $2)")
        .bind(account_id)
        .bind(operator_id)
        .execute(pool)
        .await
        .expect("seed account detail");
    account_id
}

/// Seed a `poe_record` owned by `operator_id` with an optional account owner, and
/// return its id (the `poe_record` subject id).
async fn seed_poe_record(pool: &sqlx::PgPool, operator_id: Uuid, account_id: Option<Uuid>) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO cw_core.poe_record (id, operator_id, account_id, record_bytes) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(operator_id)
    .bind(account_id)
    .bind(vec![0x01u8, 0x02, 0x03])
    .execute(pool)
    .await
    .expect("seed poe_record");
    id
}

/// Seal a secret under the keyring's webhook-wrap key, returning the
/// `(secret_enc, secret_fp, wrap_key_id)` an endpoint row carries. Resolving the
/// wrap through the shared keyring means the delivery worker unwraps the same key.
fn seal_secret(keyring: &UnlockedKeyring, plaintext: &str) -> (Vec<u8>, Vec<u8>, String) {
    let wrap = keyring
        .active_webhook_wrap_key()
        .expect("the test keyring holds a wrap key")
        .secret_wrap();
    let secret_enc = wrap.seal(plaintext).expect("seal");
    let secret_fp = gateway_core::webhook::secret::fingerprint(plaintext);
    (secret_enc, secret_fp, wrap.wrap_key_id().to_string())
}

/// Insert an account-scoped endpoint and return its id.
async fn seed_account_endpoint(
    pool: &sqlx::PgPool,
    keyring: &UnlockedKeyring,
    account_id: Uuid,
    url: &str,
    enabled_events: Vec<String>,
) -> Uuid {
    let id = Uuid::now_v7();
    let (secret_enc, secret_fp, wrap_key_id) = seal_secret(keyring, "whsec_account_secret_0123");
    sqlx::query(
        "INSERT INTO cw_core.webhook_endpoint \
           (id, scope_kind, account_id, url, secret_enc, secret_fp, wrap_key_id, enabled_events) \
         VALUES ($1, 'account', $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(account_id)
    .bind(url)
    .bind(&secret_enc)
    .bind(&secret_fp)
    .bind(&wrap_key_id)
    .bind(&enabled_events)
    .execute(pool)
    .await
    .expect("seed account endpoint");
    id
}

/// Insert an operator-scoped firehose endpoint and return its id.
async fn seed_operator_endpoint(
    pool: &sqlx::PgPool,
    keyring: &UnlockedKeyring,
    operator_id: Uuid,
    url: &str,
    enabled_events: Vec<String>,
) -> Uuid {
    let id = Uuid::now_v7();
    let (secret_enc, secret_fp, wrap_key_id) = seal_secret(keyring, "whsec_operator_secret_0123");
    sqlx::query(
        "INSERT INTO cw_core.webhook_endpoint \
           (id, scope_kind, operator_id, url, secret_enc, secret_fp, wrap_key_id, enabled_events) \
         VALUES ($1, 'operator', $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(operator_id)
    .bind(url)
    .bind(&secret_enc)
    .bind(&secret_fp)
    .bind(&wrap_key_id)
    .bind(&enabled_events)
    .execute(pool)
    .await
    .expect("seed operator endpoint");
    id
}

/// Append a `poe_record` event and drain the fan-out for it, returning how many
/// delivery rows it produced.
async fn append_and_fanout(pool: &sqlx::PgPool, record_id: Uuid, event_type: &str) -> u64 {
    append_subject_event(
        pool,
        "poe_record",
        &record_id.to_string(),
        event_type,
        &json!({}),
    )
    .await
    .expect("append");
    FanoutHandler::new(pool.clone())
        .run_once()
        .await
        .expect("fanout")
}

/// Lease an endpoint that has something due, and get what is to be sent to it.
async fn lease_next(pool: &sqlx::PgPool, endpoint: Uuid) -> (EndpointLease, ClaimedDelivery) {
    let minute = Duration::seconds(60);
    let leases = claim_endpoints(pool, 64, minute).await.expect("claim");
    let lease = leases
        .into_iter()
        .find(|lease| lease.endpoint_id == endpoint);
    let lease = lease.expect("the endpoint has something due");
    let delivery = lease.next(pool, minute).await.expect("next delivery");
    (lease, delivery.expect("a delivery is due"))
}

/// A delivery worker of the default policy that reaches the local receivers.
fn worker(pool: &sqlx::PgPool, keyring: &Arc<UnlockedKeyring>) -> DeliveryHandler {
    worker_with(pool, keyring, DeliveryPolicy::default())
}

fn worker_with(
    pool: &sqlx::PgPool,
    keyring: &Arc<UnlockedKeyring>,
    policy: DeliveryPolicy,
) -> DeliveryHandler {
    DeliveryHandler::new(pool.clone(), keyring.clone(), loopback_egress(), policy)
}

/// The state of each delivery to an endpoint, oldest first.
async fn states(pool: &sqlx::PgPool, endpoint: Uuid) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT state FROM cw_core.webhook_delivery WHERE endpoint_id = $1 ORDER BY id",
    )
    .bind(endpoint)
    .fetch_all(pool)
    .await
    .expect("states")
}

/// Let an amount of time pass for everything the deliveries wait for.
async fn pass_time(pool: &sqlx::PgPool, by: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "UPDATE cw_core.webhook_delivery SET next_attempt_at = next_attempt_at - interval '{by}'; \
         UPDATE cw_core.webhook_endpoint \
            SET claim_expires_at = claim_expires_at - interval '{by}', \
                next_send_at = next_send_at - interval '{by}', \
                failing_since = failing_since - interval '{by}', \
                unsigned_since = unsigned_since - interval '{by}', \
                last_success_at = last_success_at - interval '{by}'"
    )))
    .execute(pool)
    .await
    .expect("pass time");
}

/// Give each delivery made so far one attempt.
async fn one_attempt_each(pool: &sqlx::PgPool) {
    sqlx::query("UPDATE cw_core.webhook_delivery SET max_attempts = 1")
        .execute(pool)
        .await
        .expect("cap attempts");
}

/// Count delivery rows for an endpoint.
async fn delivery_count(pool: &sqlx::PgPool, endpoint_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM cw_core.webhook_delivery WHERE endpoint_id = $1")
        .bind(endpoint_id)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// A keyring holding one fresh webhook-wrap key. Endpoints seal their secret under
/// it, and the delivery worker unwraps the same key by its `wrap_key_id`.
fn test_keyring() -> Arc<UnlockedKeyring> {
    let key = WebhookWrapKey::generate("webhook-wrap".to_string(), "whk_test".to_string())
        .expect("generate wrap key");
    Arc::new(UnlockedKeyring::for_webhook_tests(vec![key]))
}

// ---------------------------------------------------------------------------
// A multi-request loopback receiver sink with per-request scripted statuses.
// ---------------------------------------------------------------------------

/// One received delivery: its `Webhook-Id` and body.
#[derive(Clone)]
struct Delivered {
    webhook_id: String,
    body: String,
}

/// A loopback receiver that answers each request with the next scripted status
/// (the last status repeats once the script runs out) and records every request.
struct ReceiverSink {
    addr: SocketAddr,
    received: Arc<Mutex<Vec<Delivered>>>,
}

impl ReceiverSink {
    /// Spawn a receiver answering each request with `statuses[i]` (clamped to the
    /// last), recording each request body and `Webhook-Id`.
    fn spawn(statuses: Vec<u16>) -> Self {
        Self::spawn_with_delay(statuses, std::time::Duration::ZERO)
    }

    /// Spawn a receiver that records every request but waits `delay` before
    /// answering each one, widening the POST window so two concurrent delivery
    /// workers genuinely overlap on the same delivery rather than racing past it.
    fn spawn_with_delay(statuses: Vec<u16>, delay: std::time::Duration) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let addr = listener.local_addr().expect("addr");
        let received = Arc::new(Mutex::new(Vec::new()));
        let received_for_thread = Arc::clone(&received);
        let counter = AtomicUsize::new(0);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let req = read_request(&mut stream);
                let idx = counter.fetch_add(1, Ordering::SeqCst);
                let status = statuses
                    .get(idx)
                    .copied()
                    .unwrap_or_else(|| *statuses.last().unwrap_or(&200));
                // Record the request the moment it is fully read, BEFORE the delay,
                // so a POST-counting assertion sees the request even while the
                // response is still pending.
                if let Some(req) = req {
                    received_for_thread.lock().unwrap().push(req);
                }
                if !delay.is_zero() {
                    thread::sleep(delay);
                }
                let resp = format!(
                    "HTTP/1.1 {status} STATUS\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        Self { addr, received }
    }

    fn url(&self) -> String {
        format!("http://{}/hook", self.addr)
    }

    fn deliveries(&self) -> Vec<Delivered> {
        self.received.lock().unwrap().clone()
    }

    fn count(&self) -> usize {
        self.received.lock().unwrap().len()
    }
}

fn read_request(stream: &mut std::net::TcpStream) -> Option<Delivered> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = stream.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let header_len = pos + 4;
            let content_len = content_length(&buf[..header_len]).unwrap_or(0);
            if buf.len() >= header_len + content_len {
                break;
            }
        }
    }
    let pos = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let headers = String::from_utf8_lossy(&buf[..pos]).to_string();
    let body = String::from_utf8_lossy(&buf[pos + 4..]).to_string();
    let webhook_id = header_value(&headers, "webhook-id").unwrap_or_default();
    Some(Delivered { webhook_id, body })
}

fn content_length(headers: &[u8]) -> Option<usize> {
    header_value(&String::from_utf8_lossy(headers), "content-length")?
        .parse()
        .ok()
}

fn header_value(headers: &str, name: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// The egress config that reaches the suite's local plain-HTTP receiver. The two
/// loosenings are independent axes, so both are opened explicitly: the scheme
/// (`allow_insecure_http`) and the range-block (`allow_loopback`).
fn loopback_egress() -> EgressConfig {
    EgressConfig {
        allow_insecure_http: true,
        allow_loopback: true,
    }
}

// ---------------------------------------------------------------------------
// Fan-out: matching, exactly-once, crash dedupe.
// ---------------------------------------------------------------------------

/// Fan-out explodes one event into one delivery row per matching live
/// subscription: the owning account and the operator firehose both receive it; a
/// second account under the same operator does NOT.
#[tokio::test]
async fn fanout_matches_account_and_operator_subscriptions() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();

    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let other_account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;

    let keyring = test_keyring();
    let acct_ep = seed_account_endpoint(&pool, &keyring, account, "https://x/", vec![]).await;
    let op_ep = seed_operator_endpoint(&pool, &keyring, operator, "https://x/", vec![]).await;
    let other_ep =
        seed_account_endpoint(&pool, &keyring, other_account, "https://x/", vec![]).await;

    let produced = append_and_fanout(&pool, record, "confirmed").await;
    assert_eq!(produced, 1, "one outbox row was fanned out");

    assert_eq!(
        delivery_count(&pool, acct_ep).await,
        1,
        "owning account receives it"
    );
    assert_eq!(
        delivery_count(&pool, op_ep).await,
        1,
        "operator firehose receives it"
    );
    assert_eq!(
        delivery_count(&pool, other_ep).await,
        0,
        "a different account under the same operator does not receive it"
    );
}

/// A `poe_record` with a NULL account owner (an operator-direct publish) fans out
/// to the operator firehose only, never to an account subscription.
#[tokio::test]
async fn operator_direct_record_fans_to_operator_only() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();

    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, None).await;

    let keyring = test_keyring();
    let acct_ep = seed_account_endpoint(&pool, &keyring, account, "https://x/", vec![]).await;
    let op_ep = seed_operator_endpoint(&pool, &keyring, operator, "https://x/", vec![]).await;

    append_and_fanout(&pool, record, "submitted").await;

    assert_eq!(
        delivery_count(&pool, acct_ep).await,
        0,
        "an operator-direct record has no account owner, so no account subscription matches"
    );
    assert_eq!(
        delivery_count(&pool, op_ep).await,
        1,
        "the operator firehose still matches"
    );
}

/// The `enabled_events` filter only matches a subscription whose filter contains
/// the projected wire name (or is empty).
#[tokio::test]
async fn fanout_applies_the_enabled_events_filter() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();

    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;

    let keyring = test_keyring();
    // One endpoint filters on the matching wire name; one filters on a different
    // one and must not match.
    let matching = seed_account_endpoint(
        &pool,
        &keyring,
        account,
        "https://x/",
        vec!["poe_status_changed".into()],
    )
    .await;
    let mismatched = seed_account_endpoint(
        &pool,
        &keyring,
        account,
        "https://x/",
        vec!["balance_changed".into()],
    )
    .await;

    append_and_fanout(&pool, record, "confirmed").await;

    assert_eq!(
        delivery_count(&pool, matching).await,
        1,
        "the filter that includes the name matches"
    );
    assert_eq!(
        delivery_count(&pool, mismatched).await,
        0,
        "a filter that excludes the name does not match"
    );
}

/// Fan-out is exactly-once even when the explode transaction crashes between the
/// delivery inserts and the `fanned_out_at` stamp: on replay each subscription has
/// exactly one delivery row, with no duplicate and no unique-violation wedge.
#[tokio::test]
async fn fanout_is_exactly_once_across_a_mid_fanout_crash() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();

    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;

    let keyring = test_keyring();
    let acct_ep = seed_account_endpoint(&pool, &keyring, account, "https://x/", vec![]).await;

    append_subject_event(
        &pool,
        "poe_record",
        &record.to_string(),
        "confirmed",
        &json!({}),
    )
    .await
    .expect("append");

    // Claim the outbox row, explode it (inserting the delivery rows + stamp), then
    // ROLL BACK to simulate a crash before the explode transaction committed.
    let row = {
        let mut tx = pool.begin().await.expect("begin");
        let batch = claim_unfanned(&mut tx, 10).await.expect("claim");
        tx.commit().await.expect("commit claim");
        batch.into_iter().next().expect("one row")
    };
    {
        let mut tx = pool.begin().await.expect("begin");
        explode_outbox_row(&pool, &mut tx, &row)
            .await
            .expect("explode");
        tx.rollback().await.expect("rollback (simulated crash)");
    }

    // The crashed explode left no delivery row and no stamp.
    assert_eq!(
        delivery_count(&pool, acct_ep).await,
        0,
        "the rolled-back explode left no rows"
    );
    let unfanned: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.delivery_outbox WHERE fanned_out_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(unfanned, 1, "the row is still un-fanned after the crash");

    // Replay: run the fan-out twice. The first run explodes-and-commits; the second
    // finds nothing un-fanned. Each subscription has exactly one delivery row.
    FanoutHandler::new(pool.clone())
        .run_once()
        .await
        .expect("replay 1");
    FanoutHandler::new(pool.clone())
        .run_once()
        .await
        .expect("replay 2");
    assert_eq!(
        delivery_count(&pool, acct_ep).await,
        1,
        "exactly one delivery row after replay; no duplicate, no unique-violation wedge"
    );
}

// ---------------------------------------------------------------------------
// Presence-based mid-stream cutoff.
// ---------------------------------------------------------------------------

/// An event fanned out BEFORE a subscription exists is never delivered to it (no
/// backlog replay), and an event fanned out AFTER it exists is (no miss).
#[tokio::test]
async fn mid_stream_cutoff_excludes_pre_fanout_and_delivers_post_fanout() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();

    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;

    // Event A is fanned out BEFORE any subscription exists.
    append_and_fanout(&pool, record, "submitted").await;

    // Now register the subscription, AFTER A was fanned out.
    let keyring = test_keyring();
    let ep = seed_account_endpoint(&pool, &keyring, account, "https://x/", vec![]).await;

    // A was fanned out before the endpoint existed, so the endpoint has no delivery
    // for it: no backlog replay above any stale boundary.
    assert_eq!(
        delivery_count(&pool, ep).await,
        0,
        "an event fanned out before the subscription existed is never delivered to it"
    );

    // Events C, D, E are fanned out after the endpoint exists: all three delivered.
    append_and_fanout(&pool, record, "confirmed").await;
    append_and_fanout(&pool, record, "confirmed").await;
    append_and_fanout(&pool, record, "confirmed").await;
    assert_eq!(
        delivery_count(&pool, ep).await,
        3,
        "every event fanned out after the subscription is delivered (no miss)"
    );
}

/// A subscriber that registers mid-stream starts at the current subject position.
/// Its FIRST delivery for a subject carries a `subject_seq > 1` (the earlier seqs
/// were fanned out before it existed), and its delivered run is contiguous from
/// that start point.
#[tokio::test]
async fn new_subscriber_starts_at_a_subject_seq_above_one() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();

    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;

    // Fan out seq 1 and 2 BEFORE the endpoint exists.
    append_and_fanout(&pool, record, "submitted").await;
    append_and_fanout(&pool, record, "confirmed").await;

    let keyring = test_keyring();
    let ep = seed_account_endpoint(&pool, &keyring, account, "https://x/", vec![]).await;

    // Then emit seq 3 and 4 after it exists.
    append_and_fanout(&pool, record, "confirmed").await;
    append_and_fanout(&pool, record, "confirmed").await;

    let seqs: Vec<i64> = sqlx::query_scalar(
        "SELECT subject_seq FROM cw_core.webhook_delivery \
         WHERE endpoint_id = $1 ORDER BY subject_seq",
    )
    .bind(ep)
    .fetch_all(&pool)
    .await
    .expect("seqs");
    assert_eq!(
        seqs,
        vec![3, 4],
        "the first delivered seq is 3 (a valid mid-stream start point, not seq 1), and the run is contiguous"
    );
}

// ---------------------------------------------------------------------------
// Who waits for whom.
// ---------------------------------------------------------------------------

/// The events of a subject go out in order: a later one waits until the one before it is
/// delivered or given up. Another subject does not wait.
#[tokio::test]
async fn an_event_waits_only_for_the_one_before_it() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();
    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let keyring = test_keyring();
    let receiver = ReceiverSink::spawn(vec![500, 200, 500, 200]);
    let ep = seed_account_endpoint(&pool, &keyring, account, &receiver.url(), vec![]).await;

    let record = seed_poe_record(&pool, operator, Some(account)).await;
    let other = seed_poe_record(&pool, operator, Some(account)).await;
    append_and_fanout(&pool, record, "confirmed").await;
    append_and_fanout(&pool, record, "confirmed").await;
    append_and_fanout(&pool, other, "confirmed").await;
    sqlx::query("UPDATE cw_core.webhook_delivery SET max_attempts = 2")
        .execute(&pool)
        .await
        .expect("cap attempts");

    let worker = worker(&pool, &keyring);
    let due = worker.run_once().await.expect("first pass");
    assert_eq!(states(&pool, ep).await, ["pending", "pending", "delivered"]);
    assert!(due.expect("work is left") > Utc::now(), "it is not due yet");

    pass_time(&pool, "10 seconds").await;
    worker.run_once().await.expect("second pass");
    assert_eq!(
        states(&pool, ep).await,
        ["failed", "delivered", "delivered"]
    );
    let sent: Vec<String> = receiver
        .deliveries()
        .iter()
        .map(|sent| sent.webhook_id.replace(&format!(":{ep}"), ""))
        .collect();
    let first = format!("poe_record:{record}:1");
    let second = format!("poe_record:{record}:2");
    let third = format!("poe_record:{other}:1");
    assert_eq!(sent, [first.clone(), third, first, second]);
}

/// An endpoint that does not answer holds up nobody else. It gets one request at a time, and
/// after a few it is left alone for a while, however much is waiting for it.
#[tokio::test]
async fn an_endpoint_that_does_not_answer_holds_up_only_itself() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();
    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let keyring = test_keyring();
    let slow = std::time::Duration::from_secs(1);
    let silent = ReceiverSink::spawn_with_delay(vec![503], slow);
    let ep = seed_account_endpoint(&pool, &keyring, account, &silent.url(), vec![]).await;
    for _ in 0..8 {
        let record = seed_poe_record(&pool, operator, Some(account)).await;
        append_and_fanout(&pool, record, "confirmed").await;
    }

    let worker = worker(&pool, &keyring);
    let late_event = async {
        // It comes up while the pass is busy with the endpoint that does not answer.
        tokio::time::sleep(slow / 2).await;
        let healthy = ReceiverSink::spawn(vec![200]);
        let ep = seed_operator_endpoint(&pool, &keyring, operator, &healthy.url(), vec![]).await;
        let record = seed_poe_record(&pool, operator, None).await;
        append_and_fanout(&pool, record, "confirmed").await;
        while states(&pool, ep).await != ["delivered"] {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        silent.count()
    };
    let (pass, sent_meanwhile) = tokio::join!(worker.run_once(), late_event);
    pass.expect("delivery pass");
    assert!(sent_meanwhile < 3, "it was delivered during the slow sends");

    assert_eq!(silent.count(), 3, "then the endpoint is paused");
    worker.run_once().await.expect("a pass during the pause");
    assert_eq!(silent.count(), 3);
    pass_time(&pool, "10 seconds").await;
    worker.run_once().await.expect("a pass after the pause");
    assert_eq!(
        silent.count(),
        4,
        "one request finds out that nothing changed"
    );

    // Its owner says that it is fixed, so it is not left to wait for the next probe.
    let patch = EndpointPatch {
        status: Some(EndpointStatus::Active),
        ..EndpointPatch::default()
    };
    patch_endpoint(&pool, EndpointScope::Account(account), ep, &patch)
        .await
        .expect("activate");
    worker.run_once().await.expect("a pass after the fix");
    assert_eq!(silent.count(), 7);
}

// ---------------------------------------------------------------------------
// End-to-end delivery: happy path, retry-then-success, auto-disable.
// ---------------------------------------------------------------------------

/// The delivery worker signs and POSTs to a live receiver; a 2xx marks the
/// delivery `delivered`, resets the endpoint's failure budget, and the receiver
/// observes the `Webhook-Id` and the JSON envelope.
#[tokio::test]
async fn delivery_worker_delivers_and_marks_delivered() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();

    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;

    let receiver = ReceiverSink::spawn(vec![200]);
    let keyring = test_keyring();
    let ep = seed_account_endpoint(&pool, &keyring, account, &receiver.url(), vec![]).await;

    append_and_fanout(&pool, record, "confirmed").await;

    let handler = DeliveryHandler::new(
        pool.clone(),
        keyring,
        loopback_egress(),
        DeliveryPolicy::default(),
    );
    handler.run_once().await.expect("delivery pass");

    // The delivery row is delivered, attempts counted, and the endpoint's failure
    // budget is reset (last_success_at set).
    let (state, attempts): (String, i32) = sqlx::query_as(
        "SELECT state, attempts FROM cw_core.webhook_delivery WHERE endpoint_id = $1",
    )
    .bind(ep)
    .fetch_one(&pool)
    .await
    .expect("delivery row");
    assert_eq!(state, "delivered");
    assert_eq!(attempts, 1);

    let last_success: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT last_success_at FROM cw_core.webhook_endpoint WHERE id = $1")
            .bind(ep)
            .fetch_one(&pool)
            .await
            .expect("endpoint");
    assert!(
        last_success.is_some(),
        "a 2xx resets the failure budget and stamps last_success_at"
    );

    // The receiver saw exactly one POST carrying the per-delivery Webhook-Id and the
    // typed envelope.
    let got = receiver.deliveries();
    assert_eq!(got.len(), 1, "exactly one delivery POST");
    assert!(
        got[0].webhook_id.contains(&ep.to_string()),
        "Webhook-Id is per-delivery"
    );
    assert!(
        got[0].body.contains("poe_status_changed"),
        "the envelope carries the wire type"
    );
}

/// A delivery that failed is made again later, under the same `Webhook-Id` and with the same
/// body.
#[tokio::test]
async fn delivery_worker_retries_a_500_then_succeeds() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();
    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;
    let receiver = ReceiverSink::spawn(vec![500, 200]);
    let keyring = test_keyring();
    let ep = seed_account_endpoint(&pool, &keyring, account, &receiver.url(), vec![]).await;
    append_and_fanout(&pool, record, "confirmed").await;

    let worker = worker(&pool, &keyring);
    worker.run_once().await.expect("first pass");
    assert_eq!(states(&pool, ep).await, ["pending"]);
    assert_eq!(receiver.count(), 1, "the retry is not immediate");
    pass_time(&pool, "10 seconds").await;
    worker.run_once().await.expect("second pass");
    assert_eq!(states(&pool, ep).await, ["delivered"]);

    let got = receiver.deliveries();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].webhook_id, got[1].webhook_id);
    assert_eq!(got[0].body, got[1].body);
}

/// An endpoint that always fails accrues consecutive exhausted deliveries until the
/// auto-disable budget flips it to `disabled`, emitting a `webhook.endpoint_disabled`
/// event on the owning account's subject.
#[tokio::test]
async fn sustained_failure_auto_disables_and_emits_an_event() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();
    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let keyring = test_keyring();
    let receiver = ReceiverSink::spawn(vec![500]);
    let ep = seed_account_endpoint(&pool, &keyring, account, &receiver.url(), vec![]).await;
    for _ in 0..4 {
        let record = seed_poe_record(&pool, operator, Some(account)).await;
        append_and_fanout(&pool, record, "confirmed").await;
    }
    one_attempt_each(&pool).await;

    let policy = DeliveryPolicy {
        auto_disable_consecutive: 3,
        ..DeliveryPolicy::default()
    };
    let worker = worker_with(&pool, &keyring, policy);
    worker.run_once().await.expect("delivery pass");
    assert_eq!(
        disabled(&pool, ep).await.as_deref(),
        Some("consecutive_failures")
    );
    let disable_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.subject_event \
         WHERE subject_kind = 'account' AND subject_id = $1 \
           AND event_type = 'webhook.endpoint_disabled'",
    )
    .bind(account.to_string())
    .fetch_one(&pool)
    .await
    .expect("count disable events");
    assert_eq!(disable_events, 1);

    // Another endpoint of the account is told which one it is, and why.
    let other =
        seed_account_endpoint(&pool, &keyring, account, "https://other.test/hook", vec![]).await;
    FanoutHandler::new(pool.clone())
        .run_once()
        .await
        .expect("fanout");
    let told: serde_json::Value = sqlx::query_scalar(
        "SELECT body -> 'data' FROM cw_core.webhook_delivery \
          WHERE endpoint_id = $1 AND body ->> 'type' = 'webhook_endpoint_disabled'",
    )
    .bind(other)
    .fetch_one(&pool)
    .await
    .expect("the event of the other endpoint");
    assert_eq!(
        told,
        serde_json::json!({ "endpoint_id": ep.to_string(), "reason": "consecutive_failures" })
    );

    sqlx::query("UPDATE cw_core.webhook_endpoint SET status = 'paused' WHERE id = $1")
        .bind(other)
        .execute(&pool)
        .await
        .expect("pause the other endpoint");

    // What is left waits until the endpoint is active again.
    pass_time(&pool, "1 day").await;
    let due = worker.run_once().await.expect("delivery pass");
    assert_eq!((due, receiver.count()), (None, 3));
    assert_eq!(
        states(&pool, ep).await,
        ["failed", "failed", "failed", "pending"]
    );
}

/// Why an endpoint is disabled, if it is.
async fn disabled(pool: &sqlx::PgPool, endpoint: Uuid) -> Option<String> {
    sqlx::query_scalar(
        "SELECT disabled_reason FROM cw_core.webhook_endpoint WHERE id = $1 \
            AND (status = 'disabled') = (disabled_reason IS NOT NULL)",
    )
    .bind(endpoint)
    .fetch_one(pool)
    .await
    .expect("endpoint")
}

/// How long an endpoint has been failing counts from its first failure. That nothing was sent
/// to it over a quiet week says nothing about it.
#[tokio::test]
async fn an_endpoint_is_disabled_for_failing_and_not_for_being_quiet() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();
    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let keyring = test_keyring();
    let receiver = ReceiverSink::spawn(vec![200, 500]);
    let ep = seed_account_endpoint(&pool, &keyring, account, &receiver.url(), vec![]).await;
    let worker = worker(&pool, &keyring);
    let send_one = async || {
        let record = seed_poe_record(&pool, operator, Some(account)).await;
        append_and_fanout(&pool, record, "confirmed").await;
        one_attempt_each(&pool).await;
        worker.run_once().await.expect("delivery pass");
        disabled(&pool, ep).await
    };

    assert_eq!(send_one().await, None, "it is delivered");
    pass_time(&pool, "7 days").await;
    assert_eq!(
        send_one().await,
        None,
        "its first failure after a quiet week"
    );
    pass_time(&pool, "4 days").await;
    assert_eq!(send_one().await.as_deref(), Some("stale"));

    // Its owner activates it, and with that it has failed for no time at all.
    let patch = EndpointPatch {
        status: Some(EndpointStatus::Active),
        ..EndpointPatch::default()
    };
    patch_endpoint(&pool, EndpointScope::Account(account), ep, &patch)
        .await
        .expect("activate");
    assert_eq!(send_one().await, None);
}

/// A replica that does not hold an endpoint's wrap key cannot sign for it. That is no failure
/// of the endpoint: no attempt is counted, it is not disabled, and a replica that holds the
/// key delivers.
#[tokio::test]
async fn a_replica_without_the_wrap_key_does_not_burn_attempts_or_disable_the_endpoint() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();

    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;

    // The endpoint's secret is sealed under one keyring's wrap key.
    let key_holding_keyring = test_keyring();
    let receiver = ReceiverSink::spawn(vec![200]);
    let ep = seed_account_endpoint(
        &pool,
        &key_holding_keyring,
        account,
        &receiver.url(),
        vec![],
    )
    .await;
    append_and_fanout(&pool, record, "confirmed").await;

    // A worker on a DIFFERENT replica whose keyring holds a wrap key with a DIFFERENT
    // id (so `webhook_wrap_key(this endpoint's id)` returns None — the custody gap).
    // A budget of 1 means that, if a custody gap were (wrongly) counted as a failure,
    // a single pass would exhaust the delivery and auto-disable the endpoint.
    let keyless_keyring = {
        let other = WebhookWrapKey::generate("webhook-wrap".to_string(), "whk_other".to_string())
            .expect("generate a different wrap key");
        Arc::new(UnlockedKeyring::for_webhook_tests(vec![other]))
    };
    let policy = DeliveryPolicy {
        auto_disable_consecutive: 1,
        ..DeliveryPolicy::default()
    };
    let id: Uuid =
        sqlx::query_scalar("SELECT id FROM cw_core.webhook_delivery WHERE endpoint_id = $1")
            .bind(ep)
            .fetch_one(&pool)
            .await
            .expect("delivery id");
    sqlx::query("UPDATE cw_core.webhook_delivery SET max_attempts = 1 WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("cap attempts to 1");

    DeliveryHandler::new(pool.clone(), keyless_keyring, loopback_egress(), policy)
        .run_once()
        .await
        .expect("keyless delivery pass");

    // The receiver was never POSTed: a keyless replica cannot sign, so it must not
    // reach the network.
    assert_eq!(
        receiver.count(),
        0,
        "a keyless replica never POSTs (it cannot sign the delivery)"
    );

    // The delivery is still pending, its attempt budget untouched.
    let (state, attempts): (String, i32) =
        sqlx::query_as("SELECT state, attempts FROM cw_core.webhook_delivery WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("delivery row");
    assert_eq!(
        state, "pending",
        "the delivery stays pending, not dead-lettered"
    );
    assert_eq!(
        attempts, 0,
        "a local custody gap burns no attempt (budget of 1 is intact)"
    );

    // The endpoint is still active: a missing key on one replica must never
    // auto-disable a live endpoint.
    let (status, consecutive): (String, i32) = sqlx::query_as(
        "SELECT status, consecutive_failures FROM cw_core.webhook_endpoint WHERE id = $1",
    )
    .bind(ep)
    .fetch_one(&pool)
    .await
    .expect("endpoint");
    assert_eq!(
        status, "active",
        "a keyless replica does not auto-disable the endpoint"
    );
    assert_eq!(consecutive, 0, "the auto-disable accumulator is untouched");

    // The key-holding replica then delivers it: the custody gap only deferred the
    // delivery, never failed it.
    pass_time(&pool, "10 seconds").await;
    DeliveryHandler::new(
        pool.clone(),
        key_holding_keyring,
        loopback_egress(),
        DeliveryPolicy::default(),
    )
    .run_once()
    .await
    .expect("key-holding delivery pass");
    let state: String =
        sqlx::query_scalar("SELECT state FROM cw_core.webhook_delivery WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("state");
    assert_eq!(
        state, "delivered",
        "the key-holding replica delivers the row the keyless one deferred"
    );
    assert_eq!(
        receiver.count(),
        1,
        "exactly one POST, from the key-holding replica"
    );
}

/// A secret that cannot be read is of its own endpoint only. The others get what is due, and
/// when the gap has lasted as long as an endpoint may keep failing, the owner hears of it.
#[tokio::test]
async fn an_unreadable_secret_stops_nothing_but_its_own_endpoint() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();
    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let keyring = test_keyring();
    let receiver = ReceiverSink::spawn(vec![200]);
    let unreadable = seed_account_endpoint(&pool, &keyring, account, &receiver.url(), vec![]).await;
    let sound = seed_account_endpoint(&pool, &keyring, account, &receiver.url(), vec![]).await;
    sqlx::query("UPDATE cw_core.webhook_endpoint SET secret_enc = $2 WHERE id = $1")
        .bind(unreadable)
        .bind(vec![0u8; 64])
        .execute(&pool)
        .await
        .expect("spoil the secret");
    let record = seed_poe_record(&pool, operator, Some(account)).await;
    append_and_fanout(&pool, record, "submitted").await;
    append_and_fanout(&pool, record, "confirmed").await;

    let worker = worker(&pool, &keyring);
    worker.run_once().await.expect("delivery pass");
    assert_eq!(states(&pool, sound).await, ["delivered", "delivered"]);
    assert_eq!(states(&pool, unreadable).await, ["pending", "pending"]);
    let attempts: i64 = sqlx::query_scalar(
        "SELECT sum(attempts) FROM cw_core.webhook_delivery WHERE endpoint_id = $1",
    )
    .bind(unreadable)
    .fetch_one(&pool)
    .await
    .expect("attempts");
    assert_eq!(attempts, 0);

    pass_time(&pool, "2 days").await;
    worker.run_once().await.expect("delivery pass");
    assert_eq!(disabled(&pool, unreadable).await, None);
    pass_time(&pool, "2 days").await;
    worker.run_once().await.expect("delivery pass");
    assert_eq!(
        disabled(&pool, unreadable).await.as_deref(),
        Some("signing_unavailable")
    );
    assert_eq!(receiver.count(), 2);
}

/// How long the receiver has been failing says nothing about the key: an instance without it
/// that comes upon such an endpoint leaves it to the others.
#[tokio::test]
async fn an_instance_without_the_key_does_not_end_a_failing_endpoint() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();
    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let keyring = test_keyring();
    let receiver = ReceiverSink::spawn(vec![500, 200]);
    let endpoint = seed_account_endpoint(&pool, &keyring, account, &receiver.url(), vec![]).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;
    append_and_fanout(&pool, record, "confirmed").await;

    worker(&pool, &keyring).run_once().await.expect("a failure");
    pass_time(&pool, "4 days").await;
    let keyless = Arc::new(UnlockedKeyring::for_webhook_tests(vec![]));
    worker(&pool, &keyless).run_once().await.expect("no key");
    assert_eq!(disabled(&pool, endpoint).await, None);
    pass_time(&pool, "1 minute").await;
    worker(&pool, &keyring).run_once().await.expect("a success");
    assert_eq!(states(&pool, endpoint).await, ["delivered"]);
}

/// The owner of an endpoint reads why a delivery failed, and not what its host name leads to
/// from inside the operator's network.
#[tokio::test]
async fn the_reason_of_a_failure_names_no_address() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();
    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let keyring = test_keyring();
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let nobody = format!("http://{}/hook", closed.local_addr().expect("addr"));
    drop(closed);
    let silent = ReceiverSink::spawn_with_delay(vec![200], std::time::Duration::from_secs(12));

    for (url, egress, reason) in [
        (
            "https://localhost/hook",
            EgressConfig::default(),
            "blocked-ip-range",
        ),
        (nobody.as_str(), loopback_egress(), "connection-failed"),
        (silent.url().as_str(), loopback_egress(), "timeout"),
    ] {
        let ep = seed_account_endpoint(&pool, &keyring, account, url, vec![]).await;
        let record = seed_poe_record(&pool, operator, Some(account)).await;
        append_and_fanout(&pool, record, "confirmed").await;
        DeliveryHandler::new(
            pool.clone(),
            Arc::clone(&keyring),
            egress,
            DeliveryPolicy::default(),
        )
        .run_once()
        .await
        .expect("delivery pass");
        let told: Option<String> = sqlx::query_scalar(
            "SELECT last_error FROM cw_core.webhook_delivery WHERE endpoint_id = $1",
        )
        .bind(ep)
        .fetch_one(&pool)
        .await
        .expect("delivery");
        assert_eq!(told.as_deref(), Some(reason), "{url}");
        sqlx::query("UPDATE cw_core.webhook_endpoint SET deleted_at = now() WHERE id = $1")
            .bind(ep)
            .execute(&pool)
            .await
            .expect("remove the endpoint");
    }
}

/// The delivery handler, driven through the runtime `JobHandler` surface, defers to
/// the soonest pending due instant when work remains and completes when nothing is
/// pending.
#[tokio::test]
async fn delivery_handler_defers_when_work_remains_and_completes_when_idle() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();

    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;
    let keyring = test_keyring();
    let ep = seed_account_endpoint(&pool, &keyring, account, "https://x/", vec![]).await;

    // A pending delivery that is not yet due (far in the future) leaves the handler
    // with nothing to deliver this pass but something pending, so it defers.
    append_and_fanout(&pool, record, "confirmed").await;
    sqlx::query(
        "UPDATE cw_core.webhook_delivery SET next_attempt_at = now() + interval '30 minutes' \
         WHERE endpoint_id = $1",
    )
    .bind(ep)
    .execute(&pool)
    .await
    .expect("delay");

    let handler = DeliveryHandler::new(
        pool.clone(),
        keyring,
        loopback_egress(),
        DeliveryPolicy::default(),
    );
    let ctx = JobContext {
        job_id: Uuid::now_v7(),
        queue: "webhook_delivery".to_string(),
        payload: serde_json::Value::Null,
        attempt: 1,
        is_final_attempt: false,
        defer_count: 0,
    };
    match handler.handle(ctx.clone()).await {
        JobOutcome::Defer { until } => {
            assert!(until > Utc::now(), "defers to a future due instant");
        }
        other => panic!("expected a defer while a pending delivery is not yet due, got {other:?}"),
    }

    // Once the only delivery is terminally settled, the handler completes (nothing
    // pending).
    sqlx::query("UPDATE cw_core.webhook_delivery SET state = 'failed' WHERE endpoint_id = $1")
        .bind(ep)
        .execute(&pool)
        .await
        .expect("settle");
    match handler.handle(ctx).await {
        JobOutcome::Complete => {}
        other => panic!("expected complete when nothing is pending, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// One sender for an endpoint.
// ---------------------------------------------------------------------------

/// Two delivery workers racing one due delivery POST it exactly once: the lease
/// makes the claim exclusive across the network POST, so a POST-counting receiver
/// sees a single request even though both workers run concurrently against a slow
/// receiver that holds the POST window open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_workers_racing_one_delivery_post_it_exactly_once() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();

    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;

    // A slow receiver holds each POST open for 300ms, so if both workers claimed the
    // same row their POSTs would genuinely overlap and the count would be 2.
    let receiver = ReceiverSink::spawn_with_delay(vec![200], std::time::Duration::from_millis(300));
    let keyring = test_keyring();
    let ep = seed_account_endpoint(&pool, &keyring, account, &receiver.url(), vec![]).await;

    append_and_fanout(&pool, record, "confirmed").await;

    // Two independent delivery workers over the same pool, started together.
    let worker = |pool: sqlx::PgPool, keyring: Arc<UnlockedKeyring>| async move {
        DeliveryHandler::new(pool, keyring, loopback_egress(), DeliveryPolicy::default())
            .run_once()
            .await
            .expect("delivery pass");
    };
    let a = tokio::spawn(worker(pool.clone(), Arc::clone(&keyring)));
    let b = tokio::spawn(worker(pool.clone(), Arc::clone(&keyring)));
    a.await.expect("worker A");
    b.await.expect("worker B");

    // Exactly one POST reached the receiver, and the row is delivered once.
    assert_eq!(
        receiver.count(),
        1,
        "two racing workers POST the delivery exactly once"
    );
    let (state, attempts): (String, i32) = sqlx::query_as(
        "SELECT state, attempts FROM cw_core.webhook_delivery WHERE endpoint_id = $1",
    )
    .bind(ep)
    .fetch_one(&pool)
    .await
    .expect("delivery row");
    assert_eq!(state, "delivered");
    assert_eq!(attempts, 1, "the delivery counts exactly one attempt");
}

/// The endpoint of a worker that died while it was sending is served again once the lease has
/// lapsed. What the worker records after that, if it was only paused, no longer counts.
#[tokio::test]
async fn a_lapsed_lease_is_taken_over_and_its_holder_records_nothing() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();
    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;
    let receiver = ReceiverSink::spawn(vec![200]);
    let keyring = test_keyring();
    let ep = seed_account_endpoint(&pool, &keyring, account, &receiver.url(), vec![]).await;
    append_and_fanout(&pool, record, "confirmed").await;

    let (paused, delivery) = lease_next(&pool, ep).await;
    let worker = worker(&pool, &keyring);
    worker.run_once().await.expect("a pass during the lease");
    assert_eq!(receiver.count(), 0);
    pass_time(&pool, "1 minute").await;
    let policy = DeliveryPolicy {
        auto_disable_consecutive: 0,
        ..DeliveryPolicy::default()
    };
    let (taken_over, _) = lease_next(&pool, ep).await;
    paused
        .record_failure(&pool, &delivery, Some(500), "too late", &policy)
        .await
        .expect("a late failure");
    paused
        .record_success(&pool, &delivery, 200)
        .await
        .expect("a late success");
    assert_eq!(states(&pool, ep).await, ["pending"]);
    let failures: i32 =
        sqlx::query_scalar("SELECT failed_sends FROM cw_core.webhook_endpoint WHERE id = $1")
            .bind(ep)
            .fetch_one(&pool)
            .await
            .expect("endpoint");
    assert_eq!(failures, 0);
    let minute = Duration::seconds(60);
    assert!(paused.next(&pool, minute).await.expect("next").is_none());

    taken_over.release(&pool).await.expect("release");
    worker.run_once().await.expect("a pass after the release");
    assert_eq!(states(&pool, ep).await, ["delivered"]);
    assert_eq!(receiver.count(), 1);
}

/// What the old URL answers after its owner has given the endpoint another one says nothing
/// about the new one, which gets the event. It gets it when the send to the old one is over at
/// the latest, so that changing URLs does not get an owner more than their share.
#[tokio::test]
async fn a_new_url_does_not_inherit_the_answer_of_the_old_one() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();
    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let record = seed_poe_record(&pool, operator, Some(account)).await;
    let keyring = test_keyring();
    let old = "https://old.example/hook";
    let ep = seed_account_endpoint(&pool, &keyring, account, old, vec![]).await;
    append_and_fanout(&pool, record, "confirmed").await;
    one_attempt_each(&pool).await;

    let (lease, last_attempt) = lease_next(&pool, ep).await;
    let fixed = ReceiverSink::spawn(vec![200]);
    let patch = EndpointPatch {
        url: Some(fixed.url()),
        ..EndpointPatch::default()
    };
    patch_endpoint(&pool, EndpointScope::Account(account), ep, &patch)
        .await
        .expect("move the endpoint");
    lease
        .record_failure(
            &pool,
            &last_attempt,
            Some(500),
            "from the old URL",
            &DeliveryPolicy::default(),
        )
        .await
        .expect("a late failure");

    assert_eq!(states(&pool, ep).await, ["pending"]);
    let worker = worker(&pool, &keyring);
    worker.run_once().await.expect("a pass during the old send");
    assert_eq!(fixed.count(), 0);
    pass_time(&pool, "1 minute").await;
    worker.run_once().await.expect("a pass to the new URL");
    assert_eq!(states(&pool, ep).await, ["delivered"]);
    assert_eq!(fixed.count(), 1);
}

/// One account cannot take up a whole pass with its own endpoints, however many it has: the
/// others get their events meanwhile, and its own wait for each other.
#[tokio::test]
async fn the_endpoints_of_one_account_leave_room_for_others() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();
    let operator = seed_operator(&pool).await;
    let keyring = test_keyring();
    let mut busy = Vec::new();
    let mut endpoints = Vec::new();
    let accounts = [
        seed_account(&pool, operator).await,
        seed_account(&pool, operator).await,
    ];
    for account in accounts {
        let url = "https://receiver.example/hook";
        for _ in 0..6 {
            endpoints.push(seed_account_endpoint(&pool, &keyring, account, url, vec![]).await);
        }
        let record = seed_poe_record(&pool, operator, Some(account)).await;
        append_and_fanout(&pool, record, "confirmed").await;
        busy.push(endpoints.split_off(endpoints.len() - 6));
    }
    let claim = async || {
        let minute = Duration::seconds(60);
        claim_endpoints(&pool, 16, minute).await.expect("claim")
    };
    let of = |leases: &[EndpointLease], account: usize| {
        let its_own = |lease: &&EndpointLease| busy[account].contains(&lease.endpoint_id);
        leases.iter().filter(its_own).count()
    };

    let mut first = claim().await;
    assert_eq!([of(&first, 0), of(&first, 1)], [4, 4]);
    assert!(claim().await.is_empty(), "both have as many as they may");

    let its_own = |lease: &&EndpointLease| busy[1].contains(&lease.endpoint_id);
    let moved = first.iter().find(its_own).expect("a lease").endpoint_id;
    let patch = EndpointPatch {
        url: Some("https://elsewhere.example/hook".to_string()),
        ..EndpointPatch::default()
    };
    patch_endpoint(&pool, EndpointScope::Account(accounts[1]), moved, &patch)
        .await
        .expect("move an endpoint");
    assert!(claim().await.is_empty(), "the old send may still go on");

    let done = first
        .iter()
        .position(|lease| busy[0].contains(&lease.endpoint_id));
    let done = first.swap_remove(done.expect("a lease of the first account"));
    let served = done.endpoint_id;
    done.release(&pool).await.expect("release");
    let next = claim().await;
    assert_eq!([of(&next, 0), of(&next, 1)], [1, 0]);
    assert_ne!(next[0].endpoint_id, served, "the others were first");
}

/// The share of an owner holds when two workers choose at the same time, and when one comes
/// back to a lease that has run out: others may have been served in its place since.
#[tokio::test]
async fn the_share_of_an_owner_holds_between_workers() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();
    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let keyring = test_keyring();
    let url = "https://receiver.example/hook";
    let mut endpoints = Vec::new();
    for _ in 0..8 {
        endpoints.push(seed_account_endpoint(&pool, &keyring, account, url, vec![]).await);
    }
    let record = seed_poe_record(&pool, operator, Some(account)).await;
    append_and_fanout(&pool, record, "confirmed").await;
    let minute = Duration::seconds(60);

    // The four that another worker takes were served before, so the others come first now.
    sqlx::query("UPDATE cw_core.webhook_endpoint SET claim_expires_at = now() WHERE id = ANY($1)")
        .bind(&endpoints[..4])
        .execute(&pool)
        .await
        .expect("served before");
    let mut another = pool.begin().await.expect("begin");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('webhook_endpoint_claim')::bigint)")
        .execute(&mut *another)
        .await
        .expect("another worker chooses");
    sqlx::query(
        "UPDATE cw_core.webhook_endpoint \
         SET claim_token = gen_random_uuid(), claim_expires_at = now() + interval '1 minute' \
         WHERE id = ANY($1)",
    )
    .bind(&endpoints[..4])
    .execute(&mut *another)
    .await
    .expect("it takes four");
    let claim = tokio::spawn({
        let pool = pool.clone();
        async move { claim_endpoints(&pool, 16, minute).await.expect("claim") }
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    another.commit().await.expect("commit");
    assert!(claim.await.expect("the claim").is_empty());

    pass_time(&pool, "2 minutes").await;
    let held = claim_endpoints(&pool, 1, minute).await.expect("claim")[0];
    pass_time(&pool, "2 minutes").await;
    assert_eq!(
        claim_endpoints(&pool, 16, minute)
            .await
            .expect("claim")
            .len(),
        4
    );
    assert!(held.next(&pool, minute).await.expect("next").is_none());
}

// ---------------------------------------------------------------------------
// Operator-subject auto-disable fan-out + the unresolvable-subject backstop.
// ---------------------------------------------------------------------------

/// An operator-scoped firehose endpoint that auto-disables emits its
/// `webhook.endpoint_disabled` event on the operator subject, and that event fans
/// out to the operator firehose (the matching live endpoint), never to an account
/// subscription — and the fan-out drain does not wedge on the operator subject.
#[tokio::test]
async fn operator_firehose_auto_disable_fans_to_the_firehose_without_wedging() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();

    let operator = seed_operator(&pool).await;
    let account = seed_account(&pool, operator).await;
    let keyring = test_keyring();

    // The firehose endpoint whose own auto-disable we drive, plus a SECOND operator
    // firehose endpoint that should receive the disable event, plus an account
    // endpoint that must NOT (the disable is operator-only).
    let target = seed_operator_endpoint(&pool, &keyring, operator, "https://x/", vec![]).await;
    let listener = seed_operator_endpoint(&pool, &keyring, operator, "https://y/", vec![]).await;
    let acct_ep = seed_account_endpoint(&pool, &keyring, account, "https://z/", vec![]).await;

    // Force the target firehose endpoint to auto-disable by exhausting its budget on
    // a single delivery. The disable event is appended on the operator subject.
    let policy = DeliveryPolicy {
        auto_disable_consecutive: 1,
        ..DeliveryPolicy::default()
    };
    let record = seed_poe_record(&pool, operator, Some(account)).await;
    append_and_fanout(&pool, record, "confirmed").await;
    one_attempt_each(&pool).await;
    let (lease, delivery) = lease_next(&pool, target).await;
    lease
        .record_failure(&pool, &delivery, Some(500), "fail", &policy)
        .await
        .expect("record failure");

    // The disable event landed on the operator subject.
    let disable_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.subject_event \
         WHERE subject_kind = 'operator' AND subject_id = $1 \
           AND event_type = 'webhook.endpoint_disabled'",
    )
    .bind(operator.to_string())
    .fetch_one(&pool)
    .await
    .expect("count disable events");
    assert_eq!(disable_events, 1, "the disable rides the operator subject");

    // The fan-out drain processes the operator-subject outbox row WITHOUT wedging:
    // it resolves the operator owner and fans the disable to the operator firehose.
    let processed = FanoutHandler::new(pool.clone())
        .run_once()
        .await
        .expect("fan-out drains the operator-subject row");
    assert!(processed >= 1, "the operator-subject outbox row was fanned");

    // A repeat drain is a no-op (the row is stamped, not re-claimed): the drain
    // never wedges on the operator subject.
    let again = FanoutHandler::new(pool.clone())
        .run_once()
        .await
        .expect("second drain");
    assert_eq!(
        again, 0,
        "the operator-subject row is not re-fanned (no wedge)"
    );

    // The OTHER firehose endpoint received the disable; the account endpoint did not.
    let listener_disable: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.webhook_delivery \
         WHERE endpoint_id = $1 AND event_type = 'webhook.endpoint_disabled'",
    )
    .bind(listener)
    .fetch_one(&pool)
    .await
    .expect("listener deliveries");
    assert_eq!(
        listener_disable, 1,
        "the operator firehose receives the disable event"
    );
    let acct_disable: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.webhook_delivery \
         WHERE endpoint_id = $1 AND event_type = 'webhook.endpoint_disabled'",
    )
    .bind(acct_ep)
    .fetch_one(&pool)
    .await
    .expect("account deliveries");
    assert_eq!(
        acct_disable, 0,
        "an account subscription never receives an operator-only disable event"
    );
}

/// An injected outbox row whose subject kind has a wire form but no resolvable owner
/// is terminally stamped with zero deliveries — never left to re-block the set-drain
/// forever. This is the structural poison-row backstop: even a producer/consumer
/// mismatch cannot wedge the drain.
#[tokio::test]
async fn an_unresolvable_subject_row_is_terminally_skipped_not_re_scanned() {
    let db = TestDb::fresh().await.expect("db");
    let pool = db.pool.clone();

    // Append an event on the operator subject for an operator id that does NOT exist:
    // project_wire_event gives it a wire form (the auto-disable wire name), but
    // resolve_owner cannot find the operator, so the owner is unresolvable. Without
    // the backstop this row would re-claim and re-fail forever.
    let phantom_operator = Uuid::now_v7();
    append_subject_event(
        &pool,
        "operator",
        &phantom_operator.to_string(),
        "webhook.endpoint_disabled",
        &json!({ "endpoint_id": Uuid::now_v7().to_string(), "reason": "stale" }),
    )
    .await
    .expect("append phantom operator event");

    // The drain processes it without error and stamps it fanned-out with no
    // deliveries.
    let processed = FanoutHandler::new(pool.clone())
        .run_once()
        .await
        .expect("the unresolvable row does not error the drain");
    assert_eq!(processed, 1, "the row was processed (not skipped over)");

    let (fanned, deliveries): (bool, i64) = sqlx::query_as(
        "SELECT o.fanned_out_at IS NOT NULL, \
                (SELECT count(*) FROM cw_core.webhook_delivery d WHERE d.outbox_id = o.id) \
         FROM cw_core.delivery_outbox o \
         WHERE o.subject_kind = 'operator' AND o.subject_id = $1",
    )
    .bind(phantom_operator.to_string())
    .fetch_one(&pool)
    .await
    .expect("outbox row");
    assert!(
        fanned,
        "the unresolvable row is terminally stamped fanned-out"
    );
    assert_eq!(deliveries, 0, "it produced zero deliveries");

    // A second drain never re-claims it (no wedge).
    let again = FanoutHandler::new(pool.clone())
        .run_once()
        .await
        .expect("second drain");
    assert_eq!(again, 0, "the stamped row is never re-scanned");
}
