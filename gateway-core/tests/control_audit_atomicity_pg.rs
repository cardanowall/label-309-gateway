//! Audit-row atomicity for the control plane's mutations, against a real
//! Postgres. A ledger adjustment and its `ledger.adjust` audit row commit in
//! ONE route transaction, so a failing audit append rolls the balance move back
//! with it — an unaudited mutation can never land — while an idempotent replay
//! never double-writes the audit row. The audit failure is injected with a
//! BEFORE INSERT trigger on `cw_core.admin_audit`; assertions are end-state
//! (HTTP status, balance, ledger rows, audit rows), never log strings.
//!
//! Gated behind `pg-tests` so the default `cargo test` never needs a database.

#![cfg(feature = "pg-tests")]

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use chrono::Duration;
use gateway_core::api::control::credential::mint_root_credential;
use gateway_core::api::control::ledger_adjust::register_manual_adjustment_kind;
use gateway_core::api::control::{
    ControlConfig, ControlFundingKey, ControlState, ControlWalletKey,
};
use gateway_core::api::control_router;
use gateway_core::api::state::WebhookState;
use gateway_core::ledger::journal::load_balance_micros;
use gateway_core::runtime::policy::reconcile;
use gateway_core::testsupport::TestDb;
use gateway_core::wallet::config::Network;
use gateway_core::wallet::keyring::derive_enterprise_address;
use gateway_core::wallet::replenish::replenish_policy;
use gateway_core::webhook::secret::SecretWrap;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

/// The operator-chosen secret prefix the control plane mints credentials under.
const PREFIX: &str = "ctl_";

/// Build the control router state. No wallet / funding keys: this suite touches
/// only the ledger-adjustment path.
fn control_state(pool: sqlx::PgPool) -> ControlState {
    ControlState::with_keys(
        pool,
        ControlConfig {
            problem_type_base: "https://errors.example/v1".to_string(),
            secret_prefix: PREFIX.to_string(),
            operator_token_ttl: Duration::hours(1),
            account_token_ttl: Duration::hours(1),
            adjustment_cap_usd_micros: 10_000_000_000,
            admin_ui_enabled: false,
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
    )
}

/// Provision an operator row and return its id.
async fn seed_operator(pool: &sqlx::PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO cw_core.operator (id, label) VALUES ($1, 'op')")
        .bind(id)
        .execute(pool)
        .await
        .expect("insert operator");
    id
}

/// Provision an account anchor + satellite under an operator and return its id.
async fn seed_account(pool: &sqlx::PgPool, operator_id: Uuid) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO cw_api.account (id) VALUES ($1)")
        .bind(id)
        .execute(pool)
        .await
        .expect("insert account anchor");
    sqlx::query("INSERT INTO cw_core.account_detail (account_id, operator_id) VALUES ($1, $2)")
        .bind(id)
        .bind(operator_id)
        .execute(pool)
        .await
        .expect("insert account detail");
    id
}

/// Issue a control request and return (status, body json).
async fn call(
    router: &axum::Router,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(path);
    if let Some(token) = bearer {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let req = if let Some(b) = body {
        req.header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&b).unwrap()))
            .unwrap()
    } else {
        req.body(Body::empty()).unwrap()
    };
    let resp = router.clone().oneshot(req).await.expect("router responds");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let json: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json)
}

/// Mint an operator token through the route (real lineage: `minted_by` is the
/// presented root's credential id), returning its secret.
async fn mint_operator_token_via_route(router: &axum::Router, root_secret: &str) -> String {
    let (status, body) = call(
        router,
        "POST",
        "/control/v1/operator/token",
        Some(root_secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "operator token mint: {body}");
    body["token"].as_str().expect("token secret").to_string()
}

/// Count the account's manual-adjustment ledger rows, the end-state proof of how
/// many balance moves actually landed.
async fn manual_adjustment_rows(pool: &sqlx::PgPool, account_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.balance_ledger \
         WHERE account_id = $1 AND kind = 'manual_adjustment'",
    )
    .bind(account_id)
    .fetch_one(pool)
    .await
    .expect("count manual-adjustment ledger rows")
}

/// Count the audit rows carrying an action + target id, the end-state proof a
/// mutation was journalled.
async fn audit_rows(pool: &sqlx::PgPool, action: &str, target_id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.admin_audit WHERE action = $1 AND target_id = $2",
    )
    .bind(action)
    .bind(target_id)
    .fetch_one(pool)
    .await
    .expect("count audit rows")
}

/// Make every audit append fail.
async fn refuse_audit_rows(pool: &sqlx::PgPool) {
    sqlx::raw_sql(
        "CREATE FUNCTION cw_core.refuse_audit_insert() RETURNS trigger \
         LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'injected audit failure'; END $$; \
         CREATE TRIGGER refuse_audit_insert \
         BEFORE INSERT ON cw_core.admin_audit \
         FOR EACH ROW EXECUTE FUNCTION cw_core.refuse_audit_insert()",
    )
    .execute(pool)
    .await
    .expect("attach the injected-failure trigger");
}

async fn accept_audit_rows(pool: &sqlx::PgPool) {
    sqlx::raw_sql("DROP FUNCTION cw_core.refuse_audit_insert() CASCADE")
        .execute(pool)
        .await
        .expect("drop the injected-failure trigger");
}

/// Every table of the gateway with a digest of its rows.
async fn everything_stored(pool: &sqlx::PgPool) -> Vec<(String, Option<String>)> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT format('%I.%I', schemaname, tablename) FROM pg_tables \
         WHERE schemaname IN ('cw_core', 'cw_api') ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("list the tables");
    let mut stored = Vec::new();
    for table in tables {
        let digest = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT md5(string_agg(t::text, '|' ORDER BY t::text)) FROM {table} t"
        )))
        .fetch_one(pool)
        .await
        .expect("digest a table");
        stored.push((table, digest));
    }
    stored
}

/// Add a delivery that has used up its attempts.
async fn seed_failed_delivery(pool: &sqlx::PgPool, endpoint_id: Uuid) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "WITH event AS ( \
             INSERT INTO cw_core.delivery_outbox \
               (id, subject_kind, subject_id, subject_seq, event_type, payload, dedupe_key) \
             VALUES ($1, 'poe_record', 'one', 1, 'confirmed', '{}'::jsonb, 'one') \
             RETURNING id \
         ) \
         INSERT INTO cw_core.webhook_delivery \
           (id, endpoint_id, subject_kind, subject_id, subject_seq, event_type, body, \
            dedupe_key, outbox_id, state) \
         SELECT $1, $2, 'poe_record', 'one', 1, 'confirmed', '{}'::jsonb, 'one', id, 'failed' \
           FROM event",
    )
    .bind(id)
    .bind(endpoint_id)
    .execute(pool)
    .await
    .expect("seed delivery");
    id
}

/// The audit log says where a webhook goes, and not with which token of the receiver: nothing
/// is ever deleted from it.
#[tokio::test]
async fn the_audit_log_keeps_no_webhook_path() {
    let db = TestDb::fresh().await.expect("fresh db");
    let op = seed_operator(&db.pool).await;
    let root = mint_root_credential(&db.pool, op, PREFIX, None)
        .await
        .expect("mint root");
    let webhook = WebhookState::new(
        Arc::new(SecretWrap::new("whk_test", [0x5a; 32])),
        false,
        true,
    );
    let router = control_router(control_state(db.pool.clone()).with_webhook(webhook));
    let hooks = "/control/v1/webhooks";
    let secret = Some(root.secret.as_str());

    let first = json!({ "url": "https://127.0.0.1:8443/hook/first-token" });
    let (status, created) = call(&router, "POST", hooks, secret, Some(first)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let endpoint = format!("{hooks}/{}", created["id"].as_str().expect("endpoint id"));
    let second = json!({ "url": "https://127.0.0.1/hook?key=second-token" });
    let (status, patched) = call(&router, "PATCH", &endpoint, secret, Some(second)).await;
    assert_eq!(status, StatusCode::OK, "{patched}");

    let logged: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT to_jsonb(a) FROM cw_core.admin_audit a")
            .fetch_all(&db.pool)
            .await
            .expect("audit rows");
    let whole = serde_json::to_string(&logged).unwrap();
    assert!(!whole.contains("-token"), "{whole}");
    for origin in ["https://127.0.0.1:8443\"", "https://127.0.0.1\""] {
        assert!(whole.contains(origin), "{origin} is not in {whole}");
    }
}

/// The routes that manage accounts, wallets, sources, and webhooks change nothing that they
/// cannot write down, and what they write down names the credential it was done with.
#[tokio::test]
async fn a_change_that_cannot_be_audited_does_not_happen() {
    let db = TestDb::fresh().await.expect("fresh db");
    let op = seed_operator(&db.pool).await;
    let root = mint_root_credential(&db.pool, op, PREFIX, None)
        .await
        .expect("mint root");
    // Registering a wallet enqueues its first replenish pass.
    reconcile(&db.pool, &replenish_policy())
        .await
        .expect("reconcile the replenish policy");
    let address =
        derive_enterprise_address(&[0x11; 32], Network::Preprod).expect("a wallet address");
    let source_address = ans104::base64url::encode(&[0x22; 32]);
    let mut state = control_state(db.pool.clone());
    state.wallet_keys = Arc::new(vec![ControlWalletKey {
        address: address.clone(),
        network: Network::Preprod,
        label: "wallet".to_string(),
    }]);
    state.funding_keys = Arc::new(vec![ControlFundingKey {
        address: source_address.clone(),
        label: "storage".to_string(),
    }]);
    let router = control_router(state.with_webhook(WebhookState::new(
        Arc::new(SecretWrap::new("whk_test", [0x5a; 32])),
        false,
        true,
    )));
    let token = mint_operator_token_via_route(&router, &root.secret).await;
    let token_id: Uuid = sqlx::query_scalar("SELECT id FROM cw_core.access_token")
        .fetch_one(&db.pool)
        .await
        .expect("the token");

    let account = format!("/control/v1/accounts/{}", seed_account(&db.pool, op).await);
    let margin = json!({ "margin_pct": "0.5" });
    let hook = json!({ "url": "https://127.0.0.1/hook" });
    let hooks = "/control/v1/webhooks";
    let (status, _) = call(
        &router,
        "PUT",
        &format!("{account}/margin"),
        Some(&token),
        Some(margin),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, created) = call(&router, "POST", hooks, Some(&token), Some(hook.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let endpoint = created["id"].as_str().expect("endpoint id");
    let endpoint_path = format!("{hooks}/{endpoint}");
    let rotation = format!("{endpoint_path}/rotate-secret");
    let (status, _) = call(&router, "POST", &rotation, Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    let delivery = seed_failed_delivery(&db.pool, endpoint.parse().unwrap()).await;

    // Each of them has something to change, before the ones above it ran and after.
    let changes = [
        ("POST", "/control/v1/accounts".to_string(), None),
        ("POST", format!("{account}/disable"), None),
        ("DELETE", format!("{account}/margin"), None),
        (
            "PUT",
            format!("{account}/margin"),
            Some(json!({ "margin_pct": "0.75" })),
        ),
        (
            "POST",
            "/control/v1/wallets".to_string(),
            Some(json!({ "label": "w", "address": address, "network": "preprod" })),
        ),
        (
            "POST",
            "/control/v1/storage/sources".to_string(),
            Some(json!({ "label": "s", "backend": "turbo", "address": source_address })),
        ),
        ("POST", hooks.to_string(), Some(hook)),
        (
            "PATCH",
            endpoint_path.clone(),
            Some(json!({ "status": "paused" })),
        ),
        ("POST", rotation.clone(), None),
        ("POST", format!("{rotation}/commit"), None),
        (
            "POST",
            format!("{endpoint_path}/deliveries/{delivery}/retry"),
            None,
        ),
        ("DELETE", endpoint_path, None),
    ];
    // Registering a key the instance holds takes the root.
    let secret_for = |path: &str| {
        if path.ends_with("/wallets") || path.ends_with("/sources") {
            (&root.secret, root.id)
        } else {
            (&token, token_id)
        }
    };

    refuse_audit_rows(&db.pool).await;
    let before = everything_stored(&db.pool).await;
    for (method, path, body) in &changes {
        let (secret, _) = secret_for(path);
        let (status, answer) = call(&router, method, path, Some(secret), body.clone()).await;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{method} {path}: {answer}"
        );
        assert_eq!(
            everything_stored(&db.pool).await,
            before,
            "{method} {path} left something behind"
        );
    }

    accept_audit_rows(&db.pool).await;
    for (method, path, body) in &changes {
        let (secret, credential_id) = secret_for(path);
        let last: Uuid =
            sqlx::query_scalar("SELECT id FROM cw_core.admin_audit ORDER BY id DESC LIMIT 1")
                .fetch_one(&db.pool)
                .await
                .expect("the last audit row");
        let (status, answer) = call(&router, method, path, Some(secret), body.clone()).await;
        assert!(status.is_success(), "{method} {path}: {status} {answer}");
        let written: Vec<Option<Uuid>> =
            sqlx::query_scalar("SELECT credential_id FROM cw_core.admin_audit WHERE id > $1")
                .bind(last)
                .fetch_all(&db.pool)
                .await
                .expect("what was written down");
        assert_eq!(written, [Some(credential_id)], "{method} {path}");
    }
}

/// The flagship money mutation is atomic with its audit row: an injected audit
/// failure fails the request AND rolls the balance move back; the retried call
/// (same ref) lands exactly once with exactly one audit row; a replay under the
/// same ref is the idempotent no-op and journals nothing further.
#[tokio::test]
async fn a_ledger_adjustment_and_its_audit_row_commit_or_roll_back_together() {
    let db = TestDb::fresh().await.expect("fresh db");
    let op = seed_operator(&db.pool).await;
    let account = seed_account(&db.pool, op).await;
    let root = mint_root_credential(&db.pool, op, PREFIX, None)
        .await
        .expect("mint root");
    register_manual_adjustment_kind(&db.pool)
        .await
        .expect("register the manual-adjustment kind");
    let router = control_router(control_state(db.pool.clone()));
    let op_token = mint_operator_token_via_route(&router, &root.secret).await;

    // The route's transaction aborts at the audit step, after the ledger row and the balance
    // move already ran.
    refuse_audit_rows(&db.pool).await;

    let adjustment = json!({
        "amount_usd_micros": 5_000_000,
        "reason": "welcome grant",
        "ref": "grant-1",
    });
    let path = format!("/control/v1/accounts/{account}/ledger-adjustment");

    let (status, problem) = call(
        &router,
        "POST",
        &path,
        Some(&op_token),
        Some(adjustment.clone()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "a failed audit append must fail the whole request: {problem}"
    );

    // The failed audit rolled the mutation back with it: the balance never
    // moved, no ledger row exists, and (of course) no audit row either.
    assert_eq!(
        load_balance_micros(&db.pool, account)
            .await
            .expect("balance after the failed call"),
        0,
        "the balance must be untouched when the audit row could not be written"
    );
    assert_eq!(
        manual_adjustment_rows(&db.pool, account).await,
        0,
        "no ledger row may survive a failed audit append"
    );
    assert_eq!(
        audit_rows(&db.pool, "ledger.adjust", &account.to_string()).await,
        0
    );

    // Clear the injected failure; the SAME call (same ref) now lands cleanly.
    accept_audit_rows(&db.pool).await;

    let (status, body) = call(
        &router,
        "POST",
        &path,
        Some(&op_token),
        Some(adjustment.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "retry after the rollback: {body}");
    assert_eq!(body["applied"], json!(true), "the retry is a fresh apply");
    assert_eq!(
        load_balance_micros(&db.pool, account)
            .await
            .expect("balance after the retry"),
        5_000_000
    );
    assert_eq!(manual_adjustment_rows(&db.pool, account).await, 1);
    assert_eq!(
        audit_rows(&db.pool, "ledger.adjust", &account.to_string()).await,
        1,
        "exactly one audit row for the one landed mutation"
    );

    // A replay under the same ref is the idempotent no-op: the balance moves
    // once, ever, and the replay journals no second audit row.
    let (status, body) = call(&router, "POST", &path, Some(&op_token), Some(adjustment)).await;
    assert_eq!(status, StatusCode::OK, "replay: {body}");
    assert_eq!(body["applied"], json!(false), "the replay is a no-op");
    assert_eq!(
        load_balance_micros(&db.pool, account)
            .await
            .expect("balance after the replay"),
        5_000_000
    );
    assert_eq!(manual_adjustment_rows(&db.pool, account).await, 1);
    assert_eq!(
        audit_rows(&db.pool, "ledger.adjust", &account.to_string()).await,
        1,
        "an idempotent replay must not double-write the audit row"
    );
}
