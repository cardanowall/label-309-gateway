//! Credential rotation and revocation against a real Postgres.
//!
//! These suites exercise the operator-credential kill switch end to end: a
//! revoked access token stops resolving, revoking a root credential cascades
//! through the mint lineage to every token minted beneath it (on the control
//! AND data planes), root rotation mints a working successor while killing the
//! old chain, a targeted token revoke kills exactly one token, the last live
//! root refuses revocation, and every mutation lands in the admin audit log.
//! Assertions are end-state: HTTP status, response JSON, resolved principals,
//! and DB rows, never log strings.
//!
//! Gated behind `pg-tests` so the default `cargo test` never needs a database.

#![cfg(feature = "pg-tests")]

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use chrono::Duration;
use gateway_core::api::control::credential::{
    mint_operator_token, mint_root_credential, resolve_access_token, resolve_root_credential,
    revoke_access_token,
};
use gateway_core::api::control::keys::{create_key, revoke_key};
use gateway_core::api::control::{ControlConfig, ControlState};
use gateway_core::api::{control_router, ApiConfig, AppState};
use gateway_core::ledger::account::ScopedChange;
use gateway_core::testsupport::TestDb;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

/// The operator-chosen secret prefix the control plane mints credentials under.
const PREFIX: &str = "ctl_";

/// Build the control router state. No wallet / funding keys: this suite touches
/// only the credential lifecycle.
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

/// Build the data-plane router, so the suite can prove a revocation kills the
/// token on BOTH planes (the cascade lives in the shared token resolve).
fn data_router(pool: sqlx::PgPool) -> axum::Router {
    gateway_core::api::router(AppState::new(
        pool,
        ApiConfig {
            problem_type_base: "https://errors.example/v1".to_string(),
            ..Default::default()
        },
    ))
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
/// presented root's credential id), returning `(token_id, secret)`.
async fn mint_operator_token_via_route(router: &axum::Router, root_secret: &str) -> (Uuid, String) {
    let (status, body) = call(
        router,
        "POST",
        "/control/v1/operator/token",
        Some(root_secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "operator token mint: {body}");
    (
        body["token_id"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
            .expect("token_id"),
        body["token"].as_str().expect("token secret").to_string(),
    )
}

/// Mint an account token through the route (real lineage: `minted_by` is the
/// bearer's credential row id), returning `(token_id, secret)`.
async fn mint_account_token_via_route(
    router: &axum::Router,
    bearer: &str,
    account_id: Uuid,
    scopes: &[&str],
) -> (Uuid, String) {
    let (status, body) = call(
        router,
        "POST",
        &format!("/control/v1/accounts/{account_id}/token"),
        Some(bearer),
        Some(json!({ "scopes": scopes })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "account token mint: {body}");
    (
        body["token_id"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
            .expect("token_id"),
        body["token"].as_str().expect("token secret").to_string(),
    )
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

/// The HTTP status a data-plane GET with a Bearer secret returns.
async fn data_get_status(router: &axum::Router, path: &str, bearer: &str) -> StatusCode {
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("authorization", format!("Bearer {bearer}"))
        .body(Body::empty())
        .unwrap();
    router
        .clone()
        .oneshot(req)
        .await
        .expect("data router responds")
        .status()
}

#[tokio::test]
async fn a_targeted_token_revoke_kills_one_token_without_affecting_siblings() {
    let db = TestDb::fresh().await.expect("fresh db");
    let op = seed_operator(&db.pool).await;
    let root = mint_root_credential(&db.pool, op, PREFIX, None)
        .await
        .expect("mint root");
    let router = control_router(control_state(db.pool.clone()));

    let (victim_id, victim_secret) = mint_operator_token_via_route(&router, &root.secret).await;
    let (_, sibling_secret) = mint_operator_token_via_route(&router, &root.secret).await;

    // Another tenant cannot revoke the token: an oracle-safe 404.
    let other_op = seed_operator(&db.pool).await;
    let other_root = mint_root_credential(&db.pool, other_op, PREFIX, None)
        .await
        .expect("mint other root");
    let (status, _) = call(
        &router,
        "POST",
        &format!("/control/v1/tokens/{victim_id}/revoke"),
        Some(&other_root.secret),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a cross-tenant token id must be indistinguishable from a missing one"
    );

    // The sibling operator token (operator authority, not the root) performs the
    // targeted revoke.
    let (status, body) = call(
        &router,
        "POST",
        &format!("/control/v1/tokens/{victim_id}/revoke"),
        Some(&sibling_secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["revoked"], json!(true));

    // The revoked token stops resolving and stops authorizing routes; the
    // sibling and the root are untouched.
    assert!(resolve_access_token(&db.pool, &victim_secret)
        .await
        .expect("resolve victim")
        .is_none());
    let (status, _) = call(
        &router,
        "GET",
        "/control/v1/accounts",
        Some(&victim_secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(
        &router,
        "GET",
        "/control/v1/accounts",
        Some(&sibling_secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the sibling token must survive");
    assert!(resolve_root_credential(&db.pool, &root.secret)
        .await
        .expect("resolve root")
        .is_some());

    // A second revoke is an idempotent no-op.
    let (status, body) = call(
        &router,
        "POST",
        &format!("/control/v1/tokens/{victim_id}/revoke"),
        Some(&sibling_secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["revoked"], json!(false));

    // Exactly one audit row: the idempotent replay journals nothing.
    assert_eq!(
        audit_rows(&db.pool, "access_token.revoke", &victim_id.to_string()).await,
        1
    );

    // The roster lists both tokens, the victim with its revocation stamped.
    let (status, body) = call(
        &router,
        "GET",
        "/control/v1/tokens",
        Some(&sibling_secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rows = body["data"].as_array().expect("token roster");
    let victim_row = rows
        .iter()
        .find(|r| r["token_id"] == json!(victim_id))
        .expect("the revoked token stays listed");
    assert!(
        victim_row["revoked_at"].is_string(),
        "the roster shows the revocation timestamp"
    );
}

/// Of two revocations at the same time one changes something, and only that one is told, and
/// audited, as a change.
#[tokio::test]
async fn a_second_revocation_that_waited_for_the_first_changes_nothing() {
    let db = TestDb::fresh().await.expect("fresh db");
    let pool = &db.pool;
    let op = seed_operator(pool).await;
    let account = seed_account(pool, op).await;
    let root = mint_root_credential(pool, op, PREFIX, None)
        .await
        .expect("mint root");
    let token = mint_operator_token(pool, op, PREFIX, Duration::hours(1), root.id)
        .await
        .expect("mint token")
        .minted
        .id;
    let scopes = ["poe:read".to_string()];
    let key = create_key(pool, op, account, PREFIX, &scopes, None, None, root.id)
        .await
        .expect("create key")
        .key_id;

    let mut first = pool.begin().await.expect("begin");
    let changed = [
        revoke_key(&mut *first, op, account, key).await,
        revoke_access_token(&mut *first, op, token).await,
    ];
    let second = tokio::spawn({
        let pool = pool.clone();
        async move {
            let changes = tokio::join!(
                revoke_key(&pool, op, account, key),
                revoke_access_token(&pool, op, token),
            );
            [changes.0, changes.1]
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!second.is_finished(), "the second waits for the first");
    first.commit().await.expect("commit");

    for change in changed {
        assert_eq!(change.expect("revoke"), ScopedChange::Changed);
    }
    for change in second.await.expect("the second revocation") {
        assert_eq!(change.expect("revoke"), ScopedChange::Unchanged);
    }
}

#[tokio::test]
async fn revoking_an_operator_token_cascades_to_the_account_tokens_it_minted() {
    let db = TestDb::fresh().await.expect("fresh db");
    let op = seed_operator(&db.pool).await;
    let account = seed_account(&db.pool, op).await;
    let root = mint_root_credential(&db.pool, op, PREFIX, None)
        .await
        .expect("mint root");
    let router = control_router(control_state(db.pool.clone()));

    let (op_tok_id, op_tok_secret) = mint_operator_token_via_route(&router, &root.secret).await;
    let (_, child_secret) =
        mint_account_token_via_route(&router, &op_tok_secret, account, &["account:read"]).await;
    // A sibling account token minted under the ROOT directly, to prove the
    // cascade follows lineage, not the account.
    let (_, root_child_secret) =
        mint_account_token_via_route(&router, &root.secret, account, &["account:read"]).await;

    let data = data_router(db.pool.clone());
    assert_eq!(
        data_get_status(&data, "/api/v1/account/balance", &child_secret).await,
        StatusCode::OK,
        "the child account token works on the data plane before the revoke"
    );

    // Revoke the operator token; its child dies with it, the root's child lives.
    let (status, body) = call(
        &router,
        "POST",
        &format!("/control/v1/tokens/{op_tok_id}/revoke"),
        Some(&root.secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["revoked"], json!(true));

    assert!(
        resolve_access_token(&db.pool, &child_secret)
            .await
            .expect("resolve child")
            .is_none(),
        "an account token minted under a revoked operator token must die with it"
    );
    assert_eq!(
        data_get_status(&data, "/api/v1/account/balance", &child_secret).await,
        StatusCode::UNAUTHORIZED,
        "the cascade applies on the data plane too"
    );
    assert!(
        resolve_access_token(&db.pool, &root_child_secret)
            .await
            .expect("resolve root child")
            .is_some(),
        "a token minted under a different (live) credential survives"
    );
}

#[tokio::test]
async fn revoking_a_root_credential_cascades_to_its_whole_chain() {
    let db = TestDb::fresh().await.expect("fresh db");
    let op = seed_operator(&db.pool).await;
    let account = seed_account(&db.pool, op).await;
    let compromised = mint_root_credential(&db.pool, op, PREFIX, Some("leaked"))
        .await
        .expect("mint compromised root");
    let surviving = mint_root_credential(&db.pool, op, PREFIX, Some("vault"))
        .await
        .expect("mint surviving root");
    let router = control_router(control_state(db.pool.clone()));

    // The chain under the compromised root: root -> operator token -> account
    // token, all minted through the routes so the lineage is real.
    let (_, op_tok_secret) = mint_operator_token_via_route(&router, &compromised.secret).await;
    let (_, acct_tok_secret) =
        mint_account_token_via_route(&router, &op_tok_secret, account, &["account:read"]).await;
    // A parallel chain under the surviving root.
    let (_, safe_op_tok_secret) = mint_operator_token_via_route(&router, &surviving.secret).await;

    // Revoke the compromised root, presenting the surviving one.
    let (status, body) = call(
        &router,
        "POST",
        &format!("/control/v1/credentials/{}/revoke", compromised.id),
        Some(&surviving.secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "revoke: {body}");
    assert_eq!(body["revoked"], json!(true));

    // The whole chain is dead: root, operator token, account token — on both
    // planes.
    assert!(resolve_root_credential(&db.pool, &compromised.secret)
        .await
        .expect("resolve compromised")
        .is_none());
    assert!(resolve_access_token(&db.pool, &op_tok_secret)
        .await
        .expect("resolve op token")
        .is_none());
    assert!(resolve_access_token(&db.pool, &acct_tok_secret)
        .await
        .expect("resolve account token")
        .is_none());
    let data = data_router(db.pool.clone());
    assert_eq!(
        data_get_status(&data, "/api/v1/account/balance", &acct_tok_secret).await,
        StatusCode::UNAUTHORIZED,
        "the account token minted beneath the revoked root must die on the data plane"
    );

    // The surviving root's chain is untouched.
    let (status, _) = call(
        &router,
        "GET",
        "/control/v1/accounts",
        Some(&safe_op_tok_secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The mutation is journalled once, and the credential roster shows the
    // revocation.
    assert_eq!(
        audit_rows(&db.pool, "credential.revoke", &compromised.id.to_string()).await,
        1
    );
    let (status, body) = call(
        &router,
        "GET",
        "/control/v1/credentials",
        Some(&surviving.secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rows = body["data"].as_array().expect("credential roster");
    let revoked_row = rows
        .iter()
        .find(|r| r["credential_id"] == json!(compromised.id))
        .expect("the revoked credential stays listed");
    assert!(revoked_row["revoked_at"].is_string());
}

/// Open a rotation by presenting `root`, and return the answer.
async fn rotate_root(router: &axum::Router, root: &str) -> (StatusCode, Value) {
    let path = "/control/v1/operator/root/rotate";
    call(router, "POST", path, Some(root), Some(json!({}))).await
}

/// Commit a rotation by presenting `root`, and return the answer.
async fn commit_rotation(router: &axum::Router, root: &str) -> (StatusCode, Value) {
    let path = "/control/v1/operator/root/rotate/commit";
    call(router, "POST", path, Some(root), None).await
}

/// The successor's secret is shown once, so the root it replaces works until the successor
/// itself says that it has arrived. A rotation whose answer was lost is simply made again.
#[tokio::test]
async fn a_root_is_replaced_once_its_successor_has_arrived() {
    let db = TestDb::fresh().await.expect("fresh db");
    let op = seed_operator(&db.pool).await;
    let account = seed_account(&db.pool, op).await;
    let old_root = mint_root_credential(&db.pool, op, PREFIX, Some("vault"))
        .await
        .expect("mint root");
    let router = control_router(control_state(db.pool.clone()));
    let is_live = async |secret: &str| {
        let root = resolve_root_credential(&db.pool, secret).await.unwrap();
        let token = resolve_access_token(&db.pool, secret).await.unwrap();
        root.is_some() || token.is_some()
    };
    let (_, op_token) = mint_operator_token_via_route(&router, &old_root.secret).await;
    let (_, account_token) =
        mint_account_token_via_route(&router, &op_token, account, &["account:read"]).await;

    // The first answer is lost. What it carried is withdrawn when the root rotates again.
    let (status, lost) = rotate_root(&router, &old_root.secret).await;
    assert_eq!(status, StatusCode::CREATED, "rotate: {lost}");
    assert!(is_live(&old_root.secret).await && is_live(&account_token).await);
    let (status, answer) = rotate_root(&router, &old_root.secret).await;
    assert_eq!(status, StatusCode::CREATED, "rotate: {answer}");
    assert_eq!(answer["takes_over_from"], json!(old_root.id));
    assert_eq!(answer["withdrawn_credential_id"], lost["credential_id"]);
    assert!(!is_live(lost["secret"].as_str().unwrap()).await);

    // The successor works beside the old root, which only the successor can retire. It has no
    // successor of its own before that.
    let new_root = answer["secret"].as_str().unwrap();
    let (_, new_op_token) = mint_operator_token_via_route(&router, new_root).await;
    let (status, refused) = rotate_root(&router, new_root).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["code"], json!("rotation-not-committed"));
    let (status, answer) = commit_rotation(&router, &old_root.secret).await;
    assert_eq!(
        (status, &answer["committed"]),
        (StatusCode::OK, &json!(false))
    );
    assert!(is_live(&old_root.secret).await && is_live(&op_token).await);

    for committed in [true, false] {
        let (status, answer) = commit_rotation(&router, new_root).await;
        assert_eq!(
            (status, &answer["committed"]),
            (StatusCode::OK, &json!(committed)),
            "a repeated commit changes nothing"
        );
        assert!(is_live(new_root).await && is_live(&new_op_token).await);
        for dead in [&old_root.secret, &op_token, &account_token] {
            assert!(
                !is_live(dead).await,
                "the whole lineage of the old root dies"
            );
        }
    }
    let data = data_router(db.pool.clone());
    assert_eq!(
        data_get_status(&data, "/api/v1/account/balance", &account_token).await,
        StatusCode::UNAUTHORIZED,
    );

    // Each step is journalled once, and never with a secret.
    let journal: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, coalesce(prev_state::text, '') || new_state::text \
           FROM cw_core.admin_audit WHERE action LIKE 'root\\_%' ORDER BY id",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    let actions: Vec<&str> = journal.iter().map(|(action, _)| action.as_str()).collect();
    let rotate = "root_credential.rotate";
    assert_eq!(actions, [rotate, rotate, "root_credential.rotate_commit"]);
    assert!(journal.iter().all(|(_, state)| !state.contains(PREFIX)));

    // The label came along, and the next rotation goes the same way.
    let label: String =
        sqlx::query_scalar("SELECT label FROM cw_core.control_credential WHERE revoked_at IS NULL")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(label, "vault");
    assert_eq!(rotate_root(&router, new_root).await.0, StatusCode::CREATED);
}

/// A successor that has yet to take over may never have been received, so it is no reason to
/// let the last root go, and it goes along with the root that minted it.
#[tokio::test]
async fn a_successor_in_waiting_does_not_count_as_a_root() {
    let db = TestDb::fresh().await.expect("fresh db");
    let op = seed_operator(&db.pool).await;
    let root = mint_root_credential(&db.pool, op, PREFIX, None)
        .await
        .unwrap();
    let router = control_router(control_state(db.pool.clone()));
    let (_, answer) = rotate_root(&router, &root.secret).await;
    let successor = answer["secret"].as_str().unwrap();
    let revoke = format!("/control/v1/credentials/{}/revoke", root.id);

    let (status, refused) = call(&router, "POST", &revoke, Some(&root.secret), None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["code"], json!("last-live-root"));

    let other = mint_root_credential(&db.pool, op, PREFIX, None)
        .await
        .unwrap();
    let (status, _) = call(&router, "POST", &revoke, Some(&other.secret), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = commit_rotation(&router, successor).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn revoking_the_last_live_root_is_refused() {
    let db = TestDb::fresh().await.expect("fresh db");
    let op = seed_operator(&db.pool).await;
    let root = mint_root_credential(&db.pool, op, PREFIX, None)
        .await
        .expect("mint root");
    let router = control_router(control_state(db.pool.clone()));

    let (status, body) = call(
        &router,
        "POST",
        &format!("/control/v1/credentials/{}/revoke", root.id),
        Some(&root.secret),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "revoking the only live root must be refused: {body}"
    );
    assert_eq!(body["code"], json!("last-live-root"));

    // The root is untouched and still authenticates.
    assert!(resolve_root_credential(&db.pool, &root.secret)
        .await
        .expect("resolve root")
        .is_some());
    // Nothing was journalled: the refusal mutated nothing.
    assert_eq!(
        audit_rows(&db.pool, "credential.revoke", &root.id.to_string()).await,
        0
    );
}

#[tokio::test]
async fn revoking_a_mid_chain_token_kills_its_self_service_descendants() {
    let db = TestDb::fresh().await.expect("fresh db");
    let op = seed_operator(&db.pool).await;
    let account = seed_account(&db.pool, op).await;
    let root = mint_root_credential(&db.pool, op, PREFIX, None)
        .await
        .expect("mint root");
    let router = control_router(control_state(db.pool.clone()));

    // A four-link chain, every link minted through the routes: root -> operator
    // token -> account token A -> account token B (self-service: A mints B for
    // its own account, with scopes it already holds).
    let (_, op_tok_secret) = mint_operator_token_via_route(&router, &root.secret).await;
    let (parent_id, parent_secret) = mint_account_token_via_route(
        &router,
        &op_tok_secret,
        account,
        &["account:read", "keys:manage"],
    )
    .await;
    let (_, child_secret) =
        mint_account_token_via_route(&router, &parent_secret, account, &["account:read"]).await;
    assert!(resolve_access_token(&db.pool, &child_secret)
        .await
        .expect("resolve child")
        .is_some());

    // Revoke the MIDDLE link. The walk follows the chain from the leaf, so the
    // child dies even though its own row and every other ancestor stay live.
    let (status, body) = call(
        &router,
        "POST",
        &format!("/control/v1/tokens/{parent_id}/revoke"),
        Some(&op_tok_secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "parent revoke: {body}");
    assert!(
        resolve_access_token(&db.pool, &child_secret)
            .await
            .expect("resolve child after parent revoke")
            .is_none(),
        "a self-service token minted under a revoked token must die with it"
    );
    // The links ABOVE the revoked one are untouched.
    assert!(resolve_access_token(&db.pool, &op_tok_secret)
        .await
        .expect("resolve operator token")
        .is_some());
}

/// The mint lineage anchor is validated at mint time: `minted_by` must
/// reference a live credential of the SAME operator. A phantom id, another
/// operator's credential, and an already-revoked minter are all refused — a
/// token minted under any of them would dead-end the lineage walk and sit
/// outside every kill switch short of its own targeted revoke. The legitimate
/// path (the authenticated root's own row id) still mints.
#[tokio::test]
async fn minting_requires_a_live_same_operator_lineage_anchor() {
    let db = TestDb::fresh().await.expect("test database");
    let op = seed_operator(&db.pool).await;
    let root = mint_root_credential(&db.pool, op, PREFIX, None)
        .await
        .expect("mint root");

    let other_op = seed_operator(&db.pool).await;
    let other_root = mint_root_credential(&db.pool, other_op, PREFIX, None)
        .await
        .expect("mint other operator's root");

    use gateway_core::api::control::credential::mint_operator_token;

    // A fabricated minted_by that references no credential row at all.
    assert!(
        mint_operator_token(&db.pool, op, PREFIX, Duration::hours(1), Uuid::now_v7())
            .await
            .is_err(),
        "a phantom minted_by must be refused"
    );

    // Another operator's live root: real, but not THIS operator's.
    assert!(
        mint_operator_token(&db.pool, op, PREFIX, Duration::hours(1), other_root.id)
            .await
            .is_err(),
        "a cross-operator minted_by must be refused"
    );

    // The authenticated root's own row id still mints, and the token resolves.
    let minted = mint_operator_token(&db.pool, op, PREFIX, Duration::hours(1), root.id)
        .await
        .expect("the legitimate lineage anchor mints");
    let resolved = resolve_access_token(&db.pool, &minted.minted.secret)
        .await
        .expect("resolve")
        .expect("the minted token resolves");
    assert_eq!(resolved.operator_id, op);

    // A revoked minter no longer anchors a mint: revoke the second root of the
    // other operator scenario is covered above; here revoke this operator's
    // root after minting a sibling root so the last-live-root guard permits it.
    let successor = mint_root_credential(&db.pool, op, PREFIX, None)
        .await
        .expect("mint successor root");
    sqlx::query("UPDATE cw_core.control_credential SET revoked_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(&db.pool)
        .await
        .expect("revoke the old root");
    assert!(
        mint_operator_token(&db.pool, op, PREFIX, Duration::hours(1), root.id)
            .await
            .is_err(),
        "a revoked minted_by must be refused"
    );
    assert!(
        mint_operator_token(&db.pool, op, PREFIX, Duration::hours(1), successor.id)
            .await
            .is_ok(),
        "the live successor still anchors a mint"
    );
}
