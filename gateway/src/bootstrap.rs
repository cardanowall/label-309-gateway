//! The `gateway operator bootstrap` subcommand.
//!
//! Provisions a fresh deployment's control plane from an empty database: it
//! creates one operator row, mints its operator root credential, and registers
//! the reference manual-adjustment ledger kind. It creates NO account (accounts
//! are provisioned through the control API after bootstrap).
//!
//! The root credential's plaintext secret is printed EXACTLY ONCE, here, to
//! stdout. It is never stored (only its hash is) and never logged: the operator
//! copies it from this single print and keeps it safe. A root is replaced with
//! `gateway admin credential rotate-root`, and `gateway operator reset-root`
//! ([`reset_root`]) is for an operator who holds none any more.
//!
//! Bootstrap is not silently idempotent: a re-run against a database that already
//! has an operator refuses by default rather than minting a fresh root credential
//! an attacker (or a careless re-deploy) might use. Provisioning a second operator
//! is a deliberate act that the caller opts into with an explicit flag; the typed
//! [`Provisioning`] mode makes that choice un-ambiguous.

use anyhow::{bail, Context, Result};
use gateway_core::api::control::audit::{self, AuditEntry};
use gateway_core::api::control::credential::{mint_root_credential, reset_root_credentials};
use gateway_core::api::control::ledger_adjust::register_manual_adjustment_kind;
use gateway_core::wallet::operator::create_operator;
use serde_json::json;
use uuid::Uuid;

use crate::config::GatewayConfig;

/// How a bootstrap run treats an already-provisioned database.
///
/// The default ([`Provisioning::FreshOnly`]) refuses to run a second time, so a
/// re-deploy that accidentally re-runs bootstrap cannot mint an unexpected root
/// credential. [`Provisioning::AllowAdditional`] is the explicit opt-in for the
/// rare, intentional act of standing up a second operator (a second tenant).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provisioning {
    /// Provision only when the database has no operator yet; refuse otherwise.
    FreshOnly,
    /// Provision an additional operator even when one already exists.
    AllowAdditional,
}

/// Run the bootstrap: create the operator, register the manual-adjustment kind,
/// and mint + print the root credential exactly once.
///
/// `label` is the operator's display name. `mode` decides what happens when the
/// database already carries an operator: [`Provisioning::FreshOnly`] refuses (the
/// safe default), [`Provisioning::AllowAdditional`] explicitly provisions another.
/// The function prints the root secret to stdout and returns; the caller exits.
/// The secret is the only sensitive value that ever leaves this process, and it
/// leaves only on stdout, never through the tracing subscriber.
pub async fn run(
    pool: &sqlx::PgPool,
    config: &GatewayConfig,
    label: &str,
    mode: Provisioning,
) -> Result<()> {
    // ONE transaction for the whole provisioning: the fresh-only guard, the
    // operator row, the manual-adjustment kind, and the root credential commit
    // together or not at all. Without this, a failure between the operator
    // insert and the root mint would strand an operator with no credential —
    // and the fresh-only guard (keyed on operator existence) would then refuse
    // the retry, bricking the deployment. With it, a failed run rolls back
    // cleanly and a re-run starts from an empty table again.
    let mut txn = pool
        .begin()
        .await
        .context("opening the bootstrap transaction")?;

    // Guard idempotence before mutating anything. A re-run against a provisioned
    // database is refused unless the caller explicitly asked for an additional
    // operator, so an accidental re-deploy cannot quietly mint a second root.
    if mode == Provisioning::FreshOnly {
        // Two runs at once would both find the table empty. The second waits here and then
        // finds the operator of the first.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('gateway_operator_bootstrap')::bigint)")
            .execute(&mut *txn)
            .await
            .context("taking the bootstrap lock")?;
        let existing = existing_operator_count(&mut txn)
            .await
            .context("checking for an existing operator")?;
        if existing > 0 {
            anyhow::bail!(
                "this database already has {existing} operator(s); bootstrap refuses to mint \
                 another root credential by default. Re-run with --allow-additional to provision \
                 a second operator on purpose."
            );
        }
    }

    let operator_id = create_operator(&mut *txn, label)
        .await
        .context("creating the operator row")?;

    // Register the reference manual-adjustment ledger kind so an operator balance
    // adjustment is possible. This is the reference adapter registering it, not a
    // core-seeded kind. Idempotent across re-runs (a second operator does not
    // re-register a kind that already exists).
    register_manual_adjustment_kind(&mut *txn)
        .await
        .context("registering the manual-adjustment ledger kind")?;

    let minted = mint_root_credential(
        &mut *txn,
        operator_id,
        &config.control.secret_prefix,
        Some(label),
    )
    .await
    .context("minting the operator root credential")?;

    txn.commit()
        .await
        .context("committing the bootstrap transaction")?;

    // The single print of the secret, only after the commit made the credential
    // real. Deliberately on stdout (not the tracing subscriber), framed so an
    // operator cannot miss that it is shown only once.
    println!("operator bootstrap complete");
    print_root_secret(operator_id, minted.id, &minted.secret);

    Ok(())
}

/// Give the operator a new root credential, print its secret exactly once, and revoke every
/// root they had, with all the tokens minted from those.
///
/// This is for an operator who lost the root secret or can no longer trust it. It asks for no
/// credential: whoever can write to the database of the engine could do the same by hand. It
/// can be run again when the secret it printed is lost as well.
pub async fn reset_root(
    pool: &sqlx::PgPool,
    config: &GatewayConfig,
    operator_id: Option<Uuid>,
    label: Option<&str>,
) -> Result<()> {
    let operator_id = the_operator(pool, operator_id).await?;
    let mut txn = pool.begin().await.context("opening the transaction")?;
    let prefix = &config.control.secret_prefix;
    let (minted, revoked) = reset_root_credentials(&mut txn, operator_id, prefix, label)
        .await
        .context("replacing the operator root credentials")?;
    audit::record(
        &mut *txn,
        &AuditEntry::by_system("root_credential.reset", "control_credential", minted.id)
            .before(json!({ "revoked_credential_ids": revoked }))
            .after(json!({ "credential_id": minted.id })),
    )
    .await
    .context("recording the reset")?;
    txn.commit().await.context("committing the reset")?;

    println!("operator root reset; {} root(s) revoked", revoked.len());
    print_root_secret(operator_id, minted.id, &minted.secret);
    Ok(())
}

/// The operator that a command acts for: the one named, or the only one there is.
pub(crate) async fn the_operator(pool: &sqlx::PgPool, named: Option<Uuid>) -> Result<Uuid> {
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM cw_core.operator ORDER BY id")
        .fetch_all(pool)
        .await
        .context("listing the operators")?;
    match (named, ids.as_slice()) {
        (_, []) => bail!("this database has no operator; run `gateway operator bootstrap` first"),
        (Some(id), ids) if ids.contains(&id) => Ok(id),
        (Some(id), _) => bail!("this database has no operator with id {id}"),
        (None, [only]) => Ok(*only),
        (None, many) => bail!(
            "this database has {} operators; pass --operator-id to choose one",
            many.len()
        ),
    }
}

/// Count the operator rows already present, so the fresh-only guard can refuse a
/// re-run before minting anything. Runs on the provisioning transaction so the
/// guard and the mutations read one snapshot.
///
/// Bootstrap legitimately touches the database directly (it is the out-of-band
/// provisioning path, not an API client), so a small count query here is the
/// right place for the idempotence check.
async fn existing_operator_count(txn: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<i64> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM cw_core.operator")
        .fetch_one(&mut **txn)
        .await?;
    Ok(count)
}

/// Print a new root credential to stdout, framing its once-only secret.
///
/// Kept as its own function with no `tracing` call so the secret cannot leak into
/// a structured log line: it is written to stdout and nowhere else.
fn print_root_secret(operator_id: Uuid, credential_id: Uuid, secret: &str) {
    println!("  operator_id    {operator_id}");
    println!("  credential_id  {credential_id}");
    println!();
    println!("  operator root secret (shown once, store it now):");
    println!();
    println!("    {secret}");
    println!();
    println!("  This secret is not stored and cannot be recovered. Use it to mint");
    println!("  short-lived operator tokens through POST /control/v1/operator/token.");
    println!("  If it ever leaks, rotate it: `gateway admin credential rotate-root`. If it");
    println!("  is lost, `gateway operator reset-root` mints another one.");
}
