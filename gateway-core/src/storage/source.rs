//! The row side of a storage funding source: register, drain, and list.
//!
//! A funding source is an Arweave key plus the prepaid credit balance attached to
//! that key's address at a storage provider. This module owns the source's
//! lifecycle rows; who may DRAW charges against a source is a separate question
//! answered by [`super::funding`]'s grants, and the prepaid winc balance is the
//! [`super::credit`] module's.
//!
//! Registration mirrors [`crate::wallet::operator::register_wallet`]: a source is a
//! global identity keyed on `(backend, arweave_address)` (one credit pool per
//! address), so a fresh address inserts a source owned by the registering operator,
//! the same owner re-registering renames in place, and a different operator
//! re-registering an already-registered address is rejected
//! ([`RegisterSourceOutcome::AddressTaken`]) rather than aliasing the credit pool.
//! The lifecycle transition ([`begin_draining_source`]) and the operator-scoped
//! listing are the storage twins of the wallet `drain` and roster routes.

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use uuid::Uuid;

use crate::page::{Listed, Page};
use crate::storage::credit::StoragePrice;
use crate::Result;

/// A funding source's lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub enum SourceStatus {
    /// Eligible to draw new charges and to be refreshed by the reconcile loop.
    Active,
    /// No new charges, but in-flight uploads and top-ups settle by `funding_source_id`.
    Draining,
    /// Terminal: never selected and never refreshed.
    Retired,
}

impl SourceStatus {
    /// The stable wire token for this status (the same lowercase string the column
    /// stores), so a route reports the row's real state rather than a hardcoded
    /// literal.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            SourceStatus::Active => "active",
            SourceStatus::Draining => "draining",
            SourceStatus::Retired => "retired",
        }
    }
}

/// A successful registration: the source's id and whether it is new.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisteredSource {
    /// The source's persistent id.
    pub source_id: Uuid,
    /// True when this register inserted a fresh row (vs renaming an existing one).
    pub inserted: bool,
}

/// The outcome of a [`register_source`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterSourceOutcome {
    /// The source was inserted or renamed under the calling operator.
    Registered(RegisteredSource),
    /// The `(backend, arweave_address)` is already a source owned by a DIFFERENT
    /// operator; nothing was written. The caller surfaces this as a conflict, never
    /// a silent overwrite: a second registrar cannot alias another operator's
    /// credit pool, and the right expression of a shared key is the owner issuing a
    /// grant.
    AddressTaken {
        /// The id of the existing source that holds the address on this backend.
        source_id: Uuid,
    },
}

/// Register a funding source under `owner_operator_id`, keyed on its global
/// `(backend, arweave_address)` identity.
///
/// A source is a global identity: there is one row per `(backend, arweave_address)`,
/// because a winc balance is the credit pool attached to one address at one
/// provider. A new address inserts a fresh `active` source owned by this operator.
/// The SAME operator re-registering its own address updates the label and `key_ref`
/// only (a rename) and never re-activates a source it has drained or retired. A
/// DIFFERENT operator registering an already-registered address is rejected
/// ([`RegisterSourceOutcome::AddressTaken`]): the address backs one credit pool, so
/// a second registrar cannot mint a parallel row that aliases it.
///
/// `key_ref` names the keyring entry whose Arweave key signs for this source; the
/// caller verifies the instance physically holds that key BEFORE calling, so a row
/// is never written for an address no signer backs.
pub async fn register_source<'a, A>(
    executor: A,
    owner_operator_id: Uuid,
    label: &str,
    backend: &str,
    arweave_address: &str,
    key_ref: &str,
) -> Result<RegisterSourceOutcome>
where
    A: sqlx::Acquire<'a, Database = sqlx::Postgres>,
{
    let mut tx = executor.begin().await?;
    // ON CONFLICT (backend, arweave_address) keys on the source's global identity.
    // The DO UPDATE fires only when the conflicting row's owner is THIS operator (the
    // `WHERE` on the conflict), so a same-operator re-register renames in place while
    // a different operator's collision updates nothing. The update touches only the
    // label and key_ref, never `status`, so re-running a register on a source the
    // operator has drained or retired leaves it drained/retired rather than silently
    // re-activating it.
    //
    // `xmax = 0` in the inserting transaction's snapshot distinguishes an insert (no
    // prior version) from a DO UPDATE (carries the updating txn's xmax) in a single
    // RETURNING. When the conflict's owner differs the `WHERE` makes the UPDATE a
    // no-op, so the statement RETURNs no row: that empty result is the "address
    // taken" signal, which a second query resolves into the source that holds it.
    let candidate_id = Uuid::now_v7();
    let row: Option<RegisteredRow> = sqlx::query_as(
        "INSERT INTO cw_core.storage_funding_source \
           (id, owner_operator_id, label, backend, arweave_address, key_ref) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (backend, arweave_address) \
             DO UPDATE SET label = EXCLUDED.label, key_ref = EXCLUDED.key_ref \
             WHERE cw_core.storage_funding_source.owner_operator_id \
                 = EXCLUDED.owner_operator_id \
         RETURNING id, (xmax = 0) AS inserted",
    )
    .bind(candidate_id)
    .bind(owner_operator_id)
    .bind(label)
    .bind(backend)
    .bind(arweave_address)
    .bind(key_ref)
    .fetch_optional(&mut *tx)
    .await?;

    let outcome = match row {
        Some(row) => RegisterSourceOutcome::Registered(RegisteredSource {
            source_id: row.id,
            inserted: row.inserted,
        }),
        // No row returned: the address is already a source owned by a DIFFERENT
        // operator (the conflict's WHERE excluded the update). Read back which source
        // holds it so the caller can report it without a second guess.
        None => {
            let existing: Uuid = sqlx::query_scalar(
                "SELECT id FROM cw_core.storage_funding_source \
                 WHERE backend = $1 AND arweave_address = $2",
            )
            .bind(backend)
            .bind(arweave_address)
            .fetch_one(&mut *tx)
            .await?;
            RegisterSourceOutcome::AddressTaken {
                source_id: existing,
            }
        }
    };
    tx.commit().await?;
    Ok(outcome)
}

/// Lock an operator's own source against a change of its status or its grants, and read its
/// backend and status. `None` when the operator owns no such source.
///
/// Draining a source and handing it a grant both take this lock, so a source that is on its
/// way out never ends up with a grant.
pub(super) async fn lock_own_source(
    txn: &mut sqlx::PgConnection,
    operator_id: Uuid,
    source_id: Uuid,
) -> Result<Option<(String, SourceStatus)>> {
    let source = sqlx::query_as(
        "SELECT backend, status FROM cw_core.storage_funding_source \
         WHERE id = $1 AND owner_operator_id = $2 FOR NO KEY UPDATE",
    )
    .bind(source_id)
    .bind(operator_id)
    .fetch_optional(txn)
    .await?;
    Ok(source)
}

/// The outcome of [`begin_draining_source`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainOutcome {
    /// The source was active and is draining now.
    Drained,
    /// The source was draining or retired already.
    Unchanged {
        /// Its status.
        status: SourceStatus,
    },
    /// Uploads draw from the source: it has live grants. A grant names one source for its
    /// subject, so draining this one would refuse every upload of the subject.
    InUse,
    /// The operator owns no such source.
    NotFound,
}

/// Begin draining a source owned by `operator_id`: it takes no new charges, but its
/// in-flight uploads settle by `funding_source_id`.
///
/// Only a source without a live grant can be drained. The grants go to another source first
/// ([`super::transfer_grants`]) or are revoked. The lifecycle is the owner's prerogative, so
/// it keys on `owner_operator_id`, not on any draw grant.
///
/// The executor is generic so the transition can ride the route's transaction
/// (committing atomically with its audit row) or run standalone against a pool.
pub async fn begin_draining_source<'a, A>(
    executor: A,
    operator_id: Uuid,
    source_id: Uuid,
) -> Result<DrainOutcome>
where
    A: sqlx::Acquire<'a, Database = sqlx::Postgres>,
{
    let mut txn = executor.begin().await?;
    let Some((_, status)) = lock_own_source(&mut txn, operator_id, source_id).await? else {
        return Ok(DrainOutcome::NotFound);
    };
    if status != SourceStatus::Active {
        return Ok(DrainOutcome::Unchanged { status });
    }
    let in_use: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM cw_core.storage_grant \
                        WHERE funding_source_id = $1 AND revoked_at IS NULL)",
    )
    .bind(source_id)
    .fetch_one(&mut *txn)
    .await?;
    if in_use {
        return Ok(DrainOutcome::InUse);
    }
    sqlx::query("UPDATE cw_core.storage_funding_source SET status = 'draining' WHERE id = $1")
        .bind(source_id)
        .execute(&mut *txn)
        .await?;
    txn.commit().await?;
    Ok(DrainOutcome::Drained)
}

/// One source row in the operator's funding roster, with its cached credit
/// diagnostics.
#[derive(Debug, Clone)]
pub struct SourceSummary {
    /// The source id.
    pub source_id: Uuid,
    /// The operator that owns (administers) the source.
    pub owner_operator_id: Uuid,
    /// The operator label.
    pub label: String,
    /// The backend the source draws from.
    pub backend: String,
    /// The verified Arweave address (the provider balance key).
    pub arweave_address: String,
    /// The source's lifecycle status.
    pub status: SourceStatus,
    /// How many live grants the source has. Uploads draw from it only through one.
    pub live_grants: i64,
    /// How many uploads charged to the source are not settled, whoever's accounts they are
    /// of. Its key is needed as long as there are any.
    pub unsettled_uploads: i64,
    /// The cached believed winc balance, when a reconcile has stamped one.
    pub winc_balance: Option<Decimal>,
    /// The bytes that balance pays for, once a reconcile has read the provider's price.
    pub fundable_bytes: Option<i64>,
    /// When the last reconcile stamped the cached balance.
    pub last_reconciled_at: Option<DateTime<Utc>>,
    /// A stale-visibility marker set when the last refresh attempt failed.
    pub last_error: Option<String>,
    /// When the source was registered.
    pub created_at: DateTime<Utc>,
}

/// List the funding sources an operator owns, with their cached credit
/// diagnostics, newest first.
///
/// Scoped to the sources this operator owns (its `owner_operator_id`), so the roster
/// is the operator's own sources, not every source a grant may let it draw. The
/// cached winc balance and its diagnostics come from a LEFT JOIN on the materialized
/// `storage_credit` row: a source with no reconcile yet reports `NULL` for the
/// balance (the operator sees "unknown/unfunded" until the first reconcile stamps
/// it). The read never calls the provider; it projects the cached row only.
pub async fn list_sources(
    pool: &sqlx::PgPool,
    operator_id: Uuid,
    page: Page,
) -> Result<Listed<SourceSummary>> {
    let rows: Vec<SourceRow> = sqlx::query_as(
        "SELECT s.id, s.owner_operator_id, s.label, s.backend, s.arweave_address, \
                s.status, s.created_at, \
                (SELECT count(*) FROM cw_core.storage_grant g \
                 WHERE g.funding_source_id = s.id AND g.revoked_at IS NULL) AS live_grants, \
                (SELECT count(*) FROM cw_core.storage_upload_attempt a \
                 WHERE a.funding_source_id = s.id AND a.state = 'reserved') \
                    AS unsettled_uploads, \
                c.winc_balance, c.winc_per_gib, c.last_reconciled_at, c.last_error \
         FROM cw_core.storage_funding_source s \
         LEFT JOIN cw_core.storage_credit c ON c.funding_source_id = s.id \
         WHERE s.owner_operator_id = $1 AND ($3::uuid IS NULL OR s.id < $3) \
         ORDER BY s.id DESC \
         LIMIT $2",
    )
    .bind(operator_id)
    .bind(page.probe())
    .bind(page.after)
    .fetch_all(pool)
    .await?;

    let rows = rows
        .into_iter()
        .map(|r| SourceSummary {
            source_id: r.id,
            owner_operator_id: r.owner_operator_id,
            label: r.label,
            backend: r.backend,
            arweave_address: r.arweave_address,
            status: r.status,
            live_grants: r.live_grants,
            unsettled_uploads: r.unsettled_uploads,
            winc_balance: r.winc_balance,
            fundable_bytes: r
                .winc_per_gib
                .and_then(StoragePrice::per_gib)
                .zip(r.winc_balance)
                .map(|(price, winc)| price.bytes_for(winc)),
            last_reconciled_at: r.last_reconciled_at,
            last_error: r.last_error,
            created_at: r.created_at,
        })
        .collect();
    Ok(page.cut(rows, |source: &SourceSummary| source.source_id))
}

/// Every funding source of an operator, newest first, for a sum over them or a choice.
pub async fn list_all_sources(
    pool: &sqlx::PgPool,
    operator_id: Uuid,
) -> Result<Vec<SourceSummary>> {
    Ok(list_sources(pool, operator_id, Page::first(i64::MAX - 1))
        .await?
        .rows)
}

/// The row [`register_source`]'s `RETURNING` reads back: the persistent source id
/// and whether the register inserted (rather than renamed) the row.
#[derive(sqlx::FromRow)]
struct RegisteredRow {
    id: Uuid,
    inserted: bool,
}

/// The columns the source-roster query reads back. The credit diagnostics are all
/// `NULL`able because a source may have no materialized credit row yet (a LEFT
/// JOIN), which is the "unknown/unfunded" state.
#[derive(sqlx::FromRow)]
struct SourceRow {
    id: Uuid,
    owner_operator_id: Uuid,
    label: String,
    backend: String,
    arweave_address: String,
    status: SourceStatus,
    live_grants: i64,
    unsettled_uploads: i64,
    created_at: DateTime<Utc>,
    winc_balance: Option<Decimal>,
    winc_per_gib: Option<Decimal>,
    last_reconciled_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
}
