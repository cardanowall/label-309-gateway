//! The operator's prepaid storage-credit (winc) ledger and the reconcile loop.
//!
//! `winc` is a remote prepaid balance the gateway holds at a storage provider
//! (Turbo by default) against a funding source's Arweave address. The gateway can
//! neither buy nor convert it: an operator funds it out of band through the
//! provider's own rails. This module owns three things over that balance.
//!
//! # The append-only winc journal
//!
//! Every believed change to the balance is one immutable row in
//! `cw_core.storage_credit_ledger`; the materialized per-source balance in
//! `cw_core.storage_credit` is maintained by the `storage_credit_apply` database
//! trigger on insert. [`insert_credit_entry`] is the only code that appends a row.
//! It is the operator-facing twin of the user's USD
//! [`crate::ledger::journal::insert_ledger_entry`]: a `charge` (negative) is
//! appended in the upload reserve transaction recording believed consumption, a
//! `settlement` (signed) brings it to the amount the provider's receipt names, a
//! `reconcile` (signed) is appended by the reconcile loop after reading the
//! authoritative live balance, a `refund` (positive) undoes the charge of an
//! upload that was not stored, and a `topup` (positive) records an operator top-up
//! whose provider credit landed (appended by the register/poll step in the same
//! transaction that marks the `cw_core.storage_topup` row credited). Idempotency
//! is on `(funding_source_id, kind, ref)`, so a retried append that collides
//! with an existing row reports success without writing a second delta, the
//! same discipline the USD journal uses on `(kind, ref)`.
//!
//! # What an upload costs
//!
//! The reconcile loop reads the provider's price next to the balance, and
//! [`credit_covers`] prices an upload from the materialized `storage_credit`
//! row. The request path makes zero provider calls regardless of concurrency. A
//! source whose balance or price is not known yet pays for nothing, so the gateway
//! never silently assumes solvency.
//!
//! # The reconcile loop
//!
//! [`CreditReconcileHandler`] is the only winc network caller in the whole engine.
//! On each tick it first takes the source's unfinished top-ups forward
//! ([`super::settle_topups`]: one whose provider
//! credit arrived is journalled into the believed balance, so an operator's own
//! funding never reads as drift), then reads the authoritative live balance
//! through a [`WincBalanceProvider`], appends a `reconcile` delta when the believed
//! balance is wrong, and surfaces two operator-facing
//! signals: `storage.credit.low` when the live balance has fallen below the safety
//! floor, and `storage.credit.drift` when the live balance moved by more than the
//! gateway's own journalled activity explains (the backstop for a provider that,
//! in a crash tail, charged twice for one upload). An upload under way is believed
//! spent from its reservation on, while the provider takes the credit at some point
//! of the send, so a live balance that is higher by no more than those uploads is
//! what is expected. A provider that is unreachable
//! writes a stale-visibility marker and keeps serving the prior row, so a
//! transient outage never blanks the balance a quote reads.

use chrono::{DateTime, Utc};
use rust_decimal::prelude::ToPrimitive;
use rust_decimal::Decimal;
use serde_json::json;
use uuid::Uuid;

use crate::storage::backend::StorageError;
use crate::storage::node::ArweaveNodeClient;
use crate::storage::topup::{settle_topups, FundTxRegistrar};
use crate::{Error, Result};

/// The subject kind an operator-facing storage-credit event is recorded under.
///
/// Distinct from the account (USD balance) subject and the PoE-record subject:
/// these events concern an operator's funding source, not a customer, so they
/// ride their own subject and never reach a customer's balance stream.
pub const FUNDING_SOURCE_SUBJECT_KIND: &str = "storage_funding_source";

/// The event appended when the reconcile loop finds the live balance below the
/// configured safety floor, so the operator can top up before uploads start
/// refusing.
pub const CREDIT_LOW_EVENT: &str = "storage.credit.low";

/// The event appended when the live balance moved by more than the gateway's own
/// charges explain. It alerts the operator to an unexpected provider-side spend;
/// the user is never affected because the USD ledger is single-settlement, so the
/// only consequence of a crash-tail duplicate provider POST is operator winc
/// drift, which the `reconcile` row in the same tick self-corrects.
pub const CREDIT_DRIFT_EVENT: &str = "storage.credit.drift";

/// A winc-credit journal kind.
///
/// The wire spelling matches the `storage_credit_ledger.kind` CHECK constraint
/// exactly, so the enum is the single source of truth for the kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreditKind {
    /// Believed consumption appended in the upload reserve transaction (negative).
    Charge,
    /// The difference between that and the amount the provider's receipt names.
    Settlement,
    /// A signed correction appended by the reconcile loop after reading the live
    /// balance.
    Reconcile,
    /// The believed consumption of an upload that was not stored, given back (positive).
    Refund,
    /// An operator top-up whose provider credit landed (positive), appended in
    /// the same transaction that marks the `storage_topup` row credited.
    Topup,
}

impl CreditKind {
    /// The persisted kind string (matching the CHECK constraint).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            CreditKind::Charge => "charge",
            CreditKind::Settlement => "settlement",
            CreditKind::Reconcile => "reconcile",
            CreditKind::Refund => "refund",
            CreditKind::Topup => "topup",
        }
    }
}

/// A single winc-credit journal entry to append.
///
/// `winc_delta` is a signed winston-credit delta and must be nonzero (the
/// database CHECK rejects a zero delta, so an append always carries information).
/// `ref` is the idempotency / cross-reference key: the upload-attempt id for a
/// `charge`/`settlement`/`refund`, the reconcile tick id for a `reconcile`, the
/// `storage_topup` id for a `topup`. An entry that carries a `ref` is idempotent
/// on `(funding_source_id, kind, ref)`.
#[derive(Debug, Clone)]
pub struct CreditEntry {
    /// The funding source whose balance the entry moves.
    pub funding_source_id: Uuid,
    /// The kind of the entry.
    pub kind: CreditKind,
    /// Signed winston-credit delta; must be nonzero.
    pub winc_delta: Decimal,
    /// Idempotency / cross-reference key, or `None` for an entry with no natural
    /// key.
    pub r#ref: Option<String>,
}

/// The outcome of an [`insert_credit_entry`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreditOutcome {
    /// The entry was appended as a new journal row, moving the materialized
    /// balance.
    Inserted,
    /// An entry with the same `(funding_source_id, kind, ref)` already existed; the
    /// append was an idempotent no-op and the balance was not moved twice.
    AlreadyApplied,
}

/// What a provider asks for storing content, in winc for a GiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoragePrice(Decimal);

impl StoragePrice {
    /// The amount of content the price is for.
    pub const UNIT_BYTES: u64 = 1 << 30;

    /// A price of `winc_per_gib`, or `None` when that is no price.
    #[must_use]
    pub fn per_gib(winc_per_gib: Decimal) -> Option<Self> {
        (winc_per_gib > Decimal::ZERO).then_some(Self(winc_per_gib))
    }

    /// What storing `bytes` costs, rounded up to a whole winc.
    #[must_use]
    pub fn of(self, bytes: u64) -> Decimal {
        let unit = Decimal::from(Self::UNIT_BYTES);
        let bytes = Decimal::from(bytes);
        // Multiplying first keeps the result exact, wherever it fits.
        match self.0.checked_mul(bytes) {
            Some(scaled) => {
                let part = scaled % unit;
                let whole = (scaled - part) / unit;
                if part.is_zero() {
                    whole
                } else {
                    whole + Decimal::ONE
                }
            }
            None => (self.0 / unit).saturating_mul(bytes).ceil(),
        }
    }

    /// How many bytes `winc` pays for.
    #[must_use]
    pub fn bytes_for(self, winc: Decimal) -> i64 {
        let winc = winc.max(Decimal::ZERO);
        let unit = Decimal::from(Self::UNIT_BYTES);
        // Multiplying first keeps the result exact, wherever it fits.
        let bytes = match winc.checked_mul(unit) {
            Some(scaled) => scaled / self.0,
            None => (winc / self.0).saturating_mul(unit),
        };
        bytes.to_i64().unwrap_or(i64::MAX)
    }
}

/// The materialized winc balance for a funding source, as maintained by the
/// `storage_credit_apply` trigger, with what the last reconcile read next to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageCredit {
    /// The believed winc balance: the sum of every journal delta for the source.
    pub winc_balance: Decimal,
    /// The provider's price; `None` until a reconcile has read it.
    pub price: Option<StoragePrice>,
    /// The believed balance at the last reconcile, for drift diagnostics.
    pub last_reconciled_winc: Option<Decimal>,
    /// When the balance was last compared with the provider's.
    pub last_reconciled_at: Option<DateTime<Utc>>,
    /// A human-readable marker set when the last refresh attempt failed, so an
    /// operator sees a stale balance rather than a silent one.
    pub last_error: Option<String>,
}

impl StorageCredit {
    /// How many bytes the balance pays for, when the price is known.
    #[must_use]
    pub fn fundable_bytes(&self) -> Option<i64> {
        Some(self.price?.bytes_for(self.winc_balance))
    }

    /// Whether the balance pays for storing files of `sizes` and still has `floor` left.
    #[must_use]
    pub fn covers(&self, sizes: &[u64], floor: Decimal) -> CreditCover {
        let Some(price) = self.price else {
            return CreditCover::Unknown;
        };
        let cost = sizes.iter().fold(Decimal::ZERO, |sum, &bytes| {
            sum.saturating_add(price.of(bytes))
        });
        if self.winc_balance - floor >= cost {
            CreditCover::Enough { cost }
        } else {
            CreditCover::TooLittle
        }
    }
}

/// Whether the credit of a source pays for an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreditCover {
    /// It does, and the upload takes `cost` winc.
    Enough { cost: Decimal },
    /// It does not.
    TooLittle,
    /// Nobody can say yet: the first reconcile of the source has not read its balance and the
    /// provider's price.
    Unknown,
}

/// Append one winc-credit journal entry, idempotently on its
/// `(funding_source_id, kind, ref)`.
///
/// The `storage_credit_apply` trigger applies the delta to the materialized
/// balance as the row lands; there is no non-negativity gate, because winc is a
/// remote balance the gateway can drive below zero in its belief (a charge raced
/// ahead of a reconcile) and the reconcile loop corrects the drift. When the entry
/// carries a `ref` and a row with the same `(funding_source_id, kind, ref)` already
/// exists, the append does not create a second row and the balance is not moved
/// twice: it reports [`CreditOutcome::AlreadyApplied`]. This is what lets a
/// reconcile tick that re-runs against the same `(source, tick_id)`, or a retried
/// upload charge against the same attempt id, be a benign no-op.
///
/// A same-ref collision whose EXISTING row carries a different delta is judged
/// per kind. For every kind but `reconcile` it is a hard error, mirroring the
/// USD journal's amount-mismatch guard: those deltas are fixed by the attempt
/// or top-up they reference, so a faithful retry can only ever carry the same
/// value and a mismatch is a caller bug, never to be silently absorbed. For
/// `reconcile` it is a benign [`CreditOutcome::AlreadyApplied`]: the delta is
/// recomputed per attempt (`live − believed`), so a retry of a partially-failed
/// tick whose live balance moved in between legitimately computes a different
/// value. The ref means "this tick already corrected this source once"; any
/// residual movement is the next tick's business, and treating the mismatch as
/// fatal would wedge the tick forever (every retry recomputes, every recompute
/// mismatches).
///
/// The executor is generic so the append can ride the caller's transaction (the
/// upload reserve transaction appends the believed `charge` inside the same
/// transaction that places the USD hold, the register/poll step appends the
/// `topup` inside the transaction that marks the top-up credited) or run
/// standalone against a pool.
pub async fn insert_credit_entry<'a, A>(executor: A, entry: &CreditEntry) -> Result<CreditOutcome>
where
    A: sqlx::Acquire<'a, Database = sqlx::Postgres>,
{
    if entry.winc_delta.is_zero() {
        // The database CHECK rejects this too, but catch it before the round trip
        // so the caller gets a clear engine error rather than a constraint string.
        return Err(Error::Config(
            "storage credit entry winc_delta must be nonzero".into(),
        ));
    }

    let mut txn = executor.begin().await?;

    // Append the row, absorbing a conflict on the (funding_source_id, kind, ref)
    // idempotency index. RETURNING id yields a row only when this call actually
    // inserted; a conflict yields none. The kind text comes from the enum, so it
    // can never disagree with the CHECK constraint.
    let inserted_id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO cw_core.storage_credit_ledger \
           (funding_source_id, kind, winc_delta, ref) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT DO NOTHING \
         RETURNING id",
    )
    .bind(entry.funding_source_id)
    .bind(entry.kind.as_str())
    .bind(entry.winc_delta)
    .bind(entry.r#ref.as_deref())
    .fetch_optional(&mut *txn)
    .await?;

    if inserted_id.is_none() {
        // No row landed: a conflict on the idempotency index absorbed the append.
        // A faithful retry collides with a row that carries the SAME delta; verify
        // that and report the no-op. A same-(source, kind, ref) row with a
        // different delta is a caller bug surfaced as an error for the kinds whose
        // delta is fixed by their referent — except `reconcile`, whose delta is
        // recomputed from a moving live balance per attempt, where the existing
        // row already proves this tick corrected this source (see the function
        // docs for the asymmetry).
        let existing: Option<Decimal> = sqlx::query_scalar(
            "SELECT winc_delta FROM cw_core.storage_credit_ledger \
             WHERE funding_source_id = $1 AND kind = $2 AND ref = $3",
        )
        .bind(entry.funding_source_id)
        .bind(entry.kind.as_str())
        .bind(entry.r#ref.as_deref())
        .fetch_optional(&mut *txn)
        .await?;

        return match existing {
            Some(delta) if delta == entry.winc_delta || entry.kind == CreditKind::Reconcile => {
                txn.commit().await?;
                Ok(CreditOutcome::AlreadyApplied)
            }
            Some(_) => Err(Error::Config(format!(
                "storage credit entry for source {} ({}, ref {:?}) already exists with a \
                 different winc_delta",
                entry.funding_source_id,
                entry.kind.as_str(),
                entry.r#ref
            ))),
            None => Err(Error::Config(format!(
                "storage credit entry for source {} ({}, ref {:?}) conflicted on insert but no \
                 matching row was found",
                entry.funding_source_id,
                entry.kind.as_str(),
                entry.r#ref
            ))),
        };
    }

    txn.commit().await?;
    Ok(CreditOutcome::Inserted)
}

/// Read the materialized winc balance for a source, or `None` when no journal
/// activity has stamped it yet.
pub async fn load_credit(
    pool: &sqlx::PgPool,
    funding_source_id: Uuid,
) -> Result<Option<StorageCredit>> {
    let row: Option<CreditRow> = sqlx::query_as(
        "SELECT winc_balance, winc_per_gib, last_reconciled_winc, last_reconciled_at, last_error \
         FROM cw_core.storage_credit WHERE funding_source_id = $1",
    )
    .bind(funding_source_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(Into::into))
}

/// Whether the source's credit pays for storing files of `sizes` without going below the
/// `floor` that is never spent.
///
/// The read is purely against the materialized `storage_credit` row; it makes no provider
/// call, so a thousand concurrent quotes add zero provider traffic.
pub async fn credit_covers(
    pool: &sqlx::PgPool,
    funding_source_id: Uuid,
    sizes: &[u64],
    floor: Decimal,
) -> Result<CreditCover> {
    let credit = load_credit(pool, funding_source_id).await?;
    Ok(credit.map_or(CreditCover::Unknown, |credit| credit.covers(sizes, floor)))
}

/// The live authoritative winc balance a [`WincBalanceProvider`] reports for one
/// funding source's address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WincBalance {
    /// The provider's authoritative winc balance for the address.
    pub winc: Decimal,
    /// What the provider asks for storing content at the moment.
    pub price: StoragePrice,
}

/// The seam the reconcile loop reads the live winc balance through.
///
/// This is the ONLY winc network call in the engine: the request path never reads
/// the provider (it reads the cached `storage_credit` row through
/// [`credit_covers`]), so a thousand concurrent quotes add zero provider traffic. A backend with no notion
/// of a remote balance (a dev backend, the direct stub) returns
/// [`StorageError::Misconfigured`] so the reconcile loop can skip it cleanly rather
/// than invent a balance.
pub trait WincBalanceProvider: Send + Sync {
    /// Read the authoritative live winc balance for an Arweave address.
    fn get_winc_balance<'a>(
        &'a self,
        address: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::result::Result<WincBalance, StorageError>>
                + Send
                + 'a,
        >,
    >;
}

/// The Turbo winc-balance provider: a standalone HTTP client that reads a funding
/// address's authoritative balance from a Turbo payment service.
///
/// It is deliberately separate from the upload backend, the same way the Cardano
/// [`crate::chain::gateway::KoiosGateway`] is a standalone provider rather than a
/// method on a wallet: the reconcile loop reads balances, the upload backend signs
/// and POSTs content, and the two call different provider endpoints. The base URL
/// is operator config (no provider is hardcoded), matching how the upload URL is
/// supplied to the upload backend. The service names every amount as a decimal
/// string, which is parsed exactly.
pub struct TurboWincProvider {
    client: reqwest::Client,
    base_url: String,
}

impl TurboWincProvider {
    /// Build a winc-balance provider over the Turbo payment-service base URL.
    ///
    /// Returns [`StorageError::Misconfigured`] if the TLS-backed client cannot be
    /// built, the same way the chain providers surface a client-build failure as a
    /// configuration error the deployment must fix before serving.
    pub fn new(base_url: impl Into<String>) -> std::result::Result<Self, StorageError> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|e| {
                StorageError::Misconfigured(format!("building winc-balance HTTP client: {e}"))
            })?;
        Ok(Self {
            client,
            base_url: base_url.into(),
        })
    }

    /// Build a provider over a caller-supplied client and base URL, the seam a
    /// behavioural test uses to point the real provider at a local fake server.
    #[must_use]
    pub fn with_client(client: reqwest::Client, base_url: impl Into<String>) -> Self {
        Self {
            client,
            base_url: base_url.into(),
        }
    }
}

impl WincBalanceProvider for TurboWincProvider {
    fn get_winc_balance<'a>(
        &'a self,
        address: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::result::Result<WincBalance, StorageError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            // The address is a base64url Arweave address (the URL-safe alphabet
            // A-Za-z0-9_-), so it embeds in the query string without escaping,
            // matching the chain providers' format!-built request URLs.
            let balance = format!("account/balance/arweave?address={address}");
            let price = format!("price/bytes/{}", StoragePrice::UNIT_BYTES);
            let (balance, price) = tokio::try_join!(self.read(&balance), self.read(&price))?;
            let price = price.and_then(StoragePrice::per_gib).ok_or_else(|| {
                StorageError::Unavailable("the payment service names no storage price".into())
            })?;
            Ok(WincBalance {
                // An address the service does not know has no account yet: a zero balance,
                // not an outage. An error would mark a fresh, never-funded source
                // permanently stale.
                winc: balance.unwrap_or(Decimal::ZERO),
                price,
            })
        })
    }
}

impl TurboWincProvider {
    /// Read the amount of winc a resource of the payment service names, or `None` when the
    /// service has no such resource.
    async fn read(&self, resource: &str) -> std::result::Result<Option<Decimal>, StorageError> {
        #[derive(serde::Deserialize)]
        struct Amount {
            winc: String,
        }
        let unavailable = |what: String| {
            let resource = resource.split('?').next().unwrap_or_default();
            StorageError::Unavailable(format!("payment service, {resource}: {what}"))
        };
        let url = format!("{}/v1/{resource}", self.base_url.trim_end_matches('/'));
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| unavailable(e.without_url().to_string()))?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(unavailable(format!("it answered {status}")));
        }
        let amount: Amount =
            crate::http::read_capped_json(response, crate::http::JSON_BODY_CEILING)
                .await
                .map_err(|e| unavailable(e.to_string()))?;
        let winc = amount.winc.trim().parse();
        winc.map(Some)
            .map_err(|e| unavailable(format!("{:?} is no amount: {e}", amount.winc)))
    }
}

/// Where the reconcile loop reads and settles the credit of a source.
pub struct CreditRemote<'a, P, R> {
    /// Names the live balance and the price.
    pub balances: &'a P,
    /// Takes the transfers that buy credit.
    pub payments: &'a R,
    /// Carries those transfers to the network.
    pub node: &'a ArweaveNodeClient,
}

/// A funding source the reconcile loop refreshes.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReconciledSource {
    /// The source id.
    pub id: Uuid,
    /// The source's verified Arweave address (the provider balance key).
    pub arweave_address: String,
    /// The backend the source draws from.
    pub backend: String,
    /// Whether new uploads are charged to the source.
    pub active: bool,
}

/// Read the funding sources of a backend that the reconcile loop refreshes each tick: the ones
/// in service, and the draining ones, whose uploads and top-ups are still to settle.
pub async fn reconciled_sources(
    pool: &sqlx::PgPool,
    backend: &str,
) -> Result<Vec<ReconciledSource>> {
    let rows = sqlx::query_as(
        "SELECT id, arweave_address, backend, status = 'active' AS active \
         FROM cw_core.storage_funding_source \
         WHERE backend = $1 AND status IN ('active', 'draining') \
         ORDER BY created_at",
    )
    .bind(backend)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// What reconciling one source resolved to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceReconcileOutcome {
    /// The believed balance already matched the live balance; no journal row was
    /// appended.
    Unchanged,
    /// A `reconcile` delta was appended to bring the believed balance to the live
    /// value.
    Corrected,
    /// The provider was unreachable; the prior row keeps serving and a
    /// stale-visibility marker was written.
    ProviderUnavailable,
}

/// The aggregate result of one reconcile pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReconcileSummary {
    /// Sources whose believed balance already matched the live balance.
    pub unchanged: usize,
    /// Sources whose believed balance was corrected by a `reconcile` delta.
    pub corrected: usize,
    /// Sources whose provider was unreachable this pass.
    pub unavailable: usize,
    /// `storage.credit.low` events emitted this pass.
    pub low_emitted: usize,
    /// `storage.credit.drift` events emitted this pass.
    pub drift_emitted: usize,
    /// Top-ups whose provider credit landed this pass and were journalled into
    /// the believed balance before the drift comparison.
    pub topups_credited: usize,
}

/// The reconcile loop's tuning, read from config so a deployment can override the
/// thresholds without a code change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileConfig {
    /// No upload may bring the believed balance below this; the reconcile loop
    /// emits `storage.credit.low` when the live balance crosses it.
    pub winc_safety_floor: Decimal,
    /// When `|live - believed|` exceeds this, the reconcile loop emits
    /// `storage.credit.drift`: the live balance moved more than the gateway's own
    /// charges explain.
    pub winc_drift_alert_threshold: Decimal,
}

/// Stamp the stale-visibility marker on a source whose provider lookup failed,
/// WITHOUT appending a journal row, so the prior believed balance keeps serving
/// quotes and the operator sees that the refresh is stale.
///
/// The `storage_credit_apply` trigger only runs on a journal insert, so this
/// writes the materialized row directly. A source that has never had a journal row
/// has no `storage_credit` row to mark; the upsert creates a minimal one carrying
/// only the marker so the staleness is still visible.
pub async fn mark_reconcile_unavailable(
    pool: &sqlx::PgPool,
    funding_source_id: Uuid,
    detail: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO cw_core.storage_credit (funding_source_id, winc_balance, last_error) \
         VALUES ($1, 0, $2) \
         ON CONFLICT (funding_source_id) DO UPDATE \
           SET last_error = EXCLUDED.last_error, updated_at = now()",
    )
    .bind(funding_source_id)
    .bind(detail)
    .execute(pool)
    .await?;
    Ok(())
}

/// Reconcile one source's believed balance against its live provider balance.
///
/// First takes the source's unfinished top-ups forward ([`settle_topups`]): one whose
/// provider credit arrived is journalled into the believed balance HERE, before the comparison, so an
/// operator's own funding is explained movement rather than drift. Then reads
/// the live balance and compares. When the believed balance
/// cannot be right, a `reconcile` journal row keyed on `tick_id` corrects it (two
/// sources reconciled in the same tick never collide, because the idempotency key
/// includes the source id). A correction beyond `config.winc_drift_alert_threshold`
/// emits `storage.credit.drift`, unless it is the first one: before that there was
/// no belief to be wrong. It is emitted only when this pass actually appended the
/// correction, so a retried tick never duplicates the alert. A live balance at
/// or below `config.winc_safety_floor` emits `storage.credit.low` for a source in service, when
/// it gets there and once a day while it stays.
/// A provider
/// that is unreachable writes the stale-visibility marker and keeps serving the
/// prior row.
pub async fn reconcile_source<P: WincBalanceProvider, R: FundTxRegistrar>(
    pool: &sqlx::PgPool,
    remote: &CreditRemote<'_, P, R>,
    source: &ReconciledSource,
    tick_id: &str,
    config: &ReconcileConfig,
    summary: &mut ReconcileSummary,
) -> Result<SourceReconcileOutcome> {
    // Settle landed top-ups into the believed balance BEFORE the drift
    // comparison: the provider credits a registered top-up minutes after
    // acceptance, and without this the credit's arrival would read as an
    // unexplained live-balance jump. A poll failure is recorded on the top-up
    // row, never propagated, so it cannot mask the balance read below.
    summary.topups_credited += settle_topups(pool, remote.node, remote.payments, source.id).await?;

    let asked_at: DateTime<Utc> = sqlx::query_scalar("SELECT now()").fetch_one(pool).await?;
    let live = match remote
        .balances
        .get_winc_balance(&source.arweave_address)
        .await
    {
        Ok(live) => live,
        Err(e) => {
            // Unreachable / indeterminate: keep serving the prior row, record the
            // staleness, retry next tick. Never blank the balance a quote reads.
            mark_reconcile_unavailable(pool, source.id, &e.to_string()).await?;
            summary.unavailable += 1;
            return Ok(SourceReconcileOutcome::ProviderUnavailable);
        }
    };

    // One transaction: the alert about a correction that has been made cannot get lost, as a
    // pass that is repeated finds nothing left to correct.
    let mut txn = pool.begin().await?;
    let belief = belief_since(&mut txn, source.id, asked_at).await?;
    let delta = belief.correction(live.winc);
    let outcome = if delta.is_zero() {
        summary.unchanged += 1;
        SourceReconcileOutcome::Unchanged
    } else {
        let appended = insert_credit_entry(
            &mut *txn,
            &CreditEntry {
                funding_source_id: source.id,
                kind: CreditKind::Reconcile,
                winc_delta: delta,
                r#ref: Some(tick_id.to_string()),
            },
        )
        .await?;
        summary.corrected += 1;

        // On a retried tick the append is an idempotent no-op (the first attempt's row
        // keeps the ref), so the retry neither duplicates the first attempt's alert nor
        // fabricates one from a delta the journal did not absorb.
        if appended == CreditOutcome::Inserted
            && belief.reconciled
            && delta.abs() > config.winc_drift_alert_threshold
        {
            emit_credit_event(
                &mut txn,
                source.id,
                CREDIT_DRIFT_EVENT,
                &json!({
                    "funding_source_id": source.id,
                    "backend": source.backend,
                    "believed_winc": belief.winc.to_string(),
                    "under_way_winc": belief.under_way.to_string(),
                    "live_winc": live.winc.to_string(),
                    "delta_winc": delta.to_string(),
                }),
            )
            .await?;
            summary.drift_emitted += 1;
        }

        SourceReconcileOutcome::Corrected
    };
    stamp_reconciled(&mut txn, source.id, live.price).await?;

    // Low credit: the authoritative live balance is below the floor uploads need.
    // Emitted off the LIVE balance (not the believed one), so it fires the moment a
    // provider read shows the operator must top up, regardless of drift.
    let low = source.active && live.winc <= config.winc_safety_floor;
    if low_alert_due(&mut txn, source.id, low).await? {
        emit_credit_event(
            &mut txn,
            source.id,
            CREDIT_LOW_EVENT,
            &json!({
                "funding_source_id": source.id,
                "backend": source.backend,
                "live_winc": live.winc.to_string(),
                "winc_safety_floor": config.winc_safety_floor.to_string(),
            }),
        )
        .await?;
        summary.low_emitted += 1;
    }

    txn.commit().await?;
    Ok(outcome)
}

/// What the journal says about a source while its live balance is being read.
#[derive(sqlx::FromRow)]
struct Belief {
    /// The believed balance.
    winc: Decimal,
    /// What nobody can say whether the provider had taken for uploads, or credited for
    /// top-ups, when it was asked.
    under_way: Decimal,
    /// What was credited for top-ups after the provider was asked, or at that very moment:
    /// it is believed, and may be missing from the answer.
    just_credited: Decimal,
    /// Whether a top-up is on its way whose amount the provider has not named yet.
    unnamed_top_up: bool,
    /// Whether the balance has ever been compared with the provider's.
    reconciled: bool,
}

impl Belief {
    /// What makes the belief agree with a live balance: nothing while the live one is ahead by
    /// no more than what is under way, or behind by no more than what has just been credited.
    /// Nor while it is ahead and a top-up of unknown size may be the reason: that is journalled
    /// under its own name once the provider says how much it is, and must not count twice.
    fn correction(&self, live: Decimal) -> Decimal {
        let ahead = live - self.winc;
        if ahead < Decimal::ZERO {
            (ahead + self.just_credited).min(Decimal::ZERO)
        } else if self.unnamed_top_up {
            Decimal::ZERO
        } else {
            (ahead - self.under_way).max(Decimal::ZERO)
        }
    }
}

/// Read, in one snapshot, the believed balance of a source, what its uploads that were not
/// settled at `asked_at` have been charged in it, what its unfinished top-ups add to it, and
/// what those that were credited since `asked_at` have added. The provider names the amount
/// when it accepts a transfer, and may have added it already even if it has lost sight of the
/// transfer since.
async fn belief_since(
    conn: &mut sqlx::PgConnection,
    funding_source_id: Uuid,
    asked_at: DateTime<Utc>,
) -> Result<Belief> {
    let belief = sqlx::query_as(
        "SELECT coalesce(c.winc_balance, 0) AS winc, \
                (SELECT coalesce(sum(a.estimated_winc), 0) \
                   FROM cw_core.storage_upload_attempt a \
                  WHERE a.funding_source_id = s.id \
                    AND (a.state = 'reserved' OR a.settled_at >= $2)) \
                + (SELECT coalesce(sum(t.registered_winc), 0) \
                     FROM cw_core.storage_topup t \
                    WHERE t.funding_source_id = s.id \
                      AND t.status <> 'credited' AND t.given_up_at IS NULL) AS under_way, \
                (SELECT coalesce(sum(t.registered_winc), 0) \
                   FROM cw_core.storage_topup t \
                  WHERE t.funding_source_id = s.id AND t.credited_at >= $2 \
                    AND t.given_up_at IS NULL) AS just_credited, \
                EXISTS (SELECT 1 FROM cw_core.storage_topup t \
                         WHERE t.funding_source_id = s.id AND t.registered_winc IS NULL \
                           AND t.status <> 'credited' AND t.given_up_at IS NULL) \
                  AS unnamed_top_up, \
                c.last_reconciled_at IS NOT NULL AS reconciled \
           FROM cw_core.storage_funding_source s \
           LEFT JOIN cw_core.storage_credit c ON c.funding_source_id = s.id \
          WHERE s.id = $1",
    )
    .bind(funding_source_id)
    .bind(asked_at)
    .fetch_one(conn)
    .await?;
    Ok(belief)
}

/// Run one reconcile pass over the [`reconciled_sources`] of a backend.
///
/// `tick_id` is the deterministic instant of the cron occurrence, the same id the
/// scheduler dedupes on, so a `reconcile` row's `ref` is stable per occurrence and
/// a re-run of the same tick is an idempotent no-op. A single source's provider
/// failure does not abort the pass: it is recorded as a stale-visibility marker and
/// the loop moves on, so one unreachable address never starves the rest.
pub async fn run_reconcile<P: WincBalanceProvider, R: FundTxRegistrar>(
    pool: &sqlx::PgPool,
    remote: &CreditRemote<'_, P, R>,
    backend: &str,
    tick_id: &str,
    config: &ReconcileConfig,
) -> Result<ReconcileSummary> {
    let sources = reconciled_sources(pool, backend).await?;
    let mut summary = ReconcileSummary::default();
    for source in &sources {
        reconcile_source(pool, remote, source, tick_id, config, &mut summary).await?;
    }
    Ok(summary)
}

/// Whether the operator is to be told now that the credit of a source is low: when it has
/// become low, and once a day while it stays so. Records the answer.
async fn low_alert_due(
    conn: &mut sqlx::PgConnection,
    funding_source_id: Uuid,
    low: bool,
) -> Result<bool> {
    let recorded = sqlx::query(
        "UPDATE cw_core.storage_credit SET low_alerted_at = CASE WHEN $2 THEN now() END \
          WHERE funding_source_id = $1 \
            AND CASE WHEN $2 \
                     THEN coalesce(low_alerted_at <= now() - interval '1 day', true) \
                     ELSE low_alerted_at IS NOT NULL END",
    )
    .bind(funding_source_id)
    .bind(low)
    .execute(conn)
    .await?;
    Ok(low && recorded.rows_affected() > 0)
}

/// Record that the source's balance was compared with the provider's, at which price the
/// provider stores, and that no refresh failure is outstanding.
async fn stamp_reconciled(
    conn: &mut sqlx::PgConnection,
    funding_source_id: Uuid,
    price: StoragePrice,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO cw_core.storage_credit AS c \
           (funding_source_id, winc_balance, winc_per_gib, last_reconciled_winc, \
            last_reconciled_at) \
         VALUES ($1, 0, $2, 0, now()) \
         ON CONFLICT (funding_source_id) DO UPDATE \
           SET winc_per_gib = EXCLUDED.winc_per_gib, last_reconciled_winc = c.winc_balance, \
               last_reconciled_at = now(), last_error = NULL, updated_at = now()",
    )
    .bind(funding_source_id)
    .bind(price.0)
    .execute(conn)
    .await?;
    Ok(())
}

/// Append a durable operator-facing storage-credit event on the funding-source
/// subject.
///
/// These ride the same per-subject event log + delivery outbox the rest of the
/// engine uses, so an operator integration consumes them through the existing
/// outbox machinery. They are NOT on a customer's account stream: the
/// funding-source subject has no client SSE projection, so a customer never sees an
/// operator's funding signal.
async fn emit_credit_event(
    conn: &mut sqlx::PgConnection,
    funding_source_id: Uuid,
    event_type: &str,
    payload: &serde_json::Value,
) -> Result<()> {
    crate::events::append_subject_event(
        conn,
        FUNDING_SOURCE_SUBJECT_KIND,
        &funding_source_id.to_string(),
        event_type,
        payload,
    )
    .await?;
    Ok(())
}

/// The materialized-credit row shape, mapped onto [`StorageCredit`].
#[derive(sqlx::FromRow)]
struct CreditRow {
    winc_balance: Decimal,
    winc_per_gib: Option<Decimal>,
    last_reconciled_winc: Option<Decimal>,
    last_reconciled_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
}

impl From<CreditRow> for StorageCredit {
    fn from(r: CreditRow) -> Self {
        Self {
            winc_balance: r.winc_balance,
            price: r.winc_per_gib.and_then(StoragePrice::per_gib),
            last_reconciled_winc: r.last_reconciled_winc,
            last_reconciled_at: r.last_reconciled_at,
            last_error: r.last_error,
        }
    }
}

// ---------------------------------------------------------------------------
// The reconcile cron handler, policy, and schedule.
// ---------------------------------------------------------------------------

/// The queue the storage-credit reconcile loop runs on.
pub const CREDIT_RECONCILE_QUEUE: &str = "storage_credit_reconcile";

/// The default reconcile cadence: every five minutes. It is the only winc network
/// caller, so it stays infrequent; a deployment overrides it via the `[storage]`
/// `winc_refresh_schedule`.
pub const DEFAULT_RECONCILE_SCHEDULE: &str = "0 */5 * * * *";

/// The policy for the reconcile queue: a singleton loop so a single reconcile pass
/// is in flight across the whole deployment (it is the only winc network caller, so
/// two replicas must never both read the provider per tick). A short fixed backoff
/// and a small attempt budget ride out a transient database blip until the next
/// scheduled tick; the pass is idempotent on the tick id, so a retry is cheap.
#[must_use]
pub fn credit_reconcile_policy() -> crate::runtime::policy::QueuePolicy {
    crate::runtime::policy::QueuePolicy::singleton_loop(
        CREDIT_RECONCILE_QUEUE,
        3,
        crate::runtime::Backoff::Fixed { base_secs: 60 },
        // One pass reads a handful of provider balances and appends bounded rows; a
        // 10-minute lease is ample and reclaims promptly if a replica dies mid-pass.
        600,
    )
}

/// The schedule that fires the reconcile loop on the configured cadence.
///
/// The `cron` expression comes from config (`winc_refresh_schedule`), defaulting to
/// [`DEFAULT_RECONCILE_SCHEDULE`]. The scheduler's `cron_tick` gate ensures exactly
/// one replica enqueues each occurrence.
#[must_use]
pub fn credit_reconcile_schedule(
    cron: impl Into<String>,
) -> crate::runtime::scheduler::CronSchedule {
    crate::runtime::scheduler::CronSchedule::new(
        cron.into(),
        CREDIT_RECONCILE_QUEUE,
        serde_json::Value::Null,
    )
}

/// The storage-credit reconcile job handler.
///
/// Register it on the runtime against [`CREDIT_RECONCILE_QUEUE`] with
/// [`credit_reconcile_policy`] and [`credit_reconcile_schedule`]. It owns its pool,
/// the winc-balance provider it reads each source through (the only winc
/// network call), the payment service and the Arweave node it takes unfinished
/// top-ups forward with (so a landed credit is journalled before the
/// drift comparison), the backend whose sources it reconciles, and the
/// floor/drift-threshold config. Every pass is idempotent on the tick id, so the
/// at-least-once delivery the runtime guarantees is harmless.
pub struct CreditReconcileHandler<P: WincBalanceProvider, R: FundTxRegistrar> {
    pool: sqlx::PgPool,
    provider: P,
    registrar: R,
    node: ArweaveNodeClient,
    backend: String,
    config: ReconcileConfig,
}

impl<P: WincBalanceProvider, R: FundTxRegistrar> CreditReconcileHandler<P, R> {
    /// Build a reconcile handler for a backend against a pool, a winc-balance
    /// provider, a fund-transaction registrar, and an Arweave node.
    pub fn new(
        pool: sqlx::PgPool,
        provider: P,
        registrar: R,
        node: ArweaveNodeClient,
        backend: impl Into<String>,
        config: ReconcileConfig,
    ) -> Self {
        Self {
            pool,
            provider,
            registrar,
            node,
            backend: backend.into(),
            config,
        }
    }

    /// Run one reconcile pass and return its summary. Used by the handler and by
    /// integration tests that drive the loop directly. `tick_id` correlates the
    /// `reconcile` rows of one occurrence and makes a re-run an idempotent no-op.
    pub async fn run_once(&self, tick_id: &str) -> Result<ReconcileSummary> {
        let remote = CreditRemote {
            balances: &self.provider,
            payments: &self.registrar,
            node: &self.node,
        };
        run_reconcile(&self.pool, &remote, &self.backend, tick_id, &self.config).await
    }
}

impl<P: WincBalanceProvider + 'static, R: FundTxRegistrar + 'static> crate::runtime::JobHandler
    for CreditReconcileHandler<P, R>
{
    async fn handle(&self, ctx: crate::runtime::JobContext) -> crate::runtime::JobOutcome {
        // The job id is unique per enqueued occurrence and stable across the
        // handler's retries, so it correlates the reconcile rows of one tick and
        // makes a retried pass an idempotent no-op on (source, tick_id).
        let tick_id = ctx.job_id.to_string();
        match self.run_once(&tick_id).await {
            Ok(summary) => {
                tracing::info!(
                    backend = %self.backend,
                    unchanged = summary.unchanged,
                    corrected = summary.corrected,
                    unavailable = summary.unavailable,
                    low_emitted = summary.low_emitted,
                    drift_emitted = summary.drift_emitted,
                    topups_credited = summary.topups_credited,
                    "storage credit reconcile pass complete"
                );
                crate::runtime::JobOutcome::Complete
            }
            Err(e) => {
                tracing::warn!(backend = %self.backend, error = %e, "storage credit reconcile pass failed");
                crate::runtime::JobOutcome::Fail {
                    error: crate::runtime::JobError::new(
                        "storage_credit_reconcile_failed",
                        e.to_string(),
                    ),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What Turbo asks for a GiB, about 10 356 winc for a byte.
    fn price() -> StoragePrice {
        StoragePrice::per_gib(Decimal::from(11_120_095_783_151_i64)).expect("a price")
    }

    fn credit(balance: Decimal) -> StorageCredit {
        StorageCredit {
            winc_balance: balance,
            price: Some(price()),
            last_reconciled_winc: None,
            last_reconciled_at: None,
            last_error: None,
        }
    }

    #[test]
    fn an_upload_is_covered_down_to_the_floor() {
        let bytes = 5 << 30;
        let cost = price().of(bytes);
        assert_eq!(cost, Decimal::from(5 * 11_120_095_783_151_i64));
        let floor = Decimal::from(1_000);
        assert_eq!(
            credit(cost + floor).covers(&[bytes], floor),
            CreditCover::Enough { cost }
        );
        let short = credit(cost + floor - Decimal::ONE);
        assert_eq!(short.covers(&[bytes], floor), CreditCover::TooLittle);
    }

    /// The provider rounds each file up, so a quote that rounds the sum of them promises more
    /// than the credit covers.
    #[test]
    fn the_cost_is_exact_for_each_file() {
        let unit = u128::from(StoragePrice::UNIT_BYTES);
        for winc_per_gib in [1_u64, 3, 1_073_741_825, 11_120_095_783_151] {
            let price = StoragePrice::per_gib(winc_per_gib.into()).expect("a price");
            for bytes in [
                1,
                107_521,
                (1 << 30) - 1,
                1 << 30,
                (1 << 30) * 3,
                5_000_000_001_u64,
            ] {
                let cost = (u128::from(winc_per_gib) * u128::from(bytes)).div_ceil(unit);
                assert_eq!(
                    price.of(bytes),
                    Decimal::from(cost),
                    "{winc_per_gib} {bytes}"
                );
            }
        }
        let cheap = StoragePrice::per_gib(Decimal::ONE).expect("a price");
        let credit = StorageCredit {
            price: Some(cheap),
            ..credit(Decimal::TWO)
        };
        assert_eq!(
            credit.covers(&[1, 1], Decimal::ZERO),
            CreditCover::Enough { cost: Decimal::TWO }
        );
        let one_more = credit.covers(&[1, 1, 1], Decimal::ZERO);
        assert_eq!(one_more, CreditCover::TooLittle);
    }

    #[test]
    fn nobody_can_say_what_is_covered_at_an_unknown_price() {
        let mut credit = credit(Decimal::from(i64::MAX));
        credit.price = None;
        assert_eq!(credit.covers(&[1], Decimal::ZERO), CreditCover::Unknown);
        assert_eq!(credit.fundable_bytes(), None);
        assert_eq!(StoragePrice::per_gib(Decimal::ZERO), None);
    }

    #[test]
    fn the_extremes_neither_wrap_nor_panic() {
        assert!(price().of(u64::MAX) > Decimal::ZERO);
        assert_eq!(credit(Decimal::from(-5)).fundable_bytes(), Some(0));
        let cheap = StoragePrice::per_gib(Decimal::ONE).expect("a price");
        assert_eq!(cheap.bytes_for(Decimal::MAX), i64::MAX);
        assert_eq!(cheap.of(1), Decimal::ONE);
    }

    #[test]
    fn a_difference_is_corrected_only_beyond_what_explains_it() {
        let belief = Belief {
            winc: Decimal::from(70),
            under_way: Decimal::from(30),
            just_credited: Decimal::from(20),
            unnamed_top_up: false,
            reconciled: true,
        };
        for (live, correction) in [
            (49, -1),
            (50, 0),
            (69, 0),
            (70, 0),
            (85, 0),
            (100, 0),
            (101, 1),
        ] {
            assert_eq!(
                belief.correction(Decimal::from(live)),
                Decimal::from(correction),
                "live = {live}"
            );
        }
    }

    #[test]
    fn credit_kind_strings_match_the_check_constraint() {
        assert_eq!(CreditKind::Charge.as_str(), "charge");
        assert_eq!(CreditKind::Settlement.as_str(), "settlement");
        assert_eq!(CreditKind::Reconcile.as_str(), "reconcile");
        assert_eq!(CreditKind::Refund.as_str(), "refund");
        assert_eq!(CreditKind::Topup.as_str(), "topup");
    }

    #[test]
    fn reconcile_policy_is_a_single_in_flight_singleton_loop() {
        let policy = credit_reconcile_policy();
        assert_eq!(policy.queue, CREDIT_RECONCILE_QUEUE);
    }
}
