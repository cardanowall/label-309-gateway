//! The two-phase publish-cost protocol: quote, then consume.
//!
//! A publish is priced in two phases so the cost a user sees is the cost they
//! pay, even across a 15-minute composing session:
//!
//! 1. **Quote.** [`create_quote`] prices the two charges a publish is made of (see
//!    [`super::charge`]): the network fee, from the canonical-shape build, and the storage
//!    of the content bytes, each with the account's markup on it. It writes them, their
//!    total, and the inputs they were priced from into one durable
//!    `cw_core.publish_quote` row.
//! 2. **Consume.** [`consume_quote`] is one transaction that locks the quote and
//!    the balance, checks affordability, inserts the signed-negative publish
//!    debit (idempotent on the record id), and flips the quote `consumed` bound
//!    to the record. Two retries of the same publish converge on one debit. The
//!    publish debit is the network fee and the service fee on it: storage is charged at
//!    upload, markup included, so a quote's `storage_usd_micros` is a forecast publish
//!    never consumes.
//!
//! A quote that is never consumed lapses, and [`prune_unspent`] deletes it some time later.
//!
//! # Where the numbers come from
//!
//! The engine owns the arithmetic and the durable, idempotent, replay-safe row. The
//! network fee is the exact canonical-shape fee ([`crate::wallet::quote`]); the storage
//! cost is the content bytes priced at a per-byte rate. The per-byte rate, the lovelace
//! conversion rate and the markup arrive with the request from the pricing seam
//! ([`crate::api::state::PricingSource`]), which the upload reads too, and are persisted
//! verbatim.

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use uuid::Uuid;

use crate::ledger::charge::{chargeable_bytes, Charge};
use crate::ledger::journal::{self, InsertOutcome, LedgerEntry};
use crate::{Error, Result};

/// The default time-to-live of a quote: the window a user has to consume a quote
/// before it must be re-priced. Fifteen minutes matches the composer's quote
/// refresh cadence.
pub const QUOTE_TTL_SECONDS: i64 = 15 * 60;

/// The maintenance queue the stale-quote expiry job runs on.
pub const EXPIRE_QUOTES_QUEUE: &str = "expire_quotes";

/// How often the expiry pass runs. Quotes carry an exact `expires_at`, so the
/// pass only needs to run often enough to keep the `pending` set from
/// accumulating lapsed rows; once a minute is ample.
pub const EXPIRE_QUOTES_SCHEDULE: &str = "0 * * * * *";

/// The FX inputs a quote is priced from. Vendor-supplied: the engine reads no
/// oracle, it persists this verbatim and computes the cost from it.
///
/// `ada_usd_micros` converts the network fee (lovelace) to micro-USD;
/// `ar_usd_per_byte_femto` prices the content bytes for storage. Both are carried
/// as integers in the smallest unit the vendor's oracle reports, so the snapshot
/// round-trips exactly through JSON with no float in the path.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FxSnapshot {
    /// USD per ADA, in micro-USD per ADA.
    pub ada_usd_micros: i64,
    /// USD per stored byte, in femto-USD per byte.
    pub ar_usd_per_byte_femto: i64,
    /// An opaque identifier the vendor attaches to the FX reading it used, so a
    /// quote can be traced back to the oracle snapshot that priced it.
    pub source: String,
}

/// The markup an account is charged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarginResolution {
    /// The markup as a fraction (e.g. `0.2500` = 25%). Stored as the quote's
    /// `numeric(6,4)` margin.
    pub margin_pct: Decimal,
    /// Where the markup came from, a free-text attribution for audit (the engine
    /// does not interpret it).
    pub margin_source: String,
}

/// The default free-storage byte window: content up to this size stores for free
/// (Merkle trees, manifests, identity envelopes), and only bytes beyond it are
/// priced. Operator-configurable; this is the default the wire contract assumes.
pub const DEFAULT_FREE_STORAGE_BYTES: u64 = 102_400;

/// The largest Label 309 record, in bytes, a quote may be created for.
///
/// A record crosses the chain as transaction metadata under label 309, and the
/// Cardano ledger caps the whole serialised transaction at 16,384 bytes. The
/// record bytes are not the only thing in that budget: the transaction also
/// carries its body (inputs, change output, fee, auxiliary-data hash), the
/// witness set, and per-chunk CBOR framing (the record is sliced into 64-byte
/// metadata byte strings, each adding two framing bytes), so the assembled
/// transaction is always larger than the record itself. A 14,000-byte record,
/// for instance, assembles to a ~14,684-byte transaction.
///
/// This bound is the record-payload ceiling that keeps the assembled transaction
/// comfortably under the 16,384-byte protocol maximum with headroom for the
/// variable change-output and witness overhead. Rejecting an over-cap record at
/// quote creation stops a quote being issued — and content being uploaded against
/// it — for a record that could only ever fail to submit. It is a deliberately
/// conservative pre-flight gate, not the authoritative ledger limit: the submit
/// path still meters the fully assembled transaction against the live protocol
/// maximum and is the final word on what fits.
pub const MAX_QUOTE_RECORD_BYTES: u32 = 14_500;

/// The most files a quote may name. Every one of them takes its own item in the record, and
/// the largest record has no room for as many.
pub const MAX_QUOTE_FILES: usize = 500;

/// The inputs a quote is priced from.
#[derive(Debug, Clone)]
pub struct QuoteRequest {
    /// The account the quote is for.
    pub account_id: Uuid,
    /// The canonical Label 309 record length the network fee is metered over.
    pub record_bytes: u32,
    /// The number of sealed-PoE recipients the record addresses. Carried so the
    /// quote snapshot records the envelope shape it was priced for; the network
    /// fee already reflects the on-chain slot bytes via `record_bytes`.
    pub recipient_count: u32,
    /// The size of each file that will be uploaded, in bytes. Each has the free window for
    /// itself, as it does when it is uploaded.
    pub file_sizes: Vec<u64>,
    /// The free-storage byte window: the bytes of a file up to here are not
    /// charged. Operator-configurable; defaults to [`DEFAULT_FREE_STORAGE_BYTES`].
    pub free_storage_bytes: u64,
    /// The exact network fee (lovelace) the canonical-shape build priced for a
    /// record of `record_bytes`. The caller obtains it from
    /// [`crate::wallet::quote::quote_fee`].
    pub network_lovelace: u64,
    /// The FX inputs the cost is priced from, persisted verbatim on the quote.
    pub fx: FxSnapshot,
    /// The age of the FX snapshot in seconds when the quote was priced, surfaced
    /// on the wire so a caller can see how fresh the conversion was.
    pub fx_age_seconds: i64,
    /// The account's markup.
    pub margin: MarginResolution,
    /// The request id that issued the quote, for tracing.
    pub request_id: Option<Uuid>,
}

/// A created quote: the durable row's identity plus the priced total.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    /// The quote's id (its durable row PK and the idempotency handle a consume
    /// references).
    pub id: Uuid,
    /// The account the quote is for.
    pub account_id: Uuid,
    /// What the uploads and the publish come to, in micro-USD.
    pub total_usd_micros: i64,
    /// The network fee, in micro-USD.
    pub network_usd_micros: i64,
    /// What the uploads will be charged, in micro-USD: the storage and the markup on it.
    pub storage_usd_micros: i64,
    /// The service fee of the publish, in micro-USD: the markup on the network fee.
    pub service_usd_micros: i64,
    /// The markup as a fraction (e.g. `0.25` = 25%), surfaced on the wire breakdown.
    pub margin_pct: Decimal,
    /// The age of the FX snapshot in seconds when the quote was priced. Carried
    /// from the request onto the wire; not a persisted column.
    pub fx_age_seconds: i64,
    /// When the quote was issued.
    pub issued_at: DateTime<Utc>,
    /// When the quote expires.
    pub expires_at: DateTime<Utc>,
}

impl Quote {
    /// The locked total as the decimal-string `amount` the wire carries.
    ///
    /// The wire `amount` is the USD micro-cents total rendered as a decimal
    /// string, matching the SDK's `QuoteResponse.amount` (which it promotes to an
    /// arbitrary-precision integer at the application boundary). The currency is
    /// always `USD`.
    #[must_use]
    pub fn wire_amount(&self) -> String {
        self.total_usd_micros.to_string()
    }

    /// The ISO 4217 currency the `amount` is denominated in. Always `USD`.
    #[must_use]
    pub fn wire_currency(&self) -> &'static str {
        "USD"
    }
}

/// The reason a [`consume_quote`] could not proceed, distinct from an
/// infrastructure error so a caller can map each to the right user-facing outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumeRejection {
    /// The quote does not exist for this account.
    NotFound,
    /// The quote is not `pending` (already consumed or already expired).
    NotPending,
    /// The quote's TTL has lapsed.
    Expired,
    /// The record being published is larger than the quote was priced for. A
    /// quote is a fixed-price contract for a specific record size; publishing a
    /// larger record would meter a larger on-chain fee than the quote charged for,
    /// so it is refused before any debit. Carries the actual and quoted sizes.
    RecordTooLarge {
        /// The actual decoded record length, in bytes.
        actual_bytes: u32,
        /// The record size, in bytes, the quote was priced for.
        quoted_bytes: u32,
    },
    /// The account's balance is below the publish charge (network plus service;
    /// storage is settled separately at upload). Carries the balance read under
    /// the lock and the charge it could not cover, so the caller's 402 problem
    /// can tell the payer exactly how short the account is.
    InsufficientFunds {
        /// The account's balance at rejection time, in micro-USD.
        balance_micros: i64,
        /// The publish charge the balance could not cover, in micro-USD.
        required_micros: i64,
    },
}

/// The result of a [`consume_quote`] attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeOutcome {
    /// The quote was consumed: the publish debit was applied and the quote bound
    /// to the record. Carries the post-debit balance in micro-USD.
    Consumed {
        /// The account's balance after the publish debit.
        balance_micros: i64,
    },
    /// The quote was already consumed for THIS record (the idempotent retry path);
    /// no second debit was applied.
    AlreadyConsumed,
    /// The consume could not proceed; carries the reason.
    Rejected(ConsumeRejection),
}

/// Create a publish quote: price the publish and its uploads, and persist the durable row.
pub async fn create_quote(pool: &sqlx::PgPool, request: &QuoteRequest) -> Result<Quote> {
    // Refuse a quote for a record larger than what could ever fit a Cardano
    // transaction's metadata budget. Issuing such a quote would let content be
    // uploaded against a publish that can only fail at submit, sinking the upload
    // and stranding the user; rejecting here closes that cycle before any work.
    if request.record_bytes > MAX_QUOTE_RECORD_BYTES {
        return Err(Error::QuoteRecordTooLarge {
            record_bytes: request.record_bytes,
            max: MAX_QUOTE_RECORD_BYTES,
        });
    }

    let margin = &request.margin;
    let overflow = || Error::Config("quote total overflows i64".into());
    let network = Charge::network(
        request.network_lovelace,
        request.fx.ada_usd_micros,
        margin.margin_pct,
    )?;
    let mut storage_usd_micros = 0_i64;
    let mut file_bytes_total = 0_u64;
    for size in &request.file_sizes {
        let storage = Charge::storage(
            chargeable_bytes(*size, request.free_storage_bytes),
            request.fx.ar_usd_per_byte_femto,
            margin.margin_pct,
        )?;
        storage_usd_micros = storage_usd_micros
            .checked_add(storage.total_usd_micros())
            .ok_or_else(overflow)?;
        file_bytes_total = file_bytes_total.checked_add(*size).ok_or_else(overflow)?;
    }
    let total_usd_micros = network
        .total_usd_micros()
        .checked_add(storage_usd_micros)
        .ok_or_else(overflow)?;

    let id = Uuid::now_v7();
    let record_bytes = i32::try_from(request.record_bytes)
        .map_err(|_| Error::Config("record_bytes overflows i32".into()))?;
    let recipient_count = i32::try_from(request.recipient_count)
        .map_err(|_| Error::Config("recipient_count overflows i32".into()))?;
    let file_bytes_total = i64::try_from(file_bytes_total)
        .map_err(|_| Error::Config("file_bytes_total overflows i64".into()))?;
    let network_lovelace = i64::try_from(request.network_lovelace)
        .map_err(|_| Error::Config("network_lovelace overflows i64".into()))?;
    if request.fx_age_seconds < 0 {
        return Err(Error::Config("fx_age_seconds must be non-negative".into()));
    }
    let fx_snapshot = serde_json::to_value(&request.fx)?;

    let row: QuoteRow = sqlx::query_as(
        "INSERT INTO cw_core.publish_quote \
           (id, account_id, expires_at, record_bytes, recipient_count, file_bytes_total, \
            network_lovelace, network_usd_micros, storage_usd_micros, margin_pct, margin_source, \
            service_usd_micros, total_usd_micros, fx_snapshot, fx_age_seconds, status, request_id) \
         VALUES ($1, $2, now() + make_interval(secs => $3), $4, $5, $6, $7, $8, $9, $10, $11, $12, \
                 $13, $14, $15, 'pending', $16) \
         RETURNING id, account_id, total_usd_micros, network_usd_micros, storage_usd_micros, \
                   service_usd_micros, margin_pct, fx_age_seconds, issued_at, expires_at",
    )
    .bind(id)
    .bind(request.account_id)
    .bind(QUOTE_TTL_SECONDS as f64)
    .bind(record_bytes)
    .bind(recipient_count)
    .bind(file_bytes_total)
    .bind(network_lovelace)
    .bind(network.cost_usd_micros)
    .bind(storage_usd_micros)
    .bind(margin.margin_pct)
    .bind(&margin.margin_source)
    .bind(network.service_usd_micros)
    .bind(total_usd_micros)
    .bind(&fx_snapshot)
    .bind(request.fx_age_seconds)
    .bind(request.request_id)
    .fetch_one(pool)
    .await?;

    Ok(row.into())
}

/// The columns [`create_quote`] reads back from the inserted row.
#[derive(sqlx::FromRow)]
struct QuoteRow {
    id: Uuid,
    account_id: Uuid,
    total_usd_micros: i64,
    network_usd_micros: i64,
    storage_usd_micros: i64,
    service_usd_micros: i64,
    margin_pct: Decimal,
    fx_age_seconds: i64,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

impl From<QuoteRow> for Quote {
    fn from(r: QuoteRow) -> Self {
        Self {
            id: r.id,
            account_id: r.account_id,
            total_usd_micros: r.total_usd_micros,
            network_usd_micros: r.network_usd_micros,
            storage_usd_micros: r.storage_usd_micros,
            service_usd_micros: r.service_usd_micros,
            margin_pct: r.margin_pct,
            fx_age_seconds: r.fx_age_seconds,
            issued_at: r.issued_at,
            expires_at: r.expires_at,
        }
    }
}

/// Consume a quote for a record, charging the account in one transaction.
///
/// The single transaction: `SELECT ... FOR UPDATE` the quote (validate it is
/// pending, unexpired, belongs to the account, and was priced for at least
/// `actual_record_bytes`), `SELECT ... FOR UPDATE` the balance, check the balance
/// covers the publish charge, insert the signed-negative `poe_publish` ledger
/// entry (ref = `poe_record_id`, `quote_id` stamped) which is idempotent on the
/// record id, then flip the quote `consumed` and bind `poe_record_id`.
/// All-or-nothing: a rejection rolls back with no debit.
///
/// `actual_record_bytes` is the decoded length of the record actually being
/// published. A quote is a fixed-price contract for a specific record size, and
/// the on-chain fee scales with the record bytes, so a record larger than the
/// quote was priced for is refused ([`ConsumeRejection::RecordTooLarge`]) before
/// any debit — otherwise an account could quote one byte and publish a full
/// record at the one-byte price while the operator's wallet funds the real fee.
/// A record smaller than quoted is accepted: the quote's price stands and the
/// account simply does not get a refund of the difference.
///
/// The publish charge is the network fee and the service fee on it. Storage is charged at
/// upload with its own service fee, so the quote's `storage_usd_micros` is never debited
/// here even though the wire total includes it. A publish that fails for good gives back
/// what this debit took; the storage charge is sunk once the bytes are written.
///
/// IDEMPOTENCY. A retry that finds the quote already consumed for THIS record
/// returns [`ConsumeOutcome::AlreadyConsumed`] without a second debit; the ledger
/// entry's `(kind, ref)` uniqueness backs the guarantee even under a concurrent
/// double-submit.
pub async fn consume_quote(
    pool: &sqlx::PgPool,
    quote_id: Uuid,
    account_id: Uuid,
    poe_record_id: Uuid,
    actual_record_bytes: u32,
    request_id: Option<Uuid>,
) -> Result<ConsumeOutcome> {
    let mut txn = pool.begin().await?;
    let outcome = consume_quote_in_tx(
        &mut txn,
        quote_id,
        account_id,
        poe_record_id,
        actual_record_bytes,
        request_id,
    )
    .await?;
    // Only a Consumed outcome made writes worth committing; a rejection left the
    // transaction with no debit and is rolled back by dropping it. AlreadyConsumed
    // made no write either, but committing an empty transaction is harmless.
    match &outcome {
        ConsumeOutcome::Consumed { .. } | ConsumeOutcome::AlreadyConsumed => {
            txn.commit().await?;
        }
        ConsumeOutcome::Rejected(_) => {
            txn.rollback().await?;
        }
    }
    Ok(outcome)
}

/// Consume a quote inside the CALLER's transaction, composing the debit with the
/// caller's other writes (the `poe_record` insert, the submit-job enqueue, and
/// the subject event) so the whole publish commits or rolls back as one unit.
///
/// This is the data-plane publish path's primitive: the route opens one
/// transaction, inserts the record, calls this to lock the quote and apply the
/// debit, enqueues the submit job and appends the `submitting` subject event on
/// the SAME transaction, and commits. Because everything is one transaction the
/// debit and the enqueued submit can never diverge: a publish is charged exactly
/// once and its submit job is enqueued exactly once (invariant: exactly-once
/// publish). The debit is network plus service only; storage is charged at upload
/// against the funding source, so it is never part of this transaction.
///
/// Unlike [`consume_quote`] this does NOT commit or roll back: the caller owns
/// the transaction's fate. A [`ConsumeOutcome::Rejected`] leaves the caller's
/// transaction in a state the caller must roll back (this function performed no
/// debit, but the caller may have already inserted the record row).
///
/// `actual_record_bytes` is the decoded length of the record actually being
/// published. The quote's stored `record_bytes` is the size it was priced for,
/// and the on-chain fee scales with the record bytes, so a record larger than the
/// quote was priced for is refused ([`ConsumeRejection::RecordTooLarge`]) under
/// the row lock, before the affordability check and before any write. This is the
/// single chokepoint every publish path passes through, so no caller can pay a
/// small-record price for a large record.
///
/// IDEMPOTENCY. A retry that finds the quote already consumed for THIS record
/// returns [`ConsumeOutcome::AlreadyConsumed`] without a second debit; the ledger
/// entry's `(kind, ref)` uniqueness backs the guarantee even under a concurrent
/// double-submit. The size check sits AFTER the idempotent-retry branch, so a
/// retry of an already-consumed quote is honoured without re-deciding the size.
pub async fn consume_quote_in_tx(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    quote_id: Uuid,
    account_id: Uuid,
    poe_record_id: Uuid,
    actual_record_bytes: u32,
    request_id: Option<Uuid>,
) -> Result<ConsumeOutcome> {
    // Lock the quote for the duration of the transaction. Two consumers of the
    // same quote serialise here: the first to acquire the lock flips it consumed,
    // and the second wakes to find it no longer pending. The quoted record_bytes
    // is read under the lock too, so the size contract is enforced atomically with
    // the debit.
    let locked: Option<LockedQuote> = sqlx::query_as(
        "SELECT status, record_bytes, network_usd_micros, service_usd_micros, \
                expires_at <= now() AS expired, poe_record_id \
         FROM cw_core.publish_quote WHERE id = $1 AND account_id = $2 FOR UPDATE",
    )
    .bind(quote_id)
    .bind(account_id)
    .fetch_optional(&mut **txn)
    .await?;

    let Some(quote) = locked else {
        return Ok(ConsumeOutcome::Rejected(ConsumeRejection::NotFound));
    };

    if quote.status != "pending" {
        // A consumed quote bound to THIS record is the idempotent retry; any other
        // non-pending state (consumed for another record, or already expired) is a
        // plain rejection.
        if quote.status == "consumed" && quote.poe_record_id == Some(poe_record_id) {
            return Ok(ConsumeOutcome::AlreadyConsumed);
        }
        return Ok(ConsumeOutcome::Rejected(ConsumeRejection::NotPending));
    }

    if quote.expired {
        return Ok(ConsumeOutcome::Rejected(ConsumeRejection::Expired));
    }

    // Enforce the fixed-price contract: the record actually being published must
    // be no larger than the size the quote was priced for. A larger record would
    // meter a larger on-chain fee than the quote charged, so the operator's wallet
    // would silently fund the difference. Refuse it before the affordability check
    // and before any write; a smaller record is fine (the quoted price stands).
    let quoted_bytes = quote.quoted_record_bytes()?;
    if actual_record_bytes > quoted_bytes {
        return Ok(ConsumeOutcome::Rejected(ConsumeRejection::RecordTooLarge {
            actual_bytes: actual_record_bytes,
            quoted_bytes,
        }));
    }

    // Publish charges network plus service only. Storage is reserved and charged
    // at upload against the funding source, so it never lands on this debit even
    // though the quote's wire total still includes it.
    let publish_charge_micros = quote.publish_charge_micros()?;

    // Lock the balance row (when one exists) so a concurrent consume of a
    // DIFFERENT quote for the same account cannot interleave between this
    // affordability check and the debit. A missing row reads as a zero balance.
    let balance_micros: i64 = sqlx::query_scalar(
        "SELECT balance_micros FROM cw_core.balance WHERE account_id = $1 FOR UPDATE",
    )
    .bind(account_id)
    .fetch_optional(&mut **txn)
    .await?
    .unwrap_or(0);

    if balance_micros < publish_charge_micros {
        // Affordability fails: the caller must roll back, leaving NOTHING (no
        // ledger row, quote still pending). The gate is against the publish
        // charge (network+service), not the wire total, since storage is settled
        // separately at upload. The observed balance and the uncovered charge
        // ride the rejection so the 402 problem can report the shortfall.
        return Ok(ConsumeOutcome::Rejected(
            ConsumeRejection::InsufficientFunds {
                balance_micros,
                required_micros: publish_charge_micros,
            },
        ));
    }

    // Insert the signed-negative publish debit on the SAME transaction, idempotent
    // on the record id and stamped with the quote it consumed. The balance_apply
    // trigger applies it and enforces non-negativity; the affordability check
    // above guarantees the entry will not overdraw.
    let entry = LedgerEntry {
        account_id,
        kind: "poe_publish".to_string(),
        amount_micros: -publish_charge_micros,
        r#ref: Some(poe_record_id.to_string()),
        quote_id: Some(quote_id),
        metadata: serde_json::json!({}),
        request_id,
    };
    let outcome = journal::insert_ledger_entry(&mut **txn, &entry).await?;
    debug_assert_eq!(
        outcome,
        InsertOutcome::Inserted,
        "a pending quote's debit is the first for its record"
    );

    // Flip the quote consumed and bind it to the record, still inside the lock.
    sqlx::query(
        "UPDATE cw_core.publish_quote \
         SET status = 'consumed', consumed_at = now(), poe_record_id = $2 \
         WHERE id = $1",
    )
    .bind(quote_id)
    .bind(poe_record_id)
    .execute(&mut **txn)
    .await?;

    let new_balance = balance_micros - publish_charge_micros;
    Ok(ConsumeOutcome::Consumed {
        balance_micros: new_balance,
    })
}

/// The quote fields locked for a consume.
///
/// `network_usd_micros + service_usd_micros` is what publish actually charges:
/// storage is charged separately at upload, against the funding source, so the
/// quote's `storage_usd_micros` is a forecast that publish never debits. The
/// `total_usd_micros` on the row stays network+storage+service (the wire total
/// the breakdown sums to) but is not the publish charge. `record_bytes` is the
/// size the quote was priced for, enforced against the record actually published.
#[derive(sqlx::FromRow)]
struct LockedQuote {
    status: String,
    record_bytes: i32,
    network_usd_micros: i64,
    service_usd_micros: i64,
    expired: bool,
    poe_record_id: Option<Uuid>,
}

impl LockedQuote {
    /// The amount publish debits: network plus service only. Storage is settled at
    /// upload time against the funding source, so it is never part of the publish
    /// charge even though the quote's wire total still includes it.
    fn publish_charge_micros(&self) -> Result<i64> {
        self.network_usd_micros
            .checked_add(self.service_usd_micros)
            .ok_or_else(|| Error::Config("publish charge overflows i64".into()))
    }

    /// The record size, in bytes, the quote was priced for. The column is a
    /// non-negative `int4` (it was written from a `u32`), so it narrows to `u32`;
    /// a negative value would mean a corrupt row and surfaces as a config error
    /// rather than a silent wraparound.
    fn quoted_record_bytes(&self) -> Result<u32> {
        u32::try_from(self.record_bytes)
            .map_err(|_| Error::Config("quote record_bytes is negative".into()))
    }
}

/// Delete the quotes nobody spent, `days` after they lapsed. A spent one says what the
/// account was charged for, and stays.
pub async fn prune_unspent(pool: &sqlx::PgPool, days: i32) -> Result<u64> {
    let pruned = sqlx::query(
        "DELETE FROM cw_core.publish_quote \
          WHERE status = 'pending' AND expires_at < now() - make_interval(days => $1)",
    )
    .bind(days)
    .execute(pool)
    .await?;
    Ok(pruned.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_amount_is_the_total_as_a_decimal_string() {
        let quote = Quote {
            id: Uuid::nil(),
            account_id: Uuid::nil(),
            total_usd_micros: 1_500_000,
            network_usd_micros: 1_000_000,
            storage_usd_micros: 0,
            service_usd_micros: 500_000,
            margin_pct: Decimal::new(50, 2),
            fx_age_seconds: 42,
            issued_at: Utc::now(),
            expires_at: Utc::now(),
        };
        assert_eq!(quote.wire_amount(), "1500000");
        assert_eq!(quote.wire_currency(), "USD");
    }

    #[test]
    fn max_quotable_record_stays_under_the_cardano_tx_size_cap() {
        // The quote-time record ceiling is a payload bound, and the assembled
        // transaction (body + witness set + per-chunk metadata framing) is always
        // larger than the record. The cap must leave room for that overhead under
        // the 16,384-byte protocol maximum a Cardano transaction is metered
        // against, so a quotable record always has headroom to assemble and submit.
        // Checked at compile time so a future cap bump that breaches the budget
        // fails the build, not just a test run.
        const CARDANO_MAX_TX_SIZE: u32 = 16_384;
        // The overhead is dominated by ~2 framing bytes per 64-byte metadata chunk
        // plus a fixed body/witness cost; require the cap to leave at least that
        // much headroom so the assembled transaction cannot breach the maximum.
        const CHUNK_FRAMING: u32 = MAX_QUOTE_RECORD_BYTES.div_ceil(64) * 2;
        const _: () = assert!(
            MAX_QUOTE_RECORD_BYTES + CHUNK_FRAMING < CARDANO_MAX_TX_SIZE,
            "the cap plus per-chunk metadata framing must stay under the tx maximum"
        );
    }
}
