//! The upload-attempt state machine: the durable reservation that makes a storage upload
//! crash-deterministic and exactly-once-charged.
//!
//! An upload is a three-phase saga. One within the free window goes through it too, with
//! nothing held and nothing charged. The route signs the ANS-104 data item once
//! (the randomised RSA-PSS signature, and therefore the item id, is fixed from
//! here), then:
//!
//!   1. [`reserve_attempt`] writes the `reserved` attempt row AND the user's USD
//!      hold AND the operator's believed winc charge in one transaction, BEFORE the
//!      provider is paid. A second concurrent request for the same logical upload
//!      (`account_id, backend, sha256`) loses the partial-unique insert and instead
//!      ATTACHES to the existing live attempt: no second hold, signature, or charge.
//!   2. [`PostLease`](crate::storage::PostLease) fences the send: of the live handler
//!      and the recovery sweep, one at a time sends a `reserved` attempt's content.
//!   3. [`commit_attempt`] (the provider stored it) or a release (it did not, and will
//!      not) settles the attempt with a compare-and-set on `state`, so the live handler
//!      and the recovery sweep can never both settle one attempt: the CAS has one
//!      winner, and the loser performs no ledger side effect. A release also needs that
//!      nobody else is sending the content: it would return the money for something being
//!      stored right now.
//!
//! Every ledger row the saga writes keys its `ref` on the attempt id, so the hold,
//! its release, the final charge, and any refund all correlate on one stable key
//! and a retried settlement is an idempotent no-op rather than a double charge.
//!
//! The content payload is NEVER stored here. The recovery artifact is the bounded
//! signed envelope on the row plus the durable staged file `staged_path` points at;
//! the route promotes that file off the auto-delete guard before [`reserve_attempt`]
//! and deletes it on settlement.

use std::time::Duration;

use rust_decimal::Decimal;
use serde_json::json;
use uuid::Uuid;

use crate::ledger::charge::Charge;
use crate::ledger::journal::{insert_ledger_entry, LedgerEntry, ACCOUNT_SUBJECT_KIND};
use crate::storage::backend::{CreditCost, StorageReceipt};
use crate::storage::credit::{insert_credit_entry, CreditEntry, CreditKind};
use crate::storage::persist::{lookup_receipt, PersistedUpload};
use crate::storage::send::PostLease;
use crate::storage::session::CompletionClaim;
use crate::{Error, Result};

/// A test-only interleaving gate for the lost-slot window of [`reserve_attempt`].
///
/// The window under test — the loser's insert conflicts against a live winner,
/// then the winner settles BEFORE the loser's attach read — spans microseconds,
/// so a test that merely races two tasks and hopes the scheduler produces it is
/// a timing lottery (it reliably misses on a loaded few-core CI runner). A test
/// arms the gate for one content digest instead; the reserve loop then parks in
/// the window and hands control to the test, which settles the winner and
/// releases the loser, making the interleaving a certainty rather than a hope.
///
/// Armed gates are keyed by digest so concurrent tests in one process cannot
/// interfere, and each gate fires exactly once. The module is compiled out of
/// production builds.
#[cfg(any(test, feature = "testsupport"))]
pub mod race_window {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    use tokio::sync::oneshot;

    struct Gate {
        entered_tx: oneshot::Sender<()>,
        release_rx: oneshot::Receiver<()>,
    }

    fn gates() -> &'static Mutex<HashMap<[u8; 32], Gate>> {
        static GATES: OnceLock<Mutex<HashMap<[u8; 32], Gate>>> = OnceLock::new();
        GATES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// The test's side of an armed gate.
    pub struct WindowHandle {
        entered_rx: oneshot::Receiver<()>,
        release_tx: oneshot::Sender<()>,
    }

    impl WindowHandle {
        /// Wait until a loser reserve for the armed digest is parked inside the
        /// lost-slot window (its insert conflicted; its attach read has not run).
        pub async fn entered(&mut self) {
            (&mut self.entered_rx)
                .await
                .expect("the armed reserve dropped before reaching the window");
        }

        /// Release the parked reserve to run its attach read.
        pub fn release(self) {
            let _ = self.release_tx.send(());
        }
    }

    /// Arm the window for one content digest. The next lost-slot reserve for
    /// that digest parks in the window until [`WindowHandle::release`].
    pub fn arm(sha256: [u8; 32]) -> WindowHandle {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let prior = gates().lock().expect("race-window registry").insert(
            sha256,
            Gate {
                entered_tx,
                release_rx,
            },
        );
        assert!(prior.is_none(), "digest already armed");
        WindowHandle {
            entered_rx,
            release_tx,
        }
    }

    /// Called by the reserve loop inside the lost-slot window. A no-op unless a
    /// test armed this digest; an armed gate is consumed by its first hit.
    pub(super) async fn pause_if_armed(sha256: &[u8; 32]) {
        let gate = gates().lock().expect("race-window registry").remove(sha256);
        if let Some(gate) = gate {
            let _ = gate.entered_tx.send(());
            let _ = gate.release_rx.await;
        }
    }
}

/// The client-facing event of an upload that ended without being stored after its request had
/// been answered: the recovery sweep gave it up or an operator closed it. It rides the owning
/// account's subject, for the upload predates any PoE record. Its SSE projection has a name
/// of its own, so a client tells it apart from an ordinary balance change.
pub const STORAGE_UPLOAD_FAILED_EVENT: &str = "storage.upload.failed";

/// The state an attempt is in. `reserved` is the only mutable state; `committed`
/// and `released` are terminal and have no outgoing transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptState {
    /// The hold is placed; the provider write may or may not have happened.
    Reserved,
    /// The provider accepted the bytes; the receipt and the final debit landed.
    Committed,
    /// The provider write was never confirmed; the hold was released, no charge.
    Released,
}

impl AttemptState {
    /// The stable string stored in `storage_upload_attempt.state`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            AttemptState::Reserved => "reserved",
            AttemptState::Committed => "committed",
            AttemptState::Released => "released",
        }
    }

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "reserved" => Ok(AttemptState::Reserved),
            "committed" => Ok(AttemptState::Committed),
            "released" => Ok(AttemptState::Released),
            other => Err(Error::Config(format!("unknown attempt state {other:?}"))),
        }
    }
}

/// Why a `released` attempt failed, the cause the poll route and the terminal
/// upload-failed event both report. The wire spelling matches the
/// `storage_upload_attempt.release_reason` CHECK exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseReason {
    /// The upload reached the provider and was definitively refused (a 402, or a
    /// build/transport fault before any bytes were sent). The bytes never landed
    /// and the client may retry the same content.
    ProviderRejected,
    /// The recovery sweep found the provider does not hold the data item AND the
    /// durable staged content did not survive, so the body cannot be reconstructed.
    /// The client MUST re-upload the original bytes.
    UnrecoverableStagedContentLost,
    /// No send went through in all the tries an upload gets. The provider does not hold the
    /// bytes, and the client may upload the same content again.
    SendsExhausted,
    /// An operator closed the upload. The client may upload the same content again.
    ClosedByOperator,
}

impl ReleaseReason {
    /// The stable string stored in `storage_upload_attempt.release_reason`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ReleaseReason::ProviderRejected => "provider_rejected",
            ReleaseReason::UnrecoverableStagedContentLost => "unrecoverable_staged_content_lost",
            ReleaseReason::SendsExhausted => "sends_exhausted",
            ReleaseReason::ClosedByOperator => "closed_by_operator",
        }
    }

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "provider_rejected" => Ok(ReleaseReason::ProviderRejected),
            "unrecoverable_staged_content_lost" => {
                Ok(ReleaseReason::UnrecoverableStagedContentLost)
            }
            "sends_exhausted" => Ok(ReleaseReason::SendsExhausted),
            "closed_by_operator" => Ok(ReleaseReason::ClosedByOperator),
            other => Err(Error::Config(format!(
                "unknown attempt release reason {other:?}"
            ))),
        }
    }
}

/// The attempt row as the poll route and the recovery sweep read it.
///
/// The envelope columns (`data_item_signature`/`_anchor`/`_tag_bytes`) and the
/// `staged_path` are not carried here: a reader that needs them (the recovery
/// sweep) reads them separately, and the poll route does not. This shape is exactly
/// the poll contract plus the keys a settler needs.
#[derive(Debug, Clone)]
pub struct Attempt {
    /// The attempt id (the ledger correlation key and the poll path segment).
    pub id: Uuid,
    /// The owning account.
    pub account_id: Uuid,
    /// The funding source the charge drew.
    pub funding_source_id: Uuid,
    /// The persisted backend identifier.
    pub backend: String,
    /// The content digest.
    pub sha256: [u8; 32],
    /// The content byte count.
    pub bytes: u64,
    /// The chargeable bytes (netted of the free window).
    pub chargeable_bytes: u64,
    /// The user-facing USD charge held for this upload at reserve time (the estimate
    /// the hold covers). This is what the attempt MIGHT cost, not what it cost.
    pub charged_usd_micros: i64,
    /// The USD the settlement ACTUALLY debited: `Some(charged_usd_micros)` for a
    /// fresh committed receipt, `Some(0)` for a deduped commit or a release, and
    /// `None` while the attempt is still `reserved` (no settlement has run). The poll
    /// route reports this so a deduped upload never claims a charge it did not make.
    pub settled_charge_usd_micros: Option<i64>,
    /// The data-item id stamped from the one signing.
    pub data_item_id: String,
    /// The lifecycle state.
    pub state: AttemptState,
    /// Why the attempt was released, set only in the `released` state.
    pub release_reason: Option<ReleaseReason>,
    /// When the content is due to be sent again, after a send that ended without a clear
    /// answer.
    pub next_send_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl Attempt {
    /// The content digest as lowercase hex.
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }
}

/// The columns an attempt row reads back.
#[derive(sqlx::FromRow)]
struct AttemptRow {
    id: Uuid,
    account_id: Uuid,
    funding_source_id: Uuid,
    backend: String,
    sha256: Vec<u8>,
    bytes: i64,
    chargeable_bytes: i64,
    charged_usd_micros: i64,
    settled_charge_usd_micros: Option<i64>,
    data_item_id: String,
    state: String,
    release_reason: Option<String>,
    next_send_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl AttemptRow {
    fn into_attempt(self) -> Result<Attempt> {
        let sha256: [u8; 32] = self
            .sha256
            .as_slice()
            .try_into()
            .map_err(|_| Error::Config("attempt sha256 is not 32 bytes".into()))?;
        let bytes = u64::try_from(self.bytes)
            .map_err(|_| Error::Config("attempt byte count is negative".into()))?;
        let chargeable_bytes = u64::try_from(self.chargeable_bytes)
            .map_err(|_| Error::Config("attempt chargeable bytes is negative".into()))?;
        let release_reason = self
            .release_reason
            .as_deref()
            .map(ReleaseReason::from_str)
            .transpose()?;
        Ok(Attempt {
            id: self.id,
            account_id: self.account_id,
            funding_source_id: self.funding_source_id,
            backend: self.backend,
            sha256,
            bytes,
            chargeable_bytes,
            charged_usd_micros: self.charged_usd_micros,
            settled_charge_usd_micros: self.settled_charge_usd_micros,
            data_item_id: self.data_item_id,
            state: AttemptState::from_str(&self.state)?,
            release_reason,
            next_send_at: self.next_send_at,
        })
    }
}

/// Everything the route stamps onto a fresh reservation: the identity, the priced
/// charge, and the bounded signed envelope it produced from the single signing.
pub struct ReserveSpec<'a> {
    /// The attempt id. Minted by the route BEFORE promotion so the durable staged
    /// file is named by the same id the attempt row carries: the recovery sweep, the
    /// orphan janitor, and operator debugging all read one id, never two. On a lost
    /// live-slot race this row is never inserted (the caller attaches to the winner),
    /// so the id is simply discarded along with the wasted signature and staged file.
    pub id: Uuid,
    /// The owning account.
    pub account_id: Uuid,
    /// The account's owning operator.
    pub operator_id: Uuid,
    /// The funding source the charge draws.
    pub funding_source_id: Uuid,
    /// The persisted backend identifier.
    pub backend: &'a str,
    /// The content digest.
    pub sha256: [u8; 32],
    /// The content byte count.
    pub bytes: u64,
    /// The chargeable bytes (netted of the free window).
    pub chargeable_bytes: u64,
    /// The deterministic user-facing storage charge, zero within the free window.
    pub charge: Charge,
    /// The markup the charge was priced with, as a fraction.
    pub margin_pct: Decimal,
    /// The operator's believed winc consumption, held against the funding source
    /// until the receipt names the real one.
    pub credit_cost: CreditCost,
    /// The data-item id (SHA-256 of the signature).
    pub data_item_id: &'a str,
    /// The signature bytes (RSA-4096 = 512 bytes).
    pub data_item_signature: &'a [u8],
    /// The optional 32-byte anchor.
    pub data_item_anchor: Option<&'a [u8]>,
    /// The serialised tag block (<= 4096 bytes).
    pub data_item_tag_bytes: &'a [u8],
    /// The durable staged content path the recovery sweep re-POSTs from.
    pub staged_path: &'a str,
    /// The originating request id, stamped on the ledger entries for tracing.
    pub request_id: Option<Uuid>,
    /// The upload session the content came through. The reservation points it at the attempt.
    pub session: Option<CompletionClaim>,
    /// How long the lease on sending the content lasts unless renewed.
    pub lease_ttl: Duration,
}

/// The result of trying to reserve the live slot for a logical upload.
#[derive(Debug)]
pub enum ReserveOutcome {
    /// This request won the live-slot race: the attempt is its own to send, and it has held
    /// the lease on that since the row exists. So nobody judges the content lost while it is
    /// being moved into place, and nothing that can fail lies in between.
    Claimed(PostLease),
    /// A concurrent request already owns the live slot for this logical upload; this
    /// request ATTACHED to it. The carried attempt is the winner's: a `reserved`
    /// one is still in flight (the caller returns the `accepted` disposition). No
    /// second hold, signature, or charge was taken.
    Attached(Attempt),
    /// These exact bytes have been stored for this account on this backend since the caller
    /// looked, so the prior receipt satisfies the upload. The caller returns it as a dedup
    /// hit; nothing was held or charged.
    Deduplicated(PersistedUpload),
    /// Affordability failed under the locked balance: the reservation was rolled
    /// back, nothing was held, the provider is never paid. The caller returns 402
    /// with the balance it was refused at.
    InsufficientFunds { balance_micros: i64 },
    /// The credit of the funding source does not cover the content any more: other uploads
    /// have taken it since the caller looked. Nothing was held.
    InsufficientCredit,
    /// The funding source was drained since the caller was entitled to it. Nothing was held;
    /// another source may serve the caller by now.
    SourceNotActive,
    /// The session the content came through is no longer the caller's to complete, or is
    /// gone. Nothing was held.
    SessionTakenOver,
}

/// Reserve the live slot for a logical upload, placing the USD hold and the
/// believed winc charge in one transaction, before the provider is paid.
///
/// The insert is the authoritative claim: `ON CONFLICT (account_id, backend,
/// sha256) WHERE state='reserved' DO NOTHING`, so a concurrent contender that
/// already minted the live attempt makes this insert return no row, and the caller
/// ATTACHES to the winner instead of taking a second hold. When the insert wins, the
/// same transaction locks the account balance `FOR UPDATE`, refuses if the hold
/// would overdraw (rolling back so nothing is reserved), then writes the
/// `storage_hold` USD debit and the `storage_credit_ledger` `charge`. The lock order
/// is attempt insert -> balance `FOR UPDATE` -> `balance_ledger` -> the winc journal,
/// matching the wallet side's discipline so two storage transactions never deadlock.
///
/// A contender that has settled in the meantime does not make this an error. Its slot is
/// free, so the claim is tried again; and when it has stored the bytes, its receipt is found
/// in the transaction of the claim and answers the upload ([`ReserveOutcome::Deduplicated`]).
pub async fn reserve_attempt(
    pool: &sqlx::PgPool,
    spec: &ReserveSpec<'_>,
) -> Result<ReserveOutcome> {
    // The route minted the id and named the durable staged file by it, so the row
    // and its content file share one id. A lost live-slot race discards this id.
    let id = spec.id;
    let bytes_i64 = i64::try_from(spec.bytes)
        .map_err(|_| Error::Config("upload byte count overflows i64".into()))?;
    let chargeable_i64 = i64::try_from(spec.chargeable_bytes)
        .map_err(|_| Error::Config("chargeable byte count overflows i64".into()))?;
    let charged_usd_micros = spec.charge.total_usd_micros();

    loop {
        let lease = PostLease::new(pool, id, spec.lease_ttl);
        let mut txn = pool.begin().await?;

        // The authoritative live-slot claim. A losing insert (a concurrent contender
        // already holds the live slot) returns no row; the winner gets its id back.
        let inserted: Option<(Uuid,)> = sqlx::query_as(
            "INSERT INTO cw_core.storage_upload_attempt \
               (id, account_id, operator_id, funding_source_id, backend, sha256, bytes, \
                chargeable_bytes, charged_usd_micros, service_usd_micros, margin_pct, \
                estimated_winc, data_item_id, data_item_signature, data_item_anchor, \
                data_item_tag_bytes, staged_path, state, upload_claim_token, \
                upload_claim_expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
                     'reserved', $18, now() + make_interval(secs => $19)) \
             ON CONFLICT (account_id, backend, sha256) WHERE state = 'reserved' DO NOTHING \
             RETURNING id",
        )
        .bind(id)
        .bind(spec.account_id)
        .bind(spec.operator_id)
        .bind(spec.funding_source_id)
        .bind(spec.backend)
        .bind(spec.sha256.as_slice())
        .bind(bytes_i64)
        .bind(chargeable_i64)
        .bind(charged_usd_micros)
        .bind(spec.charge.service_usd_micros)
        .bind(spec.margin_pct)
        .bind(spec.credit_cost.winc)
        .bind(spec.data_item_id)
        .bind(spec.data_item_signature)
        .bind(spec.data_item_anchor)
        .bind(spec.data_item_tag_bytes)
        .bind(spec.staged_path)
        .bind(lease.token())
        .bind(spec.lease_ttl.as_secs_f64())
        .fetch_optional(&mut *txn)
        .await?;

        let Some((attempt_id,)) = inserted else {
            // Lost the race: a contender already holds the live slot. Roll back this
            // empty transaction and attach to the winner's attempt by the
            // logical-upload key.
            txn.rollback().await?;
            #[cfg(any(test, feature = "testsupport"))]
            race_window::pause_if_armed(&spec.sha256).await;
            if let Some(winner) =
                load_live_attempt(pool, spec.account_id, spec.backend, &spec.sha256).await?
            {
                return Ok(ReserveOutcome::Attached(winner));
            }

            // The winner settled between our conflict and this read, so the slot is free.
            continue;
        };

        // The slot keeps other live attempts out, not one that has committed: it stored these
        // bytes since the caller looked. Judged before the attempt exists for anyone else,
        // because whoever takes over an attempt sends it.
        let stored = lookup_receipt(&mut *txn, spec.account_id, spec.backend, &spec.sha256).await?;
        if let Some(receipt) = stored {
            txn.rollback().await?;
            return Ok(ReserveOutcome::Deduplicated(receipt));
        }

        // The lock makes a drain wait for this reservation, or this reservation see it: the
        // operator counts on nothing new being charged to a drained source.
        let active: bool = sqlx::query_scalar(
            "SELECT status = 'active' FROM cw_core.storage_funding_source \
             WHERE id = $1 FOR SHARE",
        )
        .bind(spec.funding_source_id)
        .fetch_one(&mut *txn)
        .await?;
        if !active {
            txn.rollback().await?;
            return Ok(ReserveOutcome::SourceNotActive);
        }

        // Won the slot. Lock the account balance so a concurrent consume/charge
        // cannot interleave between this affordability check and the hold debit.
        let balance_micros: i64 = sqlx::query_scalar(
            "SELECT balance_micros FROM cw_core.balance WHERE account_id = $1 FOR UPDATE",
        )
        .bind(spec.account_id)
        .fetch_optional(&mut *txn)
        .await?
        .unwrap_or(0);

        // An upload that costs nothing is not refused for what the account owes otherwise.
        if charged_usd_micros > 0 && balance_micros < charged_usd_micros {
            // The hold would overdraw. Roll back so the claimed live slot is freed,
            // the staged file is dropped by the caller, and the provider is never
            // paid.
            txn.rollback().await?;
            return Ok(ReserveOutcome::InsufficientFunds { balance_micros });
        }

        // The USD hold: a signed-negative, non-overdrawing reservation keyed on the
        // attempt id. Its later release carries the same magnitude, so the
        // hold/release pair nets to zero and a retry is an idempotent no-op.
        let hold = json!({ "chargeable_bytes": chargeable_i64 });
        move_usd(
            &mut txn,
            "storage_hold",
            spec.account_id,
            attempt_id,
            -charged_usd_micros,
            hold,
            spec.request_id,
        )
        .await?;

        // The operator's believed winc charge, in the same transaction. The
        // reconcile cron corrects any drift against the actual provider balance.
        if !spec.credit_cost.winc.is_zero() {
            let winc_charge = CreditEntry {
                funding_source_id: spec.funding_source_id,
                kind: CreditKind::Charge,
                winc_delta: -spec.credit_cost.winc,
                r#ref: Some(attempt_id.to_string()),
            };
            insert_credit_entry(&mut *txn, &winc_charge).await?;
            // The entry has locked the balance, so uploads that found the same credit free
            // are looked at one after the other here.
            let left: Decimal = sqlx::query_scalar(
                "SELECT winc_balance FROM cw_core.storage_credit WHERE funding_source_id = $1",
            )
            .bind(spec.funding_source_id)
            .fetch_one(&mut *txn)
            .await?;
            if spec.credit_cost.floor.is_some_and(|floor| left < floor) {
                txn.rollback().await?;
                return Ok(ReserveOutcome::InsufficientCredit);
            }
        }

        // In the same transaction: from here on the session's upload is the attempt's to
        // finish, and whoever asks about the session has to be told so.
        if let Some(claim) = &spec.session {
            let linked = sqlx::query(
                "UPDATE cw_core.storage_upload_session SET attempt_id = $3 \
                  WHERE id = $1 AND completion_token = $2 AND state = 'assembling'",
            )
            .bind(claim.session_id)
            .bind(claim.token)
            .bind(attempt_id)
            .execute(&mut *txn)
            .await?
            .rows_affected();
            if linked == 0 {
                txn.rollback().await?;
                return Ok(ReserveOutcome::SessionTakenOver);
            }
        }

        txn.commit().await?;
        return Ok(ReserveOutcome::Claimed(lease));
    }
}

/// Journal one of the USD movements of an attempt, keyed on its id. Nothing is journalled for
/// an upload that costs nothing.
async fn move_usd(
    tx: &mut sqlx::PgConnection,
    kind: &str,
    account_id: Uuid,
    attempt_id: Uuid,
    amount_micros: i64,
    metadata: serde_json::Value,
    request_id: Option<Uuid>,
) -> Result<()> {
    if amount_micros != 0 {
        let entry = LedgerEntry {
            account_id,
            kind: kind.to_string(),
            amount_micros,
            r#ref: Some(attempt_id.to_string()),
            quote_id: None,
            metadata,
            request_id,
        };
        insert_ledger_entry(tx, &entry).await?;
    }
    Ok(())
}

/// The outcome of a settlement compare-and-set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettleOutcome {
    /// This caller won the CAS and performed the settlement side effects. Carries
    /// the USD ACTUALLY debited by this settlement, so the route and poll responses
    /// report the real charge rather than the reserve-time estimate: the held amount
    /// for a fresh committed receipt, and `0` for a deduped commit (the bytes were
    /// already stored).
    Settled { charged_usd_micros: i64 },
    /// The attempt was no longer `reserved` (another settler won the CAS first);
    /// this caller did nothing.
    AlreadySettled,
}

/// Commit a `reserved` attempt on a provider 2xx: flip it `committed`, write the
/// receipt, release the hold, and — only when the receipt actually inserts — charge
/// the final storage debit, all in one transaction guarded by the compare-and-set on
/// `state`.
///
/// The CAS (`WHERE state='reserved' RETURNING`) is the serialization point: only one
/// contender (the live handler or the recovery sweep) wins it, and the loser returns
/// [`SettleOutcome::AlreadySettled`] without touching the ledger.
///
/// The final `storage_upload` debit is CONTINGENT on the receipt insert: the receipt
/// shares the committed dedup identity `(account_id, backend, sha256)` with the
/// live-attempt guard, so a settled attempt whose bytes another receipt already holds
/// for this account+backend deduplicates to no receipt row. In that case the user is
/// not charged again (a dedup-no-rebill). This makes "no charge without a receipt row" a structural
/// invariant rather than a hoped-for coincidence. When the receipt does insert, the
/// hold-release and the `storage_upload` debit key their `ref` on the attempt id, so
/// the hold/release pair nets to zero and the net effect is exactly one storage
/// charge; a retried commit collides on every `(kind, ref)` and is an idempotent
/// no-op.
pub async fn commit_attempt(
    pool: &sqlx::PgPool,
    attempt_id: Uuid,
    receipt: &StorageReceipt,
    request_id: Option<Uuid>,
) -> Result<SettleOutcome> {
    let mut txn = pool.begin().await?;

    // The compare-and-set. Nulls the envelope and the lease so the recovery
    // artifact is held only while genuinely in flight; returns the row only to the
    // single winner. The realized charge is stamped in THIS statement (the state
    // CHECK requires a non-null `settled_charge_usd_micros` the moment the attempt
    // leaves 'reserved'), provisionally to the held estimate for the common
    // fresh-receipt case; the dedup branch below overrides it to 0 if the receipt
    // deduplicated.
    let won: Option<SettleRow> = sqlx::query_as(
        "UPDATE cw_core.storage_upload_attempt \
            SET state = 'committed', \
                data_item_signature = NULL, data_item_anchor = NULL, \
                data_item_tag_bytes = NULL, staged_path = NULL, \
                upload_claim_token = NULL, upload_claim_expires_at = NULL, \
                settled_charge_usd_micros = charged_usd_micros, \
                settled_at = now() \
          WHERE id = $1 AND state = 'reserved' \
          RETURNING account_id, operator_id, funding_source_id, sha256, bytes, \
                    chargeable_bytes, charged_usd_micros, backend",
    )
    .bind(attempt_id)
    .fetch_optional(&mut *txn)
    .await?;

    let Some(row) = won else {
        // The sweep (or the live handler) already settled this attempt: the caller
        // reads back the receipt and returns ok. No ledger side effect.
        txn.rollback().await?;
        return Ok(SettleOutcome::AlreadySettled);
    };

    let sha256: [u8; 32] = row
        .sha256
        .as_slice()
        .try_into()
        .map_err(|_| Error::Config("committed attempt sha256 is not 32 bytes".into()))?;
    let bytes_i64 = row.bytes;

    // The receipt row, linked back to the attempt that paid for the bytes. The
    // RETURNING tells us whether this insert created the receipt or deduplicated
    // against an existing one for the same account+backend+content: a present id is a
    // fresh receipt to be charged, an absent id is a dedup that must NOT be charged.
    let receipt_inserted: Option<(Uuid,)> = sqlx::query_as(
        "INSERT INTO cw_core.storage_upload \
           (id, account_id, sha256, bytes, uri, data_item_id, raw_receipt, root_tx_id, backend, \
            attempt_id, funding_source_id, charged_operator_id, chargeable_bytes, charged_usd_micros) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
         ON CONFLICT (account_id, backend, sha256) WHERE account_id IS NOT NULL DO NOTHING \
         RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(row.account_id)
    .bind(sha256.as_slice())
    .bind(bytes_i64)
    .bind(&receipt.uri)
    .bind(&receipt.data_item_id)
    .bind(&receipt.raw_receipt)
    .bind(&receipt.root_tx_id)
    .bind(&row.backend)
    .bind(attempt_id)
    .bind(row.funding_source_id)
    .bind(row.operator_id)
    .bind(row.chargeable_bytes)
    .bind(row.charged_usd_micros)
    .fetch_optional(&mut *txn)
    .await?;

    // The hold is always released (the reservation is over either way). Whether the
    // user is charged is contingent on the receipt: a fresh receipt charges once, a
    // dedup-no-rebill does not.
    move_usd(
        &mut txn,
        "storage_hold_release",
        row.account_id,
        attempt_id,
        row.charged_usd_micros,
        json!({}),
        request_id,
    )
    .await?;

    let settled_charge = if receipt_inserted.is_some() {
        // Fresh receipt: apply the final storage debit. With the hold-release above
        // it nets to exactly one charge, both keyed on the attempt id. The CAS above
        // already stamped the realized charge as the held estimate, which is correct
        // for this branch, so no second stamp is needed.
        move_usd(
            &mut txn,
            "storage_upload",
            row.account_id,
            attempt_id,
            -row.charged_usd_micros,
            json!({ "chargeable_bytes": row.chargeable_bytes }),
            request_id,
        )
        .await?;
        row.charged_usd_micros
    } else {
        // Dedup-no-rebill: another receipt already holds these bytes for this
        // account+backend, so no charge is owed. The hold is released above; override the
        // provisional realized charge the CAS stamped down to 0, so the poll route
        // and the live response report no charge.
        stamp_settled_charge(&mut txn, attempt_id, 0).await?;
        0
    };
    match receipt.winc {
        // The provider took this much for the item, whoever is charged for the content.
        Some(winc) => {
            settle_winc(&mut txn, attempt_id, row.funding_source_id, winc).await?;
        }
        // Nothing says that the provider was paid for this item as well.
        None if receipt_inserted.is_none() => {
            refund_estimated_winc(&mut txn, attempt_id, row.funding_source_id).await?;
        }
        None => {}
    }

    txn.commit().await?;
    Ok(SettleOutcome::Settled {
        charged_usd_micros: settled_charge,
    })
}

/// Override the realized debit recorded on a settled attempt row. Used by the
/// dedup-no-rebill branch to correct the provisional estimate the settle CAS
/// stamped down to 0. Run inside the settling transaction so it commits with the
/// CAS, and only on an attempt that has already left 'reserved' (so the state CHECK
/// that requires a non-null realized charge is never momentarily violated).
async fn stamp_settled_charge(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    attempt_id: Uuid,
    settled_charge_usd_micros: i64,
) -> Result<()> {
    sqlx::query(
        "UPDATE cw_core.storage_upload_attempt \
            SET settled_charge_usd_micros = $2 \
          WHERE id = $1",
    )
    .bind(attempt_id)
    .bind(settled_charge_usd_micros)
    .execute(&mut **txn)
    .await?;
    Ok(())
}

/// Bring the believed winc charge appended at reserve time to what the provider took.
async fn settle_winc(
    txn: &mut sqlx::PgConnection,
    attempt_id: Uuid,
    funding_source_id: Uuid,
    winc: Decimal,
) -> Result<()> {
    let believed = estimated_winc(&mut *txn, attempt_id).await?;
    if believed != winc {
        let settlement = CreditEntry {
            funding_source_id,
            kind: CreditKind::Settlement,
            winc_delta: believed - winc,
            r#ref: Some(attempt_id.to_string()),
        };
        insert_credit_entry(&mut *txn, &settlement).await?;
    }
    Ok(())
}

async fn estimated_winc(txn: &mut sqlx::PgConnection, attempt_id: Uuid) -> Result<Decimal> {
    let winc = sqlx::query_scalar(
        "SELECT estimated_winc FROM cw_core.storage_upload_attempt WHERE id = $1",
    )
    .bind(attempt_id)
    .fetch_one(txn)
    .await?;
    Ok(winc)
}

/// Compensate the believed winc charge appended at reserve time, reading its exact
/// magnitude off the attempt row so the refund cancels the charge precisely.
///
/// Used by every settlement that does NOT bill the operator's credit: a released
/// attempt (the bytes never landed) and a committed-but-deduped attempt that no receipt
/// says was paid for. The reconcile cron remains
/// the authority on the real provider balance; this only undoes the believed hold.
async fn refund_estimated_winc(
    txn: &mut sqlx::PgConnection,
    attempt_id: Uuid,
    funding_source_id: Uuid,
) -> Result<()> {
    let estimated_winc = estimated_winc(&mut *txn, attempt_id).await?;
    if !estimated_winc.is_zero() {
        let winc_refund = CreditEntry {
            funding_source_id,
            kind: CreditKind::Refund,
            winc_delta: estimated_winc,
            r#ref: Some(attempt_id.to_string()),
        };
        insert_credit_entry(&mut *txn, &winc_refund).await?;
    }
    Ok(())
}

/// An attempt that ended without its content being stored.
#[derive(Debug)]
pub(super) struct ReleasedAttempt {
    id: Uuid,
    account_id: Uuid,
    sha256: Vec<u8>,
    bytes: i64,
    backend: String,
    reason: ReleaseReason,
    /// What was held for the upload and went back to the account.
    pub(super) returned_usd_micros: i64,
}

/// Release a `reserved` attempt within the caller's transaction: stamp the reason, return the
/// hold and compensate the believed winc charge. Returns `None`, with nothing changed, when
/// the attempt is settled or someone else is sending its content.
///
/// `lease` is the token of the lease the caller holds on sending. A caller that holds none
/// passes `None`, and then nobody may hold one: the content may be on its way to being
/// stored, and paid for.
///
/// As with [`commit_attempt`] the CAS is single-winner. Both ledger rows key on the attempt
/// id, so a retry is an idempotent no-op.
pub(super) async fn release_attempt(
    tx: &mut sqlx::PgConnection,
    attempt_id: Uuid,
    lease: Option<Uuid>,
    reason: ReleaseReason,
) -> Result<Option<ReleasedAttempt>> {
    // The CAS stamps the realized charge as 0 in the SAME statement that leaves
    // 'reserved' (a release never bills the user), so the state CHECK requiring a
    // non-null realized charge holds at the statement boundary.
    let won: Option<SettleRow> = sqlx::query_as(
        "UPDATE cw_core.storage_upload_attempt \
            SET state = 'released', release_reason = $3, \
                data_item_signature = NULL, data_item_anchor = NULL, \
                data_item_tag_bytes = NULL, staged_path = NULL, \
                upload_claim_token = NULL, upload_claim_expires_at = NULL, \
                settled_charge_usd_micros = 0, \
                settled_at = now() \
          WHERE id = $1 AND state = 'reserved' \
            AND (upload_claim_token IS NOT DISTINCT FROM $2 \
                 OR ($2 IS NULL AND upload_claim_expires_at < now())) \
          RETURNING account_id, operator_id, funding_source_id, sha256, bytes, \
                    chargeable_bytes, charged_usd_micros, backend",
    )
    .bind(attempt_id)
    .bind(lease)
    .bind(reason.as_str())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = won else {
        return Ok(None);
    };

    // The release magnitude equals the original hold, so the pair nets to zero.
    move_usd(
        &mut *tx,
        "storage_hold_release",
        row.account_id,
        attempt_id,
        row.charged_usd_micros,
        json!({ "release_reason": reason.as_str() }),
        None,
    )
    .await?;

    // Compensate the believed winc charge appended at reserve time; the reconcile
    // cron remains the authority on the real provider balance.
    refund_estimated_winc(&mut *tx, attempt_id, row.funding_source_id).await?;

    Ok(Some(ReleasedAttempt {
        id: attempt_id,
        account_id: row.account_id,
        sha256: row.sha256,
        bytes: row.bytes,
        backend: row.backend,
        reason,
        returned_usd_micros: row.charged_usd_micros,
    }))
}

/// Tell the account that an upload has ended without being stored, in the transaction that
/// released it. For a release nobody waits for an answer to; it carries what the client needs
/// to know which file to upload again.
pub(super) async fn announce_release(
    tx: &mut sqlx::PgConnection,
    released: &ReleasedAttempt,
) -> Result<()> {
    crate::events::append_subject_event(
        &mut *tx,
        ACCOUNT_SUBJECT_KIND,
        &released.account_id.to_string(),
        STORAGE_UPLOAD_FAILED_EVENT,
        &json!({
            "attempt_id": released.id,
            "sha256": hex::encode(&released.sha256),
            "bytes": released.bytes,
            "backend": released.backend,
            "reason": released.reason.as_str(),
        }),
    )
    .await?;
    Ok(())
}

/// The columns a settlement CAS returns to drive its ledger side effects.
#[derive(sqlx::FromRow)]
struct SettleRow {
    account_id: Uuid,
    operator_id: Uuid,
    funding_source_id: Uuid,
    sha256: Vec<u8>,
    bytes: i64,
    chargeable_bytes: i64,
    charged_usd_micros: i64,
    backend: String,
}

/// Load an attempt by id (the poll route's read).
pub async fn load_attempt(pool: &sqlx::PgPool, attempt_id: Uuid) -> Result<Option<Attempt>> {
    let row: Option<AttemptRow> = sqlx::query_as(
        "SELECT id, account_id, funding_source_id, backend, sha256, bytes, chargeable_bytes, \
                charged_usd_micros, settled_charge_usd_micros, data_item_id, state, release_reason, next_send_at \
         FROM cw_core.storage_upload_attempt WHERE id = $1",
    )
    .bind(attempt_id)
    .fetch_optional(pool)
    .await?;
    row.map(AttemptRow::into_attempt).transpose()
}

/// Load the live (`reserved`) attempt for a logical upload, if one exists.
///
/// The fast-path attach check the route runs before signing, and the attach reload
/// after a lost insert race. A `committed`/`released` attempt is not live (its slot
/// is freed), so this never returns one.
pub async fn load_live_attempt(
    pool: &sqlx::PgPool,
    account_id: Uuid,
    backend: &str,
    sha256: &[u8; 32],
) -> Result<Option<Attempt>> {
    let row: Option<AttemptRow> = sqlx::query_as(
        "SELECT id, account_id, funding_source_id, backend, sha256, bytes, chargeable_bytes, \
                charged_usd_micros, settled_charge_usd_micros, data_item_id, state, release_reason, next_send_at \
         FROM cw_core.storage_upload_attempt \
         WHERE account_id = $1 AND backend = $2 AND sha256 = $3 AND state = 'reserved' \
         LIMIT 1",
    )
    .bind(account_id)
    .bind(backend)
    .bind(sha256.as_slice())
    .fetch_optional(pool)
    .await?;
    row.map(AttemptRow::into_attempt).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempt_state_round_trips() {
        for s in [
            AttemptState::Reserved,
            AttemptState::Committed,
            AttemptState::Released,
        ] {
            assert_eq!(AttemptState::from_str(s.as_str()).unwrap(), s);
        }
        assert!(AttemptState::from_str("nonsense").is_err());
    }

    #[test]
    fn release_reason_round_trips() {
        for reason in [
            ReleaseReason::ProviderRejected,
            ReleaseReason::UnrecoverableStagedContentLost,
            ReleaseReason::SendsExhausted,
            ReleaseReason::ClosedByOperator,
        ] {
            assert_eq!(ReleaseReason::from_str(reason.as_str()).unwrap(), reason);
        }
        assert!(ReleaseReason::from_str("nonsense").is_err());
    }
}
