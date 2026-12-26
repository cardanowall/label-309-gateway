//! Operator storage top-up: convert AR tokens into provider upload credits.
//!
//! A Turbo-style storage provider sells upload capacity as a prepaid `winc`
//! balance keyed on the funding wallet's address. The provider's token rail funds
//! that balance with an ON-CHAIN AR transfer: send winston from the funding
//! wallet to the provider's deposit wallet, then register the transfer's
//! transaction id with the provider's payment service, which credits the winc
//! once the transfer reaches its confirmation depth. The conversion is ONE-WAY —
//! credits can never be turned back into AR — so every top-up leaves a permanent
//! `cw_core.storage_topup` row and the control surface demands an explicit,
//! typed-confirmation request before issuing one.
//!
//! # Crash-deterministic, forward-only recovery
//!
//! The transfer is signed once; its id (`SHA-256(signature)`) and complete
//! broadcastable JSON are persisted BEFORE any byte reaches the network. From
//! then on every step is forward-recoverable against that row: [`settle_topups`]
//! runs with every pass of the credit reconcile loop and takes each unfinished row
//! as far as the network and the payment service allow, until the credit has landed
//! or the transfer can no longer be mined. It broadcasts the byte-identical
//! persisted transaction and registers the same id, and never signs again, which
//! would mint a second transaction and move the funds twice. [`advance_topup`] is
//! the same step on the operator's request.
//!
//! A row changes only from the state the step has read, so of two that work on the
//! same top-up the late one changes nothing.
//!
//! # The credit lands minutes later, and must be journalled
//!
//! `registered` is an ACCEPTANCE, not the credit: the payment service credits
//! the winc only once the transfer reaches its confirmation depth. The
//! register/poll step therefore keeps re-registering a `registered` row (the
//! registration is idempotent on the tx id) until the verdict reports the
//! credit landed, and at that moment atomically marks the row `credited` and
//! appends the positive `topup` entry to the believed-balance winc journal.
//! Without that journal row every legitimate top-up would surface as
//! unexplained drift when the reconcile loop next compared the live balance
//! against the believed one, which is why the loop settles the top-ups first.
//!
//! # Idempotent create
//!
//! The journal row alone cannot protect the CREATE from a lost response: the
//! PSS signature is randomised, so a client that retries the same logical
//! top-up would mint a fresh transaction under a fresh id and the funds would
//! move twice. Every create therefore carries a caller-supplied idempotency
//! key, unique per initiating operator. [`start_topup`] looks the key up
//! BEFORE signing and answers with the conversion it named already, when there is
//! one; a concurrent duplicate finds the winner when it records its own transfer
//! ([`SignedTopUp::record`]), which nothing has sent. Reusing a key with different
//! parameters is refused — that signals a caller bug, not a benign retry.
//!
//! # Who may top up
//!
//! Only the funding source's OWNER ([`super::authorize_owner_topup`]): a top-up
//! spends the wallet behind the source, which no draw grant entitles. The signer
//! is resolved through the same unforgeable capability the upload path uses, so
//! a bare address can never reach the key.

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use uuid::Uuid;

use crate::page::{Listed, Page};
use crate::storage::backend::StorageError;
use crate::storage::credit::{insert_credit_entry, CreditEntry, CreditKind};
use crate::storage::funding::AuthorizedFunding;
use crate::storage::node::ArweaveNodeClient;
use crate::wallet::keyring::UnlockedKeyring;
use crate::{Error, Result};

/// The provider token rail a gateway top-up funds with. The deposit-address
/// lookup and the fund-transaction registration are both keyed on it.
const TOKEN: &str = "arweave";

/// The age at which a transfer the network does not know is given up on. It names one of
/// the last fifty blocks, some two hours, and no later block may take it.
const TRANSFER_LIFETIME: chrono::TimeDelta = chrono::TimeDelta::hours(24);

/// A top-up's lifecycle status. The wire spelling matches the
/// `storage_topup.status` CHECK constraint exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopUpStatus {
    /// Signed and durably recorded; broadcast not yet confirmed.
    Signed,
    /// Accepted by the Arweave node; payment-service registration outstanding.
    Submitted,
    /// The broadcast was refused or failed in transit (possibly indeterminate);
    /// retryable by re-broadcasting the persisted transaction.
    SubmitFailed,
    /// The payment service accepted the fund-transaction; the winc credits once
    /// the transfer reaches its confirmation depth, so the register/poll step
    /// keeps advancing this row until the credit lands.
    Registered,
    /// Terminal: the payment service reported the credit landed and the
    /// believed-balance `topup` journal row was appended.
    Credited,
    /// Neither the network nor the payment service vouches for the transfer, and it is too old
    /// to be mined. The balance of the wallet says whether the funds are still there; another
    /// top-up takes a new key.
    Expired,
}

impl TopUpStatus {
    /// The persisted status string (matching the CHECK constraint).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            TopUpStatus::Signed => "signed",
            TopUpStatus::Submitted => "submitted",
            TopUpStatus::SubmitFailed => "submit_failed",
            TopUpStatus::Registered => "registered",
            TopUpStatus::Credited => "credited",
            TopUpStatus::Expired => "expired",
        }
    }

    /// Parse a persisted status string.
    fn parse(value: &str) -> Result<Self> {
        match value {
            "signed" => Ok(TopUpStatus::Signed),
            "submitted" => Ok(TopUpStatus::Submitted),
            "submit_failed" => Ok(TopUpStatus::SubmitFailed),
            "registered" => Ok(TopUpStatus::Registered),
            "credited" => Ok(TopUpStatus::Credited),
            "expired" => Ok(TopUpStatus::Expired),
            other => Err(Error::Config(format!("unknown top-up status {other:?}"))),
        }
    }
}

/// One persisted top-up, as the control surface projects it.
#[derive(Debug, Clone)]
pub struct TopUpRecord {
    /// The top-up id.
    pub id: Uuid,
    /// The funding source whose provider balance the transfer funds.
    pub funding_source_id: Uuid,
    /// The transferred amount, in winston.
    pub ar_amount_winston: Decimal,
    /// The node-quoted transfer fee, in winston.
    pub fee_winston: Decimal,
    /// The provider deposit wallet the transfer pays.
    pub target_address: String,
    /// The Arweave transfer transaction id (fixed at signing).
    pub tx_id: String,
    /// The caller-supplied create idempotency key, unique per initiating
    /// operator. `None` only on rows journalled before the key existed.
    pub idempotency_key: Option<String>,
    /// How far the operation provably progressed.
    pub status: TopUpStatus,
    /// The most recent failure detail, cleared on a later success.
    pub last_error: Option<String>,
    /// The winc the payment service reported it will credit, when known.
    pub registered_winc: Option<Decimal>,
    /// When the payment service reported the credit landed and the winc
    /// journal row was appended; `None` while the credit is still pending.
    pub credited_at: Option<DateTime<Utc>>,
    /// When the top-up was signed and recorded.
    pub created_at: DateTime<Utc>,
    /// When the row last advanced.
    pub updated_at: DateTime<Utc>,
}

/// Where a request for a top-up stands before anything is recorded for it.
#[derive(Debug)]
pub enum TopUpStart {
    /// The idempotency key named this top-up before.
    Known(TopUpRecord),
    /// A transfer signed for a new one.
    Signed(SignedTopUp),
}

/// A transfer that is signed and neither recorded nor sent. Dropping it moves no funds.
#[derive(Debug)]
pub struct SignedTopUp {
    funding_source_id: Uuid,
    operator_id: Uuid,
    amount: Decimal,
    fee: Decimal,
    target: String,
    tx_id: String,
    tx_json: serde_json::Value,
    idempotency_key: String,
}

/// The Turbo payment-service client for the token-funding rail: deposit-address
/// discovery and fund-transaction registration.
///
/// Deliberately separate from the winc-balance provider
/// ([`super::TurboWincProvider`]) the reconcile loop reads through: that one is a
/// recurring background reader, this one acts only on an explicit operator
/// top-up. Both are plain HTTP clients over the operator-configured payment-
/// service base URL; neither holds key material.
pub struct TurboPaymentClient {
    client: reqwest::Client,
    base_url: String,
}

impl TurboPaymentClient {
    /// Build a payment-service client over the configured base URL.
    pub fn new(base_url: impl Into<String>) -> std::result::Result<Self, StorageError> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|e| {
                StorageError::Misconfigured(format!("building payment-service HTTP client: {e}"))
            })?;
        Ok(Self {
            client,
            base_url: base_url.into(),
        })
    }

    /// Build a client over a caller-supplied client and base URL, the seam a
    /// behavioural test uses to point the real client at a local fake server.
    #[must_use]
    pub fn with_client(client: reqwest::Client, base_url: impl Into<String>) -> Self {
        Self {
            client,
            base_url: base_url.into(),
        }
    }

    fn base(&self) -> &str {
        self.base_url.trim_end_matches('/')
    }

    /// Resolve the provider's deposit wallet for the AR token rail
    /// (`GET /v1/info`, whose `addresses` map carries one deposit wallet per
    /// supported token).
    pub async fn deposit_address(&self) -> std::result::Result<String, StorageError> {
        let url = format!("{}/v1/info", self.base());
        let response =
            self.client.get(&url).send().await.map_err(|e| {
                StorageError::Unavailable(format!("reading payment-service info: {e}"))
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(StorageError::Unavailable(format!(
                "payment-service info returned {status}"
            )));
        }
        let body: serde_json::Value =
            crate::http::read_capped_json(response, crate::http::JSON_BODY_CEILING)
                .await
                .map_err(|e| {
                    StorageError::Unavailable(format!("decoding payment-service info: {e}"))
                })?;
        body.get("addresses")
            .and_then(|a| a.get(TOKEN))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| {
                StorageError::Unavailable(format!(
                    "payment-service info carries no {TOKEN} deposit address"
                ))
            })
    }

    /// Register a broadcast fund transaction with the payment service
    /// (`POST /v1/account/balance/{token}` with `{ "tx_id": ... }`), so the
    /// provider credits the winc once the transfer confirms.
    ///
    /// Safe to retry with the same id: the payment service keys the credit on
    /// the transaction, so a re-registration converges on the same credit. The
    /// 200 body carries the verdict under ONE of three nested keys —
    /// `creditedTransaction` (already credited), `pendingTransaction` (accepted,
    /// credits at confirmation depth), or `failedTransaction` (examined and
    /// rejected) — each with a `winstonCreditAmount`. A transfer the service does
    /// not find comes back as a 404; any other non-2xx surfaces as
    /// [`StorageError::Unavailable`] and is retried later.
    pub async fn submit_fund_transaction(
        &self,
        tx_id: &str,
    ) -> std::result::Result<FundTxAck, StorageError> {
        let url = format!("{}/v1/account/balance/{TOKEN}", self.base());
        let response = self
            .client
            .post(&url)
            .json(&serde_json::json!({ "tx_id": tx_id }))
            .send()
            .await
            .map_err(|e| {
                StorageError::Unavailable(format!("registering the fund transaction: {e}"))
            })?;
        let status = response.status();
        // Bounded read: a hostile or misbehaving payment service cannot OOM us with
        // a huge body. A cap/decode failure falls back to a null verdict (the
        // tolerant behaviour a non-2xx retry expects), never the whole body.
        let body: serde_json::Value =
            crate::http::read_capped_json(response, crate::http::JSON_BODY_CEILING)
                .await
                .unwrap_or(serde_json::Value::Null);
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(FundTxAck::Unknown);
        }
        if !status.is_success() {
            return Err(StorageError::Unavailable(format!(
                "fund-transaction registration returned {status}: {}",
                body.to_string().chars().take(512).collect::<String>()
            )));
        }
        verdict(&body).ok_or_else(|| {
            StorageError::Unavailable(format!(
                "fund-transaction registration returned an unrecognised body: {}",
                body.to_string().chars().take(512).collect::<String>()
            ))
        })
    }
}

/// The payment service's verdict on a registered fund transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FundTxAck {
    /// The registration was accepted: the transfer is credited already
    /// (`credited: true`) or will credit once it reaches confirmation depth.
    Accepted {
        /// The winc the service reported for this transfer, when present.
        winc: Option<Decimal>,
        /// Whether the credit has already landed (vs pending confirmation).
        credited: bool,
    },
    /// The service examined the transaction and reports it failed. Not an
    /// acceptance: what became of the transfer is for the network to say.
    Failed,
    /// The service does not find the transaction, as is usual right after the broadcast.
    Unknown,
}

/// The seam the register/poll step registers a fund transaction through.
///
/// The reconcile loop's [`settle_topups`] polls unfinished rows on
/// every pass, so — like the winc-balance read behind
/// [`super::WincBalanceProvider`] — the call must be stubbable without a live
/// payment service. [`TurboPaymentClient`] is the production implementation;
/// the registration is idempotent on the tx id at the provider, so a repeated
/// poll converges on the same verdict.
pub trait FundTxRegistrar: Send + Sync {
    /// Register (or re-poll) a broadcast fund transaction with the payment
    /// service, returning its verdict.
    fn submit_fund_transaction<'a>(
        &'a self,
        tx_id: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::result::Result<FundTxAck, StorageError>>
                + Send
                + 'a,
        >,
    >;
}

impl FundTxRegistrar for TurboPaymentClient {
    fn submit_fund_transaction<'a>(
        &'a self,
        tx_id: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::result::Result<FundTxAck, StorageError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(TurboPaymentClient::submit_fund_transaction(self, tx_id))
    }
}

/// Read the verdict out of the answer to a registration: the one key that holds a transaction.
/// An answer with two of them says nothing.
fn verdict(body: &serde_json::Value) -> Option<FundTxAck> {
    let under = |key| {
        let transaction = body.get(key).and_then(serde_json::Value::as_object);
        transaction.filter(|fields| !fields.is_empty())
    };
    let accepted = |transaction, credited| FundTxAck::Accepted {
        winc: winc_of(transaction),
        credited,
    };
    match (
        under("creditedTransaction"),
        under("pendingTransaction"),
        under("failedTransaction"),
    ) {
        (Some(transaction), None, None) => Some(accepted(transaction, true)),
        (None, Some(transaction), None) => Some(accepted(transaction, false)),
        (None, None, Some(_)) => Some(FundTxAck::Failed),
        _ => None,
    }
}

/// Pull the `winstonCreditAmount` decimal string off a verdict object.
fn winc_of(verdict: &serde_json::Map<String, serde_json::Value>) -> Option<Decimal> {
    verdict.get("winstonCreditAmount").and_then(|v| match v {
        serde_json::Value::String(s) => s.trim().parse::<Decimal>().ok(),
        serde_json::Value::Number(n) => n.to_string().parse::<Decimal>().ok(),
        _ => None,
    })
}

/// The largest idempotency key the create path accepts, in bytes. Generous for
/// any reasonable reference scheme while keeping the unique index cheap; the
/// schema CHECK mirrors it.
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 200;

/// Start a top-up, idempotently on `(operator, idempotency_key)`: quote and sign its
/// transfer, or find the conversion the same key created before.
///
/// `funding` is the owner-minted capability for the source being funded;
/// `ar_amount_winston` the winston to convert; `idempotency_key` the caller's
/// name for this logical conversion (required: the transfer is irreversible,
/// so an unnamed create could never be retried safely). The pass:
///
///   1. answers with an existing `(operator, key)` conversion when there is one,
///      never signing a second transfer. A request that names a different source
///      or amount under that key is an [`Error::Config`],
///   2. resolves the signer through the capability (the physical key gate),
///   3. resolves the provider deposit wallet, the transfer anchor, and the
///      node-quoted fee,
///   4. refuses (an [`Error::Config`], surfaced as a validation problem) when
///      the wallet's live AR balance cannot cover `amount + fee`, BEFORE
///      signing, so an unaffordable conversion never leaves a journal row,
///   5. signs the transfer.
///
/// Nothing is written. The caller records the transfer with [`SignedTopUp::record`], in one
/// transaction with whatever else it writes down about it, and only then sends it with
/// [`advance_topup`].
#[allow(clippy::too_many_arguments)]
pub async fn start_topup(
    pool: &sqlx::PgPool,
    keyring: &UnlockedKeyring,
    node: &ArweaveNodeClient,
    payment: &TurboPaymentClient,
    funding: &AuthorizedFunding,
    operator_id: Uuid,
    ar_amount_winston: u128,
    idempotency_key: &str,
) -> Result<TopUpStart> {
    if ar_amount_winston == 0 {
        return Err(Error::Config("the top-up amount must be nonzero".into()));
    }
    if idempotency_key.trim().is_empty() || idempotency_key.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return Err(Error::Config(format!(
            "the idempotency key must be a non-empty string of at most \
             {MAX_IDEMPOTENCY_KEY_LEN} characters"
        )));
    }
    let amount = winston_decimal(ar_amount_winston)?;

    let source_id = funding.funding_source_id();
    if let Some(known) = find_topup(pool, operator_id, idempotency_key, source_id, amount).await? {
        return Ok(TopUpStart::Known(known));
    }

    let signer = keyring.arweave_signer_for(funding).ok_or_else(|| {
        Error::Config(
            "this instance does not hold the Arweave key for the funding source".to_string(),
        )
    })?;

    // Quote the transfer: the deposit wallet, a fresh anchor, and the fee. These
    // are pre-sign reads; a failure here aborts cleanly with nothing persisted
    // and no funds at risk.
    let target = payment
        .deposit_address()
        .await
        .map_err(|e| Error::Config(format!("resolving the deposit wallet: {e}")))?;
    let anchor = node
        .tx_anchor()
        .await
        .map_err(|e| Error::Config(format!("fetching the transaction anchor: {e}")))?;
    let fee = node
        .transfer_price_winston(&target)
        .await
        .map_err(|e| Error::Config(format!("quoting the transfer fee: {e}")))?;

    // Affordability gate, against the LIVE wallet balance, before signing: an
    // operator typo (one digit too many) must fail the request, not strand a
    // journal row for a transfer the node will refuse.
    let balance = node
        .wallet_balance_winston(signer.address())
        .await
        .map_err(|e| Error::Config(format!("reading the funding wallet balance: {e}")))?;
    let total = ar_amount_winston
        .checked_add(u128::from(fee))
        .ok_or_else(|| Error::Config("the top-up amount overflows".into()))?;
    if balance < total {
        return Err(Error::Config(format!(
            "the funding wallet holds {balance} winston, which cannot cover the \
             {ar_amount_winston} winston transfer plus the {fee} winston fee"
        )));
    }

    let tx = signer.sign_transfer_tx_v2(&target, ar_amount_winston, &anchor, fee)?;
    Ok(TopUpStart::Signed(SignedTopUp {
        funding_source_id: source_id,
        operator_id,
        amount,
        fee: winston_decimal(u128::from(fee))?,
        target,
        tx_id: tx.id_b64url(),
        tx_json: tx.to_json(),
        idempotency_key: idempotency_key.to_string(),
    }))
}

impl SignedTopUp {
    /// Record the transfer in `signed` state, and report whether this call did it.
    ///
    /// Its id and the bytes that will be sent are fixed from here on, so a crash at any later
    /// point is recovered forward. `false` comes with the top-up that a concurrent request
    /// under the same key recorded first: this transfer is then dropped unsent.
    pub async fn record(self, conn: &mut sqlx::PgConnection) -> Result<(TopUpRecord, bool)> {
        let recorded = sqlx::query(
            "INSERT INTO cw_core.storage_topup \
               (id, funding_source_id, initiated_by_operator, ar_amount_winston, fee_winston, \
                target_address, tx_id, tx_json, status, idempotency_key) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'signed', $9) \
             ON CONFLICT (initiated_by_operator, idempotency_key) \
                 WHERE idempotency_key IS NOT NULL \
             DO NOTHING",
        )
        .bind(Uuid::now_v7())
        .bind(self.funding_source_id)
        .bind(self.operator_id)
        .bind(self.amount)
        .bind(self.fee)
        .bind(&self.target)
        .bind(&self.tx_id)
        .bind(&self.tx_json)
        .bind(&self.idempotency_key)
        .execute(&mut *conn)
        .await?
        .rows_affected()
            == 1;
        let topup = find_topup(
            conn,
            self.operator_id,
            &self.idempotency_key,
            self.funding_source_id,
            self.amount,
        )
        .await?
        .ok_or_else(|| Error::Config("the top-up row vanished after its insert".into()))?;
        Ok((topup, recorded))
    }
}

/// Find the conversion an operator's idempotency key names already.
///
/// A parameter mismatch is refused rather than replayed: the same key naming a
/// different source or amount is a caller bug, and silently returning the old
/// conversion would hide it.
async fn find_topup(
    executor: impl sqlx::PgExecutor<'_>,
    operator_id: Uuid,
    idempotency_key: &str,
    funding_source_id: Uuid,
    amount: Decimal,
) -> Result<Option<TopUpRecord>> {
    let known = load_topup_by_key(executor, operator_id, idempotency_key).await?;
    if let Some(known) = &known {
        if known.funding_source_id != funding_source_id || known.ar_amount_winston != amount {
            return Err(Error::Config(format!(
                "this idempotency key already names a different conversion \
                 ({} winston from source {}); use a new key for a new top-up",
                known.ar_amount_winston, known.funding_source_id
            )));
        }
    }
    Ok(known)
}

/// Take a recorded top-up as far forward as the providers allow now instead of with the next
/// pass of the reconcile loop, look at an `expired` one again, and answer with where it
/// stands. A no-op for a `credited` one.
///
/// A provider failure is not an `Err`: the returned record carries the real state and the
/// failure detail, and [`settle_topups`] takes it from there.
pub async fn advance_topup(
    pool: &sqlx::PgPool,
    node: &ArweaveNodeClient,
    payment: &TurboPaymentClient,
    topup: TopUpRecord,
) -> Result<TopUpRecord> {
    if topup.status == TopUpStatus::Credited {
        return Ok(topup);
    }
    advance_step(pool, node, payment, topup.id).await?;
    load_topup(pool, topup.id)
        .await?
        .ok_or_else(|| Error::Config("the top-up row vanished while it was taken forward".into()))
}

/// What a step needs to know of a top-up.
#[derive(sqlx::FromRow)]
struct Unfinished {
    id: Uuid,
    funding_source_id: Uuid,
    status: String,
    tx_id: String,
    tx_json: serde_json::Value,
    created_at: DateTime<Utc>,
}

/// Drive one persisted top-up as far forward as the providers allow: see to it that the
/// network has the transfer, then register it with the payment service. Provider failures are
/// recorded on the row, never returned as `Err`. A `credited` row is left untouched.
async fn advance_step<R: FundTxRegistrar>(
    pool: &sqlx::PgPool,
    node: &ArweaveNodeClient,
    registrar: &R,
    topup_id: Uuid,
) -> Result<TopUpStatus> {
    let row: Unfinished = sqlx::query_as(
        "SELECT id, funding_source_id, status, tx_id, tx_json, created_at \
           FROM cw_core.storage_topup WHERE id = $1",
    )
    .bind(topup_id)
    .fetch_one(pool)
    .await?;
    let status = TopUpStatus::parse(&row.status)?;
    match status {
        TopUpStatus::Credited => return Ok(status),
        // The payment service has seen the transfer.
        TopUpStatus::Registered => {
            return register_step(pool, registrar, &row, status, Network::HasIt).await
        }
        _ => {}
    }
    // The network is asked first: a node refuses a transfer that is already in a block.
    let (next, error) = match node.knows_tx(&row.tx_id).await {
        // It stays over until the payment service says otherwise.
        Ok(true) if status == TopUpStatus::Expired => {
            return register_step(pool, registrar, &row, status, Network::HasIt).await
        }
        Ok(true) => (TopUpStatus::Submitted, None),
        Ok(false) if row.created_at + TRANSFER_LIFETIME < Utc::now() => {
            return register_step(pool, registrar, &row, status, Network::LostIt).await
        }
        // Without an answer the bytes may have arrived, and then the network knows them the
        // next time.
        Ok(false) => match node.submit_tx(&row.tx_json).await {
            Ok(()) => (TopUpStatus::Submitted, None),
            Err(e) => (TopUpStatus::SubmitFailed, Some(e.to_string())),
        },
        Err(e) => (status, Some(e.to_string())),
    };
    let settled = move_to(pool, row.id, status, next, error.as_deref()).await?;
    if settled != TopUpStatus::Submitted {
        return Ok(settled);
    }
    register_step(pool, registrar, &row, settled, Network::HasIt).await
}

/// What the network has said of a transfer that is about to be registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Network {
    /// It has the transfer.
    HasIt,
    /// It does not know the transfer, which is too old to be mined any more.
    LostIt,
}

/// Register (or re-poll) one top-up's fund transaction with the payment
/// service and settle the verdict onto the row. Idempotent: the registration
/// converges on the same verdict at the provider, and the journal append is
/// keyed on the top-up id. Returns the state the row is in afterwards.
///
/// A pending acceptance sets `registered`; a landed credit transitions the row
/// to `credited` AND appends the positive `topup` journal row to the believed
/// winc balance in ONE transaction, so the top-up row and the journal can
/// never disagree about whether the credit was absorbed. An unreachable service leaves
/// the row where it is, as does one that cannot see a freshly broadcast transfer yet.
///
/// One the network has lost expires only if the payment service, which follows the chain on
/// its own, does not vouch for it either: a node's index may lag or be incomplete, and an
/// operator who is told that the transfer is over makes another.
async fn register_step<R: FundTxRegistrar>(
    pool: &sqlx::PgPool,
    registrar: &R,
    row: &Unfinished,
    status: TopUpStatus,
    network: Network,
) -> Result<TopUpStatus> {
    let (winc, credited) = match registrar.submit_fund_transaction(&row.tx_id).await {
        Ok(FundTxAck::Accepted { winc, credited }) => (winc, credited),
        Ok(FundTxAck::Failed | FundTxAck::Unknown) if network == Network::LostIt => {
            let gone = "neither the network nor the payment service vouches for the transfer, \
                        and it is too old to be mined; check the balance of the wallet before \
                        making another";
            return move_to(pool, row.id, status, TopUpStatus::Expired, Some(gone)).await;
        }
        // Also when the service had accepted it: the next step asks the network what became of
        // the transfer.
        Ok(ack @ (FundTxAck::Failed | FundTxAck::Unknown)) => {
            let error = if ack == FundTxAck::Failed {
                "the payment service reports the transfer as failed"
            } else {
                "the payment service does not see the transfer"
            };
            return move_to(pool, row.id, status, TopUpStatus::Submitted, Some(error)).await;
        }
        Err(e) => return move_to(pool, row.id, status, status, Some(&e.to_string())).await,
    };
    let next = if credited {
        TopUpStatus::Credited
    } else {
        TopUpStatus::Registered
    };
    // One transaction marks the row credited and journals the credit
    // into the believed balance: a crash between the two would leave
    // either a landed credit the drift alert misreads as unexplained
    // (journal row missing) or a journal row no top-up corroborates.
    let mut txn = pool.begin().await?;
    let moved: Option<(Option<Decimal>, bool)> = sqlx::query_as(
        "UPDATE cw_core.storage_topup \
            SET status = $3, registered_winc = COALESCE($4, registered_winc), \
                credited_at = CASE WHEN $3 = 'credited' THEN now() END, \
                last_error = NULL, updated_at = now() \
          WHERE id = $1 AND status = $2 \
          RETURNING registered_winc, given_up_at IS NOT NULL",
    )
    .bind(row.id)
    .bind(status.as_str())
    .bind(next.as_str())
    .bind(winc)
    .fetch_optional(&mut *txn)
    .await?;
    let Some((winc, given_up)) = moved else {
        txn.rollback().await?;
        return current_status(pool, row.id).await;
    };
    // When neither this verdict nor an earlier one named the amount, no journal row is
    // appended: inventing a delta would corrupt the believed balance, while the missing
    // movement is exactly what the next `reconcile` row absorbs. The credit of a transfer that
    // had been given up on, whatever has been heard of it since, may be in such a row already.
    let journalled = credited && !given_up;
    if let Some(winc_delta) = winc.filter(|winc| journalled && *winc > Decimal::ZERO) {
        let credit = CreditEntry {
            funding_source_id: row.funding_source_id,
            kind: CreditKind::Topup,
            winc_delta,
            r#ref: Some(row.id.to_string()),
        };
        insert_credit_entry(&mut *txn, &credit).await?;
    }
    txn.commit().await?;
    Ok(next)
}

/// Move a top-up from the state a step has read it in, and record what went wrong with it.
/// Returns the state it is in afterwards, which is another one when somebody else has moved it
/// in the meantime.
async fn move_to(
    pool: &sqlx::PgPool,
    topup_id: Uuid,
    from: TopUpStatus,
    to: TopUpStatus,
    error: Option<&str>,
) -> Result<TopUpStatus> {
    let moved = sqlx::query(
        "UPDATE cw_core.storage_topup \
            SET status = $3, last_error = $4, updated_at = now(), \
                given_up_at = coalesce(given_up_at, CASE WHEN $3 = 'expired' THEN now() END) \
          WHERE id = $1 AND status = $2",
    )
    .bind(topup_id)
    .bind(from.as_str())
    .bind(to.as_str())
    .bind(error)
    .execute(pool)
    .await?;
    if moved.rows_affected() == 0 {
        return current_status(pool, topup_id).await;
    }
    Ok(to)
}

async fn current_status(pool: &sqlx::PgPool, topup_id: Uuid) -> Result<TopUpStatus> {
    let status: String =
        sqlx::query_scalar("SELECT status FROM cw_core.storage_topup WHERE id = $1")
            .bind(topup_id)
            .fetch_one(pool)
            .await?;
    TopUpStatus::parse(&status)
}

/// Take every unfinished top-up of a funding source as far forward as it goes, and return how
/// many became `credited` (each appending its believed-balance `topup` journal row as it
/// transitioned).
///
/// The reconcile loop calls this BEFORE comparing the live balance against the
/// believed one, so a landed top-up is absorbed into the believed balance
/// instead of surfacing as unexplained drift. A failure of a provider is recorded on the
/// row's `last_error` and never returned as `Err`, so one flaky poll cannot abort a pass.
pub async fn settle_topups<R: FundTxRegistrar>(
    pool: &sqlx::PgPool,
    node: &ArweaveNodeClient,
    registrar: &R,
    funding_source_id: Uuid,
) -> Result<usize> {
    let unfinished: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM cw_core.storage_topup \
         WHERE funding_source_id = $1 AND status NOT IN ('credited', 'expired') \
         ORDER BY id",
    )
    .bind(funding_source_id)
    .fetch_all(pool)
    .await?;

    let mut credited = 0;
    for topup_id in unfinished {
        match advance_step(pool, node, registrar, topup_id).await? {
            TopUpStatus::Credited => credited += 1,
            TopUpStatus::Expired => {
                tracing::warn!(
                    %topup_id,
                    "a storage top-up expired: neither the network nor the payment service \
                     knows its transfer"
                );
            }
            _ => {}
        }
    }
    Ok(credited)
}

/// Load one top-up by id.
async fn load_topup(pool: &sqlx::PgPool, topup_id: Uuid) -> Result<Option<TopUpRecord>> {
    let row: Option<TopUpRow> = sqlx::query_as(
        "SELECT t.id, t.funding_source_id, t.ar_amount_winston, t.fee_winston, \
                t.target_address, t.tx_id, t.idempotency_key, t.status, t.last_error, \
                t.registered_winc, t.credited_at, t.created_at, t.updated_at \
         FROM cw_core.storage_topup t WHERE t.id = $1",
    )
    .bind(topup_id)
    .fetch_optional(pool)
    .await?;
    row.map(TopUpRow::into_record).transpose()
}

/// Load the top-up an operator's idempotency key names, when one exists.
async fn load_topup_by_key(
    executor: impl sqlx::PgExecutor<'_>,
    operator_id: Uuid,
    idempotency_key: &str,
) -> Result<Option<TopUpRecord>> {
    let row: Option<TopUpRow> = sqlx::query_as(
        "SELECT t.id, t.funding_source_id, t.ar_amount_winston, t.fee_winston, \
                t.target_address, t.tx_id, t.idempotency_key, t.status, t.last_error, \
                t.registered_winc, t.credited_at, t.created_at, t.updated_at \
         FROM cw_core.storage_topup t \
         WHERE t.initiated_by_operator = $1 AND t.idempotency_key = $2",
    )
    .bind(operator_id)
    .bind(idempotency_key)
    .fetch_optional(executor)
    .await?;
    row.map(TopUpRow::into_record).transpose()
}

/// Load one top-up by id, scoped to the sources `operator_id` owns. A missing or
/// foreign row reads as `None`.
pub async fn load_topup_for_operator(
    pool: &sqlx::PgPool,
    operator_id: Uuid,
    topup_id: Uuid,
) -> Result<Option<TopUpRecord>> {
    let row: Option<TopUpRow> = sqlx::query_as(
        "SELECT t.id, t.funding_source_id, t.ar_amount_winston, t.fee_winston, \
                t.target_address, t.tx_id, t.idempotency_key, t.status, t.last_error, \
                t.registered_winc, t.credited_at, t.created_at, t.updated_at \
         FROM cw_core.storage_topup t \
         JOIN cw_core.storage_funding_source s ON s.id = t.funding_source_id \
         WHERE t.id = $1 AND s.owner_operator_id = $2",
    )
    .bind(topup_id)
    .bind(operator_id)
    .fetch_optional(pool)
    .await?;
    row.map(TopUpRow::into_record).transpose()
}

/// List the top-ups against sources `operator_id` owns, newest-first up to
/// `limit`.
pub async fn list_operator_topups(
    pool: &sqlx::PgPool,
    operator_id: Uuid,
    page: Page,
) -> Result<Listed<TopUpRecord>> {
    let rows: Vec<TopUpRow> = sqlx::query_as(
        "SELECT t.id, t.funding_source_id, t.ar_amount_winston, t.fee_winston, \
                t.target_address, t.tx_id, t.idempotency_key, t.status, t.last_error, \
                t.registered_winc, t.credited_at, t.created_at, t.updated_at \
         FROM cw_core.storage_topup t \
         JOIN cw_core.storage_funding_source s ON s.id = t.funding_source_id \
         WHERE s.owner_operator_id = $1 AND ($3::uuid IS NULL OR t.id < $3) \
         ORDER BY t.id DESC \
         LIMIT $2",
    )
    .bind(operator_id)
    .bind(page.probe())
    .bind(page.after)
    .fetch_all(pool)
    .await?;
    let rows = rows
        .into_iter()
        .map(TopUpRow::into_record)
        .collect::<Result<_>>()?;
    Ok(page.cut(rows, |topup: &TopUpRecord| topup.id))
}

/// Render a winston amount as the `numeric` value the journal stores. Winston
/// amounts inside the AR supply (about 20 decimal digits) fit a [`Decimal`]
/// exactly; an amount that does not is non-physical and refused.
fn winston_decimal(winston: u128) -> Result<Decimal> {
    winston
        .to_string()
        .parse::<Decimal>()
        .map_err(|_| Error::Config(format!("winston amount {winston} is out of range")))
}

/// The row shape the top-up reads share.
#[derive(sqlx::FromRow)]
struct TopUpRow {
    id: Uuid,
    funding_source_id: Uuid,
    ar_amount_winston: Decimal,
    fee_winston: Decimal,
    target_address: String,
    tx_id: String,
    idempotency_key: Option<String>,
    status: String,
    last_error: Option<String>,
    registered_winc: Option<Decimal>,
    credited_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TopUpRow {
    fn into_record(self) -> Result<TopUpRecord> {
        Ok(TopUpRecord {
            id: self.id,
            funding_source_id: self.funding_source_id,
            ar_amount_winston: self.ar_amount_winston,
            fee_winston: self.fee_winston,
            target_address: self.target_address,
            tx_id: self.tx_id,
            idempotency_key: self.idempotency_key,
            status: TopUpStatus::parse(&self.status)?,
            last_error: self.last_error,
            registered_winc: self.registered_winc,
            credited_at: self.credited_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_strings_match_the_check_constraint() {
        for status in [
            TopUpStatus::Signed,
            TopUpStatus::Submitted,
            TopUpStatus::SubmitFailed,
            TopUpStatus::Registered,
            TopUpStatus::Credited,
            TopUpStatus::Expired,
        ] {
            assert_eq!(
                TopUpStatus::parse(status.as_str()).expect("round-trips"),
                status
            );
        }
        assert!(TopUpStatus::parse("bogus").is_err());
    }

    /// A key without a value says nothing: a transfer that is still pending is not credited
    /// because the answer also names the key of a credited one.
    #[test]
    fn the_verdict_is_the_key_that_holds_a_value() {
        let transfer = serde_json::json!({ "winstonCreditAmount": "7" });
        let accepted = |credited| FundTxAck::Accepted {
            winc: Some(Decimal::from(7)),
            credited,
        };
        for (body, expected) in [
            (
                serde_json::json!({ "creditedTransaction": null, "pendingTransaction": transfer }),
                Some(accepted(false)),
            ),
            (
                serde_json::json!({ "creditedTransaction": transfer, "pendingTransaction": null }),
                Some(accepted(true)),
            ),
            (serde_json::json!({ "creditedTransaction": null }), None),
            (serde_json::json!({ "creditedTransaction": {} }), None),
            (
                serde_json::json!({ "creditedTransaction": false, "failedTransaction": "" }),
                None,
            ),
            (
                serde_json::json!({ "creditedTransaction": transfer, "failedTransaction": transfer }),
                None,
            ),
        ] {
            assert_eq!(verdict(&body), expected, "{body}");
        }
    }

    #[test]
    fn winston_decimal_handles_supply_scale_amounts() {
        // 66M AR in winston: beyond u64, well within Decimal.
        let v = winston_decimal(66_000_000u128 * 1_000_000_000_000u128).expect("fits");
        assert_eq!(v.to_string(), "66000000000000000000");
        assert_eq!(winston_decimal(0).expect("zero fits"), Decimal::ZERO);
    }
}
