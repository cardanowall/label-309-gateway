//! The chain-gateway seam: submit, confirmation lookup, block and tip reads,
//! and raw-transaction fetch, behind one trait with a failover wrapper.
//!
//! # Roles
//!
//! - [`ChainGateway`] is the surface the submit and confirm paths call. Every
//!   method is batched where the underlying provider supports a batch, and every
//!   requested transaction hash is answered (a hash absent from the chain comes
//!   back as [`TxConfirmation::NotOnChain`]) so a caller never has to
//!   distinguish "missing from the map" from "not on chain".
//! - [`KoiosGateway`] is the Koios implementation, mirroring the
//!   protocol-parameter source's transport patterns (lenient numerics, per-network
//!   base URLs, the non-deprecated field names). It is keyless on the public
//!   tier by default; a [`KoiosConfig`] supplies an operator API key (sent as
//!   `Authorization: Bearer`) and/or a self-hosted base URL.
//! - [`BlockfrostGateway`] is the project-id-authenticated secondary. It has no
//!   batch confirmation endpoint, so it fetches per hash and reads the tip once
//!   per batch; the project id is read from a configured file path, never
//!   hardcoded.
//! - [`FailoverGateway`] wraps a primary and a secondary: any failure of the primary
//!   fails over to the secondary, except a proven ledger reject, which propagates. The
//!   secondary is a Blockfrost gateway when a project id is
//!   configured, else a second Koios instance, so the wrapper's shape is the same
//!   on every deployment (see [`build_failover_gateway`]).
//! - [`StubChainGateway`] is the offline test gateway. Like the wallet's stub
//!   submitter it refuses to be constructed on the production network, so a stub
//!   can never answer for a real mainnet submit.
//!
//! # Error classification
//!
//! Each implementation classifies its own transport/status failure as it raises
//! it, carrying the class in [`Error::ChainProviderClassified`] via
//! [`chain_error`]. [`is_transient_chain_error`] and the failover wrapper read
//! that class with [`classify_chain_error`], so the failover decision (and the
//! 429-only cooldown write-through) never has to re-parse a provider's error
//! taxonomy.
//!
//! # Cooldown and the rate-limit storm
//!
//! A `cw_core.chain_provider_cooldown` row records a provider+network that
//! returned 429. It is consulted before a call and written through on a 429, so a
//! single provider's rate limit is skipped on the next call and the gate survives
//! a process restart. When BOTH providers are rate-limiting us (the primary is
//! parked or 429s, and the secondary then 429s as well) the wrapper engages the
//! cooldown on every parked provider and raises [`Error::ChainRateLimitStorm`]
//! carrying the soonest cooldown instant. The submit, confirm, and scan loops all
//! map that one typed error to a defer for the carried window, so a sustained
//! storm parks the loops without burning their attempts.
//!
//! # The local egress budget
//!
//! Independently of the provider's own limits, every HTTP request a provider
//! implementation issues is first admitted through a [`ProviderEgress`] token
//! bucket (see [`super::egress`]): the backstop that makes a runaway caller
//! physically unable to stampede a provider's daily quota. A denied request
//! fails with the same 429 class a real provider rate limit carries, so the
//! failover, cooldown, and storm semantics above apply unchanged.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use super::egress::{ChainEgress, EgressLimits, ProviderEgress};
use super::params::{KoiosConfig, Network};
use crate::http::{read_capped_json, read_capped_text, read_diagnostic_body, JSON_BODY_CEILING};
use crate::{Error, Result};

/// What a provider knows of a transaction.
///
/// "Not known to be on chain" is two different answers, and money hangs on the
/// difference: a refund or a rollback that takes a provider's silence for absence undoes
/// a transaction that is on chain. So the two are never the same value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxConfirmation {
    /// On chain. A sighting without real coordinates is never this: settling on it would
    /// write a fabricated height or time.
    OnChain {
        /// Confirmations the transaction has accrued, its own block being the first.
        num_confirmations: u64,
        /// The height of the block the transaction landed in.
        block_height: u64,
        /// The time of that block.
        block_time: DateTime<Utc>,
    },
    /// The provider affirmatively has no such transaction on chain. It may be in a
    /// mempool, or on chain where this provider has not looked yet.
    NotOnChain,
    /// Neither: the provider knows of the transaction but gave no complete coordinates
    /// (its endpoints lag each other, the row is half filled, a rollback is under way),
    /// or gave no usable answer about it. To be asked again.
    Inconclusive,
}

impl TxConfirmation {
    /// A complete on-chain observation.
    #[must_use]
    pub fn on_chain(num_confirmations: u64, block_height: u64, block_time: DateTime<Utc>) -> Self {
        Self::OnChain {
            num_confirmations,
            block_height,
            block_time,
        }
    }
}

/// A block's coordinates as read by height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockInfo {
    /// The block height.
    pub block_height: u64,
    /// The 32-byte block hash.
    pub block_hash: [u8; 32],
    /// The block time.
    pub block_time: DateTime<Utc>,
}

/// The chain tip as read in one `/tip` call: the tip block height and the epoch
/// the chain is currently in.
///
/// A provider's tip response carries the current epoch right next to the tip
/// height, so a single tip read yields both. The forward scan materialises both
/// into `cw_core.cardano_tip`, which lets the protocol-parameter populate loop
/// learn the current epoch from that row instead of making its own tip call. The
/// `epoch` is optional so a provider response that omits it (or a future
/// provider that does not surface it) still yields a usable tip height; the
/// populate loop falls back to a single tip call when the materialised epoch is
/// absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainTip {
    /// The tip block height.
    pub block_height: u64,
    /// The epoch the chain is currently in, when the provider reported it.
    pub epoch: Option<u64>,
}

/// One transaction under label 309 that the forward scan discovered on chain.
///
/// `metadata_cbor` is the bare canonical record bytes (the on-chain chunked-bstr
/// wrapper already unwrapped), so the structural validator and column derivation
/// receive exactly the input they expect, byte-identical across providers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label309Tx {
    /// 32-byte transaction id.
    pub tx_hash: [u8; 32],
    /// The block height the transaction landed in.
    pub block_height: u64,
    /// The block time the transaction landed in.
    pub block_time: DateTime<Utc>,
    /// The verbatim, unwrapped Label 309 metadata CBOR, or `None` when the provider shows
    /// something else under the label than the bytes of a record.
    pub metadata_cbor: Option<Vec<u8>>,
}

/// One page of the forward scan: a stretch of the chain, read in whole blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label309Page {
    /// Every transaction under the label in the blocks the page covers, by height and
    /// transaction id.
    pub txs: Vec<Label309Tx>,
    /// The last block the page covers. The next page starts above it.
    pub through: BlockInfo,
}

/// Which provider answered a call, for tracing and the failover reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    /// The keyless Koios gateway.
    Koios,
    /// The Blockfrost gateway (project-id authenticated).
    Blockfrost,
}

impl ProviderKind {
    /// The stable string stored in `chain_provider_cooldown.provider`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ProviderKind::Koios => "koios",
            ProviderKind::Blockfrost => "blockfrost",
        }
    }
}

/// The map type batched confirmation/CBOR lookups return: every requested hash
/// is a key, so a caller never has to handle a missing entry.
pub type TxConfirmationMap = std::collections::HashMap<[u8; 32], TxConfirmation>;

/// What a lookup's answer says of `tx_hash`. An answer that leaves a hash out says nothing
/// of it.
#[must_use]
pub fn observed(answers: &TxConfirmationMap, tx_hash: &[u8; 32]) -> TxConfirmation {
    answers
        .get(tx_hash)
        .copied()
        .unwrap_or(TxConfirmation::Inconclusive)
}

/// The map type [`ChainGateway::fetch_tx_cbor_by_hashes`] returns: a hash maps to
/// its full transaction CBOR, and a hash with no on-chain transaction is absent.
pub type TxCborMap = std::collections::HashMap<[u8; 32], Vec<u8>>;

/// The chain data provider seam the submit and confirm paths call.
///
/// All confirmation and CBOR lookups are batched and answer every requested
/// hash. Implementations classify their own transport/status failures so the
/// [`FailoverGateway`] can decide whether to fail over; a transient failure is
/// reported as [`Error::ChainProviderClassified`] carrying its
/// [`ChainErrorClass`] (see [`is_transient_chain_error`]).
pub trait ChainGateway: Send + Sync {
    /// Submit fully signed transaction CBOR, returning the accepted transaction
    /// id. The id the node echoes is cross-checked against the one the builder
    /// computed by the caller.
    fn submit_tx(
        &self,
        signed_tx: &[u8],
    ) -> impl std::future::Future<Output = Result<[u8; 32]>> + Send;

    /// Batch confirmation lookup. Every hash in `tx_hashes` appears in the returned map.
    /// A failure that concerns single hashes leaves those [`TxConfirmation::Inconclusive`]
    /// and does not take the answers for the others with it; the lookup as a whole fails
    /// only when the provider answered for none, or stopped answering. The implementation
    /// chunks the request to the provider's per-tier body limit.
    fn get_tx_confirmations(
        &self,
        tx_hashes: &[[u8; 32]],
    ) -> impl std::future::Future<Output = Result<TxConfirmationMap>> + Send;

    /// Read a block's coordinates by height. Asked only for a block below the tip, so a
    /// provider that has no such block is behind, and fails.
    fn get_block_info(
        &self,
        block_height: u64,
    ) -> impl std::future::Future<Output = Result<BlockInfo>> + Send;

    /// The current chain tip: the tip block height and the epoch the chain is in,
    /// read in one call. The forward scan is the single owner of this read and
    /// materialises both fields into `cw_core.cardano_tip`.
    fn get_tip(&self) -> impl std::future::Future<Output = Result<ChainTip>> + Send;

    /// Batch fetch full transaction CBOR by hash. A hash with no on-chain
    /// transaction is omitted from the returned map.
    fn fetch_tx_cbor_by_hashes(
        &self,
        tx_hashes: &[[u8; 32]],
    ) -> impl std::future::Future<Output = Result<TxCborMap>> + Send;

    /// Read the next page of the forward scan: the Label 309 transactions of the blocks above
    /// `after`, up to and including `up_to`, which is above `after`.
    ///
    /// A page holds whole blocks. It ends early, at [`Label309Page::through`], when the
    /// blocks up to there list `max_records` transactions already; a single block is
    /// returned however many it lists, and no block holds more than a few hundred.
    ///
    /// The scan never comes back to a block it has passed, so a page vouches for all of
    /// them. A provider that has not seen `up_to` yet, or that lists a transaction in the
    /// next block without being able to show it, fails and leaves the page to another one.
    ///
    /// Per-block enumeration is forbidden: a provider lists records by count, not by
    /// walking every block.
    fn fetch_label309_page(
        &self,
        after: u64,
        up_to: u64,
        max_records: usize,
    ) -> impl std::future::Future<Output = Result<Label309Page>> + Send;
}

/// The Cardano transaction-metadata label Proof-of-Existence records are
/// published under. Every forward-scan query filters on it.
pub const POE_METADATA_LABEL: u64 = 309;

/// The keyless Koios chunk size for `/tx_status`, `/tx_info`, `/tx_metadata`,
/// and `/tx_cbor` bodies. Koios caps the request BODY per tier — about 1 KiB on
/// the public (keyless) tier — so fourteen 64-character hex hashes plus the
/// JSON envelope is the most a keyless request may carry.
pub const KOIOS_KEYLESS_CHUNK: usize = 14;

/// The most rows Koios answers one listing with. No block holds as many transactions, so
/// a listing always covers at least one whole block.
pub const KOIOS_LIST_LIMIT: usize = 1000;

/// The keyed Koios chunk size for the same bulk POST bodies. The registered
/// tiers raise the request-body cap to about 5 KiB (the Koios API description
/// states the body "limited to 1kb for public and 5kb for registered tiers"),
/// so an authenticated request carries seventy hashes — seventy 67-byte quoted
/// hex hashes plus the JSON envelope and the pinned `/tx_info` flags stays
/// conservatively under 5 KiB. The daily/burst limits are a separate axis,
/// governed by the local egress budget ([`EgressLimits`]), not by this size.
pub const KOIOS_REGISTERED_CHUNK: usize = 70;

// ---------------------------------------------------------------------------
// Error classification
//
// A transport/status failure carries its class in the error type itself
// (`Error::ChainProviderClassified`), so the failover wrapper decides whether to
// fail over and whether to arm the cooldown from a typed value rather than by
// re-parsing a message. Keeping the class in the error (not a separate channel)
// means a `ChainGateway`'s `Result` alone carries everything a caller needs, and
// the trait surface stays unchanged.
// ---------------------------------------------------------------------------

/// The transport/status class of a chain-provider failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainErrorClass {
    /// A transport-level failure with no HTTP status: a timeout or a failed
    /// connection. Always transient.
    Transport,
    /// A response carrying a non-success HTTP status that is NOT a proven ledger
    /// rejection of a submitted body: a 5xx, a 425/429, or a provider-side 4xx
    /// such as a 401/403 auth/routing misconfig or a 404 routing error. All of
    /// these are transient and failover-eligible — a second provider can still
    /// serve the request or accept the body. A genuine ledger reject of a submit
    /// is the distinct [`ChainErrorClass::NodeReject`], never this.
    Http {
        /// The HTTP status code the provider returned.
        status: u16,
    },
    /// A DETERMINISTIC, never-accepted-by-any-node ledger rejection of a submitted
    /// transaction body: a `submit_tx` that returned a 400/422 whose body carries
    /// a node/ledger validation error (the providers include one on a real
    /// tx-reject). No node can ever accept this body, so it never fails over and
    /// the recorded attempt can be abandoned immediately. Produced ONLY by the
    /// submit paths after inspecting the error body, so a provider misconfig
    /// (401/403/404) or a transient status can never masquerade as a ledger reject.
    NodeReject {
        /// The HTTP status the node returned with the ledger validation error.
        status: u16,
    },
    /// A deterministic ledger rejection ([`Self::NodeReject`]) answered by the
    /// SECONDARY provider after the PRIMARY arm of the same failover call was
    /// attempted and failed transiently — that is, after an AMBIGUOUS wire
    /// contact with the very bytes being submitted (a timeout after send, a 5xx
    /// after processing). The rejection is real, but it cannot stand as the
    /// CALL's deterministic verdict: the primary may have delivered the bytes,
    /// and the secondary's reject may be the transaction conflicting with its
    /// own in-flight or already-landed copy. Classified TRANSIENT so the
    /// immediate abandon-and-refund can never ride it — the recorded attempt
    /// stays in flight. Produced ONLY by [`FailoverGateway`]'s
    /// submit failover; a single provider's reject is always the plain
    /// [`Self::NodeReject`].
    NodeRejectAfterAmbiguousBroadcast {
        /// The HTTP status the secondary's node returned with the ledger
        /// validation error.
        status: u16,
    },
    /// A successful response whose body did not match the expected shape (a
    /// malformed hash, a missing field, undecodable JSON). It says nothing about the
    /// request, which another provider may well answer, so it is transient.
    BadResponse,
    /// A successful, well-shaped response carrying a value that cannot exist on
    /// chain (a transaction-metadata byte string above the ledger's 64-byte
    /// cap). The provider is not relaying chain data — the corruption is in its
    /// rendering, not in the transaction — so a second provider IS expected to
    /// serve the true bytes: transient, failover-worthy, and never a verdict on
    /// the transaction itself.
    CorruptProvider,
}

impl ChainErrorClass {
    /// Whether this class warrants a failover to the secondary provider.
    ///
    /// Every class does but a proven ledger reject ([`ChainErrorClass::NodeReject`]),
    /// which a second provider would repeat. A transport failure, a non-success status
    /// (a provider-side 4xx such as a 401/403 auth misconfig included), and a response
    /// that is malformed or carries on-chain-impossible data are all failings of this one
    /// provider.
    #[must_use]
    pub fn is_transient(self) -> bool {
        match self {
            // NodeRejectAfterAmbiguousBroadcast is transient BY DESIGN: the
            // reject followed an ambiguous wire contact within the same failover
            // call, so the call's verdict is "unresolved", never "deterministic";
            // treating it as transient keeps the recorded attempt in flight for
            // the corroborated resume path instead of an immediate refund.
            ChainErrorClass::Transport
            | ChainErrorClass::BadResponse
            | ChainErrorClass::CorruptProvider
            | ChainErrorClass::Http { .. }
            | ChainErrorClass::NodeRejectAfterAmbiguousBroadcast { .. } => true,
            ChainErrorClass::NodeReject { .. } => false,
        }
    }

    /// Whether this class is specifically an HTTP 429 (the only class that arms
    /// the per-provider cooldown).
    #[must_use]
    pub fn is_rate_limited(self) -> bool {
        matches!(self, ChainErrorClass::Http { status: 429 })
    }
}

/// Build a classified chain-provider error carrying `class` in the type.
///
/// The failover wrapper and [`is_transient_chain_error`] read the class straight
/// off [`Error::ChainProviderClassified`]; the `detail` is the human-readable
/// description an operator sees in a log line.
#[must_use]
pub fn chain_error(class: ChainErrorClass, detail: impl std::fmt::Display) -> Error {
    Error::ChainProviderClassified {
        class,
        detail: detail.to_string(),
    }
}

/// Recover the [`ChainErrorClass`] of an error built by [`chain_error`].
///
/// Returns `None` for an error that carries no provider class (a database error
/// raised mid-call, or a raw [`Error::ChainProvider`]); such an error is treated
/// as non-transient by the callers below so it surfaces rather than masquerading
/// as a provider blip.
#[must_use]
pub fn classify_chain_error(error: &Error) -> Option<ChainErrorClass> {
    match error {
        Error::ChainProviderClassified { class, .. } => Some(*class),
        _ => None,
    }
}

/// Whether a chain-provider error is transient and should trigger a failover.
///
/// Every classified failure is, except a proven [`ChainErrorClass::NodeReject`] (see
/// [`ChainErrorClass::is_transient`]). An error this module did not classify (a database
/// error mid-call) is treated as non-transient so it surfaces rather than masquerading as
/// a provider blip.
#[must_use]
pub fn is_transient_chain_error(error: &Error) -> bool {
    classify_chain_error(error).is_some_and(ChainErrorClass::is_transient)
}

/// Whether a failed `submit_tx` is a DETERMINISTIC PERMANENT node rejection: the
/// node refused the transaction body and no node could ever accept it, so the
/// recorded attempt can be abandoned immediately and its inputs restored without
/// waiting for a settlement-deep conflicting spend.
///
/// This is deliberately the ONE abandon path not gated on a confirmed conflicting
/// spend, so it must be drawn conservatively: it fires ONLY for a typed,
/// never-accepted-by-any-node rejection. The submit paths (Koios `/submittx`,
/// Blockfrost `/tx/submit`) inspect the error body and raise
/// [`ChainErrorClass::NodeReject`] only for a 400/422 carrying a node/ledger
/// validation error — the providers include one on a real tx-reject (an
/// invalid/expired/already-spent transaction). That, and only that, is a
/// deterministic reject.
///
/// Everything else is treated as TRANSIENT / AMBIGUOUS and never abandons:
/// - [`ChainErrorClass::Transport`] (a timeout or connection failure) — the
///   submit may or may not have reached a node; the input may already be on the
///   wire.
/// - [`ChainErrorClass::Http`] with ANY status — a 5xx, a 425/429, or a
///   provider-side 4xx (a 401/403 auth/routing misconfig, a 404 routing error):
///   the PROVIDER, not the ledger, declined; a retry or the secondary can still
///   land the recorded bytes. A misconfigured provider must never permanently
///   fail (and auto-refund) a well-formed transaction the other provider would
///   accept.
/// - [`ChainErrorClass::BadResponse`] — the provider accepted the submit but its
///   response body did not decode (a malformed hash, a missing field); the
///   transaction may well be in the mempool, so this is ambiguous, never a reject.
/// - [`ChainErrorClass::CorruptProvider`] — the provider served data that cannot
///   exist on chain; that is a verdict on the provider, never on the
///   transaction.
/// - [`ChainErrorClass::NodeRejectAfterAmbiguousBroadcast`] — the secondary DID
///   reject the body, but only after the failover's primary arm was attempted
///   and failed transiently: the bytes may already be on the wire via the
///   primary, so the reject may be the transaction conflicting with its own
///   in-flight or landed copy. Never an immediate abandon.
/// - Any error this module did not classify (a database error raised mid-call, a
///   raw [`Error::ChainProvider`], a rate-limit storm) — unknown, so transient.
///
/// So only the explicit, body-confirmed [`ChainErrorClass::NodeReject`] reaches
/// the deterministic-reject verdict; every other failure is transient by
/// construction. Because [`FailoverGateway`] downgrades a secondary reject that
/// followed an attempted-and-failed primary arm, a plain NodeReject surfacing
/// from a failover submit additionally PROVES the reject was the outcome of the
/// bytes' only wire contact in that call.
#[must_use]
pub fn is_deterministic_node_reject(error: &Error) -> bool {
    matches!(
        classify_chain_error(error),
        Some(ChainErrorClass::NodeReject { .. })
    )
}

/// Map a `reqwest` transport error to a classified [`Error`].
///
/// A timeout or a connect failure is [`ChainErrorClass::Transport`] (transient);
/// any other transport error is also treated as transport-transient, since a
/// second provider is the right next move for a request that never produced a
/// status.
fn transport_error(detail: impl std::fmt::Display, err: &reqwest::Error) -> Error {
    chain_error(ChainErrorClass::Transport, format!("{detail}: {err}"))
}

/// Turn an HTTP status that is not a success into a classified [`Error`].
fn http_status_error(status: reqwest::StatusCode, detail: impl std::fmt::Display) -> Error {
    chain_error(
        ChainErrorClass::Http {
            status: status.as_u16(),
        },
        format!("{detail}: HTTP {}", status.as_u16()),
    )
}

/// Classify a failed `submit_tx` response from its status AND its body.
///
/// A genuine ledger rejection of the body returns a 400 (commonly) or 422 AND
/// carries a node/ledger validation error in the response body — both Koios
/// (`/submittx`) and Blockfrost (`/tx/submit`) relay the node's error text on a
/// real tx-reject. Only that combination is a [`ChainErrorClass::NodeReject`]: no
/// node can ever accept the body, so the recorded attempt may be abandoned at
/// once. Every other non-success status — a 5xx, a 425/429, a 401/403 auth or
/// routing misconfig, a 404 routing error, or a 400/422 with NO ledger error body
/// (an empty body, an HTML/proxy error page) — is a transient
/// [`ChainErrorClass::Http`] the failover wrapper retries on the secondary, so a
/// provider's misconfiguration can never permanently fail a well-formed
/// transaction.
fn submit_status_error(
    status: reqwest::StatusCode,
    body: &str,
    detail: impl std::fmt::Display,
) -> Error {
    let code = status.as_u16();
    if (code == 400 || code == 422) && body_carries_ledger_reject(body) {
        return chain_error(
            ChainErrorClass::NodeReject { status: code },
            format!("{detail}: node rejected the transaction (HTTP {code}): {body}"),
        );
    }
    chain_error(
        ChainErrorClass::Http { status: code },
        format!("{detail}: HTTP {code}: {body}"),
    )
}

/// Whether a failed-submit response body PROVES a Cardano ledger rejection of the
/// transaction, as opposed to a provider-side routing/auth/proxy error that merely
/// happens to carry a 400/422.
///
/// This is the safety-critical boundary behind the one immediate
/// abandon-with-refund path, so it demands PROVIDER-SPECIFIC, ledger-only markers
/// that only the node's own validation failure produces — never a generic JSON
/// envelope. The two providers relay a real reject verbatim from the node:
///
/// - **Koios `/submittx`** proxies `cardano-submit-api`, which returns the node's
///   structured submit-validation error as JSON tagged
///   `{"tag":"TxSubmitFail","contents":{"tag":"TxCmdTxSubmitValidationError",...
///   "ShelleyTxValidationError" ... "ApplyTxError" ...}}`.
/// - **Blockfrost `/tx/submit`** returns a string beginning `transaction submit
///   error ShelleyTxValidationError ... (ApplyTxError [...])`.
///
/// Both therefore name the ledger's own verdict: `ApplyTxError`, and
/// `ShelleyTxValidationError` or `TxValidationErrorInCardanoMode` around it. The wrappers
/// outside those (`TxSubmitFail`, `TxCmdTxSubmitValidationError`, `transaction submit
/// error`) are no proof. They also carry a node that could not be reached, and one that is
/// of another era than the ledger, as every node is for a while around a hard fork.
/// A routing/auth/proxy 400 — `{"error":"Bad Request","message":"route not
/// found"}`, a Blockfrost `{"status_code":403,"error":"Forbidden",...}`, an HTML
/// error page, a bare `Bad Request` — carries NONE of these. Generic JSON keys
/// like `error`/`message` are deliberately NOT accepted: a misconfigured provider
/// returns them with a 400, and treating that as a ledger reject would permanently
/// fail and auto-refund a valid, never-broadcast transaction.
///
/// A 400/422 WITHOUT one of these markers is therefore left transient → failover.
/// When unsure, default to transient: a wrongly-retried invalid tx is cheap; a
/// wrongly-refunded valid tx is a money/UX bug.
fn body_carries_ledger_reject(body: &str) -> bool {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    // Each is produced ONLY by the Cardano ledger's transaction-validation path
    // (relayed verbatim by cardano-submit-api / Blockfrost).
    const LEDGER_REJECT_MARKERS: &[&str] = &[
        // The ledger's apply-transaction error wrapper (every era).
        "applytxerror",
        // What the node's client wraps that in.
        "shelleytxvalidationerror",
        "txvalidationerrorincardanomode",
    ];
    LEDGER_REJECT_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// A malformed body in a successful response.
fn bad_response(detail: impl std::fmt::Display) -> Error {
    chain_error(ChainErrorClass::BadResponse, detail)
}

/// A response carrying on-chain-impossible data: the provider is corrupt, so the
/// failure is transient (the secondary serves the true bytes) and is never a
/// verdict on the transaction it was reported for.
fn corrupt_provider(detail: impl std::fmt::Display) -> Error {
    chain_error(ChainErrorClass::CorruptProvider, detail)
}

/// How old the newest block a provider shows may be. The chain gains one every twenty seconds
/// or so.
const TIP_MAX_AGE: chrono::Duration = chrono::Duration::minutes(10);

/// Refuse the tip of a provider that answers and has stopped following the chain. What it says
/// is true and never changes, so nothing would look wrong, and the other provider would not be
/// asked.
fn refuse_frozen_tip(provider: &str, block_time: Option<&serde_json::Value>) -> Result<()> {
    let block_time = block_time
        .and_then(epoch_seconds_to_date)
        .ok_or_else(|| bad_response(format!("{provider} does not say when its tip was made")))?;
    if block_time < Utc::now() - TIP_MAX_AGE {
        return Err(bad_response(format!(
            "{provider} has not seen a new block since {block_time}"
        )));
    }
    Ok(())
}

/// Validate a 64-character lowercase hex transaction id and decode it to bytes.
fn parse_tx_hash_hex(raw: &str, provider: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim().trim_matches('"');
    let bytes = hex::decode(trimmed)
        .map_err(|_| bad_response(format!("{provider} returned a non-hex transaction id")))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        bad_response(format!(
            "{provider} returned a transaction id of wrong length"
        ))
    })
}

/// Decode a 64-character hex hash (transaction or block) into a key the maps use.
fn hash_from_hex(raw: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(raw.trim()).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// Convert an epoch-seconds value (a JSON number or numeric string) to a UTC
/// instant, or `None` when the value is absent or not a non-negative integer.
fn epoch_seconds_to_date(value: &serde_json::Value) -> Option<DateTime<Utc>> {
    let secs = match value {
        serde_json::Value::Number(n) => n.as_i64(),
        serde_json::Value::String(s) => s.parse::<i64>().ok(),
        _ => None,
    }?;
    Utc.timestamp_opt(secs, 0).single()
}

// ---------------------------------------------------------------------------
// Koios gateway
// ---------------------------------------------------------------------------

/// The Koios chain gateway.
///
/// Mirrors [`super::params::KoiosParamsSource`]: a rustls reqwest client, a
/// per-network base URL, lenient numeric parsing, and the non-deprecated
/// Koios field names (`block_height`, never the removed `block_no`). Submit posts
/// binary CBOR to `/submittx`; confirmations are a two-step `/tx_status` then
/// `/tx_info` lookup so only on-chain hashes incur the heavier info call.
///
/// Addressed per the carried [`KoiosConfig`]: the public per-network URL and
/// no authentication by default; an operator base-URL override (a self-hosted
/// instance, or a test's local fake) and/or an API key sent as
/// `Authorization: Bearer` on every request when configured.
pub struct KoiosGateway {
    client: reqwest::Client,
    network: Network,
    /// How Koios is addressed: the optional base-URL override and the optional
    /// API key every request authenticates with.
    config: KoiosConfig,
    /// The egress gate every HTTP request is admitted through. A bare
    /// constructor attaches a budgeted in-memory gate so even a standalone
    /// instance cannot stampede the provider; the failover assembly swaps in
    /// the shared, Postgres-accounted gate via [`Self::with_egress`].
    egress: Arc<ProviderEgress>,
}

impl KoiosGateway {
    /// The default per-instance egress gate: budgeted at the default limits,
    /// counting in memory only.
    fn default_egress(network: Network) -> Arc<ProviderEgress> {
        Arc::new(ProviderEgress::budgeted_in_memory(
            ProviderKind::Koios,
            network,
            EgressLimits::default(),
        ))
    }

    /// Build a Koios gateway for a network with a sensible request timeout,
    /// addressed per `config` (`KoiosConfig::default()` is the keyless public
    /// tier).
    ///
    /// Returns [`Error::ChainProvider`] if the TLS-backed client cannot be built.
    pub fn new(network: Network, config: KoiosConfig) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| Error::ChainProvider(format!("building HTTP client: {e}")))?;
        Ok(Self {
            client,
            network,
            config,
            egress: Self::default_egress(network),
        })
    }

    /// Build a Koios gateway over a caller-provided client (shared pooling, a
    /// custom timeout, or a behavioural test pointing `config.base_url` at a
    /// local fake server with no TLS or live endpoint — the same seam
    /// Blockfrost's [`BlockfrostGateway::with_client`] exposes).
    #[must_use]
    pub fn with_client(client: reqwest::Client, network: Network, config: KoiosConfig) -> Self {
        Self {
            client,
            network,
            config,
            egress: Self::default_egress(network),
        }
    }

    /// Replace the egress gate (the failover assembly attaches the shared,
    /// Postgres-accounted gate; a test attaches a tight or unlimited one).
    #[must_use]
    pub fn with_egress(mut self, egress: Arc<ProviderEgress>) -> Self {
        self.egress = egress;
        self
    }

    /// The network this gateway answers for.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// The base URL for a path on this gateway's network (the override when set,
    /// else the network's public URL).
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.config.base_url_for(self.network))
    }

    /// Attach the configured API key as `Authorization: Bearer` (reqwest marks
    /// the header sensitive so it never reaches a debug log). A keyless config
    /// leaves the request untouched.
    fn authorize(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self.config.api_key.as_deref() {
            Some(key) => request.bearer_auth(key),
            None => request,
        }
    }

    /// How many transaction hashes one bulk POST body may carry: the keyed
    /// chunk under an API key (the registered tiers' ~5 KiB body cap), the
    /// keyless chunk otherwise (the public tier's ~1 KiB cap). A base-URL
    /// override without a key keeps the keyless size — the gateway cannot know
    /// what body cap a self-hosted instance enforces, and the smaller chunk is
    /// always accepted.
    fn tx_hash_chunk(&self) -> usize {
        if self.config.api_key.is_some() {
            KOIOS_REGISTERED_CHUNK
        } else {
            KOIOS_KEYLESS_CHUNK
        }
    }

    /// POST a JSON body to a Koios path and return the rows it answers with.
    async fn post_json_rows<Row: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: serde_json::Value,
    ) -> Result<Vec<Row>> {
        self.rows(self.client.post(self.url(path)).json(&body), path)
            .await
    }

    /// GET a Koios path and return the rows it answers with.
    async fn get_rows(&self, path: &str) -> Result<Vec<serde_json::Value>> {
        let request = self
            .client
            .get(self.url(path))
            .header(reqwest::header::ACCEPT, "application/json");
        self.rows(request, path).await
    }

    /// Send a request and return the rows of its answer, with transport and status
    /// failures classified for the failover wrapper. Koios answers a query that matches
    /// nothing with an empty array, so any other status, a 404 included, says nothing of
    /// the chain.
    async fn rows<Row: serde::de::DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
        path: &str,
    ) -> Result<Vec<Row>> {
        self.egress.admit().await?;
        let endpoint = path.split('?').next().unwrap_or(path);
        let resp = self
            .authorize(request)
            .send()
            .await
            .map_err(|e| transport_error(format!("Koios {endpoint}"), &e))?;
        if !resp.status().is_success() {
            return Err(http_status_error(
                resp.status(),
                format!("Koios {endpoint}"),
            ));
        }
        read_capped_json(resp, JSON_BODY_CEILING)
            .await
            .map_err(|e| bad_response(format!("Koios {endpoint} returned malformed JSON: {e}")))
    }
}

impl ChainGateway for KoiosGateway {
    async fn submit_tx(&self, signed_tx: &[u8]) -> Result<[u8; 32]> {
        self.egress.admit().await?;
        let url = self.url("/submittx");
        let resp = self
            .authorize(
                self.client
                    .post(&url)
                    .header(reqwest::header::CONTENT_TYPE, "application/cbor")
                    .body(signed_tx.to_vec()),
            )
            .send()
            .await
            .map_err(|e| transport_error(format!("POST {url}"), &e))?;
        if !resp.status().is_success() {
            // Read the error body so a genuine ledger reject (a 400/422 carrying a
            // node validation error) is classified as a deterministic NodeReject,
            // while a provider misconfig (401/403/404) or a transient status stays
            // failover-eligible and never permanently fails a well-formed tx.
            let status = resp.status();
            let body = read_diagnostic_body(resp).await;
            return Err(submit_status_error(
                status,
                &body,
                format!("submit POST {url}"),
            ));
        }
        let text = read_capped_text(resp, JSON_BODY_CEILING)
            .await
            .map_err(|e| bad_response(format!("submit response body was not text: {e}")))?;
        parse_tx_hash_hex(&text, "Koios /submittx")
    }

    async fn get_tx_confirmations(&self, tx_hashes: &[[u8; 32]]) -> Result<TxConfirmationMap> {
        if tx_hashes.is_empty() {
            return Ok(HashMap::new());
        }

        // First pass: /tx_status says which transactions are in a block, and how deep.
        let mut statuses: HashMap<[u8; 32], Option<u64>> = HashMap::new();
        let mut failures = PartialFailures::default();
        for chunk in tx_hashes.chunks(self.tx_hash_chunk()) {
            let body = serde_json::json!({ "_tx_hashes": hashes_to_hex(chunk) });
            match self
                .post_json_rows::<serde_json::Value>("/tx_status", body)
                .await
            {
                Ok(rows) => {
                    failures.answered += 1;
                    statuses.extend(parse_koios_tx_status(&rows));
                }
                Err(e) => failures.excuse(e)?,
            }
        }
        failures.finish()?;

        // Second pass: /tx_info for the on-chain subset, pinning every optional
        // flag to false so a future default flip never pulls fields we discard. What it
        // fails to answer stays inconclusive, all of it if need be: the first pass has
        // already told which transactions are not on chain.
        let needing_info: Vec<[u8; 32]> = statuses
            .iter()
            .filter_map(|(hash, confirmations)| confirmations.map(|_| *hash))
            .collect();
        let mut failures = PartialFailures::default();
        let mut info_rows: Vec<serde_json::Value> = Vec::new();
        for chunk in needing_info.chunks(self.tx_hash_chunk()) {
            let body = serde_json::json!({
                "_tx_hashes": hashes_to_hex(chunk),
                "_inputs": false,
                "_metadata": false,
                "_assets": false,
                "_certs": false,
                "_scripts": false,
                "_withdrawals": false,
                "_bytecode": false,
            });
            match self
                .post_json_rows::<serde_json::Value>("/tx_info", body)
                .await
            {
                Ok(rows) => {
                    failures.answered += 1;
                    info_rows.extend(rows);
                }
                Err(e) => failures.excuse(e)?,
            }
        }

        Ok(merge_koios_confirmations(tx_hashes, &statuses, &info_rows))
    }

    async fn get_block_info(&self, block_height: u64) -> Result<BlockInfo> {
        let path =
            format!("/blocks?block_height=eq.{block_height}&select=hash,block_time,block_height");
        let rows = self.get_rows(&path).await?;
        let row = rows
            .first()
            .ok_or_else(|| bad_response(format!("Koios has no block {block_height} yet")))?;
        let block_hash = row
            .get("hash")
            .and_then(serde_json::Value::as_str)
            .and_then(hash_from_hex)
            .ok_or_else(|| bad_response("Koios /blocks returned a malformed hash"))?;
        let block_time = row
            .get("block_time")
            .and_then(epoch_seconds_to_date)
            .ok_or_else(|| bad_response("Koios /blocks returned a malformed block_time"))?;
        Ok(BlockInfo {
            block_height,
            block_hash,
            block_time,
        })
    }

    async fn get_tip(&self) -> Result<ChainTip> {
        let rows = self.get_rows("/tip").await?;
        refuse_frozen_tip("Koios", rows.first().and_then(|row| row.get("block_time")))?;
        parse_koios_chain_tip(&rows)
    }

    async fn fetch_tx_cbor_by_hashes(&self, tx_hashes: &[[u8; 32]]) -> Result<TxCborMap> {
        let mut out: TxCborMap = HashMap::new();
        if tx_hashes.is_empty() {
            return Ok(out);
        }
        for chunk in tx_hashes.chunks(self.tx_hash_chunk()) {
            let body = serde_json::json!({ "_tx_hashes": hashes_to_hex(chunk) });
            let rows: Vec<serde_json::Value> = self.post_json_rows("/tx_cbor", body).await?;
            for row in &rows {
                let Some(hash) = row.get("tx_hash").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let Some(hash) = hash_from_hex(hash) else {
                    continue;
                };
                let Some(cbor_hex) = row.get("cbor").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                if let Ok(cbor) = hex::decode(cbor_hex) {
                    out.insert(hash, cbor);
                }
            }
        }
        Ok(out)
    }

    async fn fetch_label309_page(
        &self,
        after: u64,
        up_to: u64,
        max_records: usize,
    ) -> Result<Label309Page> {
        // An instance that lags does not say so: its listing just ends early.
        let end = self.get_block_info(up_to).await?;
        let path = format!(
            "/tx_by_metalabel?_label={POE_METADATA_LABEL}&_after_block_height={after}\
             &block_height=lte.{up_to}&order=block_height.asc&limit={KOIOS_LIST_LIMIT}"
        );
        let rows = self.get_rows(&path).await?;
        let mut listed = parse_koios_metalabel_rows(&rows)?;
        listed.retain(|tx| tx.block_height > after && tx.block_height <= up_to);
        listed.sort_by_key(|tx| (tx.block_height, tx.tx_hash));
        let mut end = end;
        if rows.len() >= KOIOS_LIST_LIMIT {
            // The listing stops somewhere in its last block.
            let cut_block = listed.last().map(|tx| tx.block_height);
            listed.retain(|tx| Some(tx.block_height) < cut_block);
            end = last_block(&listed).ok_or_else(|| {
                bad_response("Koios /tx_by_metalabel lists more in one block than fits in one")
            })?;
        }
        let end = keep_first_blocks(&mut listed, max_records).unwrap_or(end);
        let contents = self.label309_contents(&listed).await?;
        label309_page(&listed, &contents, end)
    }
}

impl KoiosGateway {
    /// What the listed transactions carry under label 309, read in tier-sized chunks.
    async fn label309_contents(&self, listed: &[ListedTx]) -> Result<ListedContents> {
        let mut contents = ListedContents::new();
        for chunk in listed.chunks(self.tx_hash_chunk()) {
            let hashes: Vec<[u8; 32]> = chunk.iter().map(|tx| tx.tx_hash).collect();
            let body = serde_json::json!({ "_tx_hashes": hashes_to_hex(&hashes) });
            let rows: Vec<KoiosMetadataRow> = self.post_json_rows("/tx_metadata", body).await?;
            for row in &rows {
                if let Some((tx_hash, content)) = parse_koios_metadata_row(row)? {
                    contents.insert(tx_hash, content);
                }
            }
        }
        Ok(contents)
    }
}

/// Hex-encode a slice of 32-byte hashes for a Koios request body.
fn hashes_to_hex(hashes: &[[u8; 32]]) -> Vec<String> {
    hashes.iter().map(hex::encode).collect()
}

/// Read the tip height and epoch from a Koios `/tip` response body.
///
/// The tip height is required (a numeric or quoted-string `block_height`, never
/// the removed deprecated `block_no`); the epoch (`epoch_no`, numeric or quoted)
/// is optional, so a row that omits it still yields a usable tip and the populate
/// loop's cold-start fallback covers the missing epoch.
///
/// Split out from the transport so the parse is testable against a committed
/// fixture with no network.
pub fn parse_koios_chain_tip(rows: &[serde_json::Value]) -> Result<ChainTip> {
    let row = rows
        .first()
        .ok_or_else(|| bad_response("Koios /tip returned no rows"))?;
    let block_height = match row.get("block_height") {
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| bad_response("Koios /tip block_height is not a u64"))?,
        Some(serde_json::Value::String(s)) => s
            .parse::<u64>()
            .map_err(|_| bad_response("Koios /tip block_height string is not a u64"))?,
        _ => return Err(bad_response("Koios /tip is missing block_height")),
    };
    let epoch = parse_optional_u64(row.get("epoch_no"));
    Ok(ChainTip {
        block_height,
        epoch,
    })
}

/// Read an optional `u64` from a JSON value that a provider may encode as a
/// number or a quoted string, returning `None` for an absent, null, or
/// unparseable value (an optional field never fails the parse).
fn parse_optional_u64(value: Option<&serde_json::Value>) -> Option<u64> {
    match value {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.parse::<u64>().ok(),
        _ => None,
    }
}

/// Parse a Koios `/tx_status` response body: the confirmations of each transaction that is
/// in a block, `None` for one Koios says is not.
///
/// Koios counts the blocks on top of the transaction's own, so it answers zero for one in
/// the newest block; the count is raised by one to match [`TxConfirmation::OnChain`].
///
/// A row that cannot be read is left out, like one Koios did not send: it says nothing.
///
/// Split out from the transport so the classification is testable against a committed
/// fixture with no network.
#[must_use]
pub fn parse_koios_tx_status(rows: &[serde_json::Value]) -> HashMap<[u8; 32], Option<u64>> {
    rows.iter()
        .filter_map(|row| {
            let hash = hash_from_hex(row.get("tx_hash")?.as_str()?)?;
            let confirmations = row.get("num_confirmations")?;
            let parsed = parse_optional_u64(Some(confirmations));
            if parsed.is_none() && !confirmations.is_null() {
                tracing::warn!(tx_hash = %hex::encode(hash), "unreadable Koios /tx_status row");
                return None;
            }
            Some((hash, parsed.map(|on_top| on_top.saturating_add(1))))
        })
        .collect()
}

/// Merge the two Koios confirmation passes into the answer map, which has every requested
/// hash.
///
/// A transaction is reported on chain ONLY when `/tx_info` supplied BOTH a real block
/// height and a real block time: a count is meaningless without coordinates, and settling
/// a record on a partial row would fabricate one. A hash that `/tx_status` counted but
/// `/tx_info` could not hydrate (cross-endpoint replica lag, a truncated response, or a
/// rollback race mid-poll) is [`TxConfirmation::Inconclusive`], and so is one `/tx_status`
/// did not answer for.
///
/// Split out from the transport so the full two-step behaviour, including the
/// incomplete-`/tx_info` case, is testable against committed fixtures with no
/// HTTP.
#[must_use]
pub fn merge_koios_confirmations(
    requested: &[[u8; 32]],
    statuses: &HashMap<[u8; 32], Option<u64>>,
    info_rows: &[serde_json::Value],
) -> TxConfirmationMap {
    let mut out: TxConfirmationMap = requested
        .iter()
        .map(|hash| match statuses.get(hash) {
            Some(None) => (*hash, TxConfirmation::NotOnChain),
            Some(Some(_)) | None => (*hash, TxConfirmation::Inconclusive),
        })
        .collect();

    for row in info_rows {
        let Some(hash) = row
            .get("tx_hash")
            .and_then(serde_json::Value::as_str)
            .and_then(hash_from_hex)
        else {
            continue;
        };
        let Some(Some(num)) = statuses.get(&hash) else {
            continue;
        };
        // Both are read leniently (a number OR a quoted-string integer) because some
        // Koios deployments quote even numeric fields; reading them strictly would skip a
        // legitimately confirmed tx on such a deployment.
        let Some(block_height) = parse_optional_u64(row.get("block_height")) else {
            continue;
        };
        let Some(block_time) = row.get("tx_timestamp").and_then(epoch_seconds_to_date) else {
            continue;
        };
        out.insert(
            hash,
            TxConfirmation::on_chain(*num, block_height, block_time),
        );
    }

    out
}

/// Keeps a batched lookup going past the requests its provider fails on, so that one
/// transaction a provider cannot answer for does not keep the rest from being seen.
#[derive(Default)]
struct PartialFailures {
    /// Requests answered so far.
    answered: usize,
    /// Requests failed so far.
    failed: usize,
    /// The last failure, for when nothing was answered.
    last: Option<Error>,
}

impl PartialFailures {
    /// How many more requests may fail than are answered before the provider counts as
    /// down and the rest are not tried.
    const MARGIN: usize = 3;

    /// Pass over a failed request, or return the error when it concerns the provider and
    /// not the request: it is limiting us, unreachable, refuses our credentials, or fails
    /// on nearly everything.
    fn excuse(&mut self, error: Error) -> Result<()> {
        let concerns_the_request = match classify_chain_error(&error) {
            Some(ChainErrorClass::BadResponse) => true,
            Some(ChainErrorClass::Http { status }) => status == 400 || status >= 500,
            _ => false,
        };
        self.failed += 1;
        if !concerns_the_request || self.failed > self.answered + Self::MARGIN {
            return Err(error);
        }
        tracing::warn!(error = %error, "a chain provider failed on part of a confirmation lookup");
        self.last = Some(error);
        Ok(())
    }

    /// The outcome of the whole lookup: an error if every request failed.
    fn finish(self) -> Result<()> {
        match self.last {
            Some(error) if self.answered == 0 => Err(error),
            _ => Ok(()),
        }
    }
}

/// One transaction a provider lists under label 309.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedTx {
    /// 32-byte transaction id.
    pub tx_hash: [u8; 32],
    /// 32-byte block hash.
    pub block_hash: [u8; 32],
    /// The block height the transaction landed in.
    pub block_height: u64,
    /// The block time the transaction landed in.
    pub block_time: DateTime<Utc>,
}

/// What listed transactions carry under label 309: the bytes of a record, or `None` for
/// something that is no record. A transaction the provider could not show is left out.
pub type ListedContents = HashMap<[u8; 32], ListedContent>;

/// What one listed transaction carries under label 309, as in [`ListedContents`].
pub type ListedContent = Option<Vec<u8>>;

/// The last block of a listing in ascending order, or `None` when it is empty.
fn last_block(listed: &[ListedTx]) -> Option<BlockInfo> {
    listed.last().map(|tx| BlockInfo {
        block_height: tx.block_height,
        block_hash: tx.block_hash,
        block_time: tx.block_time,
    })
}

/// Cut a listing in ascending order down to its first blocks, as many as hold
/// `max_records` transactions together but one at the least. Returns the last block kept,
/// or `None` when nothing had to go.
pub fn keep_first_blocks(listed: &mut Vec<ListedTx>, max_records: usize) -> Option<BlockInfo> {
    let first_out = listed.get(max_records)?.block_height;
    let lowest = listed.first()?.block_height;
    let before = listed.len();
    listed.retain(|tx| tx.block_height < first_out || tx.block_height == lowest);
    (listed.len() < before)
        .then(|| last_block(listed))
        .flatten()
}

/// Make the page that ends at `end` out of a listing in ascending order and what its
/// transactions carry. A transaction whose content is missing ends the page below its
/// block, to be read by a later page; with nothing below it there is no page.
pub fn label309_page(
    listed: &[ListedTx],
    contents: &ListedContents,
    end: BlockInfo,
) -> Result<Label309Page> {
    let unread = listed
        .iter()
        .find(|tx| !contents.contains_key(&tx.tx_hash))
        .map(|tx| tx.block_height);
    let (listed, through) = match unread {
        None => (listed, end),
        Some(height) => {
            let below = listed.partition_point(|tx| tx.block_height < height);
            let listed = &listed[..below];
            let through = last_block(listed).ok_or_else(|| {
                bad_response(format!(
                    "a label-309 transaction of block {height} is listed but not shown"
                ))
            })?;
            (listed, through)
        }
    };
    let txs = listed.iter().map(|tx| Label309Tx {
        tx_hash: tx.tx_hash,
        block_height: tx.block_height,
        block_time: tx.block_time,
        metadata_cbor: contents.get(&tx.tx_hash).cloned().flatten(),
    });
    Ok(Label309Page {
        txs: txs.collect(),
        through,
    })
}

/// Parse a Koios `/tx_by_metalabel` response body into the transactions it lists.
///
/// Every row is a label-309 transaction, so one that does not parse is malformed provider
/// data and fails the whole listing: leaving it out would lose a record for good.
///
/// `block_height` is read leniently as a number OR a quoted-string integer,
/// because some Koios deployments render even numeric fields as quoted strings.
pub fn parse_koios_metalabel_rows(rows: &[serde_json::Value]) -> Result<Vec<ListedTx>> {
    let hash = |row: &serde_json::Value, field: &str| {
        row.get(field)
            .and_then(serde_json::Value::as_str)
            .and_then(hash_from_hex)
    };
    rows.iter()
        .map(|row| {
            Some(ListedTx {
                tx_hash: hash(row, "tx_hash")?,
                block_hash: hash(row, "block_hash")?,
                block_height: parse_optional_u64(row.get("block_height"))?,
                block_time: row.get("tx_timestamp").and_then(epoch_seconds_to_date)?,
            })
        })
        .collect::<Option<Vec<ListedTx>>>()
        .ok_or_else(|| bad_response("Koios /tx_by_metalabel returned an unreadable row"))
}

/// One row of a Koios `/tx_metadata` answer.
///
/// The metadata is whatever a stranger put on chain, so it stays unparsed text
/// here: a value nested deeper than the JSON parser allows would otherwise fail
/// the whole batch, and with it hold the scan in front of one transaction.
#[derive(Debug, serde::Deserialize)]
pub struct KoiosMetadataRow {
    #[serde(default)]
    tx_hash: Option<String>,
    #[serde(default)]
    metadata: Option<Box<RawValue>>,
}

/// Parse one Koios `/tx_metadata` row into a transaction and what it carries under label
/// 309.
///
/// The on-chain label-309 metadatum is a CBOR array of byte-string chunks (each
/// <= 64 bytes); Koios renders it as a JSON array of `"0x<hex>"` strings.
/// Concatenating the decoded chunks recovers the bare canonical record bytes the
/// validator expects.
///
/// `Ok(None)` is a row that shows no label 309, which a listed transaction has.
/// `Ok(Some((_, None)))` is a verdict on the TRANSACTION: what it carries there is not the
/// chunk-array carriage (shapes that can exist on chain). An error is a verdict on the
/// PROVIDER: a chunk no chain could carry (see `label309_chunks_from_json`).
pub fn parse_koios_metadata_row(
    row: &KoiosMetadataRow,
) -> Result<Option<([u8; 32], ListedContent)>> {
    let Some(tx_hash) = row.tx_hash.as_deref().and_then(hash_from_hex) else {
        return Ok(None);
    };
    let labels = row
        .metadata
        .as_deref()
        .and_then(|raw| serde_json::from_str::<HashMap<String, &RawValue>>(raw.get()).ok());
    let Some(label_entry) =
        labels.and_then(|labels| labels.get(&POE_METADATA_LABEL.to_string()).copied())
    else {
        return Ok(None);
    };
    Ok(Some((tx_hash, label309_chunks_from_json(label_entry)?)))
}

/// Concatenate a Koios-rendered label-309 chunk array (`["0x<hex>", ...]`) into
/// the bare record bytes.
///
/// `Ok(None)` when the value is not an array of byte strings. Such a value
/// (a map, a number, a text chunk) can genuinely exist on chain under label
/// 309, so it is a verdict on the transaction and the caller skips it. Text without the
/// `0x` that marks bytes is text, hex or not: the other provider shows it as such. An error
/// when a chunk, wherever in the array, decodes past the ledger's 64-byte
/// metadata-string cap: no rendering of legitimate chain data can exceed it
/// (on-chain text values cap at 64 characters and byte values at 64 bytes), so an
/// oversized chunk means the provider response is corrupt — a provider-level
/// failure, never a verdict on the transaction.
fn label309_chunks_from_json(value: &RawValue) -> Result<Option<Vec<u8>>> {
    let Ok(elements) = serde_json::from_str::<Vec<&RawValue>>(value.get()) else {
        return Ok(None);
    };
    let mut body = Some(Vec::new());
    for element in elements {
        let chunk = serde_json::from_str::<String>(element.get())
            .ok()
            .and_then(|text| hex::decode(text.strip_prefix("0x")?).ok());
        let Some(chunk) = chunk else {
            // Not a carriage, but a later element may still show that the response
            // is not chain data.
            body = None;
            continue;
        };
        if chunk.len() > METADATA_CHUNK_CAP {
            return Err(corrupt_provider(format!(
                "Koios rendered a {}-byte label-309 metadata chunk; the ledger caps \
                 metadata strings at {METADATA_CHUNK_CAP} bytes, so this response is \
                 not chain data",
                chunk.len()
            )));
        }
        if let Some(body) = &mut body {
            body.extend_from_slice(&chunk);
        }
    }
    Ok(body)
}

/// Unwrap the on-chain label-309 metadatum CBOR into the bare canonical record
/// bytes.
///
/// Blockfrost's `/metadata/txs/labels/{label}/cbor` endpoint returns the whole
/// transaction-metadata map for the label as hex, i.e. `{309: [chunk, ...]}`, not
/// the bare chunk array Koios's JSON `/tx_metadata` already digs out from under
/// the `309` key. So this accepts either shape: a top-level map keyed by 309 (the
/// live Blockfrost form, whose `309` value is the chunk array) or the bare chunk
/// array itself. Either way it concatenates the byte-string chunks into the
/// canonical record bytes the validator expects, so both providers feed the
/// validator byte-identical input.
///
/// The transport rules are enforced here, with the two failure directions kept
/// apart. `Ok(None)` is a verdict on the TRANSACTION: the value is not a
/// chunk-array carriage (not an array, a non-byte-string element) — shapes that
/// can genuinely exist on chain under label 309 — so the caller skips it. An
/// error is a verdict on the PROVIDER: bytes that are no CBOR at all, or a byte-string
/// chunk above the ledger's 64-byte metadata-string cap, wherever in the array, cannot
/// exist on chain, so a response carrying them is corrupt and must fail the fetch rather
/// than skip the transaction. Nothing that anyone can publish may be an error, because an error
/// holds the scan where it is. Zero-length chunks are tolerated (chunk boundaries
/// are semantics-free). Definiteness of the provider's re-serialised length
/// encodings is not distinguished by the permissive decode; the reassembled body is
/// then strictly validated before anything is indexed, so a non-canonical body
/// never enters the index.
pub fn unwrap_label309_chunked_metadatum(metadatum_cbor: &[u8]) -> Result<Option<Vec<u8>>> {
    use cardanowall::cbor::PermissiveValue;
    if !is_well_formed_cbor(metadatum_cbor) {
        return Err(corrupt_provider(
            "the label-309 metadatum is not CBOR, so this response is not chain data",
        ));
    }
    // Peel a `{309: <chunks>}` metadata-map wrapper when present, otherwise take
    // the value as the chunk array directly. The map is sliced, not decoded: a
    // value under any other label is none of the record's business, however deep
    // it is. A map with other keys than labels is itself the value under 309, and
    // no chunk array.
    let is_map = metadatum_cbor.first().is_some_and(|head| head >> 5 == 5);
    let label_309 = if is_map {
        cardanowall::verifier::unwrap_auxiliary_data(metadatum_cbor)
            .ok()
            .and_then(|unwrapped| unwrapped.label_309_value)
    } else {
        Some(metadatum_cbor.to_vec())
    };
    let Some(label_309) = label_309 else {
        return Ok(None);
    };
    let Ok(PermissiveValue::Array(elements)) =
        cardanowall::cbor::decode_cbor_permissive(&label_309)
    else {
        return Ok(None);
    };
    let mut body = Some(Vec::new());
    for element in elements {
        let PermissiveValue::Bytes(chunk) = element else {
            // Not a carriage, but a later element may still show that the response
            // is not chain data.
            body = None;
            continue;
        };
        if chunk.len() > METADATA_CHUNK_CAP {
            return Err(corrupt_provider(format!(
                "label-309 metadatum carries a {}-byte chunk; the ledger caps \
                 metadata strings at {METADATA_CHUNK_CAP} bytes, so this response \
                 is not chain data",
                chunk.len()
            )));
        }
        if let Some(body) = &mut body {
            body.extend_from_slice(&chunk);
        }
    }
    Ok(body)
}

/// Whether the bytes are exactly one CBOR item, of whatever kind and however deep.
fn is_well_formed_cbor(bytes: &[u8]) -> bool {
    let mut decoder = pallas_codec::minicbor::Decoder::new(bytes);
    decoder.skip().is_ok() && decoder.position() == bytes.len()
}

/// The ledger's cap on a single transaction-metadata byte string. A label-309
/// transport chunk above it cannot appear on chain, so the unwrap rejects it.
const METADATA_CHUNK_CAP: usize = 64;

// ---------------------------------------------------------------------------
// Blockfrost gateway
// ---------------------------------------------------------------------------

/// The Blockfrost label-metadata page size. Blockfrost paginates this endpoint at
/// 100 rows per page; a short page is the last page.
pub const BLOCKFROST_SCAN_PAGE_SIZE: usize = 100;

/// The ceiling on pages a single forward-scan fetch walks on Blockfrost, so one
/// tick cannot page through unbounded history; the caller re-enqueues to resume.
pub const BLOCKFROST_MAX_SCAN_PAGES: usize = 50;

/// Parse one Blockfrost `/metadata/txs/labels/{label}/cbor` row into a
/// `(tx_hash, metadatum_cbor)` pair, or `None` when the row carries no usable
/// hash or metadata.
///
/// Prefers the non-deprecated `metadata` field (plain hex); falls back to the
/// deprecated `cbor_metadata` (which may carry a `\x` Postgres-bytea prefix) only
/// when the new field is absent. Split out from the transport so the row parse is
/// testable against a committed fixture with no HTTP.
#[must_use]
pub fn parse_blockfrost_label_row(row: &serde_json::Value) -> Option<([u8; 32], Vec<u8>)> {
    let tx_hash = row
        .get("tx_hash")
        .and_then(serde_json::Value::as_str)
        .and_then(hash_from_hex)?;
    let metadata_hex = match row.get("metadata").and_then(serde_json::Value::as_str) {
        Some(hex_str) => hex_str.to_string(),
        None => {
            let deprecated = row
                .get("cbor_metadata")
                .and_then(serde_json::Value::as_str)?;
            deprecated
                .strip_prefix("\\x")
                .unwrap_or(deprecated)
                .to_string()
        }
    };
    if metadata_hex.is_empty() {
        return None;
    }
    let metadatum_cbor = hex::decode(&metadata_hex).ok()?;
    Some((tx_hash, metadatum_cbor))
}

/// The Blockfrost base URL for a network, used when a project id is configured so
/// the secondary actually answers rather than being a second Koios instance.
#[must_use]
pub fn blockfrost_base_url(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "https://cardano-mainnet.blockfrost.io/api/v0",
        Network::Preprod => "https://cardano-preprod.blockfrost.io/api/v0",
        Network::Preview => "https://cardano-preview.blockfrost.io/api/v0",
    }
}

/// The project-id-authenticated Blockfrost gateway, the configured secondary.
///
/// Blockfrost has no batch confirmation endpoint, so [`Self::get_tx_confirmations`]
/// fetches per hash and reads the tip once per batch (every confirmation count
/// derives from the same tip). The project id is held as decrypted-at-rest
/// material the constructor was handed from a configured file path; it is never
/// hardcoded and never logged.
pub struct BlockfrostGateway {
    client: reqwest::Client,
    network: Network,
    base_url: String,
    /// The project id, a deploy-time secret wiped on drop.
    project_id: Zeroizing<String>,
    /// The egress gate every HTTP request is admitted through. A bare
    /// constructor attaches a budgeted in-memory gate; the failover assembly
    /// swaps in the shared, Postgres-accounted gate via [`Self::with_egress`].
    egress: Arc<ProviderEgress>,
}

impl BlockfrostGateway {
    /// The default per-instance egress gate: budgeted at the default limits,
    /// counting in memory only.
    fn default_egress(network: Network) -> Arc<ProviderEgress> {
        Arc::new(ProviderEgress::budgeted_in_memory(
            ProviderKind::Blockfrost,
            network,
            EgressLimits::default(),
        ))
    }

    /// Build a Blockfrost gateway for a network from a project id, with a
    /// sensible request timeout.
    ///
    /// Returns [`Error::ChainProvider`] if the TLS-backed client cannot be built.
    /// The project id is supplied by the caller (read from a configured file
    /// path), never embedded here.
    pub fn new(network: Network, project_id: Zeroizing<String>) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| Error::ChainProvider(format!("building HTTP client: {e}")))?;
        Ok(Self {
            client,
            network,
            base_url: blockfrost_base_url(network).to_string(),
            project_id,
            egress: Self::default_egress(network),
        })
    }

    /// Build a Blockfrost gateway over a caller-provided client and base URL (the
    /// test seam for pointing at a local fake without TLS or a real endpoint).
    #[must_use]
    pub fn with_client(
        client: reqwest::Client,
        network: Network,
        base_url: String,
        project_id: Zeroizing<String>,
    ) -> Self {
        Self {
            client,
            network,
            base_url,
            project_id,
            egress: Self::default_egress(network),
        }
    }

    /// Replace the egress gate (the failover assembly attaches the shared,
    /// Postgres-accounted gate; a test attaches a tight or unlimited one).
    #[must_use]
    pub fn with_egress(mut self, egress: Arc<ProviderEgress>) -> Self {
        self.egress = egress;
        self
    }

    /// The network this gateway answers for.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// GET a Blockfrost path, returning the decoded JSON body or `None` on a 404.
    async fn get_json(&self, path: &str, label: &str) -> Result<Option<serde_json::Value>> {
        self.egress.admit().await?;
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .client
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/json")
            .header("project_id", self.project_id.as_str())
            .send()
            .await
            .map_err(|e| transport_error(format!("GET {url}"), &e))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(http_status_error(
                resp.status(),
                format!("{label} GET {url}"),
            ));
        }
        let body: serde_json::Value = read_capped_json(resp, JSON_BODY_CEILING)
            .await
            .map_err(|e| bad_response(format!("{label} returned malformed JSON: {e}")))?;
        Ok(Some(body))
    }
}

impl ChainGateway for BlockfrostGateway {
    async fn submit_tx(&self, signed_tx: &[u8]) -> Result<[u8; 32]> {
        self.egress.admit().await?;
        let url = format!("{}/tx/submit", self.base_url);
        let resp = self
            .client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/cbor")
            .header("project_id", self.project_id.as_str())
            .body(signed_tx.to_vec())
            .send()
            .await
            .map_err(|e| transport_error(format!("POST {url}"), &e))?;
        if !resp.status().is_success() {
            // Read the error body so a genuine ledger reject (a 400/422 carrying a
            // node validation error) is classified as a deterministic NodeReject,
            // while a provider misconfig (401/403/404) or a transient status stays
            // failover-eligible and never permanently fails a well-formed tx.
            let status = resp.status();
            let body = read_diagnostic_body(resp).await;
            return Err(submit_status_error(
                status,
                &body,
                format!("submit POST {url}"),
            ));
        }
        let text = read_capped_text(resp, JSON_BODY_CEILING)
            .await
            .map_err(|e| bad_response(format!("submit response body was not text: {e}")))?;
        parse_tx_hash_hex(&text, "Blockfrost /tx/submit")
    }

    async fn get_tx_confirmations(&self, tx_hashes: &[[u8; 32]]) -> Result<TxConfirmationMap> {
        let mut out = TxConfirmationMap::new();
        let mut failures = PartialFailures::default();
        // Every confirmation count is (tip observed now) - block_height + 1, so
        // the tip is fetched at most once per batch, lazily, only when at least
        // one hash is on chain.
        let mut tip: Option<u64> = None;
        for hash in tx_hashes {
            let body = match self.fetch_tx(hash).await {
                Ok(body) => body,
                Err(e) => {
                    failures.excuse(e)?;
                    out.insert(*hash, TxConfirmation::Inconclusive);
                    continue;
                }
            };
            failures.answered += 1;
            let Some(body) = body else {
                // A 404 is Blockfrost's AFFIRMATIVE "no such transaction".
                out.insert(*hash, TxConfirmation::NotOnChain);
                continue;
            };
            // A row without both a height and a time is of a transaction not yet in a
            // block, or partially hydrated. The transaction exists, so this is no
            // absence; but settling on it would fabricate a coordinate.
            let block_height = body.get("block_height").and_then(serde_json::Value::as_u64);
            let block_time = body.get("block_time").and_then(epoch_seconds_to_date);
            let (Some(block_height), Some(block_time)) = (block_height, block_time) else {
                out.insert(*hash, TxConfirmation::Inconclusive);
                continue;
            };
            let tip_height = match tip {
                Some(t) => t,
                None => {
                    let t = self.fetch_tip().await?;
                    tip = Some(t);
                    t
                }
            };
            let num = tip_height.saturating_sub(block_height) + 1;
            out.insert(
                *hash,
                TxConfirmation::on_chain(num, block_height, block_time),
            );
        }
        failures.finish()?;
        Ok(out)
    }

    async fn get_block_info(&self, block_height: u64) -> Result<BlockInfo> {
        let body = self
            .get_json(&format!("/blocks/{block_height}"), "Blockfrost /blocks")
            .await?
            .ok_or_else(|| bad_response(format!("Blockfrost has no block {block_height} yet")))?;
        let hash = body
            .get("hash")
            .and_then(serde_json::Value::as_str)
            .and_then(hash_from_hex)
            .ok_or_else(|| bad_response("Blockfrost /blocks returned a malformed hash"))?;
        let block_time = body
            .get("time")
            .and_then(epoch_seconds_to_date)
            .ok_or_else(|| bad_response("Blockfrost /blocks is missing time"))?;
        Ok(BlockInfo {
            block_height,
            block_hash: hash,
            block_time,
        })
    }

    async fn get_tip(&self) -> Result<ChainTip> {
        let block = self.latest_block().await?;
        refuse_frozen_tip("Blockfrost", block.get("time"))?;
        parse_blockfrost_chain_tip(&block)
    }

    async fn fetch_tx_cbor_by_hashes(&self, tx_hashes: &[[u8; 32]]) -> Result<TxCborMap> {
        let mut out: TxCborMap = HashMap::new();
        for hash in tx_hashes {
            let hex = hex::encode(hash);
            let Some(body) = self
                .get_json(&format!("/txs/{hex}/cbor"), "Blockfrost /txs/cbor")
                .await?
            else {
                continue;
            };
            if let Some(cbor_hex) = body.get("cbor").and_then(serde_json::Value::as_str) {
                if let Ok(cbor) = hex::decode(cbor_hex) {
                    out.insert(*hash, cbor);
                }
            }
        }
        Ok(out)
    }

    async fn fetch_label309_page(
        &self,
        after: u64,
        up_to: u64,
        max_records: usize,
    ) -> Result<Label309Page> {
        let end = self.get_block_info(up_to).await?;
        // Blockfrost lists the label newest-first with no height filter, and leaves the
        // heights out, so the listing is walked down to the first transaction at `after`
        // or below, looking each of them up.
        let mut listed: Vec<ListedTx> = Vec::new();
        let mut contents = ListedContents::new();
        // A transaction that cannot be read has a height nobody knows. It is no lower than
        // that of the next one down the listing, so the page ends below that one's block.
        let mut unread_above = false;
        let mut unread_from: Option<u64> = None;
        let mut newest: Option<ListedTx> = None;
        let mut page = 0;
        'walk: loop {
            page += 1;
            if page > BLOCKFROST_MAX_SCAN_PAGES {
                // What lies right above `after` has not been reached, and it comes first.
                return Err(bad_response(format!(
                    "Blockfrost lists more than {BLOCKFROST_MAX_SCAN_PAGES} pages of label-309 \
                     transactions above block {after}"
                )));
            }
            let path = format!(
                "/metadata/txs/labels/{POE_METADATA_LABEL}/cbor?order=desc&count={BLOCKFROST_SCAN_PAGE_SIZE}&page={page}"
            );
            let label = "Blockfrost /metadata/txs/labels";
            let body = self.get_json(&path, label).await?;
            // Past its end the listing is an empty array; a 404 is no listing at all.
            let rows = body
                .as_ref()
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| bad_response(format!("{label} did not return an array")))?;
            for row in rows {
                let read = match parse_blockfrost_label_row(row) {
                    Some((tx_hash, metadatum)) => {
                        (self.fetch_listed_tx(&tx_hash).await?).map(|tx| (tx, metadatum))
                    }
                    None => None,
                };
                if page == 1 && newest.is_none() {
                    newest = read.as_ref().map(|(tx, _)| tx.clone());
                }
                let Some((tx, metadatum)) = read else {
                    unread_above = true;
                    continue;
                };
                if std::mem::take(&mut unread_above) {
                    unread_from = Some(tx.block_height);
                }
                if tx.block_height <= after {
                    break 'walk;
                }
                if tx.block_height <= up_to {
                    contents.insert(tx.tx_hash, unwrap_label309_chunked_metadatum(&metadatum)?);
                    listed.push(tx);
                }
            }
            if rows.len() < BLOCKFROST_SCAN_PAGE_SIZE {
                break;
            }
        }
        if unread_above {
            unread_from = Some(0);
        }
        // A rollback takes transactions off the top of the listing and the rest move up,
        // some of them past a page that was not read yet. There was none if the newest one
        // is still in its block.
        if page > 1 {
            let still_there = match &newest {
                Some(tx) => self.fetch_listed_tx(&tx.tx_hash).await? == newest,
                None => false,
            };
            if !still_there {
                return Err(bad_response(
                    "Blockfrost's listing of label-309 transactions changed while it was read",
                ));
            }
        }

        listed.sort_by_key(|tx| (tx.block_height, tx.tx_hash));
        let mut end = end;
        if let Some(height) = unread_from.filter(|height| *height <= up_to) {
            listed.retain(|tx| tx.block_height < height);
            end = last_block(&listed).ok_or_else(|| {
                bad_response("Blockfrost lists a label-309 transaction it does not show")
            })?;
        }
        let end = keep_first_blocks(&mut listed, max_records).unwrap_or(end);
        label309_page(&listed, &contents, end)
    }
}

impl BlockfrostGateway {
    /// Read a transaction from `GET /txs/{hash}`, or `None` when there is no such one. An
    /// answer about another transaction is an error: its block would pass for this one's.
    async fn fetch_tx(&self, tx_hash: &[u8; 32]) -> Result<Option<serde_json::Value>> {
        let hex = hex::encode(tx_hash);
        let body = self
            .get_json(&format!("/txs/{hex}"), "Blockfrost /txs")
            .await?;
        let named = |body: &serde_json::Value| {
            body.get("hash").and_then(serde_json::Value::as_str) == Some(&hex)
        };
        if body.as_ref().is_some_and(|body| !named(body)) {
            return Err(bad_response(format!(
                "Blockfrost /txs/{hex} answered about another transaction"
            )));
        }
        Ok(body)
    }

    /// Read where a listed transaction landed from `GET /txs/{hash}`, or `None` when the
    /// answer does not say.
    async fn fetch_listed_tx(&self, tx_hash: &[u8; 32]) -> Result<Option<ListedTx>> {
        let body = self.fetch_tx(tx_hash).await?;
        Ok(body.and_then(|body| {
            Some(ListedTx {
                tx_hash: *tx_hash,
                block_hash: body
                    .get("block")
                    .and_then(serde_json::Value::as_str)
                    .and_then(hash_from_hex)?,
                block_height: body
                    .get("block_height")
                    .and_then(serde_json::Value::as_u64)?,
                block_time: body.get("block_time").and_then(epoch_seconds_to_date)?,
            })
        }))
    }

    /// Read the current tip height (the confirmation path's lazy per-batch tip read).
    async fn fetch_tip(&self) -> Result<u64> {
        Ok(parse_blockfrost_chain_tip(&self.latest_block().await?)?.block_height)
    }

    /// Read the newest block, which carries the epoch next to its height.
    async fn latest_block(&self) -> Result<serde_json::Value> {
        self.get_json("/blocks/latest", "Blockfrost /blocks/latest")
            .await?
            .ok_or_else(|| bad_response("Blockfrost /blocks/latest returned no body"))
    }
}

/// Parse the Blockfrost `/blocks/latest` body. The epoch is optional, as Koios's is.
fn parse_blockfrost_chain_tip(block: &serde_json::Value) -> Result<ChainTip> {
    let block_height = block
        .get("height")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| bad_response("Blockfrost /blocks/latest is missing height"))?;
    Ok(ChainTip {
        block_height,
        epoch: parse_optional_u64(block.get("epoch")),
    })
}

// ---------------------------------------------------------------------------
// Failover wrapper
// ---------------------------------------------------------------------------

/// A primary/secondary failover wrapper over two [`ChainGateway`]s.
///
/// A transient failure on the primary ([`ChainErrorClass::is_transient`]) fails over
/// to the secondary; a proven ledger reject propagates straight to the
/// caller without a failover attempt. The cooldown store is consulted before the
/// primary call and written through on a 429: a primary already in cooldown is
/// skipped straight to the secondary, and a fresh 429 from the primary engages
/// the cooldown so a sustained storm parks the loop and survives a restart. When
/// BOTH providers return 429 (the primary parked or 429'd, then the secondary
/// 429'd too) the wrapper engages each provider's cooldown and raises
/// [`Error::ChainRateLimitStorm`], which the submit/confirm/scan loops defer on.
///
/// One submit-specific honesty rule: a deterministic
/// [`ChainErrorClass::NodeReject`] from the SECONDARY after the primary arm was
/// attempted and failed transiently is downgraded to the transient
/// [`ChainErrorClass::NodeRejectAfterAmbiguousBroadcast`] — the failed primary
/// attempt is an ambiguous wire contact with the submitted bytes, so the call's
/// verdict is unresolved, never deterministic. A skipped (parked) primary does
/// not downgrade: it never touched the payload.
pub struct FailoverGateway<P: ChainGateway, S: ChainGateway> {
    primary: P,
    secondary: S,
    primary_kind: ProviderKind,
    secondary_kind: ProviderKind,
    cooldown: ProviderCooldown,
    network: Network,
}

impl<P: ChainGateway, S: ChainGateway> FailoverGateway<P, S> {
    /// Wrap a primary and secondary gateway, naming each provider for the
    /// cooldown store and the failover reason, against a cooldown store and the
    /// network the pair serves.
    pub fn new(
        primary: P,
        secondary: S,
        primary_kind: ProviderKind,
        secondary_kind: ProviderKind,
        cooldown: ProviderCooldown,
        network: Network,
    ) -> Self {
        Self {
            primary,
            secondary,
            primary_kind,
            secondary_kind,
            cooldown,
            network,
        }
    }

    /// The network this failover pair serves.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// Borrow the primary/secondary provider kinds (for tracing).
    #[must_use]
    pub fn provider_kinds(&self) -> (ProviderKind, ProviderKind) {
        (self.primary_kind, self.secondary_kind)
    }

    /// Borrow the cooldown store (for tests and tracing of the per-provider gate).
    #[must_use]
    pub fn cooldown(&self) -> &ProviderCooldown {
        &self.cooldown
    }

    /// Run one call through the failover policy.
    ///
    /// The primary runs first. A transient failure of it fails over to the secondary, and
    /// any other propagates without a failover attempt. A provider that answers 429 is
    /// parked for [`DEFAULT_COOLDOWN`], and a parked one is not asked at all: the other
    /// answers alone. When both are rate-limiting us the call raises
    /// [`Error::ChainRateLimitStorm`] with the instant the first of them is free again,
    /// which the submit/confirm/scan loops defer on.
    async fn run<T, PF, SF>(&self, primary_call: PF, secondary_call: SF) -> Result<T>
    where
        PF: std::future::Future<Output = Result<T>>,
        SF: std::future::Future<Output = Result<T>>,
    {
        let primary_failure = match self.parked_until(self.primary_kind).await? {
            Some(until) => PrimaryFailure::RateLimited { until },
            None => match primary_call.await {
                Ok(value) => return Ok(value),
                Err(err) => match classify_chain_error(&err) {
                    Some(class) if class.is_rate_limited() => PrimaryFailure::RateLimited {
                        until: self.park(self.primary_kind).await?,
                    },
                    Some(class) if class.is_transient() => PrimaryFailure::Transient(err),
                    // Unclassified (e.g. a database error), or deterministic, and then a
                    // second provider repeats it.
                    _ => return Err(err),
                },
            },
        };
        self.run_secondary(secondary_call, primary_failure).await
    }

    /// The instant a provider is parked until, if it is.
    async fn parked_until(&self, provider: ProviderKind) -> Result<Option<DateTime<Utc>>> {
        self.cooldown.active_until(provider, self.network).await
    }

    /// Park a provider that answered 429, returning until when.
    async fn park(&self, provider: ProviderKind) -> Result<DateTime<Utc>> {
        let until = Utc::now() + DEFAULT_COOLDOWN;
        self.cooldown.engage(provider, self.network, until).await?;
        Ok(until)
    }

    /// Run the secondary in the place of a primary that gave no answer.
    async fn run_secondary<T, SF>(
        &self,
        secondary_call: SF,
        primary_failure: PrimaryFailure,
    ) -> Result<T>
    where
        SF: std::future::Future<Output = Result<T>>,
    {
        let storm = |secondary_until: DateTime<Utc>, primary_until: DateTime<Utc>| {
            Error::ChainRateLimitStorm {
                cooldown_until: secondary_until.min(primary_until),
            }
        };
        if let Some(parked_until) = self.parked_until(self.secondary_kind).await? {
            return Err(match primary_failure {
                PrimaryFailure::RateLimited { until } => storm(parked_until, until),
                PrimaryFailure::Transient(err) => err,
            });
        }
        let err = match secondary_call.await {
            Ok(value) => return Ok(value),
            Err(err) => err,
        };
        match (classify_chain_error(&err), primary_failure) {
            (Some(class), primary_failure) if class.is_rate_limited() => {
                let parked_until = self.park(self.secondary_kind).await?;
                Err(match primary_failure {
                    PrimaryFailure::RateLimited { until } => storm(parked_until, until),
                    PrimaryFailure::Transient(_) => err,
                })
            }
            // Only the submit arms ever produce a NodeReject, so this fires exactly for a
            // broadcast whose bytes MAY already be on the wire via the primary, and the
            // reject may be the transaction conflicting with its own in-flight or landed
            // copy. Letting the clean reject surface would license the submit path's
            // immediate abandon-and-refund against bytes that can still land. Downgrade it
            // to the transient ambiguous-broadcast class: the recorded attempt stays in
            // flight.
            (Some(ChainErrorClass::NodeReject { status }), PrimaryFailure::Transient(_)) => {
                Err(chain_error(
                    ChainErrorClass::NodeRejectAfterAmbiguousBroadcast { status },
                    format!(
                        "the secondary rejected the body after the primary failed \
                         transiently; the bytes may already be on the wire via the \
                         primary: {err}"
                    ),
                ))
            }
            _ => Err(err),
        }
    }
}

/// Why the primary gave no answer to a call.
enum PrimaryFailure {
    /// It is rate-limiting us until then. It never looked at what the call carries, so the
    /// verdict of the secondary on that stands on its own.
    RateLimited { until: DateTime<Utc> },
    /// It was asked and failed. For a submit this is an ambiguous contact with the very
    /// bytes being broadcast: a timeout after the send, a 5xx after processing.
    Transient(Error),
}

/// How long a 429 from a provider parks it.
pub const DEFAULT_COOLDOWN: chrono::Duration = chrono::Duration::seconds(300);

impl<P: ChainGateway, S: ChainGateway> ChainGateway for FailoverGateway<P, S> {
    async fn submit_tx(&self, signed_tx: &[u8]) -> Result<[u8; 32]> {
        self.run(
            self.primary.submit_tx(signed_tx),
            self.secondary.submit_tx(signed_tx),
        )
        .await
    }

    async fn get_tx_confirmations(&self, tx_hashes: &[[u8; 32]]) -> Result<TxConfirmationMap> {
        let (answered_by, mut answers) = self
            .run(
                async {
                    let answers = self.primary.get_tx_confirmations(tx_hashes).await?;
                    Ok((self.primary_kind, answers))
                },
                async {
                    let answers = self.secondary.get_tx_confirmations(tx_hashes).await?;
                    Ok((self.secondary_kind, answers))
                },
            )
            .await?;
        // What one provider cannot tell the other may know, even if it has just failed on
        // the whole batch. Only a sighting is taken: that the other has not seen a
        // transaction does not settle what the first left open.
        let unclear: Vec<[u8; 32]> = tx_hashes
            .iter()
            .filter(|hash| observed(&answers, hash) == TxConfirmation::Inconclusive)
            .copied()
            .collect();
        if unclear.is_empty() {
            return Ok(answers);
        }
        let other = if answered_by == self.primary_kind {
            self.secondary_kind
        } else {
            self.primary_kind
        };
        if self
            .cooldown
            .active_until(other, self.network)
            .await?
            .is_some()
        {
            return Ok(answers);
        }
        let second = if other == self.primary_kind {
            self.primary.get_tx_confirmations(&unclear).await
        } else {
            self.secondary.get_tx_confirmations(&unclear).await
        };
        match second {
            Ok(second) => answers.extend(
                second
                    .into_iter()
                    .filter(|(_, answer)| matches!(answer, TxConfirmation::OnChain { .. })),
            ),
            Err(e) if classify_chain_error(&e).is_some_and(ChainErrorClass::is_rate_limited) => {
                let until = Utc::now() + DEFAULT_COOLDOWN;
                self.cooldown.engage(other, self.network, until).await?;
            }
            Err(e) => {
                tracing::warn!(error = %e, "no second opinion on a confirmation lookup");
            }
        }
        Ok(answers)
    }

    async fn get_block_info(&self, block_height: u64) -> Result<BlockInfo> {
        self.run(
            self.primary.get_block_info(block_height),
            self.secondary.get_block_info(block_height),
        )
        .await
    }

    async fn get_tip(&self) -> Result<ChainTip> {
        self.run(self.primary.get_tip(), self.secondary.get_tip())
            .await
    }

    async fn fetch_tx_cbor_by_hashes(&self, tx_hashes: &[[u8; 32]]) -> Result<TxCborMap> {
        self.run(
            self.primary.fetch_tx_cbor_by_hashes(tx_hashes),
            self.secondary.fetch_tx_cbor_by_hashes(tx_hashes),
        )
        .await
    }

    async fn fetch_label309_page(
        &self,
        after: u64,
        up_to: u64,
        max_records: usize,
    ) -> Result<Label309Page> {
        self.run(
            self.primary.fetch_label309_page(after, up_to, max_records),
            self.secondary
                .fetch_label309_page(after, up_to, max_records),
        )
        .await
    }
}

/// Build the production failover gateway for a network: Koios primary, and a
/// secondary that is a Blockfrost gateway when a project id is supplied, else a
/// second Koios instance.
///
/// Both Koios arms (the primary, and the secondary when no Blockfrost project
/// id is configured) are addressed per the same [`KoiosConfig`]: an operator
/// API key authenticates every arm's requests, and a base-URL override points
/// every arm at the same self-hosted instance.
///
/// The project id (`Some` when the deployment configured a Blockfrost secret,
/// `None` otherwise) and the Koios config are resolved by the caller from the
/// environment or a config path; this builder never reads the filesystem and
/// never logs a secret. With no project id the secondary degrades to a second
/// Koios instance, so the wrapper's shape is the same on every deployment.
///
/// Every provider call is admitted through the caller-supplied [`ChainEgress`]
/// gates. The caller builds that pair ONCE per process and passes the same one
/// to every `build_failover_gateway` call, so however many handler-owned pairs
/// exist they all draw from one budget per provider. A no-Blockfrost secondary
/// (a second Koios instance) shares the primary's Koios gate: both arms consume
/// the same Koios quota.
pub fn build_failover_gateway(
    network: Network,
    koios: &KoiosConfig,
    blockfrost_project_id: Option<Zeroizing<String>>,
    cooldown: ProviderCooldown,
    egress: &ChainEgress,
) -> Result<FailoverGateway<KoiosGateway, EitherGateway>> {
    let primary = KoiosGateway::new(network, koios.clone())?
        .with_egress(egress.provider(ProviderKind::Koios));
    let secondary = match blockfrost_project_id {
        Some(project_id) => EitherGateway::Blockfrost(
            BlockfrostGateway::new(network, project_id)?
                .with_egress(egress.provider(ProviderKind::Blockfrost)),
        ),
        None => EitherGateway::Koios(
            KoiosGateway::new(network, koios.clone())?
                .with_egress(egress.provider(ProviderKind::Koios)),
        ),
    };
    let secondary_kind = match &secondary {
        EitherGateway::Blockfrost(_) => ProviderKind::Blockfrost,
        EitherGateway::Koios(_) => ProviderKind::Koios,
    };
    Ok(FailoverGateway::new(
        primary,
        secondary,
        ProviderKind::Koios,
        secondary_kind,
        cooldown,
        network,
    ))
}

/// The concrete secondary the failover builder produces: a Blockfrost gateway
/// when a project id is configured, else a second Koios instance. A single enum
/// keeps [`build_failover_gateway`]'s return type concrete (one
/// [`FailoverGateway`] type) regardless of which secondary the deployment got.
pub enum EitherGateway {
    /// The Blockfrost secondary (a project id was configured).
    Blockfrost(BlockfrostGateway),
    /// A second Koios instance (no Blockfrost project id configured).
    Koios(KoiosGateway),
}

impl ChainGateway for EitherGateway {
    async fn submit_tx(&self, signed_tx: &[u8]) -> Result<[u8; 32]> {
        match self {
            EitherGateway::Blockfrost(g) => g.submit_tx(signed_tx).await,
            EitherGateway::Koios(g) => g.submit_tx(signed_tx).await,
        }
    }

    async fn get_tx_confirmations(&self, tx_hashes: &[[u8; 32]]) -> Result<TxConfirmationMap> {
        match self {
            EitherGateway::Blockfrost(g) => g.get_tx_confirmations(tx_hashes).await,
            EitherGateway::Koios(g) => g.get_tx_confirmations(tx_hashes).await,
        }
    }

    async fn get_block_info(&self, block_height: u64) -> Result<BlockInfo> {
        match self {
            EitherGateway::Blockfrost(g) => g.get_block_info(block_height).await,
            EitherGateway::Koios(g) => g.get_block_info(block_height).await,
        }
    }

    async fn get_tip(&self) -> Result<ChainTip> {
        match self {
            EitherGateway::Blockfrost(g) => g.get_tip().await,
            EitherGateway::Koios(g) => g.get_tip().await,
        }
    }

    async fn fetch_tx_cbor_by_hashes(&self, tx_hashes: &[[u8; 32]]) -> Result<TxCborMap> {
        match self {
            EitherGateway::Blockfrost(g) => g.fetch_tx_cbor_by_hashes(tx_hashes).await,
            EitherGateway::Koios(g) => g.fetch_tx_cbor_by_hashes(tx_hashes).await,
        }
    }

    async fn fetch_label309_page(
        &self,
        after: u64,
        up_to: u64,
        max_records: usize,
    ) -> Result<Label309Page> {
        match self {
            EitherGateway::Blockfrost(g) => g.fetch_label309_page(after, up_to, max_records).await,
            EitherGateway::Koios(g) => g.fetch_label309_page(after, up_to, max_records).await,
        }
    }
}

// ---------------------------------------------------------------------------
// Provider cooldown
// ---------------------------------------------------------------------------

/// The restart-survivable per-provider rate-limit gate.
///
/// Backed by `cw_core.chain_provider_cooldown`. The failover wrapper consults
/// [`Self::active_until`] before a primary call and calls [`Self::engage`] on a
/// 429 so the gate persists across a restart and a fresh replica does not
/// immediately re-hammer a provider that was already rate-limiting us.
#[derive(Clone)]
pub struct ProviderCooldown {
    pool: sqlx::PgPool,
}

impl ProviderCooldown {
    /// Build a cooldown store over a pool.
    #[must_use]
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    /// The instant a provider+network is in cooldown until, or `None` when it is
    /// free to call. Read before every primary call. A row whose `cooldown_until`
    /// is already in the past is treated as free.
    pub async fn active_until(
        &self,
        provider: ProviderKind,
        network: Network,
    ) -> Result<Option<DateTime<Utc>>> {
        let until: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT cooldown_until FROM cw_core.chain_provider_cooldown \
             WHERE provider = $1 AND network = $2 AND cooldown_until > now()",
        )
        .bind(provider.as_str())
        .bind(network.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(until)
    }

    /// Engage (or extend) the cooldown for a provider+network until `until`,
    /// taking the later of any existing cooldown and the new one so a concurrent
    /// writer can never shorten the gate.
    pub async fn engage(
        &self,
        provider: ProviderKind,
        network: Network,
        until: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO cw_core.chain_provider_cooldown (provider, network, cooldown_until, updated_at) \
             VALUES ($1, $2, $3, now()) \
             ON CONFLICT (provider, network) DO UPDATE SET \
               cooldown_until = GREATEST(cw_core.chain_provider_cooldown.cooldown_until, EXCLUDED.cooldown_until), \
               updated_at = now()",
        )
        .bind(provider.as_str())
        .bind(network.as_str())
        .bind(until)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Borrow the pool (for tests and the cooldown smoke).
    #[must_use]
    pub fn pool(&self) -> &sqlx::PgPool {
        &self.pool
    }
}

// ---------------------------------------------------------------------------
// Stub gateway
// ---------------------------------------------------------------------------

/// Seeded state a [`StubChainGateway`] answers reads from.
#[derive(Debug, Default)]
struct StubState {
    /// Per-hash confirmation answers; an unseeded hash answers not-on-chain.
    confirmations: HashMap<[u8; 32], TxConfirmation>,
    /// Per-height block answers.
    blocks: HashMap<u64, BlockInfo>,
    /// The seeded tip height.
    tip: u64,
    /// The seeded tip epoch (the epoch a `/tip` read would report). `None` until
    /// a test seeds it, matching a provider response that omitted the epoch.
    tip_epoch: Option<u64>,
    /// Per-hash full-transaction CBOR.
    cbor: HashMap<[u8; 32], Vec<u8>>,
    /// The hash the next submit echoes.
    next_submit_hash: Option<[u8; 32]>,
    /// Hashes submitted so far (for assertions).
    submitted: Vec<[u8; 32]>,
}

/// An offline [`ChainGateway`] for tests, refusing construction on production.
///
/// Mirrors the wallet's [`crate::wallet::submitter::StubSubmitter`] production
/// guard: a stub can never answer for a real mainnet submit. It accepts every
/// submit (echoing a caller-seeded hash) and answers confirmation/tip/block reads
/// from caller-seeded state so the submit and confirm paths run end to end with
/// no network.
#[derive(Debug)]
pub struct StubChainGateway {
    network: Network,
    state: Mutex<StubState>,
}

impl StubChainGateway {
    /// Construct a stub gateway, refusing under the production network.
    ///
    /// Returns [`Error::Config`] when `network` is mainnet so a stub can never be
    /// wired into a deployment that submits real transactions.
    pub fn new(network: Network) -> Result<Self> {
        if matches!(network, Network::Mainnet) {
            return Err(Error::Config(
                "the stub chain gateway cannot be constructed on the production network"
                    .to_string(),
            ));
        }
        Ok(Self {
            network,
            state: Mutex::new(StubState::default()),
        })
    }

    /// The network this stub is pinned to (always a test network).
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// Seed the hash the next submit echoes.
    pub fn seed_submit_hash(&self, hash: [u8; 32]) {
        self.lock().next_submit_hash = Some(hash);
    }

    /// Seed a confirmation answer for a hash.
    pub fn seed_confirmation(&self, hash: [u8; 32], confirmation: TxConfirmation) {
        self.lock().confirmations.insert(hash, confirmation);
    }

    /// Seed a block answer for a height, and advance the tip to at least that
    /// height so a confirmation derived from the tip is consistent.
    pub fn seed_block(&self, block: BlockInfo) {
        let mut state = self.lock();
        state.tip = state.tip.max(block.block_height);
        state.blocks.insert(block.block_height, block);
    }

    /// Seed the tip height directly.
    pub fn seed_tip(&self, tip: u64) {
        self.lock().tip = tip;
    }

    /// Seed the tip epoch the next `/tip` read reports, so a scan tick
    /// materialises it into `cw_core.cardano_tip`.
    pub fn seed_tip_epoch(&self, epoch: u64) {
        self.lock().tip_epoch = Some(epoch);
    }

    /// Seed full-transaction CBOR for a hash.
    pub fn seed_cbor(&self, hash: [u8; 32], cbor: Vec<u8>) {
        self.lock().cbor.insert(hash, cbor);
    }

    /// The hashes submitted through this stub so far (for assertions).
    #[must_use]
    pub fn submitted(&self) -> Vec<[u8; 32]> {
        self.lock().submitted.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StubState> {
        self.state.lock().expect("stub state lock poisoned")
    }
}

impl ChainGateway for StubChainGateway {
    async fn submit_tx(&self, signed_tx: &[u8]) -> Result<[u8; 32]> {
        debug_assert!(
            !signed_tx.is_empty(),
            "a submit must carry the signed transaction bytes"
        );
        let mut state = self.lock();
        let hash = state.next_submit_hash.ok_or_else(|| {
            Error::Config("stub submit was not seeded with an accepted hash".to_string())
        })?;
        state.submitted.push(hash);
        Ok(hash)
    }

    async fn get_tx_confirmations(&self, tx_hashes: &[[u8; 32]]) -> Result<TxConfirmationMap> {
        let state = self.lock();
        Ok(tx_hashes
            .iter()
            .map(|h| {
                (
                    *h,
                    state
                        .confirmations
                        .get(h)
                        .copied()
                        .unwrap_or(TxConfirmation::NotOnChain),
                )
            })
            .collect())
    }

    async fn get_block_info(&self, block_height: u64) -> Result<BlockInfo> {
        self.lock()
            .blocks
            .get(&block_height)
            .cloned()
            .ok_or_else(|| bad_response(format!("no block {block_height} was seeded")))
    }

    async fn get_tip(&self) -> Result<ChainTip> {
        let state = self.lock();
        Ok(ChainTip {
            block_height: state.tip,
            epoch: state.tip_epoch,
        })
    }

    async fn fetch_tx_cbor_by_hashes(&self, tx_hashes: &[[u8; 32]]) -> Result<TxCborMap> {
        let state = self.lock();
        Ok(tx_hashes
            .iter()
            .filter_map(|h| state.cbor.get(h).map(|c| (*h, c.clone())))
            .collect())
    }

    async fn fetch_label309_page(
        &self,
        _after: u64,
        up_to: u64,
        _max_records: usize,
    ) -> Result<Label309Page> {
        Ok(Label309Page {
            txs: Vec::new(),
            through: self.get_block_info(up_to).await?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_refuses_construction_on_mainnet() {
        let err = StubChainGateway::new(Network::Mainnet)
            .expect_err("a stub must never be constructible on the production network");
        assert!(
            matches!(err, Error::Config(_)),
            "the production guard is a configuration error, got {err:?}"
        );
    }

    #[test]
    fn stub_constructs_on_a_test_network() {
        let stub = StubChainGateway::new(Network::Preprod).expect("preprod stub constructs");
        assert_eq!(stub.network(), Network::Preprod);
    }

    #[test]
    fn provider_kind_strings_are_stable() {
        assert_eq!(ProviderKind::Koios.as_str(), "koios");
        assert_eq!(ProviderKind::Blockfrost.as_str(), "blockfrost");
    }

    #[test]
    fn transient_classification_covers_the_failover_set() {
        // Transient: a transport blip and EVERY non-success HTTP status that is not
        // a proven ledger reject — the failover statuses (425/429/5xx) AND the
        // provider-side 4xx (401/403 auth/routing misconfig, 404 routing error, a
        // bare 400). A provider's configuration error must fail over, not fail a
        // well-formed request, so it stays transient.
        assert!(ChainErrorClass::Transport.is_transient());
        assert!(ChainErrorClass::CorruptProvider.is_transient());
        for status in [400u16, 401, 403, 404, 425, 429, 500, 503] {
            assert!(
                ChainErrorClass::Http { status }.is_transient(),
                "HTTP {status} must fail over to the secondary"
            );
        }
        // A secondary reject that followed an ambiguous primary attempt is
        // transient BY DESIGN: the call's verdict is unresolved, never an
        // immediate abandon.
        assert!(ChainErrorClass::NodeRejectAfterAmbiguousBroadcast { status: 400 }.is_transient());
        // A malformed body is one provider's failing.
        assert!(ChainErrorClass::BadResponse.is_transient());
        // Non-transient: a proven ledger reject.
        assert!(!ChainErrorClass::NodeReject { status: 400 }.is_transient());
        assert!(!ChainErrorClass::NodeReject { status: 422 }.is_transient());
        // Only a 429 arms the cooldown.
        assert!(ChainErrorClass::Http { status: 429 }.is_rate_limited());
        assert!(!ChainErrorClass::Http { status: 503 }.is_rate_limited());
        assert!(!ChainErrorClass::Transport.is_rate_limited());
        assert!(!ChainErrorClass::NodeReject { status: 400 }.is_rate_limited());
        assert!(
            !ChainErrorClass::NodeRejectAfterAmbiguousBroadcast { status: 400 }.is_rate_limited()
        );
    }

    #[test]
    fn classified_errors_round_trip_through_the_message() {
        for class in [
            ChainErrorClass::Transport,
            ChainErrorClass::BadResponse,
            ChainErrorClass::CorruptProvider,
            ChainErrorClass::Http { status: 429 },
            ChainErrorClass::Http { status: 500 },
            ChainErrorClass::Http { status: 404 },
            ChainErrorClass::NodeReject { status: 400 },
            ChainErrorClass::NodeRejectAfterAmbiguousBroadcast { status: 422 },
        ] {
            let err = chain_error(class, "a detail line for the operator");
            assert_eq!(
                classify_chain_error(&err),
                Some(class),
                "the class encoded into the message must be recoverable"
            );
        }
    }

    #[test]
    fn an_unclassified_chain_provider_error_is_not_transient() {
        // A raw ChainProvider error (no carried class, e.g. the params source's
        // plain message) is treated as non-transient so it surfaces rather than
        // masquerading as a provider blip the failover wrapper would retry.
        let err = Error::ChainProvider("building HTTP client: broken".to_string());
        assert!(classify_chain_error(&err).is_none());
        assert!(!is_transient_chain_error(&err));
    }

    #[test]
    fn a_non_chain_error_is_not_transient() {
        let err = Error::Config("not a provider error".to_string());
        assert!(classify_chain_error(&err).is_none());
        assert!(!is_transient_chain_error(&err));
    }

    #[test]
    fn is_transient_helper_agrees_with_the_class() {
        // A rate limit, a provider-side 404 and a malformed body fail over; a proven
        // ledger reject does not.
        assert!(is_transient_chain_error(&chain_error(
            ChainErrorClass::Http { status: 429 },
            "rate limited"
        )));
        assert!(is_transient_chain_error(&chain_error(
            ChainErrorClass::Http { status: 404 },
            "routing misconfig"
        )));
        assert!(!is_transient_chain_error(&chain_error(
            ChainErrorClass::NodeReject { status: 400 },
            "ledger rejected the body"
        )));
        assert!(is_transient_chain_error(&chain_error(
            ChainErrorClass::BadResponse,
            "undecodable body"
        )));
    }

    #[test]
    fn deterministic_node_reject_is_only_a_proven_ledger_reject() {
        // The ONLY deterministic-reject verdict is a typed NodeReject: a submit body
        // the ledger refused (a 400/422 carrying a node validation error). No node
        // can ever accept it, so the recorded attempt can be abandoned immediately.
        for status in [400u16, 422] {
            assert!(
                is_deterministic_node_reject(&chain_error(
                    ChainErrorClass::NodeReject { status },
                    "node rejected the body"
                )),
                "a proven HTTP {status} ledger reject is a deterministic reject"
            );
        }

        // Every transient/ambiguous failure is NEVER a deterministic reject: the
        // transaction may have reached (or already be in) the mempool, so abandoning
        // its inputs would risk a refund-plus-later-landing. Critically, a provider
        // misconfig (401/403/404) and a bare 400/422 with no ledger body are now
        // transient HTTP, so they fail over instead of permanently failing a
        // well-formed tx.
        for transient in [
            chain_error(ChainErrorClass::Transport, "connection reset"),
            chain_error(ChainErrorClass::Http { status: 400 }, "bare bad request"),
            chain_error(ChainErrorClass::Http { status: 401 }, "auth misconfig"),
            chain_error(ChainErrorClass::Http { status: 403 }, "forbidden"),
            chain_error(ChainErrorClass::Http { status: 404 }, "routing misconfig"),
            chain_error(ChainErrorClass::Http { status: 500 }, "node 5xx"),
            chain_error(ChainErrorClass::Http { status: 425 }, "mempool full"),
            chain_error(ChainErrorClass::Http { status: 429 }, "rate limited"),
            chain_error(ChainErrorClass::BadResponse, "undecodable submit response"),
            chain_error(ChainErrorClass::CorruptProvider, "on-chain-impossible data"),
            chain_error(
                ChainErrorClass::NodeRejectAfterAmbiguousBroadcast { status: 400 },
                "secondary reject after an ambiguous primary attempt",
            ),
        ] {
            assert!(
                !is_deterministic_node_reject(&transient),
                "a transient/ambiguous failure must never be a deterministic reject: {transient:?}"
            );
        }

        // An error this module never classified (a database error, a raw
        // ChainProvider message, a rate-limit storm) is conservatively transient.
        assert!(!is_deterministic_node_reject(&Error::ChainProvider(
            "no class carried".to_string()
        )));
        assert!(!is_deterministic_node_reject(&Error::Config(
            "not a provider error".to_string()
        )));
    }

    #[test]
    fn submit_status_error_distinguishes_a_ledger_reject_from_a_provider_misconfig() {
        use reqwest::StatusCode;

        // REAL ledger-reject bodies the two providers relay verbatim from the node
        // are deterministic NodeRejects. These carry node-only validation tokens.
        let koios_reject = "{\"tag\":\"TxSubmitFail\",\"contents\":{\"tag\":\
            \"TxCmdTxSubmitValidationError\",\"contents\":{\"tag\":\
            \"TxValidationErrorInCardanoMode\",\"contents\":{\"kind\":\
            \"ShelleyTxValidationError\",\"error\":[\"ApplyTxError [...]\"]}}}}";
        let blockfrost_reject = "transaction submit error ShelleyTxValidationError \
            ShelleyBasedEraBabbage (ApplyTxError [UtxoFailure (FeeTooSmallUTxO ...)])";
        for (status, body) in [
            (StatusCode::BAD_REQUEST, koios_reject),
            (StatusCode::BAD_REQUEST, blockfrost_reject),
            (StatusCode::UNPROCESSABLE_ENTITY, koios_reject),
        ] {
            let err = submit_status_error(status, body, "submit");
            assert_eq!(
                classify_chain_error(&err),
                Some(ChainErrorClass::NodeReject {
                    status: status.as_u16()
                }),
                "a verbatim node ledger-reject body is a deterministic node reject"
            );
            assert!(is_deterministic_node_reject(&err));
        }

        // A node that could not be reached, and one that is still of the era before a hard
        // fork, are reported in the same wrappers. Neither has looked at the transaction.
        for body in [
            r#"{"tag":"TxSubmitFail","contents":{"tag":"TxCmdSocketEnvError","contents":"..."}}"#,
            r#"{"tag":"TxSubmitFail","contents":{"tag":"TxCmdTxSubmitValidationError","contents":
                {"tag":"TxValidationEraMismatch","contents":{"ledgerEraName":"Conway",
                "otherEraName":"Dijkstra"}}}}"#,
            "transaction submit error TxValidationEraMismatch (EraMismatch {ledgerEraName = \
             \"Conway\", otherEraName = \"Dijkstra\"})",
        ] {
            let err = submit_status_error(StatusCode::BAD_REQUEST, body, "submit");
            assert!(is_transient_chain_error(&err), "{body}");
        }

        // A GENERIC JSON error envelope (the shape a misconfigured
        // provider/proxy returns on a routing/auth 400) must NOT be a NodeReject —
        // generic `error`/`message` keys are no proof of a ledger reject. Treating
        // it as one would permanently fail and auto-refund a valid, never-broadcast
        // tx. It stays transient → failover.
        let generic_envelopes = [
            "{\"error\":\"Bad Request\",\"message\":\"route not found\"}",
            "{\"status_code\":403,\"error\":\"Forbidden\",\"message\":\"invalid project token\"}",
            "{\"error\":\"Invalid or malformed request\"}",
            "{\"message\":\"Internal proxy error\"}",
        ];
        for body in generic_envelopes {
            for status in [StatusCode::BAD_REQUEST, StatusCode::UNPROCESSABLE_ENTITY] {
                let err = submit_status_error(status, body, "submit");
                assert_eq!(
                    classify_chain_error(&err),
                    Some(ChainErrorClass::Http {
                        status: status.as_u16()
                    }),
                    "a generic JSON envelope {body:?} must stay transient, never a node reject"
                );
                assert!(is_transient_chain_error(&err));
                assert!(
                    !is_deterministic_node_reject(&err),
                    "a generic envelope must never permanently-fail a valid tx"
                );
            }
        }

        // A 400/422 with NO body (empty / whitespace / an HTML proxy page) is a
        // provider/proxy error, not a ledger verdict: transient, fails over.
        for (status, body) in [
            (StatusCode::BAD_REQUEST, ""),
            (StatusCode::BAD_REQUEST, "<html>Bad Request</html>"),
            (StatusCode::UNPROCESSABLE_ENTITY, "   "),
        ] {
            let err = submit_status_error(status, body, "submit");
            assert_eq!(
                classify_chain_error(&err),
                Some(ChainErrorClass::Http {
                    status: status.as_u16()
                }),
                "a {} with body {body:?} must stay transient, not a node reject",
                status.as_u16()
            );
            assert!(is_transient_chain_error(&err));
            assert!(!is_deterministic_node_reject(&err));
        }

        // A provider misconfig (401/403/404) and a transient 5xx are transient Http
        // regardless of body — even a body that LOOKS like a ledger reject — because
        // only a 400/422 can carry a real ledger verdict.
        for status in [
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let err = submit_status_error(status, blockfrost_reject, "submit");
            assert_eq!(
                classify_chain_error(&err),
                Some(ChainErrorClass::Http {
                    status: status.as_u16()
                }),
                "HTTP {} is a provider-side failure, never a ledger reject",
                status.as_u16()
            );
            assert!(is_transient_chain_error(&err));
            assert!(!is_deterministic_node_reject(&err));
        }
    }

    #[test]
    fn parses_a_tip_height_and_epoch_from_a_numeric_and_a_string_form() {
        // A numeric row carries both the height and the epoch.
        let numeric = serde_json::json!([{ "block_height": 1234567, "epoch_no": 213 }]);
        let rows: Vec<serde_json::Value> = serde_json::from_value(numeric).unwrap();
        let tip = parse_koios_chain_tip(&rows).unwrap();
        assert_eq!(tip.block_height, 1_234_567);
        assert_eq!(tip.epoch, Some(213));

        // Both fields may be quoted strings.
        let stringy = serde_json::json!([{ "block_height": "1234567", "epoch_no": "508" }]);
        let rows: Vec<serde_json::Value> = serde_json::from_value(stringy).unwrap();
        let tip = parse_koios_chain_tip(&rows).unwrap();
        assert_eq!(tip.block_height, 1_234_567);
        assert_eq!(tip.epoch, Some(508));
    }

    #[test]
    fn tip_epoch_is_optional_when_the_row_omits_it() {
        // A height-only row still yields a usable tip; the epoch is None and the
        // populate loop's cold-start fallback covers it.
        let rows: Vec<serde_json::Value> =
            serde_json::from_value(serde_json::json!([{ "block_height": 1234567 }])).unwrap();
        let tip = parse_koios_chain_tip(&rows).unwrap();
        assert_eq!(tip.block_height, 1_234_567);
        assert_eq!(tip.epoch, None);
    }

    #[test]
    fn rejects_a_tip_with_no_rows_or_no_height() {
        let empty: Vec<serde_json::Value> = vec![];
        assert_eq!(
            classify_chain_error(&parse_koios_chain_tip(&empty).unwrap_err()),
            Some(ChainErrorClass::BadResponse)
        );
        let no_height = serde_json::json!([{ "epoch_no": 1 }]);
        let rows: Vec<serde_json::Value> = serde_json::from_value(no_height).unwrap();
        assert_eq!(
            classify_chain_error(&parse_koios_chain_tip(&rows).unwrap_err()),
            Some(ChainErrorClass::BadResponse)
        );
    }

    #[test]
    fn an_unreadable_status_row_says_nothing_of_its_transaction() {
        let body = serde_json::json!([
            { "tx_hash": "11".repeat(32), "num_confirmations": true },
            { "tx_hash": "22".repeat(32) },
            { "tx_hash": "33".repeat(32), "num_confirmations": 4 },
        ]);
        let rows: Vec<serde_json::Value> = serde_json::from_value(body).unwrap();
        assert_eq!(
            parse_koios_tx_status(&rows),
            HashMap::from([([0x33; 32], Some(5))])
        );
    }

    #[test]
    fn blockfrost_base_urls_are_per_network_and_keyless_in_path() {
        assert!(blockfrost_base_url(Network::Mainnet).contains("cardano-mainnet"));
        assert!(blockfrost_base_url(Network::Preprod).contains("cardano-preprod"));
        // The project id rides a header, never the URL.
        assert!(!blockfrost_base_url(Network::Mainnet).contains("project_id"));
    }

    #[tokio::test]
    async fn stub_submit_echoes_the_seeded_hash() {
        let stub = StubChainGateway::new(Network::Preprod).unwrap();
        let hash = [0x5a_u8; 32];
        stub.seed_submit_hash(hash);
        let got = stub.submit_tx(&[0x84, 0xa0]).await.unwrap();
        assert_eq!(got, hash);
        assert_eq!(stub.submitted(), vec![hash]);
    }

    #[tokio::test]
    async fn stub_submit_without_a_seed_is_a_config_error() {
        let stub = StubChainGateway::new(Network::Preprod).unwrap();
        let err = stub.submit_tx(&[0x84]).await.expect_err("unseeded submit");
        assert!(matches!(err, Error::Config(_)));
    }

    #[tokio::test]
    async fn stub_answers_every_requested_hash_in_confirmations() {
        let stub = StubChainGateway::new(Network::Preprod).unwrap();
        let on_chain = [0x01_u8; 32];
        let off_chain = [0x02_u8; 32];
        let sighting =
            TxConfirmation::on_chain(7, 100, Utc.timestamp_opt(1_700_000_000, 0).unwrap());
        stub.seed_confirmation(on_chain, sighting);
        let map = stub
            .get_tx_confirmations(&[on_chain, off_chain])
            .await
            .unwrap();
        assert_eq!(map.get(&on_chain).copied(), Some(sighting));
        assert_eq!(
            map.get(&off_chain).copied(),
            Some(TxConfirmation::NotOnChain),
            "an unseeded hash answers not-on-chain, never absent"
        );
    }

    #[tokio::test]
    async fn stub_serves_seeded_blocks_tip_and_cbor() {
        let stub = StubChainGateway::new(Network::Preprod).unwrap();
        let block = BlockInfo {
            block_height: 500,
            block_hash: [0xab; 32],
            block_time: Utc.timestamp_opt(1_700_000_000, 0).single().unwrap(),
        };
        stub.seed_block(block.clone());
        assert_eq!(stub.get_block_info(500).await.unwrap(), block);
        assert_eq!(
            stub.get_tip().await.unwrap().block_height,
            500,
            "seeding a block advances the tip to at least its height"
        );
        // A tip read carries the seeded epoch (None until a test seeds one).
        assert_eq!(stub.get_tip().await.unwrap().epoch, None);
        stub.seed_tip_epoch(213);
        assert_eq!(stub.get_tip().await.unwrap().epoch, Some(213));
        assert!(stub.get_block_info(999).await.is_err());

        let hash = [0x07; 32];
        stub.seed_cbor(hash, vec![0xde, 0xad]);
        let map = stub
            .fetch_tx_cbor_by_hashes(&[hash, [0x08; 32]])
            .await
            .unwrap();
        assert_eq!(map.get(&hash).cloned(), Some(vec![0xde, 0xad]));
        assert!(
            !map.contains_key(&[0x08; 32]),
            "a hash with no on-chain transaction is absent from the cbor map"
        );
    }
}
