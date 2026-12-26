//! The backend-neutral storage trait and receipt.
//!
//! A storage backend POSTs a pre-signed ANS-104 data item, reconstructed from a
//! bounded signed envelope plus the durable staged content, and returns an
//! addressable receipt. The data item is signed ONCE in the route (so a randomised
//! PSS signature, and therefore the item id, is fixed before the first POST); the
//! backend never signs, so a retry re-POSTs byte-identical bytes by construction.
//! The backend also reports — without uploading — whether the operator funding
//! behind a capability can afford a given number of bytes, and looks up whether a
//! data item has already landed at the provider (the crash-recovery sweep needs to
//! distinguish "the provider confirms it is absent" from "the provider is
//! unreachable").
//!
//! Every funded operation is gated by an [`AuthorizedFunding`] capability: the
//! affordability read, the upload, and the lookup all take one, so a backend can
//! never act for a source the caller was not authorised to draw.

use std::path::Path;
use std::time::Duration;

use ans104::SignedEnvelope;
use reqwest::StatusCode;
use rust_decimal::Decimal;

use crate::storage::funding::AuthorizedFunding;

/// How much of a refusal's body goes into the error message.
const REFUSAL_DETAIL_CHARS: usize = 200;

/// How long that body is waited for.
const REFUSAL_DETAIL_PATIENCE: Duration = Duration::from_secs(1);

/// A storage backend that POSTs a pre-signed data item and returns its receipt.
///
/// The upload takes the funding capability, the bounded signed envelope (signature,
/// id, target/anchor, and the serialised tag block), the owner key bytes the
/// envelope references, and the durable staged file path. It reconstructs the
/// canonical bytes by streaming the staged content as the trailing `data` element
/// (never buffering a multi-gigabyte payload) and POSTs them; the reconstruction is
/// byte-identical to the once-signed item, which is what makes a retry idempotent.
///
/// The trait is object-safe: each method returns a boxed future so a backend can be
/// held behind `Arc<dyn StorageBackend>` in the application state. A concrete
/// backend usually implements [`StorageBackendExt`] (an ergonomic `async fn` form)
/// and gets this trait for free via the blanket impl.
pub trait StorageBackend: Send + Sync {
    /// A short, stable backend identifier persisted on each receipt row (e.g.
    /// `turbo`, `direct-arweave`, `arlocal`). Vendor-neutral and operator-facing;
    /// never a brand string.
    fn name(&self) -> &'static str;

    /// What storing files of `sizes` draws from the prepaid credit behind `funding`,
    /// WITHOUT uploading anything. [`StorageError::InsufficientCredit`] when the credit does
    /// not cover it.
    ///
    /// Called at quote time so an unaffordable publish surfaces as a 402 before the
    /// user commits to a price, not as a failure after the content has been staged.
    /// The provider charges for the whole file once it is beyond the free window, so
    /// each size is the size of the content and not the part the user is charged for. The
    /// default is nothing (a backend without prepaid credit). The capability scopes the
    /// check to one source's balance so a backend can never report another source's.
    fn credit_cost<'a>(
        &'a self,
        funding: &'a AuthorizedFunding,
        sizes: &'a [u64],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<CreditCost, StorageError>> + Send + 'a>,
    > {
        let _ = (funding, sizes);
        Box::pin(std::future::ready(Ok(CreditCost::NOTHING)))
    }

    /// POST the pre-signed data item, returning its addressable receipt as a boxed
    /// future so the trait stays object-safe.
    ///
    /// The backend reconstructs the canonical bytes from `envelope` + `owner` +
    /// the staged content at `staged_path` and POSTs them; it does NOT sign. The
    /// staged file is streamed as the trailing payload, so the resident set does
    /// not grow with the file size.
    fn upload<'a>(
        &'a self,
        funding: &'a AuthorizedFunding,
        envelope: &'a SignedEnvelope,
        owner: &'a [u8],
        staged_path: &'a Path,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<StorageReceipt, StorageError>> + Send + 'a>,
    >;

    /// Ask the provider whether the data item `data_item_id` has landed.
    ///
    /// The crash-recovery sweep calls this to decide an interrupted upload's fate:
    /// [`DataItemStatus::Present`] commits the reservation (the bytes are stored),
    /// [`DataItemStatus::Absent`] drives a re-POST (if the content survived) or a
    /// release, and [`DataItemStatus::Unavailable`] (the lookup API is unreachable)
    /// leaves the reservation in place — an unreachable provider must never be read
    /// as "absent", which would un-charge bytes the provider may actually hold. The
    /// default reports [`DataItemStatus::Unavailable`] so a backend with no lookup
    /// API never claims a definite answer; a backend with a data-item GET overrides
    /// it.
    fn lookup_data_item<'a>(
        &'a self,
        funding: &'a AuthorizedFunding,
        data_item_id: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DataItemStatus, StorageError>> + Send + 'a>,
    > {
        let _ = (funding, data_item_id);
        Box::pin(std::future::ready(Ok(DataItemStatus::Unavailable)))
    }
}

/// The ergonomic `async fn` form a concrete backend implements.
///
/// A backend implements this with a plain `async fn upload` (plus its [`name`],
/// optionally a `credit_cost` override when it draws prepaid credit, and optionally a
/// `lookup_data_item` override when it has a data-item GET), and the blanket impl
/// below bridges it to the object-safe [`StorageBackend`] so it can live behind a
/// trait object without the implementer writing `Box::pin` by hand.
///
/// [`name`]: StorageBackendExt::name
pub trait StorageBackendExt: Send + Sync {
    /// The backend's stable identifier (see [`StorageBackend::name`]).
    fn name(&self) -> &'static str;

    /// What storing files of `sizes` draws from the prepaid credit (see
    /// [`StorageBackend::credit_cost`]). Defaults to nothing; a funded backend overrides it.
    fn credit_cost(
        &self,
        funding: &AuthorizedFunding,
        sizes: &[u64],
    ) -> impl std::future::Future<Output = Result<CreditCost, StorageError>> + Send {
        let _ = (funding, sizes);
        std::future::ready(Ok(CreditCost::NOTHING))
    }

    /// POST the pre-signed data item, returning its receipt (see
    /// [`StorageBackend::upload`]).
    fn upload(
        &self,
        funding: &AuthorizedFunding,
        envelope: &SignedEnvelope,
        owner: &[u8],
        staged_path: &Path,
    ) -> impl std::future::Future<Output = Result<StorageReceipt, StorageError>> + Send;

    /// Look up whether a data item has landed (see
    /// [`StorageBackend::lookup_data_item`]). Defaults to
    /// [`DataItemStatus::Unavailable`]; a backend with a data-item GET overrides it.
    fn lookup_data_item(
        &self,
        funding: &AuthorizedFunding,
        data_item_id: &str,
    ) -> impl std::future::Future<Output = Result<DataItemStatus, StorageError>> + Send {
        let _ = (funding, data_item_id);
        std::future::ready(Ok(DataItemStatus::Unavailable))
    }
}

impl<T: StorageBackendExt> StorageBackend for T {
    fn name(&self) -> &'static str {
        StorageBackendExt::name(self)
    }

    fn credit_cost<'a>(
        &'a self,
        funding: &'a AuthorizedFunding,
        sizes: &'a [u64],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<CreditCost, StorageError>> + Send + 'a>,
    > {
        Box::pin(StorageBackendExt::credit_cost(self, funding, sizes))
    }

    fn upload<'a>(
        &'a self,
        funding: &'a AuthorizedFunding,
        envelope: &'a SignedEnvelope,
        owner: &'a [u8],
        staged_path: &'a Path,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<StorageReceipt, StorageError>> + Send + 'a>,
    > {
        Box::pin(StorageBackendExt::upload(
            self,
            funding,
            envelope,
            owner,
            staged_path,
        ))
    }

    fn lookup_data_item<'a>(
        &'a self,
        funding: &'a AuthorizedFunding,
        data_item_id: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DataItemStatus, StorageError>> + Send + 'a>,
    > {
        Box::pin(StorageBackendExt::lookup_data_item(
            self,
            funding,
            data_item_id,
        ))
    }
}

/// The receipt a successful upload returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageReceipt {
    /// The addressable URI the content resolves at (`ar://<data-item-id>`).
    pub uri: String,
    /// The ANS-104 data-item id.
    pub data_item_id: String,
    /// The verbatim provider response, retained for reconciliation.
    pub raw_receipt: serde_json::Value,
    /// The top-level Arweave transaction that bundled this item, once known.
    pub root_tx_id: Option<String>,
    /// The prepaid credit the provider took for the item, when the receipt names it.
    pub winc: Option<Decimal>,
}

/// Whether a data item has landed at the provider, as the recovery sweep reads it.
///
/// The three arms are deliberately distinct so the sweep never confuses "the
/// provider confirms it does not have this item" with "we could not reach the
/// provider": the former is actionable (re-POST or release), the latter must leave
/// the reservation untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataItemStatus {
    /// The provider has the data item (the bytes landed).
    Present,
    /// The provider confirms it does not have the data item.
    Absent,
    /// The lookup could not be resolved (the API is unreachable or indeterminate).
    /// Never treated as `Absent`.
    Unavailable,
}

/// What storing content draws from the prepaid credit of a funding source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreditCost {
    /// The winc the provider is expected to take.
    pub winc: Decimal,
    /// What has to be left of the credit afterwards. `None` when the provider sells none.
    pub floor: Option<Decimal>,
}

impl CreditCost {
    /// The cost of content that is stored for free.
    pub const NOTHING: Self = Self {
        winc: Decimal::ZERO,
        floor: None,
    };
}

/// A storage-backend failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StorageError {
    /// The backend refused the upload because it is misconfigured for the
    /// deployment (for example the dev backend used in production).
    #[error("storage backend misconfigured: {0}")]
    Misconfigured(String),
    /// The backend rejected the upload for lack of funds/credit.
    #[error("storage backend reports insufficient credit")]
    InsufficientCredit,
    /// The provider judged the item and refused it for good: it stored nothing, and
    /// sending the same bytes again ends the same way.
    #[error("storage backend refused the content: {0}")]
    Rejected(String),
    /// The outcome is not known (a transport error, a 429, a 5xx): the bytes may or may not
    /// be stored, and sending them again may work.
    #[error("storage backend unavailable: {0}")]
    Unavailable(String),
    /// Signing or building the data item failed.
    #[error("storage data-item construction failed: {0}")]
    Build(String),
    /// An I/O error reading the staged file.
    #[error("storage staging I/O error: {0}")]
    Io(String),
}

/// What a non-2xx answer to an upload means.
///
/// Only a status that judges the item itself is final. The rest say something about the
/// service, the route to it, or the request rate, and the same bytes may go through later.
pub(super) async fn refusal(service: &str, response: reqwest::Response) -> StorageError {
    let status = response.status();
    if status == StatusCode::PAYMENT_REQUIRED {
        return StorageError::InsufficientCredit;
    }
    // The status is the verdict. What the service has to say about it is worth a short wait,
    // and must not turn a refusal into a send that is tried again.
    let body = crate::http::read_diagnostic_body(response);
    let body = tokio::time::timeout(REFUSAL_DETAIL_PATIENCE, body)
        .await
        .unwrap_or_default();
    let body: String = body.trim().chars().take(REFUSAL_DETAIL_CHARS).collect();
    let detail = format!("{service} answered {status}: {body}");
    match status {
        StatusCode::BAD_REQUEST
        | StatusCode::PAYLOAD_TOO_LARGE
        | StatusCode::UNSUPPORTED_MEDIA_TYPE
        | StatusCode::UNPROCESSABLE_ENTITY => StorageError::Rejected(detail),
        _ => StorageError::Unavailable(detail),
    }
}
