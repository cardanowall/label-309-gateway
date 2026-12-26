//! The Turbo storage backend (the default).
//!
//! POSTs a pre-signed ANS-104 data item to a Turbo upload service
//! (`<upload_url>/v1/tx/arweave`). The data item is signed ONCE in the route with
//! the operator's Arweave key (held in the keyring, reached only through a funding
//! capability), so this backend never signs: it reconstructs the canonical bytes
//! from the persisted signed envelope plus the durable staged content — streaming
//! the staged file as the trailing payload so a multi-gigabyte upload is never
//! buffered — and POSTs them. Turbo returns a receipt immediately (the data item is
//! addressable in seconds), so the receipt is acceptance, not on-chain finality.
//!
//! Funding model: content within the free window (handled by the caller's quote)
//! posts at zero balance; larger content draws the operator's prepaid Turbo credit.
//! [`credit_cost`](StorageBackendExt::credit_cost) reads the cached winc balance and price
//! the reconcile loop maintains (no provider call on the request path).
//!
//! An answer to a POST is one of three things: the item is stored, the provider refused it
//! for good, or nobody knows. Only the first charges and only the second refunds, so
//! everything that is not plainly one of them is left for the recovery sweep, which asks
//! [`lookup_data_item`](StorageBackendExt::lookup_data_item).

use std::future::Future;
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE};
use reqwest::StatusCode;
use rust_decimal::Decimal;
use tokio::time::Instant;

use crate::storage::backend::{
    refusal, CreditCost, DataItemStatus, StorageBackendExt, StorageError, StorageReceipt,
};
use crate::storage::body::DataItemBytes;
use crate::storage::credit::{credit_covers, CreditCover};
use crate::storage::funding::AuthorizedFunding;

mod parts;

/// The wall-clock ceiling on a request that carries no content.
const SMALL_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// How long a connection to the service may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// The largest item sent in one request; a larger one goes in parts.
///
/// The service takes at most 4 GiB in one request, and a request that breaks off starts
/// over from its first byte.
const SINGLE_REQUEST_CEILING: u64 = 2 * parts::PART_BYTES;

/// The Turbo backend: the upload-service URL, the pool the cached-credit read uses, and the winc safety floor that read enforces.
///
/// A request that carries content may take as long as it keeps moving: the time a file
/// needs depends on its size and the link, and neither says that something is wrong. It is
/// given up on after `patience` without a byte sent or an answer.
pub struct TurboBackend {
    pool: sqlx::PgPool,
    upload_url: String,
    winc_safety_floor: Decimal,
    patience: Duration,
    /// For requests that carry content. It has no deadline of its own, so every use goes
    /// through [`TurboBackend::post_content`].
    content_client: reqwest::Client,
    small_client: reqwest::Client,
}

impl TurboBackend {
    /// Construct the backend.
    ///
    /// `upload_url` is the Turbo upload-service base, which takes the items and knows
    /// which ones it holds. The pool backs the cached-credit affordability read, and
    /// `winc_safety_floor` is the balance below which the backend refuses (a
    /// per-deployment operator setting). `patience` is how long a send may go without
    /// progress. No key material lives here: signing happens in the route through the
    /// keyring.
    #[must_use]
    pub fn new(
        pool: sqlx::PgPool,
        upload_url: impl Into<String>,
        winc_safety_floor: Decimal,
        patience: Duration,
    ) -> Self {
        // Falling back to a default client on an error would silently drop the timeouts,
        // so a build that fails (it cannot, with only timeouts set) stops the boot.
        let small_client = reqwest::Client::builder()
            .timeout(SMALL_REQUEST_TIMEOUT)
            .build()
            .expect("a reqwest client builder with only a timeout set is infallible");
        let content_client = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .expect("a reqwest client builder with only a timeout set is infallible");
        Self {
            pool,
            upload_url: upload_url.into(),
            winc_safety_floor,
            patience,
            content_client,
            small_client,
        }
    }
}

impl StorageBackendExt for TurboBackend {
    fn name(&self) -> &'static str {
        "turbo"
    }

    async fn credit_cost(
        &self,
        funding: &AuthorizedFunding,
        sizes: &[u64],
    ) -> Result<CreditCost, StorageError> {
        // The balance and the price are the ones the reconcile loop maintains for THIS
        // source: the request path never touches the network for them, exactly as the
        // FX-refresh discipline keeps quote requests off external oracles.
        let source = funding.funding_source_id();
        let floor = self.winc_safety_floor;
        let cover = credit_covers(&self.pool, source, sizes, floor)
            .await
            .map_err(|e| {
                StorageError::Unavailable(format!("reading cached storage credit: {e}"))
            })?;
        match cover {
            CreditCover::Enough { cost } => Ok(CreditCost {
                winc: cost,
                floor: Some(floor),
            }),
            CreditCover::TooLittle => Err(StorageError::InsufficientCredit),
            CreditCover::Unknown => Err(StorageError::Unavailable(
                "the credit of the funding source has not been read yet".into(),
            )),
        }
    }

    async fn upload(
        &self,
        _funding: &AuthorizedFunding,
        envelope: &ans104::SignedEnvelope,
        owner: &[u8],
        staged_path: &Path,
    ) -> Result<StorageReceipt, StorageError> {
        // No signing here: the envelope's signature is reused verbatim, so a retry sends
        // the same bytes and the data-item id is unchanged.
        let item = DataItemBytes::new(envelope, owner, staged_path).await?;
        let id = &envelope.id_b64url;
        if item.len() > SINGLE_REQUEST_CEILING {
            return self.upload_in_parts(&item, id).await;
        }
        let url = self.url("tx/arweave");
        self.post_content(
            self.content_client.post(url),
            &item,
            0..item.len(),
            |response| async {
                let status = response.status();
                if status == StatusCode::ACCEPTED {
                    return self.receipt_for_known_item(id).await;
                }
                if !status.is_success() {
                    return Err(refusal("Turbo", response).await);
                }
                // A 2xx alone is not proof the bytes are stored: a misconfigured,
                // intercepted, or compromised endpoint can answer 200 with an empty or
                // non-JSON body. Such an answer says nothing about the bytes, so it is not a
                // refusal either; the recovery sweep asks the service again later.
                let receipt =
                    crate::http::read_capped_json(response, crate::http::JSON_BODY_CEILING)
                        .await
                        .map_err(|e| {
                            StorageError::Unavailable(format!(
                                "Turbo upload receipt was not valid JSON: {e}"
                            ))
                        })?;
                stored(receipt, id)
            },
        )
        .await
    }

    async fn lookup_data_item(
        &self,
        _funding: &AuthorizedFunding,
        data_item_id: &str,
    ) -> Result<DataItemStatus, StorageError> {
        Ok(self.status_of(data_item_id).await)
    }
}

impl TurboBackend {
    /// The address of a resource of the service's `v1` API.
    fn url(&self, resource: &str) -> String {
        format!("{}/v1/{resource}", self.upload_url.trim_end_matches('/'))
    }

    /// Send the bytes of `item` in `range` as the body of `request` and hand the answer to
    /// `read`, giving up once nothing has moved for `patience`.
    async fn post_content<T, F>(
        &self,
        request: reqwest::RequestBuilder,
        item: &DataItemBytes,
        range: Range<u64>,
        read: impl FnOnce(reqwest::Response) -> F,
    ) -> Result<T, StorageError>
    where
        F: Future<Output = Result<T, StorageError>>,
    {
        let len = range.end - range.start;
        let moved_at = Arc::new(Mutex::new(Instant::now()));
        let taken = {
            let moved_at = moved_at.clone();
            move |_: &_| *moved_at.lock().expect("the time of the last read") = Instant::now()
        };
        let exchange = async {
            // Opening the file is a part of the exchange: a disk that no longer answers is
            // given up on like a peer that no longer does.
            let body = item.stream(range).await?.inspect(taken);
            // The length is declared, so a service that will not take that much says so
            // before it is sent.
            let response = request
                .header(CONTENT_TYPE, "application/octet-stream")
                .header(CONTENT_LENGTH, len)
                .body(reqwest::Body::wrap_stream(body))
                .send()
                .await
                .map_err(|e| StorageError::Unavailable(format!("posting to Turbo: {e}")))?;
            read(response).await
        };
        tokio::pin!(exchange);
        loop {
            let give_up_at = *moved_at.lock().expect("the time of the last read") + self.patience;
            if give_up_at <= Instant::now() {
                return Err(StorageError::Unavailable(format!(
                    "posting to Turbo: nothing moved for {} seconds",
                    self.patience.as_secs()
                )));
            }
            tokio::select! {
                outcome = &mut exchange => return outcome,
                () = tokio::time::sleep_until(give_up_at) => {}
            }
        }
    }

    /// Ask the upload service whether it holds an item.
    ///
    /// The service is asked, not an Arweave gateway: a gateway answers 404 for an item it
    /// has not indexed yet, which would pass for proof that the provider never had it.
    async fn status_of(&self, data_item_id: &str) -> DataItemStatus {
        #[derive(serde::Deserialize)]
        struct Answer {
            status: String,
        }
        let url = self.url(&format!("tx/{data_item_id}/status"));
        let Ok(response) = self.small_client.get(url).send().await else {
            return DataItemStatus::Unavailable;
        };
        match response.status() {
            StatusCode::NOT_FOUND => DataItemStatus::Absent,
            StatusCode::OK => {
                match crate::http::read_capped_json(response, crate::http::JSON_BODY_CEILING).await
                {
                    Ok(Answer { status }) if matches!(&*status, "CONFIRMED" | "FINALIZED") => {
                        DataItemStatus::Present
                    }
                    _ => DataItemStatus::Unavailable,
                }
            }
            _ => DataItemStatus::Unavailable,
        }
    }

    /// The receipt for an item the service says it was sent before. That answer names no
    /// item, so it counts only once the service confirms holding this one.
    async fn receipt_for_known_item(
        &self,
        data_item_id: &str,
    ) -> Result<StorageReceipt, StorageError> {
        match self.status_of(data_item_id).await {
            DataItemStatus::Present => Ok(StorageReceipt {
                uri: format!("ar://{data_item_id}"),
                data_item_id: data_item_id.to_string(),
                raw_receipt: serde_json::json!({ "id": data_item_id, "already_posted": true }),
                root_tx_id: None,
                winc: None,
            }),
            DataItemStatus::Absent | DataItemStatus::Unavailable => Err(StorageError::Unavailable(
                "Turbo says it was sent this item before but does not confirm holding it".into(),
            )),
        }
    }
}

/// The receipt of an item the service says it stored.
fn stored(
    raw_receipt: serde_json::Value,
    data_item_id: &str,
) -> Result<StorageReceipt, StorageError> {
    validate_receipt(&raw_receipt, data_item_id)?;
    let root_tx_id = raw_receipt
        .get("bundledIn")
        .or_else(|| raw_receipt.get("root_tx_id"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let winc = raw_receipt.get("winc").and_then(|v| v.as_str());
    let winc = winc.and_then(|winc| winc.parse().ok());
    Ok(StorageReceipt {
        uri: format!("ar://{data_item_id}"),
        data_item_id: data_item_id.to_string(),
        raw_receipt,
        root_tx_id,
        winc,
    })
}

/// Accept a Turbo upload receipt as proof the bytes were stored only if it is a
/// genuine receipt for the item we POSTed.
///
/// The provider returns the data-item id it stored as the receipt's `id`. Our item
/// id is `SHA-256(signature)`, fixed at signing, so a receipt whose `id` echoes our
/// signed envelope is the provider acknowledging the exact bytes we sent — the
/// single field that ties the 2xx to this upload. A receipt that is not a JSON
/// object, carries no `id`, or carries an `id` for some other item is not proof for
/// this upload, so it is treated as indeterminate (retryable, [`StorageError::Unavailable`])
/// rather than letting the caller fabricate the URI from the local envelope and apply
/// the receipt-gated debit. Retryable rather than a definite rejection because the
/// provider answered 2xx: the bytes may well be stored, and the recovery sweep's
/// authoritative data-item lookup is the right place to settle the ambiguity.
fn validate_receipt(receipt: &serde_json::Value, expected_id: &str) -> Result<(), StorageError> {
    let id = receipt.get("id").and_then(|v| v.as_str()).ok_or_else(|| {
        StorageError::Unavailable(
            "Turbo upload receipt is missing the data-item id; the provider did not confirm storage"
                .into(),
        )
    })?;
    if id != expected_id {
        return Err(StorageError::Unavailable(format!(
            "Turbo upload receipt id {id:?} does not match the signed data item {expected_id:?}; \
             the provider did not confirm storage of this item"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ITEM_ID: &str = "k8d2A0kQfH4t5Wj1aZ6cX9bN3mP7rS2uV5yT8wQ1eR0";

    /// A genuine Turbo receipt — the real upload-service shape — whose `id` matches
    /// the signed item is accepted.
    #[test]
    fn a_genuine_receipt_matching_the_signed_id_is_accepted() {
        let receipt = json!({
            "id": ITEM_ID,
            "owner": "abc_owner_address",
            "dataCaches": ["arweave.net"],
            "fastFinalityIndexes": ["arweave.net"],
            "winc": "0",
        });
        assert!(validate_receipt(&receipt, ITEM_ID).is_ok());
    }

    /// An empty object — the old `unwrap_or_else(|| json!({}))` shape, and what a
    /// misconfigured 200-OK endpoint returns — carries no id and is rejected as
    /// indeterminate, NOT accepted as a receipt.
    #[test]
    fn an_empty_object_receipt_is_rejected() {
        let err = validate_receipt(&json!({}), ITEM_ID).expect_err("empty receipt is rejected");
        assert!(
            matches!(err, StorageError::Unavailable(_)),
            "an empty receipt is indeterminate (retryable), not a definite rejection: {err:?}"
        );
    }

    /// A receipt for a DIFFERENT data item (an intercepting or confused endpoint
    /// echoing the wrong id) is rejected: the URI must never be minted from our local
    /// envelope when the provider acknowledged some other item.
    #[test]
    fn a_receipt_for_a_different_item_is_rejected() {
        let receipt = json!({ "id": "some_other_data_item_id_returned_by_the_provider" });
        let err = validate_receipt(&receipt, ITEM_ID).expect_err("mismatched id is rejected");
        assert!(matches!(err, StorageError::Unavailable(_)), "{err:?}");
    }

    /// A non-object body (a bare string or array a broken proxy might wrap a 200 in)
    /// has no `id` field and is rejected.
    #[test]
    fn a_non_object_receipt_is_rejected() {
        for body in [json!("OK"), json!([ITEM_ID]), json!(null), json!(42)] {
            let err = validate_receipt(&body, ITEM_ID)
                .expect_err("a non-object receipt has no data-item id");
            assert!(matches!(err, StorageError::Unavailable(_)), "{err:?}");
        }
    }

    /// An `id` of the wrong JSON type (a number where a string is expected) is not a
    /// usable data-item id and is rejected.
    #[test]
    fn a_receipt_with_a_non_string_id_is_rejected() {
        let err = validate_receipt(&json!({ "id": 12345 }), ITEM_ID)
            .expect_err("a non-string id is not usable");
        assert!(matches!(err, StorageError::Unavailable(_)), "{err:?}");
    }
}
