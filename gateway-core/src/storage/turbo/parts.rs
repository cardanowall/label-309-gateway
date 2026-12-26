//! Sending a large item in parts.
//!
//! The service opens an upload, takes the parts in any order, and assembles them once told
//! that all are there. Each part is a request of its own, so a connection that breaks costs
//! one part and not the whole file. The parts are cut from the once-signed item: sending
//! one again changes nothing, and the assembled item has the id it was signed with.

use std::future::Future;
use std::time::Duration;

use futures_util::{stream, StreamExt, TryStreamExt};
use serde::Deserialize;
use tokio::time::Instant;

use crate::http::{read_capped_json, JSON_BODY_CEILING};
use crate::storage::backend::{refusal, StorageError, StorageReceipt};
use crate::storage::body::DataItemBytes;

use super::{stored, TurboBackend};

/// The part size asked for. The service allows 5 to 500 MiB.
pub(super) const PART_BYTES: u64 = 16 * 1024 * 1024;

/// How many parts are sent at a time.
const PARTS_AT_ONCE: usize = 4;

/// How often one step is tried before the upload is given up on.
const STEP_TRIES: u32 = 8;

/// The pause after the first failed try of a step. It doubles up to [`LONGEST_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);

/// How long the service may take to assemble each started GiB, twice what its own client
/// waits.
const ASSEMBLY_PATIENCE_PER_GIB: Duration = Duration::from_secs(5 * 60);

/// The pause between two questions about the assembly.
const ASSEMBLY_POLL: Duration = Duration::from_secs(4);

/// The header that selects this version of the protocol, sent with every request.
const PROTOCOL: (&str, &str) = ("x-chunking-version", "2");

/// The service's answer to opening an upload.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Opened {
    id: String,
    /// The part size it settled on.
    chunk_size: Option<u64>,
}

/// How far the service is with an upload.
#[derive(Deserialize)]
struct Assembly {
    status: String,
    #[serde(default)]
    receipt: serde_json::Value,
}

impl TurboBackend {
    /// Send `item` in parts and wait until the service has assembled it.
    pub(super) async fn upload_in_parts(
        &self,
        item: &DataItemBytes,
        data_item_id: &str,
    ) -> Result<StorageReceipt, StorageError> {
        let opened = retrying(|| self.open_upload()).await?;
        let upload = format!("chunks/arweave/{}", opened.id);
        let part_bytes = opened.chunk_size.unwrap_or(PART_BYTES).max(1);

        let offsets = (0..item.len()).step_by(usize::try_from(part_bytes).unwrap_or(usize::MAX));
        stream::iter(offsets)
            .map(|offset| {
                let range = offset..item.len().min(offset + part_bytes);
                let url = self.url(&format!("{upload}/{offset}"));
                retrying(move || {
                    let request = self
                        .content_client
                        .post(&url)
                        .header(PROTOCOL.0, PROTOCOL.1);
                    self.post_content(request, item, range.clone(), accepted)
                })
            })
            .buffer_unordered(PARTS_AT_ONCE)
            .try_collect::<()>()
            .await?;

        retrying(|| self.finish_upload(&upload)).await?;
        self.assembled(&upload, item.len(), data_item_id).await
    }

    async fn open_upload(&self) -> Result<Opened, StorageError> {
        let url = self.url(&format!("chunks/arweave/-1/-1?chunkSize={PART_BYTES}"));
        let response = self.send_small(self.small_client.get(url)).await?;
        if !response.status().is_success() {
            return Err(refusal("Turbo", response).await);
        }
        read_capped_json(response, JSON_BODY_CEILING)
            .await
            .map_err(|e| StorageError::Unavailable(format!("Turbo opened no upload: {e}")))
    }

    /// Tell the service that every part is there.
    async fn finish_upload(&self, upload: &str) -> Result<(), StorageError> {
        let url = self.url(&format!("{upload}/finalize"));
        accepted(self.send_small(self.small_client.post(url)).await?).await
    }

    /// Wait for the receipt of the assembled item.
    async fn assembled(
        &self,
        upload: &str,
        item_len: u64,
        data_item_id: &str,
    ) -> Result<StorageReceipt, StorageError> {
        let started_gib = u32::try_from(item_len >> 30)
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        let give_up_at = Instant::now() + ASSEMBLY_PATIENCE_PER_GIB * started_gib;
        loop {
            // Right after the last step the service may not know the upload yet, and a
            // question that fails can be asked again.
            let assembly = self.assembly_of(upload).await;
            let status = assembly.as_ref().map_or("nothing", |a| a.status.as_str());
            match status {
                "FINALIZED" => {
                    let receipt = assembly.map(|a| a.receipt).unwrap_or_default();
                    return stored(receipt, data_item_id);
                }
                "UNDERFUNDED" => return Err(StorageError::InsufficientCredit),
                "INVALID" => {
                    return Err(StorageError::Rejected(
                        "Turbo found the assembled item invalid".into(),
                    ))
                }
                "APPROVAL_FAILED" | "REVOKE_FAILED" => {
                    return Err(StorageError::Unavailable(format!(
                        "Turbo gave the upload up: {status}"
                    )))
                }
                _ if Instant::now() >= give_up_at => {
                    return Err(StorageError::Unavailable(format!(
                        "Turbo did not assemble the item in time, it last said {status}"
                    )))
                }
                _ => tokio::time::sleep(ASSEMBLY_POLL).await,
            }
        }
    }

    async fn assembly_of(&self, upload: &str) -> Option<Assembly> {
        let url = self.url(&format!("{upload}/status"));
        let response = self.send_small(self.small_client.get(url)).await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        read_capped_json(response, JSON_BODY_CEILING).await.ok()
    }

    async fn send_small(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, StorageError> {
        request
            .header(PROTOCOL.0, PROTOCOL.1)
            .send()
            .await
            .map_err(|e| StorageError::Unavailable(format!("asking Turbo: {e}")))
    }
}

/// Whether the service took a step of the upload.
async fn accepted(response: reqwest::Response) -> Result<(), StorageError> {
    if response.status().is_success() {
        Ok(())
    } else {
        Err(refusal("Turbo", response).await)
    }
}

/// Run a step until it ends with an answer, at most [`STEP_TRIES`] times.
async fn retrying<T, F>(step: impl Fn() -> F) -> Result<T, StorageError>
where
    F: Future<Output = Result<T, StorageError>>,
{
    let mut pause = FIRST_PAUSE;
    for _ in 1..STEP_TRIES {
        match step().await {
            Err(StorageError::Unavailable(reason)) => {
                tracing::debug!(reason, "a step of an upload in parts is tried again");
                tokio::time::sleep(pause).await;
                pause = LONGEST_PAUSE.min(pause * 2);
            }
            settled => return settled,
        }
    }
    step().await
}
