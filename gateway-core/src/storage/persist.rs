//! The `cw_core.storage_upload` receipt ledger.
//!
//! Every accepted upload writes one row recording the content identity (sha256,
//! bytes), the addressable URI and data-item id, the verbatim provider receipt,
//! the bundling parent once known, and which backend produced it. A verifier
//! resolves both the top-level Arweave tx id and the bundled data-item id from
//! these columns.
//!
//! Dedup is by content hash per account AND backend: re-uploading identical
//! bytes to the same backend converges on the existing receipt instead of paying
//! the provider twice, while the same bytes on a different backend is a distinct,
//! separately charged artifact. [`lookup_receipt`] is the pre-upload check the
//! route runs so a dedup hit never reaches the backend; a fresh row is written when an
//! attempt is committed ([`crate::storage::commit_attempt`]).

use uuid::Uuid;

use crate::Result;

/// A persisted upload receipt as the route projects it onto the wire.
///
/// The wire `ok` result is `{ idx, ok: true, uri, sha256, bytes }`; this carries
/// the durable identity plus those fields so the route can render either a fresh
/// upload or a dedup hit from the same shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedUpload {
    /// The receipt row's id.
    pub id: Uuid,
    /// The addressable URI (`ar://<data-item-id>`).
    pub uri: String,
    /// The ANS-104 data-item id.
    pub data_item_id: String,
    /// The content SHA-256.
    pub sha256: [u8; 32],
    /// The stored byte count.
    pub bytes: u64,
    /// The attempt that stored the bytes; `None` for a file within the free window stored
    /// before those had attempts.
    pub attempt_id: Option<Uuid>,
}

impl PersistedUpload {
    /// The content digest as lowercase hex (the wire `sha256`).
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }
}

/// The columns read back from a `storage_upload` row.
#[derive(sqlx::FromRow)]
struct UploadRow {
    id: Uuid,
    uri: String,
    data_item_id: String,
    sha256: Vec<u8>,
    bytes: i64,
    attempt_id: Option<Uuid>,
}

impl UploadRow {
    fn into_persisted(self) -> Result<PersistedUpload> {
        let sha256: [u8; 32] = self
            .sha256
            .as_slice()
            .try_into()
            .map_err(|_| crate::Error::Config("stored upload sha256 is not 32 bytes".into()))?;
        let bytes = u64::try_from(self.bytes)
            .map_err(|_| crate::Error::Config("stored upload byte count is negative".into()))?;
        Ok(PersistedUpload {
            id: self.id,
            uri: self.uri,
            data_item_id: self.data_item_id,
            sha256,
            bytes,
            attempt_id: self.attempt_id,
        })
    }
}

/// Look up an existing receipt for `(account_id, backend, sha256)`, if any.
///
/// The route runs this BEFORE touching the backend: a hit means the account
/// already stored these exact bytes on this backend, so the prior receipt is
/// returned and the provider is never paid a second time. The same bytes stored
/// on a different backend do NOT hit here: each backend's stored copy is its own
/// receipt and its own charge. An account-less (operator-direct) upload is never
/// deduped here (the dedup uniqueness is partial on a non-null account), so this
/// is only meaningful for an account-scoped upload.
pub async fn lookup_receipt(
    executor: impl sqlx::PgExecutor<'_>,
    account_id: Uuid,
    backend: &str,
    sha256: &[u8; 32],
) -> Result<Option<PersistedUpload>> {
    let row: Option<UploadRow> = sqlx::query_as(
        "SELECT id, uri, data_item_id, sha256, bytes, attempt_id \
         FROM cw_core.storage_upload \
         WHERE account_id = $1 AND backend = $2 AND sha256 = $3 \
         LIMIT 1",
    )
    .bind(account_id)
    .bind(backend)
    .bind(sha256.as_slice())
    .fetch_optional(executor)
    .await?;

    row.map(|r| r.into_persisted()).transpose()
}
