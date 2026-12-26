//! A pre-signed ANS-104 data item as a stream of bytes.
//!
//! A data item is, on the wire, a bounded prefix (the signature type, signature,
//! owner key, target/anchor frames, and the tag block) followed by the raw payload
//! bytes. The prefix is small and reconstructed in memory from the persisted
//! [`SignedEnvelope`] plus the owner key; the payload may be many gigabytes and is
//! streamed straight off the durable staged file, so the resident set never grows
//! with the file size. Because the signature already commits (via the deep-hash) to
//! exactly those parts, the bytes are those of the once-signed item, which is what lets
//! a retry send it again without re-signing.

use std::io::SeekFrom;
use std::ops::Range;
use std::path::{Path, PathBuf};

use ans104::{reconstruct_prefix, SignedEnvelope};
use futures_util::stream::{self, Stream, StreamExt};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::storage::backend::StorageError;

/// The largest single read issued against the staged file while streaming it.
pub(crate) const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// The bytes of a pre-signed data item, readable from any offset.
pub(crate) struct DataItemBytes {
    prefix: Vec<u8>,
    staged_path: PathBuf,
    len: u64,
}

impl DataItemBytes {
    /// The item made of `envelope`, `owner` and the staged content.
    ///
    /// [`StorageError::Build`] when the envelope or the owner is malformed, and
    /// [`StorageError::Io`] when the staged file cannot be read.
    pub(crate) async fn new(
        envelope: &SignedEnvelope,
        owner: &[u8],
        staged_path: &Path,
    ) -> Result<Self, StorageError> {
        let prefix = reconstruct_prefix(envelope, owner)
            .map_err(|e| StorageError::Build(format!("reconstructing data-item prefix: {e}")))?;
        let payload = tokio::fs::metadata(staged_path)
            .await
            .map_err(|e| StorageError::Io(format!("reading the staged file: {e}")))?;
        Ok(Self {
            len: prefix.len() as u64 + payload.len(),
            prefix,
            staged_path: staged_path.to_path_buf(),
        })
    }

    /// The length of the whole item.
    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    /// The bytes of the item in `range`, read from the staged file as they are taken, at
    /// most [`STREAM_CHUNK_BYTES`] of it at a time.
    pub(crate) async fn stream(
        &self,
        range: Range<u64>,
    ) -> Result<impl Stream<Item = std::io::Result<Vec<u8>>> + Send + 'static, StorageError> {
        let prefix_len = self.prefix.len() as u64;
        let in_prefix = range.start.min(prefix_len) as usize..range.end.min(prefix_len) as usize;
        let head = self.prefix[in_prefix].to_vec();
        let in_file = range.start.saturating_sub(prefix_len)..range.end.saturating_sub(prefix_len);

        let opened = async {
            let mut file = tokio::fs::File::open(&self.staged_path).await?;
            file.seek(SeekFrom::Start(in_file.start)).await?;
            Ok::<_, std::io::Error>(file.take(in_file.end - in_file.start))
        };
        let file = opened
            .await
            .map_err(|e| StorageError::Io(format!("opening the staged file: {e}")))?;

        let head = stream::iter((!head.is_empty()).then_some(Ok(head)));
        let payload = stream::try_unfold(file, |mut file| async move {
            let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
            let n = file.read(&mut buf).await?;
            buf.truncate(n);
            Ok((n > 0).then_some((buf, file)))
        });
        Ok(head.chain(payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Write;

    use ans104::{RSA_4096_LEN, SIGNATURE_TYPE_ARWEAVE};
    use futures_util::TryStreamExt;

    /// A synthetic envelope whose framing lengths are valid (so `reconstruct_prefix`
    /// accepts it) without standing up a real signer. The signature is not verified
    /// here: this module's job is the byte-exact reconstruction of prefix then payload.
    fn synthetic_envelope() -> (SignedEnvelope, Vec<u8>) {
        let id = [0x11u8; 32];
        let envelope = SignedEnvelope {
            signature_type: SIGNATURE_TYPE_ARWEAVE,
            signature: vec![0xABu8; RSA_4096_LEN],
            id,
            id_b64url: ans104::base64url::encode(&id),
            target: None,
            anchor: None,
            tag_bytes: Vec::new(),
        };
        (envelope, vec![0xCDu8; RSA_4096_LEN])
    }

    /// An item over `payload_len` patterned bytes, with what its wire form must be.
    async fn item_of(payload_len: usize) -> (DataItemBytes, Vec<u8>, tempfile::NamedTempFile) {
        let (envelope, owner) = synthetic_envelope();
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        let mut staged = tempfile::NamedTempFile::new().expect("temp file");
        staged.write_all(&payload).expect("write staged");
        let item = DataItemBytes::new(&envelope, &owner, staged.path())
            .await
            .expect("item");
        let mut wire = reconstruct_prefix(&envelope, &owner).expect("prefix");
        wire.extend_from_slice(&payload);
        assert_eq!(item.len(), wire.len() as u64);
        (item, wire, staged)
    }

    async fn chunks(item: &DataItemBytes, range: Range<u64>) -> Vec<Vec<u8>> {
        let stream = item.stream(range).await.expect("stream");
        stream.try_collect().await.expect("read")
    }

    #[tokio::test]
    async fn the_item_is_its_prefix_then_the_payload_in_bounded_reads() {
        let (item, wire, _staged) = item_of(STREAM_CHUNK_BYTES * 40 + 7).await;
        let chunks = chunks(&item, 0..item.len()).await;
        assert!(chunks.iter().all(|chunk| chunk.len() <= STREAM_CHUNK_BYTES));
        assert!(chunks.concat() == wire, "the bytes differ");
    }

    /// Wherever the item is cut, the pieces are its bytes: inside the prefix, across its
    /// end, and in the payload.
    #[tokio::test]
    async fn the_pieces_of_an_item_are_the_item() {
        let (item, wire, _staged) = item_of(200_003).await;
        for size in [100, 1_000, 1_044, 70_000, 1_000_000] {
            let mut joined = Vec::new();
            for start in (0..item.len()).step_by(size) {
                let end = (start + size as u64).min(item.len());
                let piece = chunks(&item, start..end).await.concat();
                assert_eq!(piece.len() as u64, end - start, "pieces of {size}");
                joined.extend(piece);
            }
            assert!(joined == wire, "pieces of {size} differ");
        }
    }

    #[tokio::test]
    async fn missing_staged_file_is_an_io_error_not_a_panic() {
        let (envelope, owner) = synthetic_envelope();
        let missing = Path::new("/nonexistent/staged/file.stage");
        let outcome = DataItemBytes::new(&envelope, &owner, missing).await;
        assert!(matches!(outcome.err(), Some(StorageError::Io(_))));
    }
}
