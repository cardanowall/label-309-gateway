//! The one directory uploads pass through on their way to the storage backend.
//!
//! A content upload may be many gigabytes, so it is never buffered in memory:
//! [`StagingArea::stage`] reads a byte stream chunk by chunk, writes each chunk to a
//! scratch file, folds it into a rolling SHA-256, and enforces a byte ceiling that
//! aborts the write the instant the limit is crossed. The result is a [`StagedFile`]
//! carrying the content digest and the exact size; the file is removed when the
//! handle drops, even on an error path.
//!
//! That auto-delete is the right default for a request that succeeds or fails within
//! one handler. It is the WRONG behaviour once an upload becomes a durable
//! reservation: the data item is signed once with a randomized signature, so its
//! content must survive a crash to be re-POSTed with the identical bytes.
//! [`StagingArea::promote`] therefore renames the staged file of a reserved attempt
//! to a deterministic path keyed on the attempt, and the attempt's settlement removes it
//! ([`PromotedFile`]). Both are idempotent, so a crash partway through either is
//! recoverable. The file of a resumable session is durable already: the attempt sends it
//! from where it is. [`sweep_orphan_durable_files`] reclaims files whose owner is gone, and
//! [`StagingJanitor`] is the job that runs it.
//!
//! The directory shares its disk with everyone's uploads and often with the
//! database, and content is accepted before it is paid for. So the area refuses new
//! bytes while the disk is short ([`StagingArea::admit`]), and bounds what one
//! account may have in it ([`StagingLimits`]).
//!
//! The stream is generic over its chunk and error types so the same primitive
//! serves an axum multipart field, a test fixture, or any other byte source.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::{Stream, StreamExt};
use sha2::{Digest, Sha256};
use tempfile::TempPath;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use super::limits::StagingLimits;
use crate::Result;

/// The backing of a staged file's on-disk content.
///
/// A staged file may come from either ingress: the single-shot multipart loop
/// streams to a scratch file that must auto-delete if the handler returns early, while the resumable-upload path assembles its chunks into an
/// already-durable file that the session (and later the attempt lifecycle) owns,
/// which must NOT auto-delete. The source of the staged file is an ingress detail
/// the consuming pipeline ([`super::StagedFile`] -> `store_one`) does not need to
/// know, so both are carried behind one type.
#[derive(Debug)]
enum StagedBacking {
    /// A scratch file that deletes itself when this value drops (the single-shot
    /// multipart loop's ingress), and only then stops counting against its account. It is
    /// kept open for the lock that tells the janitor that the request is alive.
    Scratch {
        path: TempPath,
        _held: Held,
        _open: std::fs::File,
    },
    /// An already-durable file owned by an outer lifecycle (the resumable-upload
    /// assembling file). No auto-delete guard: the owner reclaims it.
    Durable(PathBuf),
}

impl StagedBacking {
    fn path(&self) -> &Path {
        match self {
            StagedBacking::Scratch { path, .. } => path,
            StagedBacking::Durable(p) => p,
        }
    }
}

/// A staged upload: the on-disk content, its SHA-256, and its byte count.
///
/// A scratch-backed staged file (the single-shot ingress) is deleted when this
/// value drops, so it never leaks whether the upload succeeded, failed, or the
/// handler returned early. A durable-backed staged file (the resumable-upload
/// ingress, built via [`StagedFile::adopt_durable`]) carries no auto-delete guard:
/// an outer lifecycle owns the file and lends it to an attempt.
#[derive(Debug)]
pub struct StagedFile {
    /// The staged content's on-disk backing (auto-deleting scratch, or an
    /// already-durable file an outer lifecycle owns).
    backing: StagedBacking,
    /// The SHA-256 of the staged bytes (the content identity).
    pub sha256: [u8; 32],
    /// The number of staged bytes.
    pub bytes: u64,
}

impl StagedFile {
    /// Adopt an ALREADY-DURABLE file as a staged file with the digest and byte count it
    /// was declared to have. The digest is checked when the content is signed.
    ///
    /// The resumable-upload path assembles its chunks into one durable file, which it
    /// hands into the SAME `store_one` the single-shot loop uses. Unlike a scratch-backed
    /// staged file there is no [`TempPath`] auto-delete guard: the session owns the file,
    /// so dropping this handle must NOT remove it.
    #[must_use]
    pub fn adopt_durable(path: PathBuf, sha256: [u8; 32], bytes: u64) -> Self {
        Self {
            backing: StagedBacking::Durable(path),
            sha256,
            bytes,
        }
    }

    /// The path to the staged content. For a scratch-backed file, valid until this
    /// handle drops; for an adopted durable file, valid for the file's lifetime.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.backing.path()
    }

    /// The staged content digest as lowercase hex (the wire `sha256`).
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }
}

/// Why staging a single upload stream failed.
///
/// Distinct from the storage-backend error: staging happens before any backend
/// is touched, and the route maps each variant to its own RFC 7807 problem
/// (`envelope-too-large` for the ceiling, `invalid-body` for a stream/IO fault).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StagingError {
    /// The stream exceeded the per-file byte ceiling; the write was aborted the
    /// instant the limit was crossed, so no more than `ceiling + one chunk` ever
    /// reached the disk.
    #[error("upload exceeds the per-file ceiling of {ceiling} bytes")]
    TooLarge {
        /// The ceiling that was crossed.
        ceiling: u64,
    },
    /// The source stream yielded an error (a truncated or malformed body).
    #[error("upload stream error: {0}")]
    Stream(String),
    /// Writing the staged file or creating the staging temp file failed.
    #[error("staging I/O error: {0}")]
    Io(String),
    /// Taking the bytes would leave less than the configured reserve free on the
    /// staging disk.
    #[error("the staging disk is short of free space")]
    DiskFull,
    /// The account already has as many bytes on the staging disk as one account may.
    #[error("the account has more than {limit} bytes of uploads under way")]
    AccountOverLimit {
        /// The per-account ceiling.
        limit: u64,
    },
}

/// How many bytes a stream may write between two looks at the free disk space.
///
/// Concurrent streams each pass the same look, so the free space can fall short of the
/// reserve by one step per stream; the reserve is what absorbs that.
const DISK_CHECK_STEP: u64 = 8 * 1024 * 1024;

/// Asks the disk for room as one stream grows, a [`DISK_CHECK_STEP`] at a time.
pub(super) struct DiskMeter<'a> {
    area: &'a StagingArea,
    written: u64,
    admitted: u64,
}

impl<'a> DiskMeter<'a> {
    pub(super) fn new(area: &'a StagingArea) -> Self {
        Self {
            area,
            written: 0,
            admitted: 0,
        }
    }

    /// Call it before each write, with the number of bytes about to be written.
    pub(super) fn grow(&mut self, bytes: u64) -> std::result::Result<(), StagingError> {
        self.written = self.written.saturating_add(bytes);
        if self.written > self.admitted {
            let ahead = bytes.max(DISK_CHECK_STEP);
            self.area.admit(ahead)?;
            self.admitted = self.written.saturating_add(ahead - bytes);
        }
        Ok(())
    }
}

/// The directory content is received in and sent from, with the limits on what may be
/// put there. Cheap to clone: the clones share one account of the bytes held.
#[derive(Debug, Clone)]
pub struct StagingArea {
    dir: PathBuf,
    limits: StagingLimits,
    held: Arc<Mutex<HashMap<Uuid, u64>>>,
    /// Whether the last look found the disk short, so the shortage is logged once.
    short: Arc<AtomicBool>,
}

impl StagingArea {
    /// Open the area over `dir`, creating the directory if needed.
    ///
    /// Fails when nothing can be written there, so a wrong path or a read-only mount
    /// stops the process at startup and not the first upload.
    pub fn open(dir: PathBuf, limits: StagingLimits) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        tempfile::tempfile_in(&dir)?;
        let area = Self {
            dir,
            limits,
            held: Arc::default(),
            short: Arc::default(),
        };
        // A disk that is short already is reported now, not at the first refusal.
        let _ = area.admit(0);
        Ok(area)
    }

    /// The directory itself.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The limits the area was opened with.
    #[must_use]
    pub fn limits(&self) -> StagingLimits {
        self.limits
    }

    /// Whether `bytes` more may be written: they must leave the configured reserve free.
    ///
    /// The disk is asked when bytes are about to be written, and nothing is set aside
    /// for an upload that was only announced. Otherwise a client could close the gateway
    /// to everyone by announcing uploads it never sends.
    pub fn admit(&self, bytes: u64) -> std::result::Result<(), StagingError> {
        let free = free_bytes(&self.dir)
            .map_err(|e| StagingError::Io(format!("reading the free disk space: {e}")))?;
        let reserve = self.limits.min_free_disk_bytes;
        let short = free < reserve.saturating_add(bytes);
        if self.short.swap(short, Ordering::Relaxed) != short {
            let dir = self.dir.display();
            if short {
                tracing::error!(%dir, free, reserve, "staging disk is short of space, refusing uploads");
            } else {
                tracing::info!(%dir, free, "staging disk has room again");
            }
        }
        if short {
            return Err(StagingError::DiskFull);
        }
        Ok(())
    }

    /// Stream `source` to a fresh scratch file, hashing as it goes and aborting if the
    /// total crosses `ceiling`, the account's share, or the disk's reserve.
    ///
    /// Each yielded chunk is written and folded into the rolling SHA-256 before the
    /// next is read, so peak memory is one chunk regardless of the total size. On any
    /// error the partial file is removed as its guard drops.
    pub async fn stage<S, B, E>(
        &self,
        account_id: Uuid,
        ceiling: u64,
        mut source: S,
    ) -> std::result::Result<StagedFile, StagingError>
    where
        S: Stream<Item = std::result::Result<B, E>> + Unpin,
        B: AsRef<[u8]>,
        E: std::fmt::Display,
    {
        let (file, path) = tempfile::Builder::new()
            .suffix(SCRATCH_SUFFIX_DOTTED)
            .tempfile_in(&self.dir)
            .map_err(|e| StagingError::Io(format!("creating staging file: {e}")))?
            .into_parts();
        let mut file = tokio::fs::File::from_std(file);
        let mut held = Held {
            account_id,
            bytes: 0,
            by_account: Arc::clone(&self.held),
        };

        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let mut disk = DiskMeter::new(self);

        while let Some(chunk) = source.next().await {
            let chunk = chunk.map_err(|e| StagingError::Stream(e.to_string()))?;
            let bytes = chunk.as_ref();
            let len = bytes.len() as u64;
            // Every limit is judged BEFORE the chunk reaches the disk.
            total = total.saturating_add(len);
            if total > ceiling {
                return Err(StagingError::TooLarge { ceiling });
            }
            held.grow(len, self.limits.max_bytes_per_account)?;
            disk.grow(len)?;
            file.write_all(bytes)
                .await
                .map_err(|e| StagingError::Io(format!("writing staged chunk: {e}")))?;
            hasher.update(bytes);
        }

        file.flush()
            .await
            .map_err(|e| StagingError::Io(format!("flushing staged file: {e}")))?;
        let open = file.into_std().await;
        // Where a file system has no locks, the janitor goes by the age of the file alone.
        let _ = open.try_lock_shared();

        Ok(StagedFile {
            backing: StagedBacking::Scratch {
                path,
                _held: held,
                _open: open,
            },
            sha256: hasher.finalize().into(),
            bytes: total,
        })
    }

    /// Where the content of a staged file is once [`Self::promote`] has given it to
    /// `attempt_id`.
    #[must_use]
    pub fn content_path(&self, staged: &StagedFile, attempt_id: Uuid) -> PathBuf {
        match &staged.backing {
            StagedBacking::Scratch { .. } => durable_staged_path(&self.dir, attempt_id),
            StagedBacking::Durable(path) => path.clone(),
        }
    }

    /// Give a staged file to its attempt, at its [`Self::content_path`].
    ///
    /// A scratch-backed [`StagedFile`] deletes itself when its handle drops, which is
    /// correct for a request that resolves in one handler but loses the content the
    /// instant the handler returns or the process dies. Under the attempt's name the
    /// content outlives both.
    ///
    /// Call it only for an attempt that is already reserved with that path. The file
    /// then never exists without the row that owns it, which is what lets the orphan
    /// janitor decide from the row alone; and a refused reservation leaves the content
    /// with whoever staged it.
    ///
    /// When it returns, the content and its directory entry are synced to disk: the
    /// provider is paid next, and a power cut must not take the only copy the recovery
    /// sweep can send again. On an error the source is still where it was.
    ///
    /// Idempotent: content already at the durable path is an earlier promotion of the
    /// same attempt and is kept.
    ///
    /// A durable file is lent and stays where it is. Moving it would leave a moment, between
    /// the reservation and the move, in which a crash takes it from both.
    pub async fn promote(
        &self,
        staged: StagedFile,
        attempt_id: Uuid,
    ) -> std::result::Result<PromotedFile, StagingError> {
        let durable = self.content_path(&staged, attempt_id);
        if let StagedBacking::Durable(path) = staged.backing {
            return Ok(PromotedFile { path, lent: true });
        }
        let promoted = tokio::fs::try_exists(&durable)
            .await
            .map_err(|e| StagingError::Io(format!("checking durable path: {e}")))?;
        if !promoted {
            sync_file(staged.path()).await?;
            tokio::fs::rename(staged.path(), &durable)
                .await
                .map_err(|e| StagingError::Io(format!("promoting the staged file: {e}")))?;
            sync_dir(&self.dir).await?;
        }
        Ok(PromotedFile {
            path: durable,
            lent: false,
        })
    }
}

/// The bytes one scratch file counts against its account, until the file is gone.
#[derive(Debug)]
struct Held {
    account_id: Uuid,
    bytes: u64,
    by_account: Arc<Mutex<HashMap<Uuid, u64>>>,
}

impl Held {
    /// Count `more` bytes, unless that takes the account past `limit`.
    fn grow(&mut self, more: u64, limit: u64) -> std::result::Result<(), StagingError> {
        let mut by_account = self
            .by_account
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let account = by_account.entry(self.account_id).or_default();
        let grown = account.saturating_add(more);
        if grown > limit {
            return Err(StagingError::AccountOverLimit { limit });
        }
        *account = grown;
        self.bytes += more;
        Ok(())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut by_account = self
            .by_account
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(account) = by_account.get_mut(&self.account_id) {
            *account = account.saturating_sub(self.bytes);
            if *account == 0 {
                by_account.remove(&self.account_id);
            }
        }
    }
}

/// The bytes an unprivileged process may still write to the disk `dir` is on.
#[cfg(unix)]
fn free_bytes(dir: &Path) -> std::io::Result<u64> {
    let disk = rustix::fs::statvfs(dir)?;
    Ok(disk.f_bavail.saturating_mul(disk.f_frsize))
}

/// Not measured here, so the reserve is not kept.
#[cfg(not(unix))]
fn free_bytes(_dir: &Path) -> std::io::Result<u64> {
    Ok(u64::MAX)
}

/// The durable on-disk path a promoted attempt's content lives at.
///
/// The naming contract: a promoted file is named `<attempt_id>.stage`. The route
/// mints the attempt id, records this path on the reservation, and only then moves
/// the file here, so the file name equals the attempt row's id. This makes the path
/// reproducible from the attempt row alone (a retry or the reconcile sweep derives
/// it without a second lookup) and makes orphan reasoning and operator debugging
/// direct: a `.stage` file's name IS the attempt it belongs to, and the orphan
/// janitor asks about that attempt before it removes the file. The `.stage` suffix
/// marks the file as engine-owned so a janitor never touches an unrelated file an
/// operator placed in the directory.
#[must_use]
pub fn durable_staged_path(durable_dir: &Path, attempt_id: Uuid) -> PathBuf {
    durable_dir.join(format!("{}.{STAGE_SUFFIX}", attempt_id.simple()))
}

/// The suffix of a promoted file.
const STAGE_SUFFIX: &str = "stage";

/// The suffix of a file a single-call upload is being received into.
const SCRATCH_SUFFIX: &str = "scratch";
const SCRATCH_SUFFIX_DOTTED: &str = ".scratch";

/// How long a scratch file may go unwritten, and unlocked, before the janitor takes it for the
/// debris of a process that died. The stream of a live one is cut off after a far shorter
/// silence. Once received the file is locked until its request is done with it, which may take
/// longer: the first file of a batch waits for all the others.
pub const SCRATCH_ABANDONED_AFTER: std::time::Duration = std::time::Duration::from_secs(3600);

/// The content of an upload attempt, until the attempt is settled.
///
/// The attempt either stores the content ([`PromotedFile::discard`]) or ends without
/// storing it ([`PromotedFile::give_back`]). A resumable session lends its only copy of the
/// bytes, so an attempt that ends in a refusal leaves it: the client can then complete the
/// same session later instead of sending every byte again.
#[derive(Debug)]
pub struct PromotedFile {
    path: PathBuf,
    /// Whether the file belongs to a session.
    lent: bool,
}

impl PromotedFile {
    /// Where the content is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The content is stored: remove the local copy.
    pub async fn discard(self) -> std::result::Result<(), StagingError> {
        delete_durable(&self.path).await
    }

    /// The attempt ended without storing the content: remove the file unless it was lent.
    pub async fn give_back(self) -> std::result::Result<(), StagingError> {
        match self.lent {
            true => Ok(()),
            false => delete_durable(&self.path).await,
        }
    }
}

/// Whether the content at `path` is the attempt's own, and not lent by a session.
pub(super) fn is_own_content(path: &Path, attempt_id: Uuid) -> bool {
    owner_of(path) == Some(attempt_id)
}

/// The id of the row an engine file is named after.
fn owner_of(path: &Path) -> Option<Uuid> {
    let stem = path.file_stem()?.to_str()?;
    Uuid::try_parse(stem).ok()
}

/// Flush a file's content to the disk.
async fn sync_file(path: &Path) -> std::result::Result<(), StagingError> {
    let synced = match tokio::fs::File::open(path).await {
        Ok(file) => file.sync_all().await,
        Err(e) => Err(e),
    };
    synced.map_err(|e| StagingError::Io(format!("syncing {}: {e}", path.display())))
}

/// Flush a directory, so an entry created or renamed in it survives a power cut.
///
/// `File::sync_all` persists a file's content, but the entry that names the file
/// belongs to its parent directory. A filesystem that rejects a sync on a directory
/// handle (EINVAL, which Rust maps to `InvalidInput`) is treated as success, since
/// the content itself is already on disk.
pub(super) async fn sync_dir(dir: &Path) -> std::result::Result<(), StagingError> {
    let synced = match tokio::fs::File::open(dir).await {
        Ok(handle) => handle.sync_all().await,
        Err(e) => Err(e),
    };
    match synced {
        Err(e) if e.kind() != std::io::ErrorKind::InvalidInput => Err(StagingError::Io(format!(
            "syncing the directory {}: {e}",
            dir.display()
        ))),
        _ => Ok(()),
    }
}

/// Delete a durable staged file, treating an already-absent file as success.
///
/// Called by the same code path that nulls the attempt's signed envelope on
/// commit or release, so the content and the recovery envelope are cleared
/// together. Idempotent: a file that a previous (possibly crashed) settlement
/// already removed is not an error, so a settlement retry is safe.
pub async fn delete_durable(staged_path: &Path) -> std::result::Result<(), StagingError> {
    unlink(staged_path).await.map(|_| ())
}

/// Delete a file whose content nobody is to send any more, and free its space at once.
///
/// Deleting alone keeps the space taken for as long as anyone has the file open, and a
/// client decides how long that is: a chunk it is still sending holds the whole file of a
/// session it has already abandoned. The file is emptied only once it is gone under its
/// name, so nothing that takes it by name can find it empty.
pub async fn discard_file(path: &Path) -> std::result::Result<(), StagingError> {
    let content = tokio::fs::OpenOptions::new().write(true).open(path).await;
    if unlink(path).await? {
        if let Ok(content) = content {
            content
                .set_len(0)
                .await
                .map_err(|e| StagingError::Io(format!("emptying {}: {e}", path.display())))?;
        }
    }
    Ok(())
}

/// Remove a file, returning whether it was there.
async fn unlink(path: &Path) -> std::result::Result<bool, StagingError> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(StagingError::Io(format!(
            "deleting staged file {}: {e}",
            path.display()
        ))),
    }
}

/// What one orphan-staging sweep reclaimed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StagingJanitorSummary {
    /// Engine-owned durable files inspected this pass.
    pub files_seen: u64,
    /// Files deleted because nothing still owned them.
    pub files_reclaimed: u64,
}

/// Delete staged files whose owner is gone.
///
/// A `.stage` file is live exactly while the `storage_upload_attempt` it is named after
/// is `reserved`: that attempt may still re-POST the content. Any other one is an
/// orphan, left by a settlement that died before [`delete_durable`] ran. A scratch file
/// belongs to a request and not to a row, so it is judged by its lock and by when it was last
/// written ([`SCRATCH_ABANDONED_AFTER`]).
///
/// Idempotent and crash-safe: a `.stage` file is only ever created for an attempt
/// already reserved, so one whose attempt is not reserved has no owner and never will.
/// An already-gone file is not an error.
pub async fn sweep_orphan_durable_files(
    pool: &sqlx::PgPool,
    durable_dir: &Path,
) -> Result<StagingJanitorSummary> {
    let (staged_seen, staged_reclaimed) = reclaim_orphans(
        pool,
        durable_dir,
        STAGE_SUFFIX,
        "SELECT EXISTS (SELECT 1 FROM cw_core.storage_upload_attempt \
                        WHERE id = $1 AND state = 'reserved')",
    )
    .await?;
    let (scratch_seen, scratch_reclaimed) = reclaim_abandoned_scratch(durable_dir).await?;
    Ok(StagingJanitorSummary {
        files_seen: staged_seen + scratch_seen,
        files_reclaimed: staged_reclaimed + scratch_reclaimed,
    })
}

/// Delete the scratch files in `dir` left unwritten for [`SCRATCH_ABANDONED_AFTER`],
/// returning how many were seen and how many deleted.
async fn reclaim_abandoned_scratch(dir: &Path) -> Result<(u64, u64)> {
    let (mut seen, mut reclaimed) = (0, 0);
    for path in files_with_suffix(dir, SCRATCH_SUFFIX).await? {
        seen += 1;
        // A file that went away since the listing was finished with by its request.
        let Ok(metadata) = tokio::fs::metadata(&path).await else {
            continue;
        };
        let silent = metadata.modified().ok().and_then(|at| at.elapsed().ok());
        if silent.is_some_and(|silent| silent >= SCRATCH_ABANDONED_AFTER) && is_nobodys(&path) {
            delete_durable(&path)
                .await
                .map_err(|e| crate::Error::Config(e.to_string()))?;
            reclaimed += 1;
        }
    }
    Ok((seen, reclaimed))
}

/// Whether no request has the scratch file at `path` any more. One that cannot be opened may
/// belong to anybody.
fn is_nobodys(path: &Path) -> bool {
    std::fs::File::open(path)
        .is_ok_and(|file| !matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock)))
}

/// The files in `dir` that carry `suffix`. Anything else there is left alone, so an
/// unrelated file an operator placed in the directory is safe.
async fn files_with_suffix(dir: &Path, suffix: &str) -> Result<Vec<PathBuf>> {
    let unreadable = |e: std::io::Error| {
        crate::Error::Config(format!("scanning the staging dir {}: {e}", dir.display()))
    };
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(entries) => entries,
        // No directory yet means nothing has been written to it.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(unreadable(e)),
    };
    let mut found = Vec::new();
    while let Some(entry) = entries.next_entry().await.map_err(unreadable)? {
        let path = entry.path();
        if path.extension().is_some_and(|ours| ours == suffix) {
            found.push(path);
        }
    }
    Ok(found)
}

/// Delete the files in `dir` that carry `suffix` and whose owner is gone, returning how
/// many were seen and how many deleted.
///
/// An engine file is named after the row that owns it, and that row is written before
/// the file is. `owner_is_live` answers for one owner id, and it is asked for each file
/// AFTER the file was seen: a list of the live owners read beforehand would miss the
/// row of a file created since, and its content would be deleted under a live upload.
pub(super) async fn reclaim_orphans(
    pool: &sqlx::PgPool,
    dir: &Path,
    suffix: &str,
    owner_is_live: &'static str,
) -> Result<(u64, u64)> {
    let (mut seen, mut reclaimed) = (0, 0);
    for path in files_with_suffix(dir, suffix).await? {
        let Some(owner) = owner_of(&path) else {
            continue;
        };
        seen += 1;
        if reclaim_orphan(pool, &path, owner, owner_is_live).await? {
            reclaimed += 1;
        }
    }
    Ok((seen, reclaimed))
}

/// Delete one engine file unless its owner is live. Returns whether it was deleted.
pub(super) async fn reclaim_orphan(
    pool: &sqlx::PgPool,
    path: &Path,
    owner: Uuid,
    owner_is_live: &'static str,
) -> Result<bool> {
    let live: bool = sqlx::query_scalar(owner_is_live)
        .bind(owner)
        .fetch_one(pool)
        .await?;
    if !live {
        discard_file(path)
            .await
            .map_err(|e| crate::Error::Config(e.to_string()))?;
    }
    Ok(!live)
}

/// The queue the staging-orphan janitor runs on.
pub const STAGING_JANITOR_QUEUE: &str = "storage_staging_janitor";

/// The janitor that reclaims orphaned durable staged files.
///
/// A promoted staged file outlives its handler, so a crash between settling the
/// attempt and deleting the file leaves content on disk that no reservation owns.
/// This handler runs [`sweep_orphan_durable_files`] to reclaim those orphans. It is
/// registered and scheduled like the other engine maintenance jobs; every pass is
/// idempotent, so an at-least-once re-run is a harmless no-op.
pub struct StagingJanitor {
    pool: sqlx::PgPool,
    durable_dir: PathBuf,
}

impl StagingJanitor {
    /// Build a janitor over a pool and the durable staging directory.
    #[must_use]
    pub fn new(pool: sqlx::PgPool, durable_dir: PathBuf) -> Self {
        Self { pool, durable_dir }
    }

    /// The durable directory this janitor reconciles against the live set.
    #[must_use]
    pub fn durable_dir(&self) -> &Path {
        &self.durable_dir
    }

    /// Run one orphan-reclaim pass. Idempotent: a pass with nothing orphaned is
    /// a no-op.
    pub async fn run_once(&self) -> Result<StagingJanitorSummary> {
        sweep_orphan_durable_files(&self.pool, &self.durable_dir).await
    }
}

/// The default policy for the staging-janitor queue: a singleton loop so at most
/// one orphan-reclaim pass runs across the deployment at a time. A short fixed
/// backoff and a small attempt budget ride out a transient database blip; the
/// pass is idempotent, so a retry of an already-done pass is cheap.
#[must_use]
pub fn staging_janitor_policy() -> crate::runtime::policy::QueuePolicy {
    crate::runtime::policy::QueuePolicy::singleton_loop(
        STAGING_JANITOR_QUEUE,
        3,
        crate::runtime::Backoff::Fixed { base_secs: 60 },
        // A pass scans one directory and deletes a bounded set of files; a
        // 5-minute lease is ample and reclaims promptly if a replica dies.
        300,
    )
}

impl crate::runtime::JobHandler for StagingJanitor {
    async fn handle(&self, _ctx: crate::runtime::JobContext) -> crate::runtime::JobOutcome {
        match self.run_once().await {
            Ok(summary) => {
                tracing::info!(
                    files_seen = summary.files_seen,
                    files_reclaimed = summary.files_reclaimed,
                    "staging-orphan janitor pass complete"
                );
                crate::runtime::JobOutcome::Complete
            }
            Err(e) => {
                tracing::warn!(error = %e, "staging-orphan janitor pass failed");
                crate::runtime::JobOutcome::Fail {
                    error: crate::runtime::JobError::new("staging_janitor_failed", e.to_string()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;

    #[tokio::test]
    async fn a_discarded_file_takes_no_space_while_an_upload_still_has_it_open() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("abandoned.assembling");
        std::fs::write(&path, vec![1u8; 4096]).expect("write");
        let still_sending = std::fs::File::open(&path).expect("open");

        discard_file(&path).await.expect("discard");
        assert!(!path.exists());
        assert_eq!(still_sending.metadata().expect("stat").len(), 0);
        discard_file(&path).await.expect("a second time");
    }

    /// An area over `dir` with the given limits.
    fn area(dir: &Path, min_free_disk_bytes: u64, max_bytes_per_account: u64) -> StagingArea {
        let limits = StagingLimits {
            min_free_disk_bytes,
            max_bytes_per_account,
        };
        StagingArea::open(dir.to_path_buf(), limits).expect("open the area")
    }

    /// An area over `dir` with nothing to refuse for.
    fn roomy(dir: &Path) -> StagingArea {
        area(dir, 0, u64::MAX)
    }

    /// A stream of owned byte chunks that never errors, for the happy paths.
    fn ok_stream(
        chunks: Vec<Vec<u8>>,
    ) -> impl Stream<Item = std::result::Result<Vec<u8>, Infallible>> + Unpin {
        futures_util::stream::iter(chunks.into_iter().map(Ok))
    }

    #[tokio::test]
    async fn stages_the_stream_and_computes_the_sha_and_byte_count() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Split the payload across chunks to prove the rolling hash spans them.
        let staged = roomy(dir.path())
            .stage(
                Uuid::nil(),
                1024,
                ok_stream(vec![b"hello, ".to_vec(), b"world".to_vec()]),
            )
            .await
            .expect("staging succeeds");

        assert_eq!(staged.bytes, 12, "byte count is the sum of every chunk");

        // The digest matches a one-shot hash of the concatenated payload, proving
        // the rolling update spanned the chunk boundary correctly.
        let expected: [u8; 32] = Sha256::digest(b"hello, world").into();
        assert_eq!(staged.sha256, expected);
        assert_eq!(staged.sha256_hex(), hex::encode(expected));

        // The bytes really landed on disk.
        let on_disk = tokio::fs::read(staged.path()).await.expect("read staged");
        assert_eq!(on_disk, b"hello, world");
    }

    #[tokio::test]
    async fn empty_stream_stages_the_empty_hash() {
        let dir = tempfile::tempdir().expect("tempdir");
        let staged = roomy(dir.path())
            .stage(Uuid::nil(), 1024, ok_stream(vec![]))
            .await
            .expect("empty stream stages");
        assert_eq!(staged.bytes, 0);
        let expected: [u8; 32] = Sha256::digest(b"").into();
        assert_eq!(staged.sha256, expected);
    }

    #[tokio::test]
    async fn aborts_the_instant_the_ceiling_is_crossed() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Ceiling of 8; the second chunk crosses it.
        let err = roomy(dir.path())
            .stage(Uuid::nil(), 8, ok_stream(vec![vec![0u8; 5], vec![1u8; 5]]))
            .await
            .expect_err("crossing the ceiling aborts");
        assert!(matches!(err, StagingError::TooLarge { ceiling: 8 }));
    }

    #[tokio::test]
    async fn a_single_chunk_over_the_ceiling_aborts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = roomy(dir.path())
            .stage(Uuid::nil(), 4, ok_stream(vec![vec![0u8; 100]]))
            .await
            .expect_err("a single oversized chunk aborts");
        assert!(matches!(err, StagingError::TooLarge { ceiling: 4 }));
    }

    #[tokio::test]
    async fn exactly_at_the_ceiling_is_allowed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let staged = roomy(dir.path())
            .stage(Uuid::nil(), 4, ok_stream(vec![vec![9u8; 4]]))
            .await
            .expect("exactly at the ceiling stages");
        assert_eq!(staged.bytes, 4);
    }

    #[tokio::test]
    async fn a_stream_error_aborts_staging() {
        let dir = tempfile::tempdir().expect("tempdir");
        let source = futures_util::stream::iter(vec![
            Ok::<Vec<u8>, String>(b"partial".to_vec()),
            Err("truncated body".to_string()),
        ]);
        let err = roomy(dir.path())
            .stage(Uuid::nil(), 1024, source)
            .await
            .expect_err("a stream error aborts staging");
        match err {
            StagingError::Stream(detail) => assert!(detail.contains("truncated body")),
            other => panic!("expected a stream error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_staged_file_is_removed_when_the_handle_drops() {
        let dir = tempfile::tempdir().expect("tempdir");
        let staged = roomy(dir.path())
            .stage(Uuid::nil(), 1024, ok_stream(vec![b"x".to_vec()]))
            .await
            .expect("staging succeeds");
        let path = staged.path().to_path_buf();
        assert!(
            path.exists(),
            "the staged file exists while the handle lives"
        );
        drop(staged);
        assert!(
            !path.exists(),
            "the staged file is removed when its handle drops"
        );
    }

    // ----------------------------------------------------------------------
    // Limits.
    // ----------------------------------------------------------------------

    #[tokio::test]
    async fn an_accounts_files_share_its_limit_until_they_are_gone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let area = area(dir.path(), 0, 10);
        let (one, other) = (Uuid::now_v7(), Uuid::now_v7());
        let six = || ok_stream(vec![vec![0u8; 3], vec![0u8; 3]]);

        let first = area.stage(one, 1024, six()).await.expect("fits");
        let refused = area.stage(one, 1024, six()).await.expect_err("6 + 6 > 10");
        assert!(matches!(
            refused,
            StagingError::AccountOverLimit { limit: 10 }
        ));
        area.stage(other, 1024, six())
            .await
            .expect("another account has its own limit");

        // The refused file gave back what it had counted; the first one does as it goes.
        drop(first);
        area.stage(one, 1024, ok_stream(vec![vec![0u8; 10]]))
            .await
            .expect("the whole limit is free again");
        assert!(area.held.lock().expect("held").is_empty());
    }

    #[tokio::test]
    async fn nothing_is_received_into_the_disks_reserve() {
        let dir = tempfile::tempdir().expect("tempdir");
        let area = area(dir.path(), u64::MAX, u64::MAX);
        let refused = area
            .stage(Uuid::nil(), 1024, ok_stream(vec![vec![0u8; 1]]))
            .await
            .expect_err("no disk has this much free");
        assert!(matches!(refused, StagingError::DiskFull));
        let left = std::fs::read_dir(dir.path()).expect("list").count();
        assert_eq!(left, 0, "the refused file is removed");
    }

    #[test]
    fn a_directory_that_cannot_be_written_to_is_refused_at_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("a-file");
        std::fs::write(&file, b"").expect("write");
        assert!(StagingArea::open(file, StagingLimits::default()).is_err());
    }

    // ----------------------------------------------------------------------
    // Durable promotion + deletion.
    // ----------------------------------------------------------------------

    /// Stage a small payload and return the handle.
    async fn stage_small(area: &StagingArea, payload: &[u8]) -> StagedFile {
        area.stage(Uuid::nil(), 1024, ok_stream(vec![payload.to_vec()]))
            .await
            .expect("staging succeeds")
    }

    #[tokio::test]
    async fn promotion_moves_the_content_off_the_auto_delete_guard() {
        let durable = tempfile::tempdir().expect("durable");
        let area = roomy(durable.path());
        let attempt = Uuid::now_v7();

        let staged = stage_small(&area, b"durable payload").await;
        let scratch_path = staged.path().to_path_buf();

        let promoted = area
            .promote(staged, attempt)
            .await
            .expect("promotion succeeds");

        // The content is at the deterministic durable path, the scratch file is
        // gone, and the bytes survived the move intact.
        assert_eq!(
            promoted.path(),
            durable_staged_path(durable.path(), attempt)
        );
        assert!(promoted.path().exists(), "the promoted file exists");
        assert!(
            !scratch_path.exists(),
            "the scratch file is moved off, not left behind"
        );
        let on_disk = tokio::fs::read(promoted.path())
            .await
            .expect("read promoted");
        assert_eq!(on_disk, b"durable payload");
    }

    #[tokio::test]
    async fn the_promoted_file_outlives_a_dropped_staged_handle() {
        // The whole point of promotion: the durable copy survives even after the
        // original StagedFile guard would have fired. Promotion consumes the
        // handle, so once promoted there is no guard left to delete it.
        let durable = tempfile::tempdir().expect("durable");
        let area = roomy(durable.path());
        let attempt = Uuid::now_v7();

        let staged = stage_small(&area, b"survives a crash").await;
        let promoted = area
            .promote(staged, attempt)
            .await
            .expect("promotion succeeds");

        // Simulate "the handler returned / the process restarted": nothing holds
        // the file, yet it is still readable for a re-POST.
        assert!(promoted.path().exists());
        let on_disk = tokio::fs::read(promoted.path())
            .await
            .expect("still readable");
        assert_eq!(on_disk, b"survives a crash");
    }

    #[tokio::test]
    async fn re_promoting_an_already_durable_attempt_is_a_no_op() {
        // A second promotion for the same attempt id (an at-least-once retry of
        // the reserve step) must not clobber the durable file or error; it keeps
        // the existing content and discards the fresh staged file.
        let durable = tempfile::tempdir().expect("durable");
        let area = roomy(durable.path());
        let attempt = Uuid::now_v7();

        let first = stage_small(&area, b"original bytes").await;
        let promoted = area.promote(first, attempt).await.expect("first promotion");

        // A second staged file with DIFFERENT bytes, promoted under the same
        // attempt id: the durable copy is keyed on the id and already exists, so
        // the original is kept and the new staged file is discarded.
        let second = stage_small(&area, b"different bytes").await;
        let second_scratch = second.path().to_path_buf();
        let again = area
            .promote(second, attempt)
            .await
            .expect("second promotion is a no-op");

        assert_eq!(
            again.path(),
            promoted.path(),
            "the durable path is unchanged"
        );
        let on_disk = tokio::fs::read(promoted.path())
            .await
            .expect("read durable");
        assert_eq!(
            on_disk, b"original bytes",
            "the first promotion's content is preserved"
        );
        assert!(
            !second_scratch.exists(),
            "the discarded staged file is cleaned up by its guard"
        );
    }

    #[tokio::test]
    async fn an_attempt_leaves_a_lent_file_and_removes_its_own() {
        let durable = tempfile::tempdir().expect("durable");
        let area = roomy(durable.path());
        let owned = durable.path().join("session.assembling");
        tokio::fs::write(&owned, b"sent once").await.expect("write");

        let staged = StagedFile::adopt_durable(owned.clone(), [0u8; 32], 9);
        let promoted = area
            .promote(staged, Uuid::now_v7())
            .await
            .expect("promotion");
        assert_eq!(promoted.path(), owned);
        promoted.give_back().await.expect("give back");
        assert_eq!(tokio::fs::read(&owned).await.expect("read"), b"sent once");

        let staged = stage_small(&area, b"nobody waits for this").await;
        let promoted = area
            .promote(staged, Uuid::now_v7())
            .await
            .expect("promotion");
        let attempt_path = promoted.path().to_path_buf();
        promoted.give_back().await.expect("give back");
        assert!(!attempt_path.exists());
    }

    #[tokio::test]
    async fn deleting_a_durable_file_then_deleting_again_is_idempotent() {
        let durable = tempfile::tempdir().expect("durable");
        let area = roomy(durable.path());
        let attempt = Uuid::now_v7();

        let staged = stage_small(&area, b"to be deleted").await;
        let promoted = area
            .promote(staged, attempt)
            .await
            .expect("promotion")
            .path()
            .to_path_buf();

        delete_durable(&promoted).await.expect("first delete");
        assert!(!promoted.exists(), "the file is gone after the delete");
        // A settlement retry calls delete again on an already-gone file.
        delete_durable(&promoted)
            .await
            .expect("deleting an absent file is a no-op");
    }

    #[tokio::test]
    async fn the_durable_path_is_deterministic_per_attempt() {
        let dir = Path::new("/var/lib/gateway/staging");
        let attempt = Uuid::now_v7();
        // The path is reproducible from the attempt id alone, so a sweep or a
        // retry derives it without a lookup.
        assert_eq!(
            durable_staged_path(dir, attempt),
            durable_staged_path(dir, attempt)
        );
        assert_ne!(
            durable_staged_path(dir, attempt),
            durable_staged_path(dir, Uuid::now_v7())
        );
    }
}
