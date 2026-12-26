//! The operator's view of the uploads that are neither stored nor given up on, and the way to
//! end one.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::page::{Listed, Page};
use crate::storage::attempt::{announce_release, release_attempt, ReleaseReason};
use crate::Result;

/// An upload whose outcome is open: it is being sent, waits for the next try, or the provider
/// cannot be asked whether it holds it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct UnsettledUpload {
    /// The upload attempt, which [`close_unsettled`] takes.
    pub attempt_id: Uuid,
    /// The account that uploads.
    pub account_id: Uuid,
    /// The storage backend the content goes to.
    pub backend: String,
    /// The digest of the content.
    pub sha256: Vec<u8>,
    /// The size of the content.
    pub bytes: i64,
    /// What is held on the account for the upload.
    pub held_usd_micros: i64,
    /// The id the content has once it is stored.
    pub data_item_id: String,
    /// When the upload was accepted.
    pub created_at: DateTime<Utc>,
    /// Whether the content is being sent right now.
    pub sending: bool,
    /// How many times the content has been sent.
    pub sends: i32,
    /// When the next send is due. `None` before a first send has failed.
    pub next_send_at: Option<DateTime<Utc>>,
    /// What the last failed send ended with.
    pub last_error: Option<String>,
}

/// Whether someone holds the lease on sending an attempt.
macro_rules! lease_is_live {
    () => {
        "(upload_claim_token IS NOT NULL AND upload_claim_expires_at >= now())"
    };
}

/// The unsettled uploads of an operator's accounts, oldest first.
pub async fn list_unsettled(
    pool: &sqlx::PgPool,
    operator_id: Uuid,
    page: Page,
) -> Result<Listed<UnsettledUpload>> {
    let unsettled = sqlx::query_as(concat!(
        "SELECT id AS attempt_id, account_id, backend, sha256, bytes, \
                charged_usd_micros AS held_usd_micros, data_item_id, created_at, ",
        lease_is_live!(),
        " AS sending, sends, next_send_at, last_error \
         FROM cw_core.storage_upload_attempt \
         WHERE operator_id = $1 AND state = 'reserved' AND ($3::uuid IS NULL OR id > $3) \
         ORDER BY id LIMIT $2"
    ))
    .bind(operator_id)
    .bind(page.probe())
    .bind(page.after)
    .fetch_all(pool)
    .await?;
    Ok(page.cut(unsettled, |upload: &UnsettledUpload| upload.attempt_id))
}

/// What came of asking to close an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseOutcome {
    /// The upload is over and what was held for it went back to the account.
    Closed {
        /// The amount that went back.
        returned_usd_micros: i64,
    },
    /// The content is being sent right now, and may be stored any moment.
    Sending,
    /// The operator has no unsettled upload under this id. It may have been settled since.
    NotUnsettled,
}

/// End an unsettled upload of one of the operator's accounts, within the caller's transaction:
/// return what was held for it and tell the account. If the provider has the content after
/// all, it stays stored at the operator's expense.
pub async fn close_unsettled(
    tx: &mut sqlx::PgConnection,
    operator_id: Uuid,
    attempt_id: Uuid,
) -> Result<CloseOutcome> {
    // The lock keeps a send from starting between the answer and the release.
    let sending: Option<bool> = sqlx::query_scalar(concat!(
        "SELECT ",
        lease_is_live!(),
        " FROM cw_core.storage_upload_attempt \
         WHERE id = $1 AND operator_id = $2 AND state = 'reserved' FOR NO KEY UPDATE"
    ))
    .bind(attempt_id)
    .bind(operator_id)
    .fetch_optional(&mut *tx)
    .await?;
    match sending {
        None => return Ok(CloseOutcome::NotUnsettled),
        Some(true) => return Ok(CloseOutcome::Sending),
        Some(false) => {}
    }
    let released = release_attempt(tx, attempt_id, None, ReleaseReason::ClosedByOperator).await?;
    let Some(released) = released else {
        return Ok(CloseOutcome::Sending);
    };
    announce_release(tx, &released).await?;
    Ok(CloseOutcome::Closed {
        returned_usd_micros: released.returned_usd_micros,
    })
}
