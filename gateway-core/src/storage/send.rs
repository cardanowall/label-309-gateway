//! Sending a reserved attempt's content to the provider, and the right to do so.
//!
//! A live handler and a recovery sweep may both come to a `reserved` attempt, and two
//! sends of one item cost the operator twice. Whoever holds the [`PostLease`] sends;
//! anyone else leaves the attempt alone. A send has no time limit, so the holder renews
//! the lease for as long as it runs.
//!
//! A send that did not go through is made again later, each time after a longer wait. How
//! many there may be is for the recovery sweep to say; the attempt counts them.

use std::future::Future;
use std::path::Path;
use std::time::Duration;

use ans104::SignedEnvelope;
use uuid::Uuid;

use crate::storage::attempt::{
    announce_release, commit_attempt, release_attempt, ReleaseReason, SettleOutcome,
};
use crate::storage::backend::{StorageBackend, StorageError};
use crate::storage::funding::AuthorizedFunding;
use crate::storage::lease;
use crate::Result;

/// The wait after a first send that did not go through. It doubles with every further one, up
/// to [`LONGEST_WAIT`].
const FIRST_WAIT: Duration = Duration::from_secs(60);
const LONGEST_WAIT: Duration = Duration::from_secs(60 * 60);

/// How much of an error goes into the attempt.
const ERROR_CHARS: usize = 500;

/// A held lease on sending one attempt's content.
///
/// Dropping it frees nothing: the lease is then taken over once it lapses, like that of a
/// process that died.
#[derive(Debug)]
pub struct PostLease {
    pool: sqlx::PgPool,
    attempt_id: Uuid,
    /// Tells this holder from one that took over after a lapse. Every statement is fenced
    /// on it, so a holder that lost the lease can neither extend nor free its successor's.
    token: Uuid,
    ttl: Duration,
}

/// What came of sending an attempt's content.
#[derive(Debug)]
pub enum Sent {
    /// The provider stored the content, and the attempt is committed at this charge.
    Committed { charged_usd_micros: i64 },
    /// The provider did not confirm storing it. The attempt is still `reserved` and the
    /// lease still held; the caller decides what the error means for them.
    Failed(StorageError),
    /// The attempt is no longer this holder's: the lease lapsed, or someone settled it.
    TakenOver,
}

impl PostLease {
    /// The lease an attempt is created with. It is held once the row carries its token.
    pub(super) fn new(pool: &sqlx::PgPool, attempt_id: Uuid, ttl: Duration) -> Self {
        Self {
            pool: pool.clone(),
            attempt_id,
            token: Uuid::now_v7(),
            ttl,
        }
    }

    pub(super) fn token(&self) -> Uuid {
        self.token
    }

    /// The attempt whose content is to be sent.
    #[must_use]
    pub fn attempt_id(&self) -> Uuid {
        self.attempt_id
    }

    /// Take the lease on a `reserved` attempt, or return `None` when someone holds it, the
    /// attempt is settled, or its next send is not due yet. It may have been sent and put off
    /// since the caller found it due.
    pub async fn claim(
        pool: &sqlx::PgPool,
        attempt_id: Uuid,
        ttl: Duration,
    ) -> Result<Option<Self>> {
        let lease = Self::new(pool, attempt_id, ttl);
        let granted = sqlx::query(
            "UPDATE cw_core.storage_upload_attempt \
                SET upload_claim_token = $2, \
                    upload_claim_expires_at = now() + make_interval(secs => $3) \
              WHERE id = $1 AND state = 'reserved' \
                AND (upload_claim_token IS NULL OR upload_claim_expires_at < now()) \
                AND (next_send_at IS NULL OR next_send_at <= now())",
        )
        .bind(attempt_id)
        .bind(lease.token)
        .bind(ttl.as_secs_f64())
        .execute(pool)
        .await?
        .rows_affected();
        Ok((granted == 1).then_some(lease))
    }

    /// Send the content of the attempt and commit the attempt once it is stored.
    ///
    /// The send is counted before it starts, so that one which takes the process down with it
    /// counts too.
    pub async fn send<B: StorageBackend + ?Sized>(
        &self,
        backend: &B,
        funding: &AuthorizedFunding,
        envelope: &SignedEnvelope,
        owner: &[u8],
        content: &Path,
    ) -> Result<Sent> {
        let counted = sqlx::query(
            "UPDATE cw_core.storage_upload_attempt SET sends = sends + 1 \
              WHERE id = $1 AND state = 'reserved' AND upload_claim_token = $2",
        )
        .bind(self.attempt_id)
        .bind(self.token)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if counted == 0 {
            return Ok(Sent::TakenOver);
        }
        let upload = backend.upload(funding, envelope, owner, content);
        let receipt = match self.hold(upload).await? {
            None => return Ok(Sent::TakenOver),
            Some(Err(error)) => return Ok(Sent::Failed(error)),
            Some(Ok(receipt)) => receipt,
        };
        Ok(
            match commit_attempt(&self.pool, self.attempt_id, &receipt, None).await? {
                SettleOutcome::Settled { charged_usd_micros } => {
                    Sent::Committed { charged_usd_micros }
                }
                SettleOutcome::AlreadySettled => Sent::TakenOver,
            },
        )
    }

    /// Run `work` for as long as the lease is held. `None` means it no longer is.
    pub async fn hold<T>(&self, work: impl Future<Output = T>) -> Result<Option<T>> {
        lease::hold(self.ttl, || self.renew(), work).await
    }

    async fn renew(&self) -> Result<bool> {
        let renewed = sqlx::query(
            "UPDATE cw_core.storage_upload_attempt \
                SET upload_claim_expires_at = now() + make_interval(secs => $3) \
              WHERE id = $1 AND state = 'reserved' AND upload_claim_token = $2",
        )
        .bind(self.attempt_id)
        .bind(self.token)
        .bind(self.ttl.as_secs_f64())
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(renewed == 1)
    }

    /// Free the lease, leaving the attempt to whoever comes to it next.
    pub async fn release(self) -> Result<()> {
        sqlx::query(
            "UPDATE cw_core.storage_upload_attempt \
                SET upload_claim_token = NULL, upload_claim_expires_at = NULL \
              WHERE id = $1 AND state = 'reserved' AND upload_claim_token = $2",
        )
        .bind(self.attempt_id)
        .bind(self.token)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Free the lease after a send that ended with `error` and says nothing against the
    /// content. The attempt is due again after a wait that doubles with every send made.
    pub async fn put_off(self, error: &StorageError) -> Result<()> {
        let error: String = error.to_string().chars().take(ERROR_CHARS).collect();
        sqlx::query(
            "UPDATE cw_core.storage_upload_attempt \
                SET upload_claim_token = NULL, upload_claim_expires_at = NULL, \
                    last_error = $3, \
                    next_send_at = now() + make_interval( \
                        secs => least($4 * power(2, greatest(sends, 1) - 1), $5)) \
              WHERE id = $1 AND state = 'reserved' AND upload_claim_token = $2",
        )
        .bind(self.attempt_id)
        .bind(self.token)
        .bind(error)
        .bind(FIRST_WAIT.as_secs_f64())
        .bind(LONGEST_WAIT.as_secs_f64())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// End the attempt without its content stored and return what was held for it. `false`
    /// when the attempt is no longer this holder's to end.
    ///
    /// For the request that made the attempt, whose answer says how it ended.
    pub async fn give_up(self, reason: ReleaseReason) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let released = release_attempt(&mut tx, self.attempt_id, Some(self.token), reason).await?;
        tx.commit().await?;
        Ok(released.is_some())
    }

    /// [`Self::give_up`] for an attempt whose request was answered long ago: the account is
    /// told by an event.
    pub async fn give_up_and_tell(self, reason: ReleaseReason) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let released = release_attempt(&mut tx, self.attempt_id, Some(self.token), reason).await?;
        if let Some(released) = &released {
            announce_release(&mut tx, released).await?;
        }
        tx.commit().await?;
        Ok(released.is_some())
    }
}
