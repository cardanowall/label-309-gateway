//! Holding a lease in the database for as long as some work runs.
//!
//! The work has no time limit, so its holder renews the lease while it runs, and the lease
//! lapses only when its holder is gone.

use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;

use crate::Result;

/// Run `work` for as long as the lease is held.
///
/// The lease is renewed before `work` starts and then while it runs. `renew` extends it by
/// `ttl` and says whether this holder still had it. `None` means it is no longer held: someone
/// else took it, what it protects is finished, or the database could not be reached before the
/// lease ran out. `work` is dropped at that moment, before anyone else can start their own.
pub(crate) async fn hold<T, R>(
    ttl: Duration,
    renew: impl Fn() -> R,
    work: impl Future<Output = T>,
) -> Result<Option<T>>
where
    R: Future<Output = Result<bool>>,
{
    // Counted from before the database starts the new lifetime, so this holder stops no
    // later than the lease does.
    let lapses_at = Instant::now() + ttl;
    let Ok(held) = tokio::time::timeout_at(lapses_at, renew()).await else {
        return Ok(None);
    };
    if !held? {
        return Ok(None);
    }
    tokio::select! {
        // The lapse is looked at first: a holder that was paused for longer than the lease
        // lasts must not take another step of the work.
        biased;
        () = lost(ttl, renew, lapses_at) => Ok(None),
        outcome = work => Ok(Some(outcome)),
    }
}

/// Renew the lease until that no longer works.
async fn lost<R>(ttl: Duration, renew: impl Fn() -> R, mut lapses_at: Instant)
where
    R: Future<Output = Result<bool>>,
{
    // Three tries fit into one lifetime, so a passing fault does not end long work.
    let every = ttl / 4;
    while Instant::now() < lapses_at {
        let asked_at = lapses_at.min(Instant::now() + every);
        tokio::time::sleep_until(asked_at).await;
        match tokio::time::timeout_at(lapses_at, renew()).await {
            Ok(Ok(true)) => lapses_at = asked_at + ttl,
            Ok(Ok(false)) | Err(_) => return,
            Ok(Err(e)) => tracing::warn!(error = %e, "a lease could not be renewed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: Duration = Duration::from_millis(100);

    #[tokio::test]
    async fn a_lease_that_cannot_be_renewed_in_time_starts_no_work() {
        let unreachable = std::future::pending::<Result<bool>>;
        let work = async { panic!("the work ran") };
        let outcome = tokio::time::timeout(100 * TTL, hold::<(), _>(TTL, unreachable, work))
            .await
            .expect("the wait ends with the lease");
        assert_eq!(outcome.expect("hold"), None);
    }

    /// The process stops for longer than the lease lasts, and goes on in the middle of the
    /// work. By then someone else may be at it.
    #[tokio::test]
    async fn a_holder_that_was_paused_takes_no_further_step() {
        let work = async {
            std::thread::sleep(2 * TTL);
            tokio::task::yield_now().await;
            panic!("the work went on");
        };
        let outcome = hold::<(), _>(TTL, || async { Ok(true) }, work).await;
        assert_eq!(outcome.expect("hold"), None);
    }
}
