//! Postgres notifications as wake-hints.
//!
//! A notification only says that a look at the tables is worth taking now. Whoever waits for
//! one polls as well, so one that is lost delays work and never drops it.

use std::time::Duration;

use sqlx::postgres::PgListener;

/// How long to wait before a listener without a connection asks for one again.
const RECONNECT_AFTER: Duration = Duration::from_secs(1);

/// Hand the payload of every notification on `channel` to `wake` until the pool is closed.
///
/// This takes one connection of the pool for as long as it runs, so a process has one such
/// task for a channel and passes the hints on inside. While the database is away nobody is
/// woken, and the connection is asked for again.
pub(crate) async fn listen(pool: sqlx::PgPool, channel: &'static str, wake: impl Fn(&str)) {
    while !pool.is_closed() {
        let ended = async {
            let mut listener = PgListener::connect_with(&pool).await?;
            listener.listen(channel).await?;
            loop {
                wake(listener.recv().await?.payload());
            }
            #[allow(unreachable_code)]
            Ok::<(), sqlx::Error>(())
        };
        if let Err(error) = ended.await {
            if !pool.is_closed() {
                tracing::warn!(%error, channel, "no notifications for now; polling goes on");
                tokio::time::sleep(RECONNECT_AFTER).await;
            }
        }
    }
}
