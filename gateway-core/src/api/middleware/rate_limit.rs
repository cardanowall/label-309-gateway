//! The restart-survivable rate limiter.
//!
//! Two subject families share the one table and algorithm: an authenticated credential
//! meters under its api-key / account-token row id (the guard's `authorize`
//! path), and an anonymous read meters under the hashed client address
//! [`anonymous_subject`] derives (the guard's `limit_anonymous` path, used by
//! the public records surface). What a subject spends is made good at the steady rate of its
//! budget, so many tokens a minute, and a request is refused when it would leave more than two
//! budgets to be made good. A short spike passes, and in the long run nobody gets more than
//! their budget. A batch that is larger than that by itself passes when nothing is left to be
//! made good, and is made good in full before the next request.
//!
//! The levels live in `cw_core.rate_limit_bucket`, so a process restart does not
//! reset a subject's budget and a fresh replica honors a limit a peer was already
//! enforcing. The decision and the IETF `RateLimit-*` headers are derived from the level.

use std::net::IpAddr;

use chrono::{DateTime, Utc};

use crate::Result;

/// The metering subject for an anonymous request from a client address.
///
/// The address is the SOCKET peer address the server accepted the connection
/// from (never a client-supplied header such as `X-Forwarded-For`, which any
/// caller can forge; a deployment behind a trusted proxy meters the proxy's
/// address, i.e. one shared anonymous budget, until a trusted-proxy seam
/// exists). The subject stores a truncated SHA-256 of the address text, so raw
/// client addresses never persist in `cw_core.rate_limit_bucket`. An IPv6 address counts as
/// its /64 network: one subscriber gets at least that many, and could take a fresh budget with
/// each. `None` — an
/// embedding that serves the router without connect-info — collapses onto one
/// shared subject: an unknown peer meters against a common budget rather than
/// escaping metering entirely.
#[must_use]
pub fn anonymous_subject(client_ip: Option<IpAddr>) -> String {
    use sha2::{Digest, Sha256};
    match client_ip {
        Some(ip) => {
            let source = match ip.to_canonical() {
                IpAddr::V4(ip) => ip.to_string(),
                IpAddr::V6(ip) => format!("{:x?}", &ip.segments()[..4]),
            };
            let digest = Sha256::digest(source.as_bytes());
            // 16 bytes of the digest: far past collision concerns for a rate
            // bucket, half the row width of the full hash.
            format!("anon:{}", hex::encode(&digest[..16]))
        }
        None => "anon:unknown".to_string(),
    }
}

/// The time a budget is given for.
const WINDOW_SECONDS: i64 = 60;

/// How many budgets a subject may have spent at once.
const BURST: f64 = 2.0;

/// The outcome of a limiter check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateDecision {
    /// Whether the request is admitted.
    pub allowed: bool,
    /// The budget for a minute (the `RateLimit-Limit` header value).
    pub limit: i64,
    /// What is left of the budget after this request (`RateLimit-Remaining`). A burst goes on
    /// at zero.
    pub remaining: i64,
    /// Seconds until the whole budget is there again (`RateLimit-Reset`), and on a rejection
    /// until this request would be admitted (`Retry-After`).
    pub reset_seconds: i64,
}

/// What a subject of row `b` has still to make good at `$2`, at `$3` tokens a second.
macro_rules! level {
    () => {
        "greatest(b.spent - $3 * greatest(\
            extract(epoch FROM $2 - b.measured_at)::double precision, 0), 0)"
    };
}

/// Check (and on success, reserve) `tokens` for `subject` against a budget of `limit` for each
/// 60 seconds (>= 1 token; batch routes charge N).
///
/// One statement makes good what the time since the last request has earned and adds the new
/// tokens, so concurrent requests are counted one after the other.
pub async fn check_and_reserve(
    pool: &sqlx::PgPool,
    subject: &str,
    limit: i64,
    tokens: i64,
    now: DateTime<Utc>,
) -> Result<RateDecision> {
    let tokens = tokens.max(1) as f64;
    let budget = limit as f64;
    let ceiling = budget * BURST;
    // How much of the ceiling must be free.
    let room = tokens.min(ceiling);
    let per_second = budget / WINDOW_SECONDS as f64;
    let decision = |allowed, spent: f64, until: f64| {
        let wait = (until / per_second).ceil();
        RateDecision {
            allowed,
            limit,
            remaining: (budget - spent).floor().max(0.0) as i64,
            reset_seconds: if wait.is_finite() {
                (wait as i64).max(1)
            } else {
                WINDOW_SECONDS
            },
        }
    };
    let admitted: Option<f64> = sqlx::query_scalar(concat!(
        "INSERT INTO cw_core.rate_limit_bucket AS b (subject, measured_at, spent) \
         VALUES ($1, $2, $4) \
         ON CONFLICT (subject) DO UPDATE \
           SET measured_at = greatest(b.measured_at, $2), spent = ",
        level!(),
        " + $4 WHERE ",
        level!(),
        " <= $5 RETURNING spent",
    ))
    .bind(subject)
    .bind(now)
    .bind(per_second)
    .bind(tokens)
    .bind(ceiling - room)
    .fetch_optional(pool)
    .await?;
    if let Some(spent) = admitted {
        return Ok(decision(true, spent, spent));
    }
    let spent: Option<f64> = sqlx::query_scalar(concat!(
        "SELECT ",
        level!(),
        " FROM cw_core.rate_limit_bucket b WHERE subject = $1",
    ))
    .bind(subject)
    .bind(now)
    .bind(per_second)
    .fetch_optional(pool)
    .await?;
    let spent = spent.unwrap_or(ceiling);
    Ok(decision(false, spent, spent + room - ceiling))
}

/// Delete the levels that have been made good since. The highest is that of a full batch of 50
/// under the smallest budget, one a minute.
pub async fn prune_stale_buckets(pool: &sqlx::PgPool, now: DateTime<Utc>) -> Result<u64> {
    let cutoff = now - chrono::Duration::hours(1);
    let affected = sqlx::query("DELETE FROM cw_core.rate_limit_bucket WHERE measured_at < $1")
        .bind(cutoff)
        .execute(pool)
        .await?
        .rows_affected();
    Ok(affected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_subject_hashes_the_address_and_pools_the_unknown() {
        let a: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let b: std::net::IpAddr = "203.0.113.8".parse().unwrap();
        let sa = anonymous_subject(Some(a));
        // Distinct addresses meter independently; the same address is stable.
        assert_ne!(sa, anonymous_subject(Some(b)));
        assert_eq!(sa, anonymous_subject(Some(a)));
        // The raw address never appears in the subject (only its hash does).
        assert!(sa.starts_with("anon:"));
        assert!(!sa.contains("203.0.113.7"));
        // Whoever holds an IPv6 network has every address in it.
        let network = |ip: &str| anonymous_subject(Some(ip.parse().unwrap()));
        assert_eq!(network("2001:db8:0:1::1"), network("2001:db8:0:1:ffff::2"));
        assert_ne!(network("2001:db8:0:1::1"), network("2001:db8:0:2::1"));
        assert_eq!(network("::ffff:203.0.113.7"), sa);
        // No peer address collapses to the one shared bucket, never to no bucket.
        assert_eq!(anonymous_subject(None), "anon:unknown");
    }
}
