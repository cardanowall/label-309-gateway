//! The indexer read surface: list, count, and single-record read.
//!
//! The list and single-record reads are public (chain data is issuer-agnostic);
//! a Bearer credential only adds owner-only projections.

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::middleware::scope;
use crate::api::problem::Problem;
use crate::api::routes::guard;
use crate::api::state::AppState;
use crate::api::wire::{conformance_profile, WireStatus};
use crate::chain::gateway::POE_METADATA_LABEL;
use crate::chain::records::{CountFilter, IndexedRecordRow, RecordFilter, RecordsRead};

/// The query parameters the list route accepts.
///
/// `cursor`, `limit`, and `sealed` are the original byte-stable subset; the rest
/// are additive optional narrowing filters backed by the existing index access
/// paths. `sealed=true` stays for back-compat (it narrows to scheme != 0);
/// `scheme` is the precise counterpart. `label` can only be the one metadata label the
/// index is of.
///
/// A parameter that is not one of these is refused: a caller whose filter is ignored takes
/// the whole feed for the records it asked for.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    cursor: Option<String>,
    limit: Option<u32>,
    #[serde(default, deserialize_with = "flag")]
    sealed: Option<bool>,
    /// The index does not know who a record is sealed to, so this is never served.
    recipient: Option<String>,
    scheme: Option<i16>,
    signer: Option<String>,
    from_block: Option<i64>,
    to_block: Option<i64>,
    from_time: Option<chrono::DateTime<chrono::Utc>>,
    to_time: Option<chrono::DateTime<chrono::Utc>>,
    label: Option<u64>,
}

/// A flag as the wire has it: `1` or `true`, and `0` or `false`.
fn flag<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<bool>, D::Error> {
    match String::deserialize(deserializer)?.as_str() {
        "1" | "true" => Ok(Some(true)),
        "0" | "false" => Ok(Some(false)),
        other => Err(serde::de::Error::custom(format!(
            "sealed must be 0, 1, true, or false, got {other:?}"
        ))),
    }
}

/// The default and maximum list page sizes.
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 100;

/// `GET /api/v1/records` — the paginated indexer query surface.
///
/// Anonymous callers (and non-owners) see only chain-anchored rows; a Bearer
/// credential adds the owner-only `account_id` projection for the caller's rows.
/// The response is the Stripe/OpenAI list envelope `{ object, data, has_more,
/// next_cursor, url }` with an opaque cursor over `(block_height, tx_hash)`.
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    client: guard::ClientAddr,
    query: std::result::Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = &state.config.problem_type_base;

    let admitted =
        guard::admit_reader(&state, &headers, client, scope::SCOPE_POE_READ, trace).await;
    let (owner, decision) = match admitted {
        Ok(admitted) => admitted,
        Err(resp) => return resp,
    };

    let query = match guard::valid_query(query) {
        Ok(q) => q,
        Err(problem) => return problem.into_response_with(base, trace),
    };
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);

    // The indexer never stores a per-recipient column, so "addressed to me" is resolved by
    // the vendor wrapper or the client, not here; the core read narrows on scheme, signer,
    // and the block/time coordinate ranges, all served by the existing index access paths.
    let filter = match build_record_filter(&query) {
        Ok(f) => f,
        Err(problem) => return problem.into_response_with(base, trace),
    };

    let after = match query.cursor.as_deref().map(Cursor::decode) {
        Some(Some(c)) => Some(c),
        Some(None) => {
            return Problem::of(
                "invalid-cursor",
                "the pagination cursor could not be decoded",
            )
            .into_response_with(base, trace);
        }
        None => None,
    };

    let page = match read_page(&state.pool, owner, after, limit as usize, &filter).await {
        Ok(page) => page,
        Err(e) => return unavailable(base, trace, &e),
    };

    let mut envelope = json!({
        "object": "list",
        "data": page.records,
        "has_more": page.next.is_some(),
        "next_cursor": page.next.as_ref().map(Cursor::encode),
        "url": "/api/v1/records",
    });
    if let (Value::Object(map), Some(tip)) = (&mut envelope, page.tip) {
        map.insert("tip_block_height".into(), json!(tip));
    }

    let mut response = ([(header::VARY, "authorization")], axum::Json(envelope)).into_response();
    guard::apply_rate_headers(&mut response, &decision);
    response
}

/// A page of the feed.
struct FeedPage {
    records: Vec<Value>,
    /// Where the next page goes on from. `None` on the last one.
    next: Option<Cursor>,
    tip: Option<i64>,
}

/// Read a page of the feed: the caller's own records that the index does not have yet, and
/// after them the index.
async fn read_page(
    pool: &sqlx::PgPool,
    owner: Option<uuid::Uuid>,
    after: Option<Cursor>,
    limit: usize,
    filter: &RecordFilter,
) -> crate::Result<FeedPage> {
    let mut read = RecordsRead::begin(pool).await?;
    // Confirmations are derived from the materialised tip: a row at `block_height`
    // is `tip - block_height + 1` confirmations deep, never refreshed per-row.
    let tip = current_tip(&mut read).await?;

    let mut own = match (owner, &after) {
        (Some(account), None) => matching_unindexed(&mut read, account, None, filter).await?,
        (Some(account), Some(Cursor::Own(last))) => {
            matching_unindexed(&mut read, account, Some(*last), filter).await?
        }
        _ => Vec::new(),
    };
    let more_own = own.len() > limit;
    own.truncate(limit);
    let last_own = own.last().map(|record| Cursor::Own(record.record_id));
    let mut records: Vec<Value> = owner
        .iter()
        .flat_map(|account| own.iter().map(|r| own_record_to_wire(r, *account, tip)))
        .collect();
    if more_own {
        return Ok(FeedPage {
            records,
            next: last_own,
            tip,
        });
    }

    let after = match &after {
        Some(Cursor::Indexed {
            block_height,
            tx_hash,
        }) => Some((*block_height, tx_hash.as_slice())),
        _ => None,
    };
    // One row more than there is room for tells whether this is the last page.
    let room = limit - own.len();
    let mut rows = read.page(after, room as i64 + 1, filter).await?;
    let has_more = rows.len() > room;
    rows.truncate(room);
    let last = rows.last().map_or(last_own, |row| {
        Some(Cursor::Indexed {
            block_height: row.block_height,
            tx_hash: row.tx_hash.clone(),
        })
    });

    // The owner-only `account_id` is attached to exactly the records the caller published.
    // An anonymous reader owns nothing. Ownership is resolved against this engine's
    // publishing state, not the zero-knowledge index.
    let owned = match owner {
        Some(account) => {
            let hashes: Vec<Vec<u8>> = rows.iter().map(|r| r.tx_hash.clone()).collect();
            viewer_owned_tx_hashes(&mut read, account, &hashes).await?
        }
        None => std::collections::HashSet::new(),
    };
    records.extend(rows.iter().map(|r| {
        let viewer_owned = owner.filter(|_| owned.contains(&r.tx_hash));
        record_row_to_wire(r, viewer_owned, tip)
    }));
    Ok(FeedPage {
        records,
        next: last.filter(|_| has_more),
        tip,
    })
}

/// `GET /api/v1/records/count` — the exact count of records matching a filter.
///
/// The counting counterpart to [`list`]: the cursor-paginated feed never carries
/// a total, so a consumer that needs "how many records match this filter" (a
/// public profile's proof count, an explorer facet) asks here. Accepts the same
/// narrowing filter grammar as the list route (`signer`, `scheme`, `sealed`,
/// `from_block`/`to_block`, `from_time`/`to_time`) so a count is always "the total
/// matching the same filter as a list page".
///
/// The count is over the public anchored set only. It carries no owner-only
/// projection (a total needs no per-account view), so it never reads engine
/// publishing state and is identical for every caller; a Bearer is accepted but
/// changes nothing. Anonymous is fine, matching the list route's public read.
///
/// Safety: a count's cost is the cardinality of the matching set, not just the
/// index it rides. On a global multi-operator index, a `COUNT(*)` over the whole
/// chain (or over a wide block window, which is most of the chain) is an
/// arbitrarily large scan — an index-only scan over the entire table is still
/// O(table). The route therefore REQUIRES a `signer`: a count is always scoped to
/// one signer's records, the primary use case, whose cardinality is bounded by
/// that one key's lifetime output and which the verified-signer set's
/// `(signer_ed25519, block_height)` index serves directly (so the count matches
/// the list filter — every record the key signed, first or not). `scheme`,
/// `sealed`, and the block/time windows remain
/// valid ADDITIONAL narrowing on top of the signer, but none of them bounds the
/// cardinality on its own (a block or time window can still span the whole chain;
/// `scheme`/`sealed` partition it), so a count without a signer is rejected with
/// 422. As defense in depth, the count query also runs under a short
/// statement timeout, so even a pathological signer-scoped count cannot tie up a
/// connection; a timeout surfaces as a 503 rather than a wrong answer.
pub async fn count(
    State(state): State<AppState>,
    headers: HeaderMap,
    client: guard::ClientAddr,
    query: std::result::Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = &state.config.problem_type_base;

    let admitted =
        guard::admit_reader(&state, &headers, client, scope::SCOPE_POE_READ, trace).await;
    let decision = match admitted {
        Ok((_, decision)) => decision,
        Err(resp) => return resp,
    };

    // Build the filter, then require it to carry a signer: a count's cost is the
    // cardinality of the match, so it must be scoped to one publisher's records
    // (bounded by that key's output and served by the signer index). A bare
    // block/time window can still span the whole chain and a scheme/sealed predicate
    // only partitions it, so none of them bounds the count on its own; only a signer
    // does. `build_record_filter` already validates every field, so reusing it keeps
    // the count's grammar byte-identical to the list route's.
    let query = match guard::valid_query(query) {
        Ok(q) => q,
        Err(problem) => return problem.into_response_with(base, trace),
    };
    let count_filter = match build_record_filter(&query) {
        Ok(filter) => match count_filter_from(filter) {
            Some(cf) => cf,
            None => {
                return Problem::of(
                    "validation-failed",
                    "a records count must be scoped to a signer: supply a signer (a count's cost is the size of the matching set, which only a signer bounds; scheme, sealed, and block/time windows narrow but do not bound it)",
                )
                .into_response_with(base, trace);
            }
        },
        Err(problem) => return problem.into_response_with(base, trace),
    };

    let counted = async {
        RecordsRead::begin(&state.pool)
            .await?
            .count(&count_filter)
            .await
    };
    let total = match counted.await {
        Ok(n) => n,
        Err(e) => return unavailable(base, trace, &e),
    };

    let body = json!({
        "object": "count",
        "count": total,
        "url": "/api/v1/records/count",
    });
    let mut response = axum::Json(body).into_response();
    guard::apply_rate_headers(&mut response, &decision);
    response
}

/// Lift a validated list filter into a count filter, requiring the signer scope.
///
/// A count is always scoped to one publisher's key (the only bound on the match
/// cardinality), so this returns `None` when the filter carries no signer — the
/// route maps that to a 422. The remaining predicates carry over unchanged as
/// optional narrowing on top of the signer scope.
fn count_filter_from(filter: RecordFilter) -> Option<CountFilter> {
    let signer = filter.signer?;
    Some(CountFilter {
        signer,
        sealed_only: filter.sealed_only,
        scheme: filter.scheme,
        from_block: filter.from_block,
        to_block: filter.to_block,
        from_time: filter.from_time,
        to_time: filter.to_time,
    })
}

/// `GET /api/v1/records/{tx_hash}` — the canonical single-record read.
///
/// Content-negotiated: `application/cbor` (or `?format=cbor`) returns the raw
/// canonical metadata bytes with a strong ETag and immutable cache headers;
/// otherwise a JSON record resource. An account also reads its own record that the index
/// does not have yet. For anybody else its hash is a 404, like one that does not exist
/// (oracle-safe).
pub async fn get_one(
    State(state): State<AppState>,
    headers: HeaderMap,
    client: guard::ClientAddr,
    Path(tx_hash): Path<String>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let mut response = answer_one(&state, &headers, client, &tx_hash, &query).await;
    // The record is served as JSON or as CBOR, and its owner reads more than the others. A
    // cache must not hand what it has for one of them to another.
    response.headers_mut().insert(
        header::VARY,
        header::HeaderValue::from_static("accept, authorization"),
    );
    response
}

async fn answer_one(
    state: &AppState,
    headers: &HeaderMap,
    client: guard::ClientAddr,
    tx_hash: &str,
    query: &std::collections::HashMap<String, String>,
) -> Response {
    let trace = guard::new_trace_id();
    let base = &state.config.problem_type_base;

    if !is_tx_hash(tx_hash) {
        return Problem::of(
            "invalid-tx-hash",
            "transaction hash must be 64 lowercase hex characters",
        )
        .into_response_with(base, trace);
    }
    let tx_bytes = hex::decode(tx_hash).expect("validated hex");

    let admitted = guard::admit_reader(state, headers, client, scope::SCOPE_POE_READ, trace).await;
    let (owner, decision) = match admitted {
        Ok(admitted) => admitted,
        Err(resp) => return resp,
    };

    let wants_cbor = query.get("format").is_some_and(|f| f == "cbor")
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(prefers_cbor);

    // A failed lookup is a 503, never a 404: "no record for this transaction" is
    // a claim a verifier acts on, so an outage must not masquerade as absence.
    let found = match find_record(&state.pool, owner.filter(|_| !wants_cbor), &tx_bytes).await {
        Ok(found) => found,
        Err(e) => return unavailable(base, trace, &e),
    };
    let Some(found) = found else {
        return Problem::of("not-found", "no record indexed for this transaction hash")
            .into_response_with(base, trace);
    };

    if let (true, Found::Indexed { row, .. }) = (wants_cbor, &found) {
        let etag = format!("\"{}\"", hex::encode(sha256(&row.metadata_cbor)));
        if let Some(inm) = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
        {
            if inm == etag {
                return StatusCode::NOT_MODIFIED.into_response();
            }
        }
        let mut response = (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/cbor".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"record-{tx_hash}.cbor\""),
                ),
                (
                    header::CACHE_CONTROL,
                    "public, max-age=3600, immutable".to_string(),
                ),
                (header::ETAG, etag),
            ],
            row.metadata_cbor.clone(),
        )
            .into_response();
        guard::apply_rate_headers(&mut response, &decision);
        return response;
    }

    let record = match found {
        Found::Indexed { row, owner, tip } => record_row_to_wire(&row, owner, tip),
        Found::Own(record) => record,
    };
    let mut response = axum::Json(record).into_response();
    guard::apply_rate_headers(&mut response, &decision);
    response
}

/// Whether an `Accept` header asks for CBOR, and for nothing else more than that.
fn prefers_cbor(accept: &str) -> bool {
    let quality = |media_type: &str| {
        let ranges = accept.split(',').map(|range| {
            let mut parts = range.split(';').map(str::trim);
            if !parts.next()?.eq_ignore_ascii_case(media_type) {
                return None;
            }
            let weight = parts.find_map(|p| p.strip_prefix("q=").or(p.strip_prefix("Q=")));
            weight.map_or(Some(1.0), |q| q.parse::<f32>().ok())
        });
        ranges.flatten().fold(0.0, f32::max)
    };
    let cbor = quality("application/cbor");
    cbor > 0.0 && cbor >= quality("application/json")
}

/// What is known about a transaction.
enum Found {
    /// The record is in the index.
    Indexed {
        row: IndexedRecordRow,
        /// The caller's account, when it is the one that published the record.
        owner: Option<uuid::Uuid>,
        tip: Option<i64>,
    },
    /// The record is the caller's own, and the index does not have it yet.
    Own(Value),
}

/// Look a transaction up in the index and, for an account, among its own records.
async fn find_record(
    pool: &sqlx::PgPool,
    account: Option<uuid::Uuid>,
    tx_hash: &[u8],
) -> crate::Result<Option<Found>> {
    let mut read = RecordsRead::begin(pool).await?;
    let tip = current_tip(&mut read).await?;
    if let Some(row) = read.by_tx_hash(tx_hash).await? {
        let owner = match account {
            Some(account) => {
                let owned =
                    viewer_owned_tx_hashes(&mut read, account, std::slice::from_ref(&row.tx_hash))
                        .await?;
                owned.contains(&row.tx_hash).then_some(account)
            }
            None => None,
        };
        return Ok(Some(Found::Indexed { row, owner, tip }));
    }
    let Some(account) = account else {
        return Ok(None);
    };
    let own = own_record(&mut read, account, tx_hash).await?;
    Ok(own.map(|record| Found::Own(own_record_to_wire(&record, account, tip))))
}

/// Project an anchored index row to the SDK `RecordResource` wire shape.
///
/// `viewer_owned` is the authenticated caller's account when the caller owns THIS
/// record (resolved against this engine's own publishing state, not the
/// zero-knowledge index), else `None`. The owner-only `account_id` field is attached
/// ONLY then, so a non-owner (and an anonymous reader) never sees who published a
/// record. `tip` derives the confirmation depth. The index read lives in the index's
/// single SQL owner (`chain::records`); ownership is resolved separately so the index
/// itself stays tenancy-free.
fn record_row_to_wire(
    row: &IndexedRecordRow,
    viewer_owned: Option<uuid::Uuid>,
    tip: Option<i64>,
) -> Value {
    // The index column holds only a VERIFIED signer (the derivation checks the
    // signature, never just the named key), so `signed` here means "carries a
    // signature that verified at index time".
    let signed = row.signer_ed25519.is_some();
    let scheme = row.scheme.max(0) as u8;
    // The index holds only what lies as deep as the confirmation threshold.
    let status = WireStatus::Confirmed.as_str();
    let num_confirmations = confirmations(row.block_height, tip);

    let mut obj = serde_json::Map::new();
    obj.insert("tx_hash".into(), json!(hex::encode(&row.tx_hash)));
    obj.insert("status".into(), json!(status));
    obj.insert("block_height".into(), json!(row.block_height));
    obj.insert("block_time".into(), json!(row.block_time.to_rfc3339()));
    obj.insert("num_confirmations".into(), json!(num_confirmations));
    obj.insert("scheme".into(), json!(scheme));
    obj.insert("item_count".into(), json!(row.item_count.max(0)));
    obj.insert(
        "signer_ed25519".into(),
        json!(row.signer_ed25519.as_ref().map(hex::encode)),
    );
    obj.insert(
        "metadata_cbor_base64".into(),
        json!(base64::engine::general_purpose::STANDARD.encode(&row.metadata_cbor)),
    );
    obj.insert(
        "conformance_profile".into(),
        json!(conformance_profile(scheme, signed)),
    );
    if let Some(account) = viewer_owned {
        obj.insert(
            "account_id".into(),
            json!(crate::api::ids::encode_account_id(account)),
        );
    }
    Value::Object(obj)
}

/// Of a set of anchored transaction hashes, the subset the viewer published.
///
/// Resolves ownership against this engine's own publishing state
/// (`cw_core.poe_record`), NOT the zero-knowledge on-chain index, so the index stays
/// tenancy-free. Returns the hashes the viewer owns, as the lookup set the wire
/// projection consults to decide whether to attach the owner-only `account_id`. A
/// failed read is an error, never an empty set: an empty set would serve the
/// owner's own records as someone else's.
async fn viewer_owned_tx_hashes(
    read: &mut RecordsRead<'_>,
    viewer: uuid::Uuid,
    tx_hashes: &[Vec<u8>],
) -> crate::Result<std::collections::HashSet<Vec<u8>>> {
    if tx_hashes.is_empty() {
        return Ok(std::collections::HashSet::new());
    }
    // A record that was sent again can still be in the block by its first transaction.
    let owned: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT tx_hash FROM cw_core.poe_record \
          WHERE account_id = $1 AND tx_hash = ANY($2) \
         UNION ALL \
         SELECT a.tx_hash FROM cw_core.chain_attempt a \
           JOIN cw_core.poe_record r ON r.id = a.record_id \
          WHERE r.account_id = $1 AND a.tx_hash = ANY($2)",
    )
    .bind(viewer)
    .bind(tx_hashes)
    .fetch_all(read.connection())
    .await?;
    Ok(owned.into_iter().collect())
}

/// An account's own record that the index does not have yet: it is on its way to the chain, or
/// in a block that the scan has not come to.
#[derive(sqlx::FromRow)]
struct UnindexedRecord {
    record_id: uuid::Uuid,
    tx_hash: Option<Vec<u8>>,
    status: String,
    record_bytes: Vec<u8>,
    block_height: Option<i64>,
    block_time: Option<chrono::DateTime<chrono::Utc>>,
}

/// The columns of an [`UnindexedRecord`].
const UNINDEXED_COLUMNS: &str =
    "id AS record_id, tx_hash, status, record_bytes, block_height, block_time";

/// The record of an account in a transaction that is not in the index.
async fn own_record(
    read: &mut RecordsRead<'_>,
    account: uuid::Uuid,
    tx_hash: &[u8],
) -> crate::Result<Option<UnindexedRecord>> {
    let record = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {UNINDEXED_COLUMNS} FROM cw_core.poe_record \
          WHERE account_id = $1 AND tx_hash = $2 \
            AND status IN ('submitting', 'submitted', 'confirmed') \
          ORDER BY id DESC LIMIT 1"
    )))
    .bind(account)
    .bind(tx_hash)
    .fetch_optional(read.connection())
    .await?;
    Ok(record)
}

/// The records an account has under way that are not in the index, newest first.
async fn unindexed_records(
    read: &mut RecordsRead<'_>,
    account: uuid::Uuid,
) -> crate::Result<Vec<UnindexedRecord>> {
    let mut records: Vec<UnindexedRecord> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {UNINDEXED_COLUMNS} FROM cw_core.poe_record \
          WHERE account_id = $1 \
            AND (status IN ('submitting', 'submitted') \
                 OR status = 'confirmed' AND tx_hash IS NOT NULL AND block_height > ( \
                    SELECT coalesce(max(last_processed_block_height), 0) \
                      FROM cw_core.indexer_cursor)) \
          ORDER BY id DESC"
    )))
    .bind(account)
    .fetch_all(read.connection())
    .await?;
    if records.is_empty() {
        return Ok(records);
    }

    // The scan can be ahead of the confirm loop too, and it can have come upon any of the
    // transactions that the record was sent in.
    let ids: Vec<uuid::Uuid> = records.iter().map(|r| r.record_id).collect();
    let mut sent: Vec<(uuid::Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT record_id, tx_hash FROM cw_core.chain_attempt WHERE record_id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(read.connection())
    .await?;
    sent.extend(
        records
            .iter()
            .filter_map(|r| Some((r.record_id, r.tx_hash.clone()?))),
    );
    let hashes: Vec<Vec<u8>> = sent.iter().map(|(_, hash)| hash.clone()).collect();
    let indexed = read.indexed_among(&hashes).await?;
    let indexed: std::collections::HashSet<uuid::Uuid> = sent
        .into_iter()
        .filter_map(|(id, hash)| indexed.contains(&hash).then_some(id))
        .collect();
    records.retain(|r| !indexed.contains(&r.record_id));
    Ok(records)
}

/// Project a record that the index does not have yet to the wire shape, for its owner.
fn own_record_to_wire(record: &UnindexedRecord, owner: uuid::Uuid, tip: Option<i64>) -> Value {
    let projection = crate::api::wire::project_record(&record.record_bytes);
    let (scheme, signed, item_count) = projection
        .as_ref()
        .map(|p| (p.scheme, p.signed, p.items_count))
        .unwrap_or((0, false, 0));
    let status = WireStatus::from_core(&record.status)
        .map(|s| s.as_str())
        .unwrap_or("submitting");

    json!({
        "tx_hash": record.tx_hash.as_ref().map(hex::encode),
        "status": status,
        "block_height": record.block_height,
        "block_time": record.block_time.map(|t| t.to_rfc3339()),
        "num_confirmations": record.block_height.map_or(0, |height| confirmations(height, tip)),
        "scheme": scheme,
        "item_count": item_count,
        "signer_ed25519": Value::Null,
        "metadata_cbor_base64":
            base64::engine::general_purpose::STANDARD.encode(&record.record_bytes),
        "conformance_profile": conformance_profile(scheme, signed),
        "account_id": crate::api::ids::encode_account_id(owner),
        // The publish record's stable id, so a client can stream its events.
        "id": crate::api::ids::encode_poe_id(record.record_id),
    })
}

/// How deep a block lies under the materialised tip, itself included.
fn confirmations(block_height: i64, tip: Option<i64>) -> i64 {
    tip.map_or(0, |tip| (tip - block_height + 1).max(0))
}

/// The account's own records that the index does not have yet and that a filter asks for,
/// newest first: all of them, or those that come after one.
///
/// The index alone knows a record's verified signers, and a block is final only there, so a
/// signer, block, or time filter asks for indexed records and gets none of these. The
/// scheme and sealed filters are applied from the record bytes, mirroring the page.
async fn matching_unindexed(
    read: &mut RecordsRead<'_>,
    account_id: uuid::Uuid,
    after: Option<uuid::Uuid>,
    filter: &RecordFilter,
) -> crate::Result<Vec<UnindexedRecord>> {
    if filter.signer.is_some()
        || filter.from_block.is_some()
        || filter.to_block.is_some()
        || filter.from_time.is_some()
        || filter.to_time.is_some()
    {
        return Ok(Vec::new());
    }

    let mut pending = unindexed_records(read, account_id).await?;
    pending.retain(|record| after.is_none_or(|last| record.record_id < last));

    // Apply the scheme/sealed narrowing the anchored page uses, derived from the
    // record bytes: the coarse `sealed_only` drops open (scheme 0) records, and the
    // precise `scheme` keeps only the matching scheme. Both must hold when both set.
    if filter.sealed_only || filter.scheme.is_some() {
        pending.retain(|p| {
            let scheme = crate::api::wire::project_record(&p.record_bytes).map(|proj| proj.scheme);
            let Some(scheme) = scheme else {
                return false;
            };
            if filter.sealed_only && scheme == 0 {
                return false;
            }
            if let Some(want) = filter.scheme {
                if i16::from(scheme) != want {
                    return false;
                }
            }
            true
        });
    }
    Ok(pending)
}

/// The materialised chain tip height (the freshest across networks), or `None`
/// when no tip is known yet (a fresh deployment before the indexer's first tip).
/// A failed read is an error, not `None`: `None` reports every record at zero
/// confirmations.
async fn current_tip(read: &mut RecordsRead<'_>) -> crate::Result<Option<i64>> {
    let tip = sqlx::query_scalar::<_, i64>(
        "SELECT tip_block_height FROM cw_core.cardano_tip \
         ORDER BY tip_observed_at DESC LIMIT 1",
    )
    .fetch_optional(read.connection())
    .await?;
    Ok(tip)
}

/// A place in the feed to go on from. It is opaque to the caller: base64url of
/// `own:record_id` or `block_height:tx_hash`.
#[derive(Debug, PartialEq, Eq)]
enum Cursor {
    /// After this record of the caller's own that the index does not have yet. The index
    /// comes after the last of them.
    Own(uuid::Uuid),
    /// After the indexed record of this transaction.
    Indexed { block_height: i64, tx_hash: Vec<u8> },
}

impl Cursor {
    fn encode(&self) -> String {
        let raw = match self {
            Self::Own(record_id) => format!("own:{record_id}"),
            Self::Indexed {
                block_height,
                tx_hash,
            } => format!("{block_height}:{}", hex::encode(tx_hash)),
        };
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    }

    /// `None` for what [`Self::encode`] cannot have made.
    fn decode(cursor: &str) -> Option<Self> {
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(cursor)
            .ok()?;
        let (place, id) = std::str::from_utf8(&raw).ok()?.split_once(':')?;
        if place == "own" {
            return id.parse().ok().map(Self::Own);
        }
        let block_height = place.parse().ok().filter(|height| *height >= 0)?;
        is_tx_hash(id).then(|| Self::Indexed {
            block_height,
            tx_hash: hex::decode(id).expect("validated hex"),
        })
    }
}

/// Build the index narrowing filter from the list query, validating each param.
///
/// The validation mirrors the wire contract: `scheme` must be in `{0,1,2}`, `signer` must be
/// 64 lowercase hex (a 32-byte Ed25519 key), and a block/time window must not be inverted.
/// `sealed=true` stays back-compat (scheme != 0). The index is of one metadata label, so
/// `label` can only name that one.
fn build_record_filter(query: &ListQuery) -> std::result::Result<RecordFilter, Problem> {
    let refused = |detail: &str| Err(Problem::of("validation-failed", detail));
    if query.recipient.is_some() {
        return Err(Problem::of(
            "not-implemented",
            "the index does not know who a record is sealed to: read the sealed records and \
             trial-decrypt them locally",
        ));
    }
    if query
        .scheme
        .is_some_and(|scheme| !(0..=2).contains(&scheme))
    {
        return refused("scheme must be one of 0 (open), 1 (sealed), or 2 (passphrase)");
    }
    if query.label.is_some_and(|label| label != POE_METADATA_LABEL) {
        return refused("the records of label 309 are the only ones there are");
    }
    let signer = match query.signer.as_deref() {
        Some(hex) if !is_signer_hex(hex) => {
            return refused("signer must be 64 lowercase hex characters (a 32-byte Ed25519 key)")
        }
        Some(hex) => Some(hex::decode(hex).expect("validated hex")),
        None => None,
    };
    if matches!((query.from_block, query.to_block), (Some(from), Some(to)) if from > to) {
        return refused("from_block must not exceed to_block");
    }
    if matches!((query.from_time, query.to_time), (Some(from), Some(to)) if from > to) {
        return refused("from_time must not exceed to_time");
    }

    Ok(RecordFilter {
        sealed_only: query.sealed.unwrap_or(false),
        scheme: query.scheme,
        signer,
        from_block: query.from_block,
        to_block: query.to_block,
        from_time: query.from_time,
        to_time: query.to_time,
    })
}

/// Whether a string is exactly 64 lowercase hex characters (a raw 32-byte key).
fn is_signer_hex(s: &str) -> bool {
    is_tx_hash(s)
}

/// Whether a string is exactly 64 lowercase hex characters.
fn is_tx_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// SHA-256 of a byte slice (the strong ETag of the CBOR body).
fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// The answer when the index cannot be read.
fn unavailable(base: &str, trace: uuid::Uuid, cause: &crate::Error) -> Response {
    Problem::of(
        "service-unavailable",
        "the indexer is temporarily unavailable",
    )
    .caused_by(cause)
    .into_response_with(base, trace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_hash_validation_is_strict() {
        assert!(is_tx_hash(&"a".repeat(64)));
        assert!(is_tx_hash(&"0123456789abcdef".repeat(4)));
        assert!(!is_tx_hash(&"A".repeat(64)), "uppercase rejected");
        assert!(!is_tx_hash(&"a".repeat(63)), "wrong length rejected");
        assert!(!is_tx_hash(&"g".repeat(64)), "non-hex rejected");
    }

    #[test]
    fn a_cursor_is_read_back_and_nothing_else_is_taken_for_one() {
        let own = Cursor::Own(uuid::Uuid::now_v7());
        let indexed = Cursor::Indexed {
            block_height: 12345,
            tx_hash: vec![0xab; 32],
        };
        for cursor in [own, indexed] {
            assert_eq!(Cursor::decode(&cursor.encode()), Some(cursor));
        }
        let hash = "ab".repeat(32);
        for raw in [
            format!("-1:{hash}"),
            format!("1:{}", &hash[2..]),
            format!("1:{hash}ab"),
            "own:1".into(),
            hash,
            String::new(),
        ] {
            let cursor = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw);
            assert_eq!(Cursor::decode(&cursor), None, "{raw}");
        }
        assert_eq!(Cursor::decode("!!!not-base64!!!"), None);
    }
}
