//! Fixture-driven coverage for the chain gateway's response parsing and error
//! classification, with no live HTTP.
//!
//! These exercise the pure parse/merge helpers the Koios gateway delegates to,
//! against committed Koios response fixtures that deliberately mix numeric and
//! quoted-string forms and include the missing-`/tx_info` fallback case. The
//! transient-error classification is table-driven so the failover set is pinned
//! exactly. The chunking constant is asserted to keep the keyless body within the
//! public-tier limit.

use std::collections::HashMap;

use gateway_core::chain::gateway::{
    chain_error, classify_chain_error, is_transient_chain_error, merge_koios_confirmations,
    parse_blockfrost_label_row, parse_koios_chain_tip, parse_koios_metadata_row,
    parse_koios_metalabel_rows, parse_koios_tx_status, unwrap_label309_chunked_metadatum,
    ChainErrorClass, KoiosMetadataRow, TxConfirmation, KOIOS_KEYLESS_CHUNK, KOIOS_REGISTERED_CHUNK,
};
use gateway_core::Error;

const TX_STATUS_FIXTURE: &str = include_str!("fixtures/chain/tx_status.json");
const TX_INFO_FIXTURE: &str = include_str!("fixtures/chain/tx_info.json");
const TIP_FIXTURE: &str = include_str!("fixtures/chain/tip.json");
const TIP_STRING_FIXTURE: &str = include_str!("fixtures/chain/tip_string_height.json");

/// A 32-byte hash whose every byte is `b`.
fn hash(b: u8) -> [u8; 32] {
    [b; 32]
}

fn rows(fixture: &str) -> Vec<serde_json::Value> {
    serde_json::from_str(fixture).expect("fixture is a JSON array")
}

#[test]
fn tip_parses_block_height_and_epoch_as_number() {
    let tip = parse_koios_chain_tip(&rows(TIP_FIXTURE)).expect("parse tip");
    assert_eq!(tip.block_height, 2_891_234);
    // The same `/tip` read carries the epoch, so the scan can materialise it for
    // the protocol-parameter populate loop.
    assert_eq!(tip.epoch, Some(213));
}

#[test]
fn tip_parses_block_height_and_epoch_as_quoted_string() {
    // Some Koios deployments quote even the tip height and epoch; the lenient
    // parse accepts both, and the deprecated block_no in the same row is never
    // read.
    let tip = parse_koios_chain_tip(&rows(TIP_STRING_FIXTURE)).expect("parse string tip");
    assert_eq!(tip.block_height, 2_891_234);
    assert_eq!(tip.epoch, Some(508));
}

#[test]
fn tip_with_no_rows_is_a_bad_response_error() {
    // An empty tip body is a malformed-but-successful response.
    let empty: Vec<serde_json::Value> = vec![];
    let err = parse_koios_chain_tip(&empty).expect_err("an empty tip body is rejected");
    assert_eq!(
        classify_chain_error(&err),
        Some(ChainErrorClass::BadResponse)
    );
}

/// The time in every `/tx_info` row these tests read.
fn at(epoch_seconds: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(epoch_seconds, 0).expect("epoch seconds")
}

#[test]
fn tx_status_tells_a_transaction_in_the_newest_block_from_one_not_in_any() {
    // Koios counts the blocks on top, so a transaction in the newest block has zero and
    // only `null` means it is in none. Taking the zero for absence would read a
    // transaction that has just landed as gone.
    assert_eq!(
        parse_koios_tx_status(&rows(TX_STATUS_FIXTURE)),
        HashMap::from([
            (hash(0x11), Some(5)),
            (hash(0x22), None),
            // A quoted number decodes like a bare one.
            (hash(0x33), Some(12)),
            (hash(0x44), Some(1)),
        ])
    );
}

#[test]
fn the_merge_answers_every_hash_and_claims_only_what_both_endpoints_support() {
    let statuses = parse_koios_tx_status(&rows(TX_STATUS_FIXTURE));
    let info_rows = rows(TX_INFO_FIXTURE);

    let requested = [hash(0x11), hash(0x22), hash(0x33), hash(0x44), hash(0x55)];
    let map = merge_koios_confirmations(&requested, &statuses, &info_rows);
    assert_eq!(map.len(), requested.len());

    let height = |b: u8| match map[&hash(b)] {
        TxConfirmation::OnChain {
            num_confirmations,
            block_height,
            ..
        } => Some((num_confirmations, block_height)),
        TxConfirmation::NotOnChain | TxConfirmation::Inconclusive => None,
    };
    assert_eq!(height(0x11), Some((5, 2_891_230)));
    assert_eq!(height(0x33), Some((12, 2_891_223)));

    // `null` at /tx_status: not in a block.
    assert_eq!(map[&hash(0x22)], TxConfirmation::NotOnChain);
    // Counted by /tx_status and missing from /tx_info, which is what a transaction that
    // has just landed looks like while one endpoint lags the other. It must not settle a
    // record at an invented height, and must not pass for absence either.
    assert_eq!(map[&hash(0x44)], TxConfirmation::Inconclusive);
    // Left out by /tx_status altogether: nothing is known of it.
    assert_eq!(map[&hash(0x55)], TxConfirmation::Inconclusive);
}

#[test]
fn merge_confirms_a_quoted_string_block_height() {
    // Some Koios deployments quote even numeric /tx_info fields. The confirm-side
    // merge must accept a quoted-string block_height exactly like the scan path, or
    // a legitimately confirmed tx would never settle purely because of number-vs-string
    // encoding.
    let info_rows = vec![serde_json::json!({
        "tx_hash": "11".repeat(32),
        "block_height": "2891230",
        "tx_timestamp": 1_700_000_000_u64,
    })];
    let map = merge_koios_confirmations(
        &[hash(0x11)],
        &HashMap::from([(hash(0x11), Some(9))]),
        &info_rows,
    );
    assert_eq!(
        map[&hash(0x11)],
        TxConfirmation::on_chain(9, 2_891_230, at(1_700_000_000))
    );
}

#[test]
fn a_row_without_a_real_block_time_is_inconclusive() {
    // Settling on it would write a fabricated time; reading it as absence would refund a
    // transaction /tx_status counted.
    let info_rows = vec![
        serde_json::json!({
            "tx_hash": "11".repeat(32),
            "block_height": 2_891_230_u64,
        }),
        serde_json::json!({
            "tx_hash": "22".repeat(32),
            "block_height": 2_891_231_u64,
            "tx_timestamp": "not-a-time",
        }),
    ];
    let requested = [hash(0x11), hash(0x22)];
    let statuses = HashMap::from([(hash(0x11), Some(9)), (hash(0x22), Some(9))]);
    let map = merge_koios_confirmations(&requested, &statuses, &info_rows);
    for h in requested {
        assert_eq!(map[&h], TxConfirmation::Inconclusive);
    }
}

#[test]
fn transient_classification_table() {
    struct Case {
        class: ChainErrorClass,
        transient: bool,
        rate_limited: bool,
    }
    let cases = [
        Case {
            class: ChainErrorClass::Transport,
            transient: true,
            rate_limited: false,
        },
        Case {
            class: ChainErrorClass::Http { status: 425 },
            transient: true,
            rate_limited: false,
        },
        Case {
            class: ChainErrorClass::Http { status: 429 },
            transient: true,
            rate_limited: true,
        },
        Case {
            class: ChainErrorClass::Http { status: 500 },
            transient: true,
            rate_limited: false,
        },
        Case {
            class: ChainErrorClass::Http { status: 502 },
            transient: true,
            rate_limited: false,
        },
        Case {
            class: ChainErrorClass::Http { status: 503 },
            transient: true,
            rate_limited: false,
        },
        // A provider-side 4xx that is not a proven ledger reject (a bare 400, a
        // 401/403 auth misconfig, a 404 routing error) is TRANSIENT: it fails over
        // to the secondary rather than failing a well-formed request.
        Case {
            class: ChainErrorClass::Http { status: 400 },
            transient: true,
            rate_limited: false,
        },
        Case {
            class: ChainErrorClass::Http { status: 401 },
            transient: true,
            rate_limited: false,
        },
        Case {
            class: ChainErrorClass::Http { status: 404 },
            transient: true,
            rate_limited: false,
        },
        Case {
            class: ChainErrorClass::BadResponse,
            transient: true,
            rate_limited: false,
        },
        // The only non-transient class: a proven ledger reject, which a second provider
        // would repeat.
        Case {
            class: ChainErrorClass::NodeReject { status: 400 },
            transient: false,
            rate_limited: false,
        },
        Case {
            class: ChainErrorClass::NodeReject { status: 422 },
            transient: false,
            rate_limited: false,
        },
    ];

    for case in cases {
        assert_eq!(
            case.class.is_transient(),
            case.transient,
            "transient classification for {:?}",
            case.class
        );
        assert_eq!(
            case.class.is_rate_limited(),
            case.rate_limited,
            "rate-limit classification for {:?}",
            case.class
        );
        // The class must survive a round trip through Error::ChainProvider so the
        // failover wrapper can recover it from the error alone.
        let err = chain_error(case.class, "detail for the operator");
        assert_eq!(classify_chain_error(&err), Some(case.class));
        assert_eq!(is_transient_chain_error(&err), case.transient);
    }
}

#[test]
fn an_unmarked_or_non_chain_error_is_never_transient() {
    // A ChainProvider string built without the classification marker (a plain
    // transport message) is treated as non-transient so it surfaces.
    let unmarked = Error::ChainProvider("building HTTP client failed".to_string());
    assert!(classify_chain_error(&unmarked).is_none());
    assert!(!is_transient_chain_error(&unmarked));

    // A non-provider error (a database error mid-call) never masquerades as a
    // transient provider blip.
    let config = Error::Config("not a provider error".to_string());
    assert!(!is_transient_chain_error(&config));
}

#[test]
fn keyless_chunk_size_stays_within_the_public_tier_body_limit() {
    // 14 hashes at 64 hex chars each is ~896 bytes plus the JSON envelope, under
    // the ~1 KB keyless POST body cap. The constant is load-bearing: a larger
    // value would have the public tier reject the request body.
    assert_eq!(KOIOS_KEYLESS_CHUNK, 14);
    let body_bytes = KOIOS_KEYLESS_CHUNK * 64;
    assert!(
        body_bytes < 1024,
        "the keyless chunk must fit the public-tier body limit"
    );
}

#[test]
fn registered_chunk_size_stays_within_the_registered_tier_body_limit() {
    // The registered tiers cap the request body at ~5 KiB (vs ~1 KiB keyless).
    // Budget the whole body, not just the raw hex: each hash costs 67 bytes
    // quoted and comma-separated, and the largest envelope is `/tx_info`'s with
    // its pinned boolean flags (~160 bytes). The keyed chunk must stay under
    // the cap with that worst-case envelope, and must actually be larger than
    // the keyless chunk (otherwise the key would buy nothing on the bulk paths).
    assert_eq!(KOIOS_REGISTERED_CHUNK, 70);
    let body_bytes = KOIOS_REGISTERED_CHUNK * 67 + 160;
    assert!(
        body_bytes < 5 * 1024,
        "the registered chunk must fit the registered-tier body limit with the \
         /tx_info flag envelope, got {body_bytes} bytes"
    );
    let (keyless, registered) = (KOIOS_KEYLESS_CHUNK, KOIOS_REGISTERED_CHUNK);
    assert!(
        registered > keyless,
        "the key must actually widen the bulk POST bodies ({registered} vs {keyless})"
    );
}

// ---------------------------------------------------------------------------
// Forward-scan list, metadata, and chunk-unwrap parsing.
// ---------------------------------------------------------------------------

/// Encode a definite-length CBOR array of byte-string chunks: the on-chain Label
/// 309 metadatum wrapper. Each chunk is encoded as a CBOR `bstr` with a
/// single-byte length (every chunk here is <= 23 bytes), so the wrapper is the
/// array header followed by the bstr-encoded chunks.
fn cbor_chunk_array(chunks: &[&[u8]]) -> Vec<u8> {
    assert!(chunks.len() < 24, "test chunk count fits a one-byte header");
    let mut out = vec![0x80 | (chunks.len() as u8)]; // array(n)
    for chunk in chunks {
        assert!(chunk.len() < 24, "test chunk fits a one-byte bstr header");
        out.push(0x40 | (chunk.len() as u8)); // bstr(len)
        out.extend_from_slice(chunk);
    }
    out
}

#[test]
fn unwrap_concatenates_the_on_chain_chunk_array_into_the_record_bytes() {
    // The on-chain wrapper is a CBOR array of bstr chunks; unwrapping must
    // concatenate them back into the bare record bytes the validator expects.
    let wrapped = cbor_chunk_array(&[&[0xaa, 0xbb], &[0xcc], &[0xdd, 0xee, 0xff]]);
    let unwrapped = unwrap_label309_chunked_metadatum(&wrapped)
        .expect("a well-formed chunk array is not provider corruption")
        .expect("a chunk array unwraps");
    assert_eq!(unwrapped, vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
}

#[test]
fn unwrap_peels_the_blockfrost_label_keyed_metadata_map() {
    // Blockfrost's /metadata/txs/labels/{label}/cbor returns the whole
    // transaction-metadata map for the label, `{309: [chunk, ...]}`, not the bare
    // chunk array Koios's JSON path digs out. The unwrap must peel the `309` map
    // key and recover the SAME record bytes the bare-array form yields, so a record
    // indexed via Blockfrost is byte-identical to one indexed via Koios.
    let bare = cbor_chunk_array(&[&[0xaa, 0xbb], &[0xcc], &[0xdd, 0xee, 0xff]]);
    // Wrap the bare chunk array in a `{309: <array>}` CBOR map: a1 (map(1)) 19 0135
    // (unsigned key 309) followed by the chunk-array bytes.
    let mut wrapped_map = vec![0xa1, 0x19, 0x01, 0x35];
    wrapped_map.extend_from_slice(&bare);

    let from_map = unwrap_label309_chunked_metadatum(&wrapped_map)
        .expect("a well-formed map is not provider corruption")
        .expect("the label-keyed map unwraps");
    let from_bare = unwrap_label309_chunked_metadatum(&bare)
        .expect("a well-formed array is not provider corruption")
        .expect("the bare chunk array unwraps");
    assert_eq!(
        from_map, from_bare,
        "the Blockfrost label-keyed map and the bare chunk array recover identical record bytes"
    );
    assert_eq!(from_map, vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
}

#[test]
fn unwrap_reads_label_309_beside_a_label_of_any_depth() {
    // {309: [h'aabb'], 310: <1000 nested arrays>}: the neighbour is well-formed CBOR
    // the ledger accepts, and must not hide the record.
    let mut metadata = vec![0xa2, 0x19, 0x01, 0x35, 0x81, 0x42, 0xaa, 0xbb];
    metadata.extend([0x19, 0x01, 0x36]);
    metadata.extend([0x81; 1000]);
    metadata.push(0x00);
    assert_eq!(
        unwrap_label309_chunked_metadatum(&metadata).expect("a verdict on the transaction"),
        Some(vec![0xaa, 0xbb])
    );
}

#[test]
fn unwrap_rejects_a_metadata_map_without_the_label_309_key() {
    // A metadata map carrying some OTHER label, but not 309, is not a label-309
    // metadatum and must not be coerced into one.
    // a1 (map(1)) 18 2a (unsigned key 42) 81 41 a0 (array of one one-byte chunk).
    let other_label = vec![0xa1, 0x18, 0x2a, 0x81, 0x41, 0xa0];
    assert_eq!(
        unwrap_label309_chunked_metadatum(&other_label).expect("a verdict on the transaction"),
        None
    );
}

#[test]
fn unwrap_rejects_bytes_that_are_not_a_chunk_array() {
    // A bare integer (not an array of byte strings, nor a label-keyed map) is not a
    // chunk wrapper.
    assert_eq!(
        unwrap_label309_chunked_metadatum(&[0x01]).expect("a verdict on the transaction"),
        None
    );
}

#[test]
fn unwrap_fails_an_over_cap_chunk_wherever_it_stands_in_the_array() {
    // [0, <65 bytes>] and [<65 bytes>, 0]: the integer alone would be a verdict on the
    // transaction, but the chunk beside it proves the response is not chain data.
    let mut over_cap = vec![0x58, 0x41];
    over_cap.extend_from_slice(&[0xab; 65]);
    for elements in [[&[0x00][..], &over_cap], [&over_cap, &[0x00]]] {
        let array = [&[0x82][..], &elements.concat()].concat();
        let map = [&[0xa1, 0x19, 0x01, 0x35][..], &array].concat();
        for metadatum in [array, map] {
            let err = unwrap_label309_chunked_metadatum(&metadatum)
                .expect_err("an over-cap chunk is a provider failure, not a skip");
            assert_eq!(
                classify_chain_error(&err),
                Some(ChainErrorClass::CorruptProvider)
            );
        }
    }
}

#[test]
fn unwrap_skips_a_label_309_value_of_any_depth() {
    // Anyone can put this on chain, so it must never stop the scan.
    let mut array = vec![0x81; 1000];
    array.push(0x00);
    let map = [&[0xa1, 0x19, 0x01, 0x35][..], &array].concat();
    for metadatum in [array, map] {
        assert_eq!(
            unwrap_label309_chunked_metadatum(&metadatum).expect("a verdict on the transaction"),
            None
        );
    }
}

#[test]
fn unwrap_fails_an_over_cap_chunk_as_corrupt_provider_not_a_transaction_verdict() {
    // A 65-byte byte-string chunk cannot exist on chain (the ledger caps metadata
    // strings at 64 bytes), so a CBOR metadatum carrying one is corrupt provider
    // output. The unwrap must FAIL — a typed, failover-worthy provider error —
    // never resolve to "not a label-309 transaction", because that verdict would
    // let the scan cursor advance past a real on-chain record forever.
    // 81 (array(1)) 58 41 (bstr, one-byte length 65) + 65 bytes.
    let mut over_cap = vec![0x81, 0x58, 0x41];
    over_cap.extend_from_slice(&[0xab; 65]);

    let err = unwrap_label309_chunked_metadatum(&over_cap)
        .expect_err("an over-cap chunk is a provider failure, not a skip");
    assert_eq!(
        classify_chain_error(&err),
        Some(ChainErrorClass::CorruptProvider)
    );
    assert!(
        is_transient_chain_error(&err),
        "provider corruption must be failover-worthy: the secondary serves the true bytes"
    );

    // A chunk at exactly the cap is fine: 64 bytes is the ledger's limit.
    let mut at_cap = vec![0x81, 0x58, 0x40];
    at_cap.extend_from_slice(&[0xab; 64]);
    assert_eq!(
        unwrap_label309_chunked_metadatum(&at_cap)
            .expect("a 64-byte chunk is legal on chain")
            .expect("and unwraps"),
        vec![0xab; 64]
    );
}

#[test]
fn metalabel_rows_accept_a_quoted_string_block_height() {
    // Some Koios deployments render even numeric fields as quoted strings. The
    // metalabel parser must accept a quoted-string block_height, exactly like the
    // tip/tx_status parsers, so a quoting deployment does not drop every real row.
    let body = serde_json::json!([
        {
            "tx_hash": "11".repeat(32),
            "block_hash": "22".repeat(32),
            "block_height": "500",
            "tx_timestamp": 1_700_000_000_u64,
        },
    ]);
    let rows = serde_json::from_value::<Vec<serde_json::Value>>(body).unwrap();
    let listed = parse_koios_metalabel_rows(&rows).expect("a quoted height is no malformed one");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].block_height, 500);
    assert_eq!(listed[0].tx_hash, hash(0x11));
    assert_eq!(listed[0].block_hash, hash(0x22));
}

/// A `/tx_metadata` row as it arrives: the metadata is JSON text.
fn koios_metadata_row(tx_byte: &str, metadata: &str) -> KoiosMetadataRow {
    let tx_hash = tx_byte.repeat(32);
    serde_json::from_str(&format!(
        r#"{{"tx_hash":"{tx_hash}","metadata":{metadata}}}"#
    ))
    .expect("a well-formed row")
}

#[test]
fn koios_metadata_row_unwraps_the_label309_chunk_array_from_json() {
    // Koios renders the on-chain chunk array as a JSON array of "0x<hex>"
    // strings under the label-309 key; the parse concatenates them.
    let body = koios_metadata_row(
        "ab",
        &serde_json::json!({ "309": ["0xa101", "0x8203"] }).to_string(),
    );
    let (tx_hash, cbor) = parse_koios_metadata_row(&body)
        .expect("a well-formed row is not provider corruption")
        .expect("a label-309 row parses");
    assert_eq!(tx_hash, hash(0xab));
    assert_eq!(cbor, Some(vec![0xa1, 0x01, 0x82, 0x03]));
}

/// Koios marks a byte string with `0x`. Text that happens to be hex is text, and Blockfrost
/// says so: the index must not depend on who was asked.
#[test]
fn both_providers_take_a_text_chunk_for_what_it_is() {
    let koios = koios_metadata_row("ab", &serde_json::json!({ "309": ["a101"] }).to_string());
    assert_eq!(
        parse_koios_metadata_row(&koios).expect("a verdict on the transaction"),
        Some((hash(0xab), None))
    );
    let blockfrost = [&[0xa1, 0x19, 0x01, 0x35, 0x81, 0x64], b"a101".as_slice()].concat();
    assert_eq!(
        unwrap_label309_chunked_metadatum(&blockfrost).expect("a verdict on the transaction"),
        None
    );
}

/// Nothing on the chain is malformed, so the provider is, and the record it stands for must not
/// be taken for one that is none.
#[test]
fn a_metadatum_that_is_no_cbor_is_corrupt_provider_output() {
    let record = [0xa1, 0x19, 0x01, 0x35, 0x81, 0x42, 0xa1, 0x01];
    assert!(unwrap_label309_chunked_metadatum(&record)
        .expect("a carriage")
        .is_some());
    for malformed in [&record[..7], &[&record[..], &[0x00]].concat(), &[]] {
        let err = unwrap_label309_chunked_metadatum(malformed).expect_err("not chain data");
        assert_eq!(
            classify_chain_error(&err),
            Some(ChainErrorClass::CorruptProvider)
        );
    }
}

#[test]
fn koios_metadata_row_without_label_309_shows_nothing() {
    // The transaction was listed for its label 309, so a row without it says nothing.
    let body = koios_metadata_row("cd", &serde_json::json!({ "674": ["0xa0"] }).to_string());
    assert_eq!(
        parse_koios_metadata_row(&body).expect("no provider corruption"),
        None
    );
}

#[test]
fn koios_metadata_row_with_an_over_cap_chunk_is_corrupt_provider_output() {
    // The JSON twin of the CBOR over-cap rule: a 65-byte hex chunk under the
    // label-309 key cannot be a rendering of chain data, so the row parse fails
    // as a typed, failover-worthy provider error rather than skipping the
    // transaction (which would advance the scan cursor past a real record).
    let body = koios_metadata_row(
        "ab",
        &serde_json::json!({ "309": [format!("0x{}", "cd".repeat(65))] }).to_string(),
    );
    let err = parse_koios_metadata_row(&body)
        .expect_err("an over-cap chunk is a provider failure, not a skip");
    assert_eq!(
        classify_chain_error(&err),
        Some(ChainErrorClass::CorruptProvider)
    );
    assert!(is_transient_chain_error(&err));

    // Whatever else the array holds.
    let mixed = koios_metadata_row("ab", &format!(r#"{{"309":[0,"0x{}"]}}"#, "cd".repeat(65)));
    assert_eq!(
        parse_koios_metadata_row(&mixed)
            .as_ref()
            .err()
            .and_then(classify_chain_error),
        Some(ChainErrorClass::CorruptProvider)
    );

    // A non-chunk-array label-309 value (possible on chain) stays a transaction
    // verdict: skipped, never a provider failure.
    let non_carriage = koios_metadata_row("ab", &serde_json::json!({ "309": 42 }).to_string());
    assert_eq!(
        parse_koios_metadata_row(&non_carriage).expect("a verdict on the transaction"),
        Some((hash(0xab), None))
    );
}

#[test]
fn koios_metadata_row_nested_past_the_json_parsers_limit_is_a_verdict_on_the_transaction() {
    let deep = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
    for levels in [100, 1_000, 15_000] {
        let row = koios_metadata_row("ab", &format!(r#"{{"309":{}}}"#, deep(levels)));
        assert_eq!(
            parse_koios_metadata_row(&row).expect("a verdict on the transaction"),
            Some((hash(0xab), None))
        );
        // A deep value beside the chunks, and one under another label.
        let row = koios_metadata_row("ab", &format!(r#"{{"309":["0xa101",{}]}}"#, deep(levels)));
        assert_eq!(
            parse_koios_metadata_row(&row).expect("a verdict on the transaction"),
            Some((hash(0xab), None))
        );
        let row = koios_metadata_row(
            "ab",
            &format!(r#"{{"310":{},"309":["0xa101"]}}"#, deep(levels)),
        );
        assert_eq!(
            parse_koios_metadata_row(&row).expect("a verdict on the transaction"),
            Some((hash(0xab), Some(vec![0xa1, 0x01])))
        );
    }
}

#[test]
fn blockfrost_label_row_prefers_metadata_over_deprecated_cbor_metadata() {
    // The non-deprecated `metadata` hex field wins; a `\x` prefix on the
    // deprecated field is only consulted when the new field is absent.
    let preferred = serde_json::json!({
        "tx_hash": "ef".repeat(32),
        "metadata": "a101",
        "cbor_metadata": "\\xdead",
    });
    let (tx_hash, cbor) = parse_blockfrost_label_row(&preferred).expect("the new field wins");
    assert_eq!(tx_hash, hash(0xef));
    assert_eq!(cbor, vec![0xa1, 0x01]);

    let deprecated_only = serde_json::json!({
        "tx_hash": "ef".repeat(32),
        "cbor_metadata": "\\xa102",
    });
    let (_, cbor) =
        parse_blockfrost_label_row(&deprecated_only).expect("the deprecated field is the fallback");
    assert_eq!(cbor, vec![0xa1, 0x02], "the \\x prefix is stripped");
}
