//! Behavioural coverage for the pages of the forward scan (`fetch_label309_page`) on the
//! real Koios and Blockfrost gateways, driven over a loopback socket with no live HTTP.
//!
//! One description of the chain ([`OnChain`]) is served in the shape of either provider, so
//! every rule of a page is held against both, and the pages have to be the same down to the
//! last byte: a record must index alike whichever provider it was read from.
//!
//! No test here needs Postgres. The failover policy (which consults the
//! database-backed cooldown) is covered in `chain_label_fetch_failover`.

use std::sync::{Arc, Mutex};

use gateway_core::chain::egress::ChainEgress;
use gateway_core::chain::gateway::{
    classify_chain_error, is_deterministic_node_reject, is_transient_chain_error, BlockInfo,
    BlockfrostGateway, ChainErrorClass, ChainGateway, KoiosGateway, Label309Page, Label309Tx,
    ProviderKind, BLOCKFROST_SCAN_PAGE_SIZE, KOIOS_LIST_LIMIT,
};
use gateway_core::chain::params::{KoiosConfig, Network};
use gateway_core::Result;

// ---------------------------------------------------------------------------
// A path-routing fake HTTP server.
//
// Unlike a connection-order script, this answers by the request path so the
// multi-request forward scan (list, then chunked/ per-tx hydration) is served
// deterministically however the gateway interleaves its calls, and the set of
// paths the gateway actually hit can be asserted afterwards. A path is matched by
// prefix so a query string (Koios) or a trailing segment (Blockfrost `/txs/...`)
// still resolves to its route.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct FakeServer {
    base_url: String,
    /// Every request path the server received, in arrival order.
    seen_paths: Arc<Mutex<Vec<String>>>,
}

impl FakeServer {
    /// The request paths the gateway hit, in arrival order.
    fn seen_paths(&self) -> Vec<String> {
        self.seen_paths.lock().unwrap().clone()
    }

    /// How many of the seen paths begin with `prefix`.
    fn count_paths_with_prefix(&self, prefix: &str) -> usize {
        self.seen_paths()
            .iter()
            .filter(|p| p.starts_with(prefix))
            .count()
    }
}

/// One route: a path prefix, an HTTP status line, and the JSON body to return.
struct Route {
    prefix: String,
    status_line: &'static str,
    body: String,
}

fn route(prefix: impl Into<String>, body: impl Into<String>) -> Route {
    Route {
        prefix: prefix.into(),
        status_line: "HTTP/1.1 200 OK",
        body: body.into(),
    }
}

fn route_status(
    prefix: impl Into<String>,
    status_line: &'static str,
    body: impl Into<String>,
) -> Route {
    Route {
        prefix: prefix.into(),
        status_line,
        body: body.into(),
    }
}

/// Spawn a server that routes each request path to the first matching [`Route`]; an
/// unrouted path gets a 404.
/// Returns once the listener is bound so the gateway can connect immediately.
async fn spawn_router(routes: Vec<Route>) -> FakeServer {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fake");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");
    let seen_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_server = seen_paths.clone();

    let routes: Vec<(String, String, String)> = routes
        .into_iter()
        .map(|r| (r.prefix.to_string(), r.status_line.to_string(), r.body))
        .collect();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 64 * 1024];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            // The request line is "METHOD PATH HTTP/1.1"; take the path.
            let path = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_string();
            seen_for_server.lock().unwrap().push(path.clone());

            let matched = routes
                .iter()
                .find(|(prefix, _, _)| path.starts_with(prefix.as_str()));
            let (status_line, body) = match matched {
                Some((_, status_line, body)) => (status_line.as_str(), body.as_str()),
                None => ("HTTP/1.1 404 Not Found", "{}"),
            };
            let response = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.flush().await;
        }
    });

    FakeServer {
        base_url,
        seen_paths,
    }
}

fn koios_at(base_url: String) -> KoiosGateway {
    let client = reqwest::Client::builder().build().expect("reqwest client");
    KoiosGateway::with_client(
        client,
        Network::Preprod,
        KoiosConfig {
            base_url: Some(base_url),
            api_key: None,
        },
    )
}

fn blockfrost_at(base_url: String) -> BlockfrostGateway {
    let client = reqwest::Client::builder().build().expect("reqwest client");
    BlockfrostGateway::with_client(
        client,
        Network::Preprod,
        base_url,
        "test-project-id".to_string().into(),
    )
}

// ---------------------------------------------------------------------------
// A chain, and how each provider tells of it.
// ---------------------------------------------------------------------------

/// The height the chain of every test here has come to.
const TIP: u64 = 600;

/// A transaction under label 309, with what a provider renders of its value.
#[derive(Clone)]
struct OnChain {
    tx: u32,
    height: u64,
    /// The value as Koios renders it, in JSON.
    koios: String,
    /// The value as Blockfrost renders it: the hex of the metadata map.
    blockfrost: String,
    /// Whether the provider can tell more of the transaction than that it exists.
    shown: bool,
}

impl OnChain {
    /// A transaction carrying `chunks`, which make up the bytes of a record.
    fn carrying(tx: u32, height: u64, chunks: &[&[u8]]) -> Self {
        let hex: Vec<String> = chunks
            .iter()
            .map(|chunk| format!("0x{}", hex::encode(chunk)))
            .collect();
        let mut map = vec![0xa1, 0x19, 0x01, 0x35, 0x80 + chunks.len() as u8];
        for chunk in chunks {
            map.extend([0x58, chunk.len() as u8]);
            map.extend(*chunk);
        }
        Self {
            tx,
            height,
            koios: serde_json::json!(hex).to_string(),
            blockfrost: hex::encode(map),
            shown: true,
        }
    }

    /// A transaction with a record of its own.
    fn record(tx: u32, height: u64) -> Self {
        Self::carrying(tx, height, &[&tx.to_be_bytes()])
    }

    /// A transaction with a bare number under the label.
    fn no_record(tx: u32, height: u64) -> Self {
        Self {
            koios: "42".to_string(),
            blockfrost: "a1190135182a".to_string(),
            ..Self::record(tx, height)
        }
    }

    fn hidden(self) -> Self {
        Self {
            shown: false,
            ..self
        }
    }
}

fn tx_hash(tx: u32) -> [u8; 32] {
    let mut hash = [0x11; 32];
    hash[..4].copy_from_slice(&tx.to_be_bytes());
    hash
}

fn block(height: u64) -> BlockInfo {
    let mut block_hash = [0xbb; 32];
    block_hash[..8].copy_from_slice(&height.to_be_bytes());
    BlockInfo {
        block_height: height,
        block_hash,
        block_time: chrono::DateTime::from_timestamp(1_700_000_000 + height as i64, 0)
            .expect("a time"),
    }
}

/// What a page is expected to hold of a transaction.
fn shown(tx: u32, height: u64, metadata_cbor: Option<&[u8]>) -> Label309Tx {
    Label309Tx {
        tx_hash: tx_hash(tx),
        block_height: height,
        block_time: block(height).block_time,
        metadata_cbor: metadata_cbor.map(<[u8]>::to_vec),
    }
}

/// The numbers of the transactions whose records a page holds.
fn txs(page: &Label309Page) -> Vec<u32> {
    let number = |record: &Label309Tx| {
        u32::from_be_bytes(record.tx_hash[..4].try_into().expect("four bytes"))
    };
    let records = page.txs.iter().filter(|tx| tx.metadata_cbor.is_some());
    records.map(number).collect()
}

/// The routes of a Koios instance that has read the chain up to `known`.
fn koios_routes(chain: &[OnChain], known: u64) -> Vec<Route> {
    let listed: Vec<serde_json::Value> = chain
        .iter()
        .take(KOIOS_LIST_LIMIT)
        .map(|tx| {
            serde_json::json!({
                "tx_hash": hex::encode(tx_hash(tx.tx)),
                "block_hash": hex::encode(block(tx.height).block_hash),
                "block_height": tx.height,
                "tx_timestamp": block(tx.height).block_time.timestamp(),
            })
        })
        .collect();
    let shown: Vec<String> = chain
        .iter()
        .filter(|tx| tx.shown)
        .map(|tx| {
            format!(
                r#"{{"tx_hash":"{}","metadata":{{"309":{}}}}}"#,
                hex::encode(tx_hash(tx.tx)),
                tx.koios
            )
        })
        .collect();
    let end = if known < TIP {
        "[]".to_string()
    } else {
        serde_json::json!([{
            "hash": hex::encode(block(TIP).block_hash),
            "block_time": block(TIP).block_time.timestamp(),
            "block_height": TIP,
        }])
        .to_string()
    };
    vec![
        route("/tx_by_metalabel", serde_json::json!(listed).to_string()),
        route("/tx_metadata", format!("[{}]", shown.join(","))),
        route(format!("/blocks?block_height=eq.{TIP}&"), end),
    ]
}

/// The routes of a Blockfrost instance that has read the chain up to `known`.
fn blockfrost_routes(chain: &[OnChain], known: u64) -> Vec<Route> {
    let mut routes = Vec::new();
    let newest_first: Vec<&OnChain> = chain.iter().rev().collect();
    let mut pages: Vec<&[&OnChain]> = newest_first.chunks(BLOCKFROST_SCAN_PAGE_SIZE).collect();
    pages.push(&[]);
    for (number, page) in pages.iter().enumerate() {
        let rows: Vec<serde_json::Value> = page
            .iter()
            .map(|tx| {
                serde_json::json!({
                    "tx_hash": hex::encode(tx_hash(tx.tx)),
                    "metadata": tx.blockfrost,
                })
            })
            .collect();
        routes.push(route(
            format!(
                "/metadata/txs/labels/309/cbor?order=desc&count={BLOCKFROST_SCAN_PAGE_SIZE}&page={}",
                number + 1
            ),
            serde_json::json!(rows).to_string(),
        ));
    }
    for tx in chain.iter().filter(|tx| tx.shown) {
        let hash = hex::encode(tx_hash(tx.tx));
        routes.push(route(
            format!("/txs/{hash}"),
            serde_json::json!({
                "hash": hash,
                "block": hex::encode(block(tx.height).block_hash),
                "block_height": tx.height,
                "block_time": block(tx.height).block_time.timestamp(),
            })
            .to_string(),
        ));
    }
    if known >= TIP {
        routes.push(route(
            format!("/blocks/{TIP}"),
            serde_json::json!({
                "hash": hex::encode(block(TIP).block_hash),
                "time": block(TIP).block_time.timestamp(),
                "height": TIP,
            })
            .to_string(),
        ));
    }
    routes
}

/// The page of the blocks above `after`, as each provider answers for it.
async fn pages(chain: &[OnChain], after: u64, max_records: usize) -> [Result<Label309Page>; 2] {
    let koios = spawn_router(koios_routes(chain, TIP)).await;
    let blockfrost = spawn_router(blockfrost_routes(chain, TIP)).await;
    [
        koios_at(koios.base_url)
            .fetch_label309_page(after, TIP, max_records)
            .await,
        blockfrost_at(blockfrost.base_url)
            .fetch_label309_page(after, TIP, max_records)
            .await,
    ]
}

/// The page both providers agree on.
async fn page(chain: &[OnChain], after: u64, max_records: usize) -> Label309Page {
    let [koios, blockfrost] = pages(chain, after, max_records).await;
    let koios = koios.expect("the page of Koios");
    assert_eq!(blockfrost.expect("the page of Blockfrost"), koios);
    koios
}

// ---------------------------------------------------------------------------
// A page of the forward scan
// ---------------------------------------------------------------------------

/// A page holds every record of the blocks asked for, in order and with the chunks put
/// together, and names what is no record. It ends at the last of the blocks, by its hash.
#[tokio::test]
async fn a_page_holds_the_records_of_the_blocks_asked_for() {
    let chain = [
        OnChain::record(1, 400),
        OnChain::carrying(2, 500, &[&[0xee; 64], &[0xa1, 0x01], &[0x18, 0x2a]]),
        OnChain::no_record(3, 500),
        OnChain::record(4, TIP),
        OnChain::record(5, TIP + 1),
    ];

    let page = page(&chain, 400, 200).await;

    let mut long = vec![0xee; 64];
    long.extend([0xa1, 0x01, 0x18, 0x2a]);
    assert_eq!(
        page,
        Label309Page {
            txs: vec![
                shown(2, 500, Some(&long)),
                shown(3, 500, None),
                shown(4, TIP, Some(&4_u32.to_be_bytes())),
            ],
            through: block(TIP),
        }
    );
}

/// Blocks without a single record are passed all the same.
#[tokio::test]
async fn a_page_without_records_ends_where_it_was_to() {
    for chain in [vec![], vec![OnChain::record(1, 400)]] {
        let page = page(&chain, 400, 200).await;
        assert_eq!((page.txs, page.through), (vec![], block(TIP)));
    }
}

/// A page is cut between two blocks and never within one, and holds at least one block.
#[tokio::test]
async fn a_page_is_cut_between_blocks() {
    let chain = [(1, 500), (2, 501), (3, 501), (4, 501), (5, 502)]
        .map(|(tx, height)| OnChain::record(tx, height));

    for (after, max_records, held, end) in [
        (0, 1, vec![1], 500),
        (0, 3, vec![1], 500),
        (0, 4, vec![1, 2, 3, 4], 501),
        (0, 5, vec![1, 2, 3, 4, 5], TIP),
        (500, 2, vec![2, 3, 4], 501),
        (501, 2, vec![5], TIP),
    ] {
        let page = page(&chain, after, max_records).await;
        assert_eq!(txs(&page), held, "after {after}, at most {max_records}");
        assert_eq!(page.through, block(end));
    }
}

/// The scan lists the label and looks up what is listed. It asks for one block, the last,
/// and never walks them.
#[tokio::test]
async fn a_page_does_not_walk_the_blocks() {
    let chain = [OnChain::record(1, 400), OnChain::record(2, 500)];

    let koios = spawn_router(koios_routes(&chain, TIP)).await;
    koios_at(koios.base_url.clone())
        .fetch_label309_page(300, TIP, 200)
        .await
        .expect("a page");
    let paths = koios.seen_paths();
    assert_eq!(paths.len(), 3, "{paths:?}");
    assert!(
        paths[1].contains("_after_block_height=300&block_height=lte.600&order=block_height.asc"),
        "{paths:?}"
    );

    let blockfrost = spawn_router(blockfrost_routes(&chain, TIP)).await;
    blockfrost_at(blockfrost.base_url.clone())
        .fetch_label309_page(300, TIP, 200)
        .await
        .expect("a page");
    assert_eq!(blockfrost.count_paths_with_prefix("/blocks"), 1);
    assert_eq!(blockfrost.count_paths_with_prefix("/txs/"), 2);
    assert_eq!(blockfrost.seen_paths().len(), 4);
}

/// A long listing comes in several answers from Blockfrost.
#[tokio::test]
async fn a_listing_of_several_answers_is_read_to_its_end() {
    let chain: Vec<OnChain> = (0..250)
        .map(|tx| OnChain::record(tx, 300 + u64::from(tx)))
        .collect();

    let page = page(&chain, 310, 1000).await;

    assert_eq!(txs(&page), (11..250).collect::<Vec<u32>>());
    assert_eq!(page.through, block(TIP));
}

/// A rollback between two answers moves the rest of the listing up. What it moved from an
/// answer that was to come into one that has been read would be missed for good.
#[tokio::test]
async fn a_listing_that_moves_while_it_is_read_is_read_again() {
    use axum::extract::{Path, Query, State};
    use axum::http::StatusCode;
    use axum::routing::get;
    type Shared = Arc<Mutex<Vec<OnChain>>>;

    async fn list(
        State(chain): State<Shared>,
        Query(query): Query<std::collections::HashMap<String, String>>,
    ) -> axum::Json<serde_json::Value> {
        let page: usize = query["page"].parse().expect("a page");
        let mut chain = chain.lock().unwrap();
        if page == 2 && chain.len() == 150 {
            chain.pop();
        }
        let rows = chain
            .iter()
            .rev()
            .skip((page - 1) * BLOCKFROST_SCAN_PAGE_SIZE);
        let rows = rows.take(BLOCKFROST_SCAN_PAGE_SIZE).map(
            |tx| serde_json::json!({ "tx_hash": hex::encode(tx_hash(tx.tx)), "metadata": tx.blockfrost }),
        );
        axum::Json(rows.collect())
    }
    async fn show(
        State(chain): State<Shared>,
        Path(hash): Path<String>,
    ) -> std::result::Result<axum::Json<serde_json::Value>, StatusCode> {
        let chain = chain.lock().unwrap();
        let tx = chain.iter().find(|tx| hex::encode(tx_hash(tx.tx)) == hash);
        let block = block(tx.ok_or(StatusCode::NOT_FOUND)?.height);
        Ok(axum::Json(serde_json::json!({
            "hash": hash,
            "block": hex::encode(block.block_hash),
            "block_height": block.block_height,
            "block_time": block.block_time.timestamp(),
        })))
    }
    async fn end() -> axum::Json<serde_json::Value> {
        axum::Json(serde_json::json!({
            "hash": hex::encode(block(TIP).block_hash),
            "time": block(TIP).block_time.timestamp(),
            "height": TIP,
        }))
    }

    let chain: Vec<OnChain> = (0..150)
        .map(|tx| OnChain::record(tx, 300 + u64::from(tx)))
        .collect();
    let app = axum::Router::new()
        .route("/metadata/txs/labels/309/cbor", get(list))
        .route("/txs/{hash}", get(show))
        .route("/blocks/{height}", get(end))
        .with_state(Arc::new(Mutex::new(chain)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let egress = ChainEgress::unlimited(Network::Preprod);
    let blockfrost = blockfrost_at(format!("http://{}", listener.local_addr().unwrap()))
        .with_egress(egress.provider(ProviderKind::Blockfrost));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let err = blockfrost
        .fetch_label309_page(299, TIP, 1000)
        .await
        .expect_err("one of the transactions was not seen");
    assert!(is_transient_chain_error(&err), "{err}");
    let page = blockfrost
        .fetch_label309_page(299, TIP, 1000)
        .await
        .expect("nothing moves now");
    assert_eq!(txs(&page), (0..149).collect::<Vec<u32>>());
}

/// Koios answers a listing with so many rows at the most, and where it stops is no end of a
/// block.
#[tokio::test]
async fn a_full_listing_of_koios_ends_below_its_last_block() {
    let listing = |first_block: usize| {
        (0..KOIOS_LIST_LIMIT + 1).map(move |tx| {
            let height = if tx < first_block { 500 } else { 501 };
            OnChain::record(tx as u32, height)
        })
    };

    let chain: Vec<OnChain> = listing(20).collect();
    let koios = spawn_router(koios_routes(&chain, TIP)).await;
    let page = koios_at(koios.base_url)
        .fetch_label309_page(0, TIP, 5000)
        .await
        .expect("the whole block");
    assert_eq!((page.txs.len(), page.through), (20, block(500)));

    let chain: Vec<OnChain> = listing(5000).collect();
    let koios = spawn_router(koios_routes(&chain, TIP)).await;
    koios_at(koios.base_url)
        .fetch_label309_page(0, TIP, 5000)
        .await
        .expect_err("not even one whole block");
}

// ---------------------------------------------------------------------------
// A provider that cannot vouch for the blocks
// ---------------------------------------------------------------------------

/// A provider that has not come to the last block asked for says so, whatever it lists.
/// Its answer would let the scan pass blocks nobody has looked into.
#[tokio::test]
async fn a_provider_that_lags_has_no_page() {
    let chain = [OnChain::record(1, 500)];
    let koios = spawn_router(koios_routes(&chain, TIP - 1)).await;
    let blockfrost = spawn_router(blockfrost_routes(&chain, TIP - 1)).await;

    for lagging in [
        koios_at(koios.base_url)
            .fetch_label309_page(0, TIP, 200)
            .await,
        blockfrost_at(blockfrost.base_url)
            .fetch_label309_page(0, TIP, 200)
            .await,
    ] {
        let error = lagging.expect_err("the provider lags");
        assert!(is_transient_chain_error(&error), "{error}");
    }
}

/// A transaction that is listed and cannot be shown ends the page below its block. With
/// nothing below it there is no page, and another provider is to be asked.
#[tokio::test]
async fn a_page_ends_below_a_transaction_that_is_not_shown() {
    let chain = [
        OnChain::record(1, 500),
        OnChain::record(2, 501),
        OnChain::record(3, 502),
        OnChain::record(4, 502).hidden(),
        OnChain::record(5, 503),
    ];

    for page in pages(&chain, 0, 200).await {
        let page = page.expect("the blocks below");
        assert!(page.through.block_height < 502);
        assert_eq!(page.through, block(page.through.block_height));
        assert!(!txs(&page).is_empty());
    }
    for (after, chain) in [(501, &chain[..]), (0, &[OnChain::record(6, 500).hidden()])] {
        for page in pages(chain, after, 200).await {
            let error = page.expect_err("nothing below it");
            assert!(is_transient_chain_error(&error), "{error}");
        }
    }
}

/// What a transaction that is not shown stands above is not touched by it, even when the
/// provider does not say how high it is.
#[tokio::test]
async fn an_unreadable_transaction_above_the_blocks_asked_for_is_no_matter() {
    let chain = [
        OnChain::record(1, 500),
        OnChain::record(2, TIP + 1),
        OnChain::record(3, TIP + 2).hidden(),
    ];

    for page in pages(&chain, 0, 200).await {
        let page = page.expect("the blocks asked for");
        assert_eq!((txs(&page), page.through), (vec![1], block(TIP)));
    }
}

/// A row that does not say which transaction it is about stands for a record, so the
/// listing is not to be used.
#[tokio::test]
async fn an_unreadable_row_fails_the_listing() {
    let good = serde_json::json!({
        "tx_hash": "11".repeat(32),
        "block_hash": "aa".repeat(32),
        "block_height": 500,
        "tx_timestamp": 1_700_000_000_u64,
    });
    let mut bad = good.clone();
    bad["tx_hash"] = "not-a-hash".into();
    let mut routes = koios_routes(&[], TIP);
    routes[0] = route(
        "/tx_by_metalabel",
        serde_json::json!([good, bad]).to_string(),
    );
    let server = spawn_router(routes).await;

    let error = koios_at(server.base_url)
        .fetch_label309_page(0, TIP, 200)
        .await
        .expect_err("a record would be lost");

    assert_eq!(
        classify_chain_error(&error),
        Some(ChainErrorClass::BadResponse)
    );
}

/// An HTTP failure, a 404 among them, says nothing of what is on the chain.
#[tokio::test]
async fn an_http_failure_is_not_an_empty_listing() {
    for (status_line, status) in [
        ("HTTP/1.1 404 Not Found", 404),
        ("HTTP/1.1 503 Service Unavailable", 503),
    ] {
        let mut koios = koios_routes(&[], TIP);
        koios[0] = route_status("/tx_by_metalabel", status_line, "{}");
        let koios = spawn_router(koios).await;
        let mut blockfrost = blockfrost_routes(&[], TIP);
        blockfrost[0] = route_status("/metadata/txs/labels", status_line, "{}");
        let blockfrost = spawn_router(blockfrost).await;

        for page in [
            koios_at(koios.base_url)
                .fetch_label309_page(0, TIP, 200)
                .await,
            blockfrost_at(blockfrost.base_url)
                .fetch_label309_page(0, TIP, 200)
                .await,
        ] {
            let error = page.expect_err("no listing");
            assert!(is_transient_chain_error(&error), "HTTP {status}: {error}");
        }
    }
}

/// The ledger caps every metadata chunk at 64 bytes, so a longer one is corrupt provider
/// output. Passing the transaction for no record would lose it.
#[tokio::test]
async fn a_chunk_over_the_ledger_cap_is_corrupt_provider_output() {
    let chain = [OnChain::carrying(1, 500, &[&[0xee; 65]])];

    for page in pages(&chain, 0, 200).await {
        let error = page.expect_err("no chain carries this");
        assert_eq!(
            classify_chain_error(&error),
            Some(ChainErrorClass::CorruptProvider)
        );
    }
}

/// Anyone can put a deeply nested value under label 309. It is no record, and what it came
/// with is read as usual, so it cannot hold the scan.
#[tokio::test]
async fn a_value_nested_deeper_than_the_json_parser_allows_is_no_record() {
    let deep = OnChain {
        koios: format!("{}{}", "[".repeat(5_000), "]".repeat(5_000)),
        ..OnChain::no_record(1, 500)
    };
    let chain = [deep, OnChain::record(2, 500)];

    let page = page(&chain, 0, 200).await;

    assert_eq!((txs(&page), page.txs.len()), (vec![2], 2));
    assert_eq!(page.through, block(TIP));
}

// ---------------------------------------------------------------------------
// Submit-path error classification through the FULL HTTP path.
//
// The submit paths read the error body off a real HTTP response and classify it.
// These drive `submit_tx` over the loopback server with real 400 bodies, so the
// status-read + body-inspection + classification all run end to end — not a
// pre-classified enum. A generic provider/proxy 400 must NOT become a NodeReject
// (it stays transient → failover, never a permanent-fail+refund of a valid tx); a
// real verbatim node ledger-reject body must become a NodeReject.
// ---------------------------------------------------------------------------

/// A bare signed-tx body the submit echoes back to the server; the content does
/// not matter because the server is scripted to reject by status.
fn dummy_signed_tx() -> Vec<u8> {
    vec![0x84, 0xa0, 0xa0, 0xf5, 0xf6]
}

#[tokio::test]
async fn koios_submit_generic_400_body_is_transient_failover_not_a_node_reject() {
    // A misconfigured Koios/proxy returns HTTP 400 with a GENERIC JSON envelope
    // (the shape a routing/auth error carries). The submit path must classify this
    // as a transient HTTP failure — so the failover wrapper retries the secondary —
    // NEVER a deterministic node reject that would permanently fail and auto-refund
    // a valid, never-broadcast transaction.
    let server = spawn_router(vec![route_status(
        "/submittx",
        "HTTP/1.1 400 Bad Request",
        "{\"error\":\"Bad Request\",\"message\":\"route not found\"}",
    )])
    .await;

    let err = koios_at(server.base_url)
        .submit_tx(&dummy_signed_tx())
        .await
        .expect_err("a generic 400 must surface as an error, not a success");
    assert_eq!(
        classify_chain_error(&err),
        Some(ChainErrorClass::Http { status: 400 }),
        "a generic 400 envelope is a transient provider failure, not a ledger reject"
    );
    assert!(is_transient_chain_error(&err), "it must fail over");
    assert!(
        !is_deterministic_node_reject(&err),
        "it must NEVER permanently-fail+refund a valid tx"
    );
}

#[tokio::test]
async fn koios_submit_real_ledger_reject_body_is_a_node_reject() {
    // Koios proxies cardano-submit-api, which relays the node's structured
    // submit-validation error verbatim on a real ledger reject. The submit path
    // must classify this as a deterministic NodeReject (no node can accept it).
    let ledger_body = "{\"tag\":\"TxSubmitFail\",\"contents\":{\"tag\":\
        \"TxCmdTxSubmitValidationError\",\"contents\":{\"tag\":\
        \"TxValidationErrorInCardanoMode\",\"contents\":{\"kind\":\
        \"ShelleyTxValidationError\",\"error\":[\"ApplyTxError [UtxoFailure ...]\"]}}}}";
    let server = spawn_router(vec![route_status(
        "/submittx",
        "HTTP/1.1 400 Bad Request",
        ledger_body,
    )])
    .await;

    let err = koios_at(server.base_url)
        .submit_tx(&dummy_signed_tx())
        .await
        .expect_err("a ledger reject must surface as an error");
    assert_eq!(
        classify_chain_error(&err),
        Some(ChainErrorClass::NodeReject { status: 400 }),
        "a verbatim node ledger-reject body is a deterministic node reject"
    );
    assert!(is_deterministic_node_reject(&err));
    assert!(
        !is_transient_chain_error(&err),
        "a proven ledger reject must not fail over"
    );
}

#[tokio::test]
async fn blockfrost_submit_generic_400_body_is_transient_failover_not_a_node_reject() {
    // Blockfrost's own routing/auth errors carry a generic `{status_code,error,
    // message}` envelope. A 400 of that shape must stay transient → failover.
    let server = spawn_router(vec![route_status(
        "/tx/submit",
        "HTTP/1.1 400 Bad Request",
        "{\"status_code\":400,\"error\":\"Bad Request\",\"message\":\"Invalid request\"}",
    )])
    .await;

    let err = blockfrost_at(server.base_url)
        .submit_tx(&dummy_signed_tx())
        .await
        .expect_err("a generic 400 must surface as an error");
    assert_eq!(
        classify_chain_error(&err),
        Some(ChainErrorClass::Http { status: 400 }),
        "a generic Blockfrost 400 envelope is transient, not a ledger reject"
    );
    assert!(is_transient_chain_error(&err));
    assert!(!is_deterministic_node_reject(&err));
}

#[tokio::test]
async fn blockfrost_submit_real_ledger_reject_body_is_a_node_reject() {
    // Blockfrost relays the node's reject as a `transaction submit error
    // ShelleyTxValidationError ... (ApplyTxError [...])` string on a real reject.
    let ledger_body = "transaction submit error ShelleyTxValidationError \
        ShelleyBasedEraBabbage (ApplyTxError [UtxoFailure (FeeTooSmallUTxO ...)])";
    let server = spawn_router(vec![route_status(
        "/tx/submit",
        "HTTP/1.1 400 Bad Request",
        ledger_body,
    )])
    .await;

    let err = blockfrost_at(server.base_url)
        .submit_tx(&dummy_signed_tx())
        .await
        .expect_err("a ledger reject must surface as an error");
    assert_eq!(
        classify_chain_error(&err),
        Some(ChainErrorClass::NodeReject { status: 400 }),
        "a verbatim Blockfrost node ledger-reject string is a deterministic node reject"
    );
    assert!(is_deterministic_node_reject(&err));
    assert!(!is_transient_chain_error(&err));
}

#[tokio::test]
async fn submit_provider_misconfig_404_is_transient_failover_regardless_of_body() {
    // A provider-side 404 (routing/auth misconfig) is transient → failover, even if
    // the body happens to look like a ledger reject: only a 400/422 can carry a real
    // ledger verdict, so a 404 is always a provider failure.
    let server = spawn_router(vec![route_status(
        "/submittx",
        "HTTP/1.1 404 Not Found",
        "ApplyTxError this body is ignored on a 404",
    )])
    .await;

    let err = koios_at(server.base_url)
        .submit_tx(&dummy_signed_tx())
        .await
        .expect_err("a 404 must surface as an error");
    assert_eq!(
        classify_chain_error(&err),
        Some(ChainErrorClass::Http { status: 404 }),
        "a 404 is a provider-side failure, never a ledger reject"
    );
    assert!(is_transient_chain_error(&err));
    assert!(!is_deterministic_node_reject(&err));
}
