//! The Turbo backend against a scripted upload service: what each of its answers means,
//! and what the backend puts on the wire.

use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ans104::{Ans104Signer, ArweaveJwkSigner, SignedEnvelope, Tag};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use gateway_core::storage::{
    AuthorizedFunding, DataItemStatus, StorageBackendExt, StorageError, StorageReceipt,
    TurboBackend,
};
use rust_decimal::Decimal;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

/// The throwaway Arweave JWK the data items are signed with.
const TEST_JWK_JSON: &str = include_str!("../../ans104/tests/vectors/test-jwk.json");

/// One scripted answer: a status and a body.
type Answer = (u16, &'static str);

const HELD: Answer = (200, r#"{"status":"CONFIRMED","info":"pending"}"#);
const NOT_HELD: Answer = (404, "TX doesn't exist");

/// The upload service. It answers an upload and a status question as scripted, whatever
/// it was sent.
struct Service {
    upload: Answer,
    status: Answer,
    /// The items the status question was asked about.
    asked: Mutex<Vec<String>>,
}

fn answer((status, body): Answer) -> Response {
    (StatusCode::from_u16(status).expect("a status"), body).into_response()
}

async fn take_upload(State(service): State<Arc<Service>>, _body: Bytes) -> Response {
    answer(service.upload)
}

async fn tell_status(State(service): State<Arc<Service>>, Path(id): Path<String>) -> Response {
    service.asked.lock().expect("asked").push(id);
    answer(service.status)
}

/// Start a service on its own port and return a backend that talks to it.
async fn serve(router: Router) -> TurboBackend {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, router).await.expect("serve") });
    backend_at(&format!("http://{addr}"))
}

fn backend_at(upload_url: &str) -> TurboBackend {
    // Uploading and asking for a status never touch the database.
    let pool = sqlx::PgPool::connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("a lazy pool");
    TurboBackend::new(pool, upload_url, Decimal::ZERO, Duration::from_secs(2))
}

async fn scripted(upload: Answer, status: Answer) -> (TurboBackend, Arc<Service>) {
    let service = Arc::new(Service {
        upload,
        status,
        asked: Mutex::default(),
    });
    let router = Router::new()
        .route("/v1/tx/arweave", post(take_upload))
        .route("/v1/tx/{id}/status", get(tell_status))
        .with_state(service.clone());
    (serve(router).await, service)
}

fn funding() -> AuthorizedFunding {
    AuthorizedFunding::for_tests(Uuid::now_v7(), "the-funding-address".to_string())
}

/// A data item signed once over `payload`, with the staged file it is sent from.
struct Item {
    envelope: SignedEnvelope,
    owner: Vec<u8>,
    staged: tempfile::NamedTempFile,
}

impl Item {
    fn signed_over(payload: &[u8]) -> Self {
        let signer = ArweaveJwkSigner::from_jwk_json(TEST_JWK_JSON).expect("jwk");
        let mut staged = tempfile::NamedTempFile::new().expect("temp file");
        staged.write_all(payload).expect("write staged");
        let envelope = ans104::sign_streaming(
            &signer,
            None,
            None,
            &[Tag::new("Content-Type", "application/octet-stream")],
            &mut std::io::Cursor::new(payload),
            payload.len() as u64,
        )
        .expect("sign");
        Self {
            envelope,
            owner: signer.owner(),
            staged,
        }
    }

    /// An item of `payload_len` patterned bytes. Its signature is not over them, which no
    /// scripted service checks.
    fn of_size(payload_len: usize) -> Self {
        let mut item = Self::signed_over(b"");
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        item.staged.write_all(&payload).expect("write staged");
        item
    }

    /// The bytes the item is on the wire.
    fn wire(&self) -> Vec<u8> {
        let mut wire = ans104::reconstruct_prefix(&self.envelope, &self.owner).expect("prefix");
        wire.extend(std::fs::read(self.staged.path()).expect("read staged"));
        wire
    }

    async fn upload_to(&self, backend: &TurboBackend) -> Result<StorageReceipt, StorageError> {
        backend
            .upload(&funding(), &self.envelope, &self.owner, self.staged.path())
            .await
    }
}

/// A verdict on the item is final. Anything about the service or the way to it is not: the
/// same bytes may be taken later, or may even be stored already.
#[tokio::test]
async fn only_a_verdict_on_the_item_is_a_final_refusal() {
    let item = Item::signed_over(b"some content");
    for (status, body) in [
        (400, "Invalid Data Item!"),
        (413, "<html>413 Request Entity Too Large</html>"),
        (415, "no"),
        (422, "no"),
    ] {
        let (backend, _) = scripted((status, body), NOT_HELD).await;
        match item.upload_to(&backend).await {
            Err(StorageError::Rejected(detail)) => {
                assert!(detail.contains(body), "{status} keeps the reason: {detail}");
            }
            other => panic!("{status} is final, got {other:?}"),
        }
    }
    for status in [401, 403, 404, 408, 409, 425, 429, 500, 502, 503, 504] {
        let (backend, _) = scripted((status, "no"), NOT_HELD).await;
        let outcome = item.upload_to(&backend).await;
        assert!(
            matches!(outcome, Err(StorageError::Unavailable(_))),
            "{status} is not final, got {outcome:?}"
        );
    }
    let (backend, _) = scripted((402, "Insufficient balance"), NOT_HELD).await;
    let outcome = item.upload_to(&backend).await;
    assert!(matches!(outcome, Err(StorageError::InsufficientCredit)));
}

/// The service answers a second copy of an item it has with a 202 that names no item. The
/// upload is stored then, if the service confirms holding this very item.
#[tokio::test]
async fn an_item_sent_before_counts_as_stored_once_the_service_confirms_it() {
    let item = Item::signed_over(b"sent twice");
    let known = (202, "Data Item Exists");

    let (backend, service) = scripted(known, HELD).await;
    let receipt = item.upload_to(&backend).await.expect("stored");
    assert_eq!(receipt.data_item_id, item.envelope.id_b64url);
    assert_eq!(receipt.uri, format!("ar://{}", item.envelope.id_b64url));
    assert_eq!(
        *service.asked.lock().expect("asked"),
        [item.envelope.id_b64url.as_str()]
    );

    let (backend, _) = scripted(known, NOT_HELD).await;
    let outcome = item.upload_to(&backend).await;
    assert!(
        matches!(outcome, Err(StorageError::Unavailable(_))),
        "got {outcome:?}"
    );
}

/// Whether the provider holds an item decides between a charge and a refund, so only a
/// plain yes or no from the provider itself is taken as one.
#[tokio::test]
async fn the_upload_service_says_whether_it_holds_an_item() {
    let cases = [
        (HELD, DataItemStatus::Present),
        ((200, r#"{"status":"FINALIZED"}"#), DataItemStatus::Present),
        (NOT_HELD, DataItemStatus::Absent),
        ((200, r#"{"status":"FAILED"}"#), DataItemStatus::Unavailable),
        (
            (200, "<html>a web page</html>"),
            DataItemStatus::Unavailable,
        ),
        (
            (202, r#"{"status":"CONFIRMED"}"#),
            DataItemStatus::Unavailable,
        ),
        ((429, "slow down"), DataItemStatus::Unavailable),
        ((500, "oops"), DataItemStatus::Unavailable),
    ];
    for (reply, expected) in cases {
        let (backend, _) = scripted((500, ""), reply).await;
        let status = backend.lookup_data_item(&funding(), "an-item").await;
        assert_eq!(status.expect("a status"), expected, "{reply:?}");
    }
    let nobody = backend_at("http://127.0.0.1:1");
    let status = nobody.lookup_data_item(&funding(), "an-item").await;
    assert_eq!(status.expect("a status"), DataItemStatus::Unavailable);
}

/// A service that takes the item and then says nothing is given up on. The bytes may be
/// stored, so that is not a refusal.
#[tokio::test]
async fn a_silent_service_is_given_up_on_without_a_verdict() {
    async fn never(_body: Bytes) -> Json<()> {
        std::future::pending().await
    }
    let backend = serve(Router::new().route("/v1/tx/arweave", post(never))).await;
    let item = Item::signed_over(b"content");
    let outcome = tokio::time::timeout(Duration::from_secs(20), item.upload_to(&backend))
        .await
        .expect("the upload ends");
    assert!(
        matches!(outcome, Err(StorageError::Unavailable(_))),
        "got {outcome:?}"
    );
}

/// The length goes ahead of the content, so a service that takes no more than so much can
/// refuse a file before it is sent.
#[tokio::test]
async fn the_length_of_an_item_is_declared() {
    let item = Item::signed_over(b"some content");
    let expected = item.wire().len();
    let declared = Arc::new(Mutex::new(None));
    let seen = declared.clone();
    let take = move |headers: HeaderMap, _body: Bytes| async move {
        *seen.lock().expect("seen") = Some(headers);
        StatusCode::BAD_GATEWAY
    };
    let backend = serve(Router::new().route("/v1/tx/arweave", post(take))).await;
    item.upload_to(&backend).await.expect_err("scripted");
    let headers = declared
        .lock()
        .expect("declared")
        .take()
        .expect("a request");
    assert_eq!(headers[header::CONTENT_LENGTH], expected.to_string());
    assert!(!headers.contains_key(header::TRANSFER_ENCODING));
}

// ---------------------------------------------------------------------------
// How long a send may take.
// ---------------------------------------------------------------------------

/// Serve one connection by hand, so the pace at which it is read is the test's.
async fn serve_by_hand<F>(serve: impl FnOnce(TcpStream) -> F + Send + 'static) -> TurboBackend
where
    F: std::future::Future<Output = ()> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("a connection");
        serve(socket).await;
    });
    backend_at(&format!("http://{addr}"))
}

/// A large file over a slow link takes longer than any fixed limit. As long as it moves,
/// it goes on.
#[tokio::test]
async fn a_slow_send_that_keeps_moving_is_not_cut_off() {
    let item = Item::of_size(24 * 1024 * 1024);
    let body_len = item.wire().len();
    let backend = serve_by_hand(move |mut socket| async move {
        let mut taken = 0;
        let mut buf = vec![0u8; 1024 * 1024];
        while taken < body_len {
            // Five seconds in all, past the two the backend waits for a sign of life.
            tokio::time::sleep(Duration::from_millis(200)).await;
            let mut filled = 0;
            while filled < buf.len() && taken < body_len {
                let n = socket.read(&mut buf[filled..]).await.expect("read");
                assert!(n > 0, "the backend hung up after {taken} bytes");
                filled += n;
                taken += n;
            }
        }
        let refused = b"HTTP/1.1 400 Bad Request\r\ncontent-length: 4\r\n\r\ntook";
        socket.write_all(refused).await.expect("answer");
    })
    .await;
    match item.upload_to(&backend).await {
        Err(StorageError::Rejected(detail)) => assert!(detail.ends_with("took"), "{detail}"),
        other => panic!("the send was cut off: {other:?}"),
    }
}

/// A service that stops reading in the middle of a file is given up on.
#[tokio::test]
async fn a_send_that_stops_moving_is_given_up_on() {
    let item = Item::of_size(24 * 1024 * 1024);
    let backend = serve_by_hand(|mut socket| async move {
        let mut buf = vec![0u8; 1024 * 1024];
        socket.read_exact(&mut buf).await.expect("read");
        std::future::pending::<()>().await;
    })
    .await;
    let outcome = tokio::time::timeout(Duration::from_secs(20), item.upload_to(&backend))
        .await
        .expect("the upload ends");
    assert!(
        matches!(outcome, Err(StorageError::Unavailable(_))),
        "got {outcome:?}"
    );
}

/// The status of an answer is the verdict, also when the rest of the answer never comes.
#[tokio::test]
async fn a_refusal_that_breaks_off_is_still_a_refusal() {
    let item = Item::signed_over(b"refused");
    let body_len = item.wire().len();
    let backend = serve_by_hand(move |mut socket| async move {
        let mut taken = Vec::new();
        while taken.len() < body_len {
            socket.read_buf(&mut taken).await.expect("read");
        }
        let head = b"HTTP/1.1 413 Payload Too Large\r\ncontent-length: 100\r\n\r\n";
        socket.write_all(head).await.expect("answer");
        std::future::pending::<()>().await;
    })
    .await;
    match item.upload_to(&backend).await {
        Err(StorageError::Rejected(detail)) => assert!(detail.contains("413"), "{detail}"),
        other => panic!("not taken for a refusal: {other:?}"),
    }
}

/// A disk that no longer answers holds an upload up no longer than a silent service does.
/// Opening a pipe nobody writes to never ends.
#[tokio::test]
async fn a_file_that_cannot_be_opened_in_time_is_given_up_on() {
    let item = Item::signed_over(b"");
    let dir = tempfile::tempdir().expect("temp dir");
    let pipe = dir.path().join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.expect("mkfifo").success());
    let (backend, _service) = scripted((200, "{}"), NOT_HELD).await;
    let funding = funding();
    let sending = backend.upload(&funding, &item.envelope, &item.owner, &pipe);
    let outcome = tokio::time::timeout(Duration::from_secs(10), sending).await;
    // Let the thread that is opening it go, or the test never ends.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&pipe)
        .expect("open the other end");
    assert!(
        matches!(outcome, Ok(Err(StorageError::Unavailable(_)))),
        "got {outcome:?}"
    );
}

// ---------------------------------------------------------------------------
// Large items, sent in parts.
// ---------------------------------------------------------------------------

/// An upload service that takes an item in parts.
struct PartsService {
    /// How it answers the first tries of the part at an offset; it takes the later ones.
    refusals: Mutex<BTreeMap<usize, VecDeque<Answer>>>,
    /// What it says about the assembly, one answer after another. The last one stays.
    assembly: Mutex<VecDeque<(u16, String)>>,
    parts: Mutex<BTreeMap<usize, Bytes>>,
    /// The tries of every part, by offset.
    tries: Mutex<Vec<usize>>,
    finalized: Mutex<bool>,
}

/// The part size this service settles on, whatever it is asked for.
const SERVICE_PART_BYTES: usize = 10 * 1024 * 1024;

async fn open(headers: HeaderMap) -> Response {
    assert_eq!(headers["x-chunking-version"], "2");
    let opened = serde_json::json!({
        "id": "an-upload", "min": 5_242_880, "max": 524_288_000, "chunkSize": SERVICE_PART_BYTES,
    });
    Json(opened).into_response()
}

async fn take_part(
    State(service): State<Arc<PartsService>>,
    Path(offset): Path<usize>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    assert_eq!(headers["x-chunking-version"], "2");
    assert_eq!(headers[header::CONTENT_LENGTH], body.len().to_string());
    service.tries.lock().expect("tries").push(offset);
    let mut refusals = service.refusals.lock().expect("refusals");
    if let Some(refusal) = refusals.get_mut(&offset).and_then(VecDeque::pop_front) {
        return answer(refusal);
    }
    service.parts.lock().expect("parts").insert(offset, body);
    StatusCode::OK.into_response()
}

async fn finalize(State(service): State<Arc<PartsService>>) -> StatusCode {
    *service.finalized.lock().expect("finalized") = true;
    StatusCode::ACCEPTED
}

async fn tell_assembly(State(service): State<Arc<PartsService>>) -> Response {
    assert!(*service.finalized.lock().expect("finalized"));
    let mut script = service.assembly.lock().expect("assembly");
    let (status, body) = script.front().cloned().expect("an answer");
    if script.len() > 1 {
        script.pop_front();
    }
    (StatusCode::from_u16(status).expect("a status"), body).into_response()
}

async fn parts_service(
    refusals: &[(usize, Answer)],
    assembly: Vec<(u16, String)>,
) -> (TurboBackend, Arc<PartsService>) {
    let mut by_offset = BTreeMap::<usize, VecDeque<Answer>>::new();
    for (offset, refusal) in refusals {
        by_offset.entry(*offset).or_default().push_back(*refusal);
    }
    let service = Arc::new(PartsService {
        refusals: Mutex::new(by_offset),
        assembly: Mutex::new(assembly.into()),
        parts: Mutex::default(),
        tries: Mutex::default(),
        finalized: Mutex::default(),
    });
    // The whole item in one request is a 404 here.
    let router = Router::new()
        .route("/v1/chunks/arweave/-1/-1", get(open))
        .route("/v1/chunks/arweave/an-upload/{offset}", post(take_part))
        .route("/v1/chunks/arweave/an-upload/finalize", post(finalize))
        .route("/v1/chunks/arweave/an-upload/status", get(tell_assembly))
        .layer(axum::extract::DefaultBodyLimit::disable())
        .with_state(service.clone());
    (serve(router).await, service)
}

/// Larger than what goes in one request.
const LARGE: usize = 33 * 1024 * 1024;

fn assembly(status: &str) -> (u16, String) {
    (200, serde_json::json!({ "status": status }).to_string())
}

/// The service puts the parts of a large item together to the very item that was signed,
/// and a part that failed is the only one sent again.
#[tokio::test]
async fn a_large_item_is_sent_in_parts() {
    let item = Item::of_size(LARGE);
    let id = item.envelope.id_b64url.clone();
    let finalized = serde_json::json!({ "status": "FINALIZED", "receipt": { "id": id } });
    let (backend, service) = parts_service(
        &[(SERVICE_PART_BYTES, (503, "Internal server error"))],
        vec![
            (404, "Multi-part upload not found".into()),
            (200, finalized.to_string()),
        ],
    )
    .await;

    let receipt = item.upload_to(&backend).await.expect("stored");
    assert_eq!(receipt.data_item_id, id);
    assert_eq!(receipt.uri, format!("ar://{id}"));

    let parts = service.parts.lock().expect("parts");
    let mut assembled = Vec::new();
    for (offset, part) in parts.iter() {
        assert_eq!(*offset, assembled.len(), "the parts leave no gap");
        assembled.extend_from_slice(part);
    }
    assert!(assembled == item.wire(), "the assembled item differs");
    let mut tries = service.tries.lock().expect("tries").clone();
    tries.sort_unstable();
    let part = SERVICE_PART_BYTES;
    assert_eq!(tries, [0, part, part, 2 * part, 3 * part]);
}

/// What the service says of the assembled item decides like its answer to a small one.
#[tokio::test]
async fn the_service_judges_an_assembled_item() {
    let item = Item::of_size(LARGE);
    let judged = |status: &'static str| {
        let item = &item;
        async move {
            let (backend, _) = parts_service(&[], vec![assembly(status)]).await;
            item.upload_to(&backend).await.expect_err("not stored")
        }
    };
    let (underfunded, invalid, given_up, no_receipt) = tokio::join!(
        judged("UNDERFUNDED"),
        judged("INVALID"),
        judged("APPROVAL_FAILED"),
        judged("FINALIZED"),
    );
    assert!(matches!(underfunded, StorageError::InsufficientCredit));
    assert!(matches!(invalid, StorageError::Rejected(_)));
    assert!(matches!(given_up, StorageError::Unavailable(_)));
    assert!(matches!(no_receipt, StorageError::Unavailable(_)));
}

/// A part refused for good ends the upload; nothing is assembled.
#[tokio::test]
async fn a_refused_part_ends_the_upload() {
    let item = Item::of_size(LARGE);
    let unpaid = (0, (402, "Insufficient balance"));
    let (backend, service) = parts_service(&[unpaid], vec![assembly("ASSEMBLING")]).await;
    let outcome = item.upload_to(&backend).await;
    assert!(matches!(outcome, Err(StorageError::InsufficientCredit)));
    assert!(!*service.finalized.lock().expect("finalized"));
}
