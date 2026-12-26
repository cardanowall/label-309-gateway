//! What a plane answers where no handler does: when a request takes too long, and when it
//! does not get as far as its handler.

use std::sync::Arc;
use std::time::Duration;

use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

use crate::api::problem::Problem;
use crate::api::routes::guard::new_trace_id;

/// The settings of the two layers.
#[derive(Clone)]
pub struct Answers {
    problem_type_base: Arc<str>,
    request_timeout: Duration,
}

impl Answers {
    pub fn new(problem_type_base: &str, request_timeout: Duration) -> Self {
        Self {
            problem_type_base: problem_type_base.into(),
            request_timeout,
        }
    }

    fn problem(&self, code: &'static str, detail: String) -> Response {
        Problem::of(code, detail).into_response_with(&self.problem_type_base, new_trace_id())
    }
}

/// Give a request up when it is not answered within the configured time.
pub async fn in_time(State(answers): State<Answers>, request: Request, next: Next) -> Response {
    let limit = answers.request_timeout;
    let detail = || format!("the request was not finished within {limit:?}");
    tokio::time::timeout(limit, next.run(request))
        .await
        .unwrap_or_else(|_| answers.problem("request-timeout", detail()))
}

/// Say what an extractor refuses as every other error is said. The framework answers for it,
/// with a line of plain text, before the handler is called.
pub async fn as_problem(State(answers): State<Answers>, request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    let content_type = response.headers().get(header::CONTENT_TYPE);
    let plain = content_type.is_some_and(|t| t.as_bytes().starts_with(b"text/plain"));
    if !(plain && response.status().is_client_error()) {
        return response;
    }
    let code = match response.status() {
        StatusCode::PAYLOAD_TOO_LARGE => "envelope-too-large",
        _ => "invalid-body",
    };
    let said = to_bytes(response.into_body(), 4096).await;
    let said = said.unwrap_or_default();
    answers.problem(code, String::from_utf8_lossy(&said).into_owned())
}
