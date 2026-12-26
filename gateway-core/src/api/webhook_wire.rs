//! The webhook subscriptions as both planes speak of them: an account's own on the data plane,
//! and the operator's firehose on the control plane. What a subscription may look like, and
//! what is told about one, is decided here for both.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::{json, Value};

use cardanowall::verifier::fetch::assert_webhook_url_safe;

use crate::api::problem::{FieldError, Problem};
use crate::api::state::WebhookState;
use crate::api::wire::is_wire_event_name;
use crate::webhook::registration::{
    CreatedEndpoint, DeliveryView, EndpointPatch, EndpointScope, EndpointStatus, EndpointView,
    NewEndpoint, RotatedSecret, MAX_ENDPOINTS_PER_OWNER,
};

/// The longest delivery URL a subscription may have, in bytes.
const MAX_URL_LEN: usize = 2048;

/// The longest label a subscription may have, in characters.
const MAX_LABEL_CHARS: usize = 200;

/// The body that registers a subscription.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateBody {
    /// The HTTPS delivery target.
    url: String,
    /// The wire event names to deliver; omitted/empty = all.
    #[serde(default)]
    enabled_events: Vec<String>,
    /// An optional human label.
    #[serde(default)]
    label: Option<String>,
}

impl CreateBody {
    /// Check the subscription that is asked for.
    pub(crate) async fn validate(
        self,
        scope: EndpointScope,
        webhook: &WebhookState,
    ) -> std::result::Result<NewEndpoint, Problem> {
        Ok(NewEndpoint {
            scope,
            enabled_events: valid_events(self.enabled_events)?,
            label: self.label.map(valid_label).transpose()?,
            url: valid_url(self.url, webhook).await?,
        })
    }
}

/// The body that changes a subscription. An absent field is left untouched.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchBody {
    /// `active` or `paused`.
    #[serde(default)]
    status: Option<String>,
    /// Replace the event filter.
    #[serde(default)]
    enabled_events: Option<Vec<String>>,
    /// Replace the delivery URL.
    #[serde(default)]
    url: Option<String>,
    /// Set the label, or clear it with a `null`.
    #[serde(default, deserialize_with = "present")]
    label: Option<Option<String>>,
}

/// A field that is there, even if it is `null`. One that is not there never gets here.
fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Option<String>>, D::Error> {
    Option::deserialize(deserializer).map(Some)
}

impl PatchBody {
    /// Check the change that is asked for.
    pub(crate) async fn validate(
        self,
        webhook: &WebhookState,
    ) -> std::result::Result<EndpointPatch, Problem> {
        let status = match self.status.as_deref() {
            None => None,
            Some("active") => Some(EndpointStatus::Active),
            Some("paused") => Some(EndpointStatus::Paused),
            // `disabled` is a server-only transition; a subscriber re-enables, it does
            // not self-disable through this route.
            Some(other) => {
                return Err(Problem::of(
                    "validation-failed",
                    format!("status must be \"active\" or \"paused\", got {other:?}"),
                ))
            }
        };
        Ok(EndpointPatch {
            status,
            enabled_events: self.enabled_events.map(valid_events).transpose()?,
            label: match self.label {
                Some(Some(label)) => Some(Some(valid_label(label)?)),
                cleared_or_untouched => cleared_or_untouched,
            },
            url: match self.url {
                Some(url) => Some(valid_url(url, webhook).await?),
                None => None,
            },
        })
    }
}

/// An event filter that names published wire events only, each of them once.
fn valid_events(requested: Vec<String>) -> std::result::Result<Vec<String>, Problem> {
    if let Some(name) = requested.iter().find(|name| !is_wire_event_name(name)) {
        return Err(Problem::of(
            "invalid-event-filter",
            format!("{name:?} is not a published wire event type"),
        ));
    }
    let events: BTreeSet<String> = requested.into_iter().collect();
    Ok(events.into_iter().collect())
}

fn valid_label(label: String) -> std::result::Result<String, Problem> {
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(too_long("label", MAX_LABEL_CHARS));
    }
    Ok(label)
}

/// A delivery URL that the SDK's SSRF guard lets through.
///
/// Every unsafe reason maps onto the one `invalid-webhook-url` problem, so the reasons are no
/// probe of the network. The deployment's two knobs reach the guard through the mapping in
/// `EgressConfig::assert_options`, shared with the delivery worker, and stay independent there:
/// `allow_insecure_http` permits `http://` targets only (the loopback/private range-block stays
/// enforced), and `egress_allow_loopback` opens the range-block only (for a loopback test
/// receiver).
async fn valid_url(url: String, webhook: &WebhookState) -> std::result::Result<String, Problem> {
    if url.len() > MAX_URL_LEN {
        return Err(too_long("url", MAX_URL_LEN));
    }
    // The guard resolves the host, which blocks.
    let egress = webhook.egress_config();
    let checked = tokio::task::spawn_blocking(move || {
        assert_webhook_url_safe(&url, &egress.assert_options()).map(|_| url)
    });
    match checked.await {
        Ok(Ok(url)) => Ok(url),
        Ok(Err(unsafe_url)) => Err(Problem::of(
            "invalid-webhook-url",
            format!("delivery URL rejected: {}", unsafe_url.reason.as_str()),
        )),
        Err(e) => Err(Problem::of("service-unavailable", "URL validation failed").caused_by(&e)),
    }
}

fn too_long(field: &str, limit: usize) -> Problem {
    let detail = format!("{field} is longer than {limit}");
    Problem::of("validation-failed", detail.clone()).with_field_errors(vec![FieldError {
        field: field.into(),
        code: "too-long".into(),
        detail,
    }])
}

/// The owner has as many subscriptions as one may have.
pub(crate) fn too_many() -> Problem {
    Problem::of(
        "too-many-webhooks",
        format!("there are {MAX_ENDPOINTS_PER_OWNER} webhook subscriptions already"),
    )
}

/// The scheme, host and port of a subscription's URL, for the audit log. The path and the query
/// often hold a token of the receiver, and what the log has once cannot be taken out of it.
pub(crate) fn origin(url: &str) -> Option<String> {
    let url = reqwest::Url::parse(url).ok()?;
    Some(url.origin().ascii_serialization())
}

/// What is told about a subscription: the *fingerprint* of its secret (hex), never the secret.
pub(crate) fn view_json(view: &EndpointView) -> Value {
    let mut body = json!({
        "id": view.id.to_string(),
        "url": view.url,
        "enabled_events": view.enabled_events,
        "status": view.status.as_str(),
        "secret_fp": hex::encode(&view.secret_fp),
        "consecutive_failures": view.consecutive_failures,
        // The dead letters are counted here too, so that a subscriber sees them grow
        // without a separate call.
        "dead_deliveries": view.dead_deliveries,
        "last_success_at": view.last_success_at.map(|t| t.to_rfc3339()),
        "label": view.label,
        "created_at": view.created_at.to_rfc3339(),
        "updated_at": view.updated_at.to_rfc3339(),
    });
    if let Some(reason) = &view.disabled_reason {
        body["disabled_reason"] = json!(reason);
    }
    if let Some(next_fp) = &view.secret_next_fp {
        body["secret_next_fp"] = json!(hex::encode(next_fp));
    }
    body
}

/// What is told about a delivery. The frozen body is left out: it is large, and it is what the
/// receiver has already received.
pub(crate) fn delivery_json(view: &DeliveryView) -> Value {
    json!({
        "id": view.id.to_string(),
        // The Webhook-Id the receiver dedupes on; the subscriber correlates a
        // dead-letter back to a logged delivery by it.
        "webhook_id": view.dedupe_key,
        "subject_kind": view.subject_kind,
        "subject_id": view.subject_id,
        "subject_seq": view.subject_seq,
        "event_type": view.event_type,
        "state": view.state,
        "attempts": view.attempts,
        "max_attempts": view.max_attempts,
        "next_attempt_at": view.next_attempt_at.to_rfc3339(),
        "delivered_at": view.delivered_at.map(|t| t.to_rfc3339()),
        "last_status": view.last_status,
        "last_error": view.last_error,
        "created_at": view.created_at.to_rfc3339(),
    })
}

/// The answer to a registration, and the only time the signing secret is shown. Later reads
/// carry its fingerprint.
pub(crate) fn created_json(created: &CreatedEndpoint) -> Value {
    json!({
        "id": created.id.to_string(),
        "url": created.url,
        "enabled_events": created.enabled_events,
        "status": created.status.as_str(),
        "label": created.label,
        "created_at": created.created_at.to_rfc3339(),
        "secret": created.secret,
    })
}

/// The answer that opens a rotation, and the only time the successor secret is shown.
pub(crate) fn rotated_json(rotated: &RotatedSecret) -> Value {
    json!({
        "id": rotated.id.to_string(),
        "secret_fp": hex::encode(&rotated.secret_fp),
        "secret_next_fp": hex::encode(&rotated.secret_next_fp),
        "secret_next": rotated.secret_next,
    })
}
