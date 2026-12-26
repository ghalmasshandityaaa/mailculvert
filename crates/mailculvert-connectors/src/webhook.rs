//! Signed webhooks, as in the Standard Webhooks specification. There is no connection to open: the HTTP
//! layer calls [`Webhooks`], and a checked request goes the way of every other message.
//!
//! **Signature:** HMAC-SHA256 over `id.timestamp.body` with one of at most two secrets, so that a secret can
//! be changed without a gap. The id is signed too: otherwise a captured request could be sent again under a
//! new one. It is compared in constant time, and nothing of the body is read before it holds.
//!
//! **Identity:** the sender's `webhook-id`. A repeated delivery with it is answered like the first.
//!
//! **Acknowledgement:** 200 only after the commit. Anything else makes the sender repeat: 503 while the
//! gateway cannot store, is paused or is busy. A refused message is quarantined and answered with 422.
//!
//! **What a caller learns:** nothing without a good signature. A source that does not exist, is disabled or
//! has another secret answers the same.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use aws_lc_rs::{constant_time::verify_slices_are_equal, hmac};
use mailculvert_app::{
    ports::{BoxFuture, TestStatus, TestStep},
    sources::{
        AdmittedWebhook, SourceForm, StoredSecrets, StoredSource, WebhookAnswer, WebhookRequest,
        Webhooks,
    },
};
use mailculvert_domain::{
    error::ErrorCode, id::SourceId, submission::SourcePosition, time::Timestamp,
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::{
    connectors::{Connectors, Shared},
    inbox::{Inbox, Load, Sender},
    message::max_source_size,
    runner::lock,
    source::{Arrival, Client, Outcome, Payload, Receipt, Refusal, Session, SourceError},
};

const KIND: &str = "webhook";
const SECRET_FIELDS: [&str; 2] = ["secret", "previous_secret"];
const SECRET_PREFIX: &str = "whsec_";
const MIN_SECRET: usize = 24;
const MAX_ID: usize = 255;
/// A sender may give a signature for each of its secrets.
const MAX_SIGNATURES: usize = 4;
/// Senders wait some seconds. What is stored later is found again when the delivery is repeated.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// Where the running session of each webhook source takes requests.
pub(crate) type Endpoints = Arc<Mutex<BTreeMap<SourceId, Endpoint>>>;

#[derive(Clone)]
pub(crate) struct Endpoint {
    sender: Sender<Held>,
    /// Requests that may wait for the runner.
    limit: usize,
}

/// A checked request, until its answer is known.
struct Held {
    position: SourcePosition,
    body: Vec<u8>,
    answer: oneshot::Sender<WebhookAnswer>,
}

fn keys(secrets: &StoredSecrets) -> Outcome<Vec<hmac::Key>> {
    let given = SECRET_FIELDS.iter().filter_map(|field| {
        let found = secrets.iter().find(|(name, _)| name == field);
        found.map(|(_, secret)| (*field, secret.expose().as_str()))
    });
    let keys = given.map(|(field, text)| {
        let text = text.strip_prefix(SECRET_PREFIX).unwrap_or(text);
        let bytes = mailculvert_smtp::base64::decode(text.as_bytes());
        let bytes = bytes.filter(|bytes| bytes.len() >= MIN_SECRET);
        let bytes = bytes.ok_or(SourceError::Settings {
            field,
            problem: "This is at least 24 random bytes in base64, with or without whsec_ in front.",
        })?;
        Ok(hmac::Key::new(hmac::HMAC_SHA256, &bytes))
    });
    let keys = keys.collect::<Outcome<Vec<_>>>()?;
    if keys.is_empty() {
        return Err(SourceError::Settings {
            field: "secret",
            problem: "This is required.",
        });
    }
    Ok(keys)
}

/// The id of a request that one of the keys signed within the tolerance.
fn signed_id<'a>(
    keys: &[hmac::Key],
    request: &'a WebhookRequest,
    now: Timestamp,
    tolerance: Duration,
) -> Option<&'a str> {
    let id = request.id.as_deref()?;
    // A dot separates the signed parts.
    let is_part = |byte: u8| byte.is_ascii_graphic() && byte != b'.';
    if !(1..=MAX_ID).contains(&id.len()) || !id.bytes().all(is_part) {
        return None;
    }
    let timestamp = request.timestamp.as_deref()?;
    if !timestamp.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let seconds: i64 = timestamp.parse().ok()?;
    if (now.as_micros() / 1_000_000).abs_diff(seconds) > tolerance.as_secs() {
        return None;
    }
    let given = request.signature.as_deref()?.split(' ');
    let given: Vec<_> = given
        .filter_map(|one| mailculvert_smtp::base64::decode(one.strip_prefix("v1,")?.as_bytes()))
        .take(MAX_SIGNATURES)
        .collect();
    let matches = |key: &hmac::Key| {
        let mut context = hmac::Context::with_key(key);
        for part in [id.as_bytes(), b".", timestamp.as_bytes(), b"."] {
            context.update(part);
        }
        context.update(&request.body);
        let expected = context.sign();
        given
            .iter()
            .any(|one| verify_slices_are_equal(expected.as_ref(), one).is_ok())
    };
    keys.iter().any(matches).then_some(id)
}

/// Checks a request and says what message it is. Pure.
fn verify(
    keys: &[hmac::Key],
    request: WebhookRequest,
    now: Timestamp,
    tolerance: Duration,
) -> Option<(SourcePosition, Vec<u8>)> {
    let id = signed_id(keys, &request, now, tolerance)?;
    let position = serde_json::to_string(&(KIND, id)).ok()?;
    let position = SourcePosition::try_from(position).ok()?;
    Some((position, request.body))
}

impl Webhooks for Connectors {
    fn max_body(&self) -> u64 {
        max_source_size(self.shared.config.max_size)
    }

    fn admit(
        &self,
        source: SourceId,
    ) -> BoxFuture<'_, Result<Box<dyn AdmittedWebhook>, WebhookAnswer>> {
        Box::pin(async move {
            let record = self.record(source).filter(|record| record.kind == KIND);
            // Asked also for a source that does not exist, so that neither the time it takes nor an outage of
            // the storage tells them apart.
            let version = record.as_ref().map_or(0, |record| record.version);
            let secrets = match self.shared.store.source_secrets(source, version).await {
                Ok(secrets) => secrets,
                Err(error) => {
                    tracing::error!(event = "store.failed", %error);
                    return Err(WebhookAnswer::Unavailable);
                }
            };
            let (Some(record), Some(secrets)) = (record, secrets) else {
                return Err(WebhookAnswer::Unauthorized);
            };
            let tolerance = SourceForm::find(KIND)
                .and_then(|form| form.read(&record.settings, "tolerance_seconds").ok()?)
                .and_then(|seconds| seconds.parse().ok());
            let (Ok(keys), Some(tolerance)) = (keys(&secrets), tolerance) else {
                return Err(WebhookAnswer::Unauthorized);
            };
            Ok(Box::new(Admitted {
                shared: Arc::clone(&self.shared),
                source,
                keys,
                tolerance: Duration::from_secs(tolerance),
            }) as Box<dyn AdmittedWebhook>)
        })
    }
}

struct Admitted {
    shared: Arc<Shared>,
    source: SourceId,
    keys: Vec<hmac::Key>,
    tolerance: Duration,
}

impl AdmittedWebhook for Admitted {
    fn receive(self: Box<Self>, request: WebhookRequest) -> BoxFuture<'static, WebhookAnswer> {
        Box::pin(async move {
            if request.body.len() as u64 > max_source_size(self.shared.config.max_size) {
                return WebhookAnswer::TooLarge;
            }
            let now = self.shared.clock.now();
            let verified = verify(&self.keys, request, now, self.tolerance);
            let Some((position, body)) = verified else {
                return WebhookAnswer::Unauthorized;
            };
            // Gone when the source was disabled since the request began.
            let endpoint = lock(&self.shared.webhooks).get(&self.source).cloned();
            let Some(Endpoint { sender, limit }) = endpoint else {
                return WebhookAnswer::Unavailable;
            };
            let (answer, answered) = oneshot::channel();
            let held = Held {
                position,
                body,
                answer,
            };
            let size = held.body.len() as u64;
            let limit = Load {
                items: limit,
                // The HTTP layer has a budget for all bodies that it has not answered.
                bytes: u64::MAX,
            };
            if !sender.offer(held, size, limit) {
                return WebhookAnswer::Unavailable;
            }
            match tokio::time::timeout(ANSWER_TIMEOUT, answered).await {
                Ok(Ok(answer)) => answer,
                _ => WebhookAnswer::Unavailable,
            }
        })
    }
}

struct Webhook {
    source: SourceId,
    limit: usize,
    endpoints: Endpoints,
}

pub(crate) fn client(source: &StoredSource, shared: &Shared) -> Outcome<Box<dyn Client>> {
    keys(&source.secrets)?;
    Ok(Box::new(Webhook {
        source: source.record.id,
        limit: source.record.prefetch as usize,
        endpoints: Arc::clone(&shared.webhooks),
    }))
}

impl Client for Webhook {
    fn open(&self) -> BoxFuture<'_, Outcome<Box<dyn Session>>> {
        Box::pin(async {
            let (sender, inbox) = Inbox::new();
            let endpoint = Endpoint {
                sender,
                limit: self.limit,
            };
            lock(&self.endpoints).insert(self.source, endpoint);
            Ok(Box::new(WebhookSession {
                source: self.source,
                endpoints: Arc::clone(&self.endpoints),
                inbox,
                never: CancellationToken::new(),
            }) as Box<dyn Session>)
        })
    }

    /// The secrets were checked when this client was made.
    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(async {
            vec![TestStep {
                name: "secrets",
                status: TestStatus::Passed,
                detail: "The signing secrets can be used.".to_owned(),
                duration: Duration::ZERO,
            }]
        })
    }
}

struct WebhookSession {
    source: SourceId,
    endpoints: Endpoints,
    inbox: Inbox<Held>,
    /// Nothing breaks: there is no connection.
    never: CancellationToken,
}

impl Session for WebhookSession {
    fn receive<'a>(
        &'a self,
        max: usize,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Outcome<Vec<Arrival>>> {
        Box::pin(async move {
            let taken = self.inbox.take(max, stop, &self.never).await;
            let taken = taken.unwrap_or_default().into_iter();
            Ok(taken.map(arrival).collect())
        })
    }

    fn lag(&self) -> BoxFuture<'_, Outcome<Option<u64>>> {
        Box::pin(async { Ok(None) })
    }

    /// What waits is dropped with it, which answers 503.
    fn close(self: Box<Self>) -> BoxFuture<'static, ()> {
        lock(&self.endpoints).remove(&self.source);
        Box::pin(async {})
    }
}

fn arrival(held: Held) -> Arrival {
    Arrival {
        position: Ok(held.position),
        size: held.body.len() as u64,
        message: Ok(Payload {
            envelope: None,
            body: held.body,
        }),
        // The repetitions are the sender's, and the runner counts those that fail.
        attempt: 1,
        receipt: Box::new(WebhookReceipt {
            answer: Some(held.answer),
            refusal: None,
        }),
    }
}

struct WebhookReceipt {
    answer: Option<oneshot::Sender<WebhookAnswer>>,
    refusal: Option<ErrorCode>,
}

impl WebhookReceipt {
    fn send(&mut self, answer: WebhookAnswer) -> BoxFuture<'_, Outcome> {
        if let Some(waiting) = self.answer.take() {
            // The sender may have given up. It repeats then, and the receipt of the message is found.
            let _ = waiting.send(answer);
        }
        Box::pin(async { Ok(()) })
    }
}

impl Receipt for WebhookReceipt {
    fn accept(&mut self) -> BoxFuture<'_, Outcome> {
        let answer = self
            .refusal
            .map_or(WebhookAnswer::Accepted, WebhookAnswer::Refused);
        self.send(answer)
    }

    fn keeps_refused(&self) -> bool {
        false
    }

    fn refusing(&mut self, refusal: Refusal) {
        self.refusal = Some(refusal.code);
    }

    fn refuse(&mut self, _: Refusal) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(async { Ok(false) })
    }

    /// The sender is the one who repeats.
    fn retry(&mut self, _: Duration) -> BoxFuture<'_, Outcome> {
        self.send(WebhookAnswer::Unavailable)
    }

    fn release(&mut self) -> BoxFuture<'_, Outcome> {
        self.send(WebhookAnswer::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use mailculvert_crypto::Secret;

    use super::*;

    const NOW: Timestamp = Timestamp::from_micros(1_700_000_000_000_000);
    const TOLERANCE: Duration = Duration::from_secs(300);

    fn secrets(list: &[(&str, &str)]) -> StoredSecrets {
        list.iter()
            .map(|(name, text)| ((*name).to_owned(), Secret::new((*text).to_owned())))
            .collect()
    }

    /// The example of the Standard Webhooks specification, with its secret.
    fn example() -> (Vec<hmac::Key>, WebhookRequest, Timestamp) {
        let keys = keys(&secrets(&[(
            "secret",
            "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
        )]));
        let request = WebhookRequest {
            id: Some("msg_p5jXN8AQM9LWM0D4loKWxJek".to_owned()),
            timestamp: Some("1614265330".to_owned()),
            signature: Some("v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=".to_owned()),
            body: br#"{"test": 2432232314}"#.to_vec(),
        };
        let now = Timestamp::from_micros(1_614_265_330_000_000);
        (keys.unwrap(), request, now)
    }

    #[test]
    fn accepts_the_published_example_and_nothing_that_was_changed() {
        let (keys, request, now) = example();
        assert!(signed_id(&keys, &request, now, TOLERANCE).is_some());
        let changes: [fn(&mut WebhookRequest); 9] = [
            |r| r.body.push(b' '),
            |r| r.id = Some("msg_other".to_owned()),
            |r| r.id = None,
            |r| r.timestamp = Some("1614265331".to_owned()),
            |r| r.timestamp = Some("+1614265330".to_owned()),
            |r| r.signature = Some("v1,AAAA".to_owned()),
            |r| r.signature = Some(String::new()),
            |r| r.signature = r.signature.take().map(|s| s.replace("v1,", "v2,")),
            |r| r.signature = None,
        ];
        for (index, change) in changes.into_iter().enumerate() {
            let (keys, mut request, now) = example();
            change(&mut request);
            assert!(
                signed_id(&keys, &request, now, TOLERANCE).is_none(),
                "{index}"
            );
        }
    }

    #[test]
    fn the_timestamp_has_a_window_on_both_sides() {
        let (keys, request, now) = example();
        for (offset, good) in [(-301, false), (-300, true), (300, true), (301, false)] {
            let at = Timestamp::from_micros(now.as_micros() + offset * 1_000_000);
            assert_eq!(
                signed_id(&keys, &request, at, TOLERANCE).is_some(),
                good,
                "{offset}"
            );
        }
        assert!(signed_id(&keys, &request, NOW, TOLERANCE).is_none());
    }

    #[test]
    fn either_secret_signs_and_any_of_several_signatures_counts() {
        let old = "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        let new = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let (_, mut request, now) = example();
        let both = keys(&secrets(&[("secret", new), ("previous_secret", old)])).unwrap();
        assert!(signed_id(&both, &request, now, TOLERANCE).is_some());
        let only_new = keys(&secrets(&[("secret", new)])).unwrap();
        assert!(signed_id(&only_new, &request, now, TOLERANCE).is_none());
        let good = request.signature.take().unwrap();
        request.signature = Some(format!("v1,AAAA {good}"));
        assert!(signed_id(&both, &request, now, TOLERANCE).is_some());
    }

    #[test]
    fn a_weak_or_unreadable_secret_is_refused_without_being_shown() {
        for text in ["canary", "whsec_Y2FuYXJ5", "not base64!"] {
            let problem = keys(&secrets(&[("secret", text)])).unwrap_err().to_string();
            assert!(!problem.contains(text), "{problem}");
        }
        assert!(keys(&secrets(&[])).is_err());
    }
}
