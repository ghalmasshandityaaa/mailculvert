//! Amazon SQS queues, standard and FIFO.
//!
//! **Identity:** the ARN of the queue and the message ID. In a FIFO queue whose producers set the deduplication
//! ID, it is that ID, with the message group if the queue looks for duplicates only within one. SQS itself
//! forgets a deduplication ID after five minutes; here a producer may send again for as long as receipts are
//! kept. When the queue makes the IDs from the content, two equal messages would have the same one, so the
//! message ID counts. A message that is moved back from a dead-letter queue gets a new message ID.
//!
//! **Acknowledgement:** `DeleteMessage`, after the commit. SQS hides a message for a time from other readers,
//! which is renewed while the gateway works on it, for up to 12 hours. After that the message comes again and
//! its receipt is found.
//!
//! **Dead letters:** the queue in the redrive policy. SQS moves a message there by itself after a number of
//! deliveries; a refused one is sent there at once, with the reason, and then deleted.
//!
//! **Egress:** the calls go through the gateway's own HTTP client, which knows no other way out than the
//! policy. They are five, so there is no use for the SDK of AWS.

mod credentials;

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use mailculvert_app::{
    ports::{BoxFuture, Clock, TestStep},
    sources::StoredSource,
};
use mailculvert_domain::{error::ErrorCode, submission::SourcePosition};
use mailculvert_providers::{
    egress::Egress,
    http::{HeaderMap, HeaderValue, HttpClient, HttpError, HttpLimits, HttpRequest, Method},
    providers::aws,
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::{
    connectors::{Shared, step},
    message::ENVELOPE_ATTRIBUTE,
    settings::{Server, Settings, TLS_FAILED},
    source::{Arrival, Client, Outcome, Payload, Receipt, Refusal, Session, SourceError},
};
use credentials::SignIn;

const REFUSAL_CODE: &str = "x-mailculvert-refusal";
const REFUSAL_REASON: &str = "x-mailculvert-reason";
/// The most that SQS allows for one call.
const BATCH: usize = 10;
const MAX_ATTRIBUTES: usize = 10;
const LONG_POLL_SECONDS: u64 = 20;
const LIMITS: HttpLimits = HttpLimits {
    time: Duration::from_secs(30),
    // A batch of the largest messages, with room for escapes.
    body: 64 * 1024 * 1024,
};
/// Messages that a call has just received would stay hidden if it were given up at once.
const LAST_ANSWER: Duration = Duration::from_secs(1);
/// Fewer deliveries than this can be used up by restarts.
const FEW_DELIVERIES: u64 = 20;

const LOST: SourceError = SourceError::Failed("SQS cannot be reached or did not answer");

struct Sqs {
    server: Server,
    region: String,
    account: String,
    queue: String,
    visibility: Duration,
    sign_in: SignIn,
    http: HttpClient,
    clock: Arc<dyn Clock>,
    egress: Egress,
}

pub(crate) fn client(source: &StoredSource, shared: &Shared) -> Outcome<Box<dyn Client>> {
    let settings = Settings::new(source)?;
    let server = settings.server()?;
    let invalid = || SourceError::Settings {
        field: "certificate_authorities",
        problem: "This is not a list of valid certificates.",
    };
    let pem = server.authorities.as_deref().unwrap_or_default();
    let authorities = CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<_, _>>();
    let authorities: Vec<CertificateDer<'static>> = authorities.map_err(|_| invalid())?;
    let http =
        |policy, authorities| HttpClient::new(policy, authorities, LIMITS).map_err(|_| invalid());
    let sign_in = match settings.text("credentials")?.as_str() {
        "role" if server.allows_internal => SignIn::Role {
            http: http(shared.egress.allowing_container_role(), Vec::new())?,
            current: tokio::sync::Mutex::default(),
        },
        "role" => {
            return Err(SourceError::Settings {
                field: "credentials",
                problem: "An instance administrator must approve the role of the container.",
            });
        }
        _ => SignIn::Keys {
            id: settings.text("access_key_id")?,
            secret: settings.secret("secret_access_key")?,
        },
    };
    Ok(Box::new(Handle(Arc::new(Sqs {
        region: settings.text("region")?,
        account: settings.text("account")?,
        queue: settings.text("queue")?,
        visibility: Duration::from_secs(settings.number("visibility_seconds")?),
        sign_in,
        http: http(server.policy(&shared.egress)?, authorities)?,
        clock: Arc::clone(&shared.clock),
        egress: shared.egress.clone(),
        server,
    }))))
}

/// Codes for keys that are wrong, ended or withdrawn, or that do not permit the call.
const NOT_PERMITTED: [&str; 10] = [
    "AccessDenied",
    "AccessDeniedException",
    "ExpiredToken",
    "ExpiredTokenException",
    "InvalidAccessKeyId",
    "InvalidClientTokenId",
    "InvalidSecurity",
    "MissingAuthenticationToken",
    "SignatureDoesNotMatch",
    "UnrecognizedClientException",
];

fn refused(what: &'static str, code: String) -> SourceError {
    match NOT_PERMITTED.contains(&code.as_str()) {
        true => SourceError::SignIn(what),
        false => SourceError::Refused(what, code),
    }
}

/// The receipt is for a delivery that has ended: its time is over, or somebody else has the message.
fn is_over(error: &SourceError) -> bool {
    matches!(
        error,
        SourceError::Refused(_, code) if matches!(
            code.as_str(),
            "ReceiptHandleIsInvalid" | "MessageNotInflight" | "InvalidParameterValue"
        )
    )
}

impl Sqs {
    fn endpoint(&self) -> Outcome<Url> {
        let scheme = if self.server.encrypted {
            "https"
        } else {
            "http"
        };
        let host = &self.server.host;
        let host = match host.contains(':') && !host.starts_with('[') {
            true => format!("[{host}]"),
            false => host.clone(),
        };
        let url = Url::parse(&format!("{scheme}://{host}:{}/", self.server.port));
        url.map_err(|_| SourceError::Settings {
            field: "host",
            problem: "This is not a host name.",
        })
    }

    fn queue_url(&self, account: &str, queue: &str) -> Outcome<String> {
        let mut url = self.endpoint()?;
        if let Ok(mut path) = url.path_segments_mut() {
            path.clear().push(account).push(queue);
        }
        Ok(url.into())
    }

    /// One call of the JSON protocol. Only the code of an error is kept: the texts name queues and users.
    async fn call<T: DeserializeOwned + Default>(
        &self,
        action: &'static str,
        body: Value,
        what: &'static str,
    ) -> Outcome<T> {
        const UNUSABLE: SourceError = SourceError::Failed("the credentials cannot be used");
        let mut headers = HeaderMap::new();
        let target = HeaderValue::try_from(format!("AmazonSQS.{action}"));
        headers.insert("x-amz-target", target.map_err(|_| UNUSABLE)?);
        let json_type = HeaderValue::from_static("application/x-amz-json-1.0");
        headers.insert("content-type", json_type);
        let now = self.clock.now();
        let (credentials, token) = self.sign_in.get(&self.region, now).await?;
        if let Some(token) = token {
            let mut token = HeaderValue::from_str(&token).map_err(|_| UNUSABLE)?;
            token.set_sensitive(true);
            headers.insert("x-amz-security-token", token);
        }
        let mut request = HttpRequest {
            method: Method::POST,
            url: self.endpoint()?,
            headers,
            body: body.to_string().into(),
        };
        aws::sign(&mut request, &credentials, now).map_err(|_| UNUSABLE)?;
        let response = self
            .http
            .fetch(request)
            .await
            .map_err(|error| match error {
                HttpError::Egress(error) => error.into(),
                HttpError::Tls(_) => SourceError::Failed(TLS_FAILED),
                _ => LOST,
            })?;
        let status = response.status;
        let body = response.body().await.map_err(|_| LOST)?;
        if status.is_success() {
            if body.is_empty() {
                return Ok(T::default());
            }
            return serde_json::from_slice(&body).map_err(|_| SourceError::Failed(what));
        }
        #[derive(Deserialize)]
        struct Fault {
            #[serde(rename = "__type")]
            code: String,
        }
        let fault = serde_json::from_slice::<Fault>(&body).ok();
        let code = fault.as_ref().map(|fault| {
            let code = fault.code.rsplit('#').next().unwrap_or_default();
            // Older names still have it in front.
            code.rsplit('.').next().unwrap_or_default()
        });
        let is_name = |code: &&str| {
            (1..=60).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_alphanumeric())
        };
        let code = code.filter(is_name);
        let code = code.map_or_else(|| status.as_u16().to_string(), str::to_owned);
        Err(refused(what, code))
    }

    async fn attributes(&self) -> Outcome<BTreeMap<String, String>> {
        #[derive(Default, Deserialize)]
        struct Answer {
            #[serde(default, rename = "Attributes")]
            attributes: BTreeMap<String, String>,
        }
        let body = json!({
            "QueueUrl": self.queue_url(&self.account, &self.queue)?,
            "AttributeNames": ["All"],
        });
        let answer: Answer = self
            .call("GetQueueAttributes", body, "the queue cannot be used")
            .await?;
        Ok(answer.attributes)
    }

    async fn look(&self) -> Outcome<Queue> {
        // Gives the reason without any connection.
        self.server.check(&self.egress).await?;
        let attributes = self.attributes().await?;
        let has = |name: &str, value: &str| attributes.get(name).is_some_and(|v| v == value);
        let arn = attributes.get("QueueArn").cloned();
        let policy = attributes.get("RedrivePolicy");
        let policy = policy.and_then(|text| serde_json::from_str::<Value>(text).ok());
        let policy = policy.unwrap_or_default();
        let target = policy["deadLetterTargetArn"].as_str();
        // arn:aws:sqs:<region>:<account>:<name>
        let target = target.and_then(|arn| {
            let mut parts = arn.rsplit(':');
            let (queue, account) = (parts.next()?, parts.next()?);
            Some(self.queue_url(account, queue))
        });
        let deliveries = &policy["maxReceiveCount"];
        let deliveries = deliveries
            .as_u64()
            .or_else(|| deliveries.as_str()?.parse().ok());
        Ok(Queue {
            url: self.queue_url(&self.account, &self.queue)?,
            arn: arn.ok_or(SourceError::Failed("the queue does not say its ARN"))?,
            dead_letters: target.transpose()?,
            deliveries,
            names: match (
                has("FifoQueue", "true") && !has("ContentBasedDeduplication", "true"),
                has("DeduplicationScope", "messageGroup"),
            ) {
                (false, _) => Names::Message,
                (true, false) => Names::Deduplication,
                (true, true) => Names::DeduplicationInGroup,
            },
        })
    }
}

/// What tells two messages of a queue apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Names {
    Message,
    Deduplication,
    DeduplicationInGroup,
}

struct Queue {
    url: String,
    arn: String,
    /// The URL of the queue in the redrive policy.
    dead_letters: Option<String>,
    /// After how many SQS moves a message there by itself.
    deliveries: Option<u64>,
    names: Names,
}

#[derive(Default, Deserialize)]
struct Received {
    #[serde(default, rename = "Messages")]
    messages: Vec<Message>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Message {
    message_id: String,
    receipt_handle: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    attributes: BTreeMap<String, String>,
    #[serde(default)]
    message_attributes: Map<String, Value>,
}

impl Queue {
    fn assessment(&self) -> &'static str {
        match (&self.dead_letters, self.deliveries) {
            (None, _) => {
                "The queue can be used. It has no redrive policy, so refused messages are not kept."
            }
            (Some(_), Some(..FEW_DELIVERIES)) => {
                "The queue can be used. Its maxReceiveCount is low: restarts of the gateway can use the \
                 deliveries up, and SQS then moves good messages to the dead-letter queue."
            }
            _ => "The queue can be used, and has a dead-letter queue.",
        }
    }

    fn position(&self, message: &Message) -> Option<SourcePosition> {
        let attribute = |name: &str| message.attributes.get(name).filter(|text| !text.is_empty());
        let id = || attribute("MessageDeduplicationId");
        let text = match self.names {
            Names::Message => json!([self.arn, message.message_id]),
            Names::Deduplication => json!([self.arn, "deduplication", id()?]),
            Names::DeduplicationInGroup => {
                json!([
                    self.arn,
                    "deduplication",
                    id()?,
                    attribute("MessageGroupId")?
                ])
            }
        };
        SourcePosition::try_from(text.to_string()).ok()
    }
}

struct Handle(Arc<Sqs>);

impl Client for Handle {
    fn open(&self) -> BoxFuture<'_, Outcome<Box<dyn Session>>> {
        Box::pin(async {
            let queue = Arc::new(self.0.look().await?);
            let sqs = Arc::clone(&self.0);
            Ok(Box::new(SqsSession { sqs, queue }) as Box<dyn Session>)
        })
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(async {
            let mut steps = Vec::new();
            let queue = step(&mut steps, "queue", "", self.0.look()).await;
            if let (Some(queue), Some(step)) = (queue, steps.last_mut()) {
                queue.assessment().clone_into(&mut step.detail);
            }
            steps
        })
    }
}

struct SqsSession {
    sqs: Arc<Sqs>,
    queue: Arc<Queue>,
}

impl SqsSession {
    fn arrival(&self, mut message: Message) -> Arrival {
        let envelope = message.message_attributes.get(ENVELOPE_ATTRIBUTE);
        // One that is not text is refused with everything else that is not JSON.
        let envelope = envelope.map(|value| value["StringValue"].as_str().unwrap_or_default());
        let envelope = envelope.map(|text| text.as_bytes().to_vec());
        let position = self.queue.position(&message);
        let count = message.attributes.get("ApproximateReceiveCount");
        // The dead-letter queue gets an exact copy, so only without one the body can be moved.
        let body = match self.queue.dead_letters {
            Some(_) => message.body.clone(),
            None => std::mem::take(&mut message.body),
        };
        Arrival {
            position: position.ok_or(Refusal::new(
                ErrorCode::ValidationFailed,
                "The message has no usable ID, so a repeated delivery could not be recognized.",
            )),
            size: body.len() as u64,
            message: Ok(Payload {
                envelope,
                body: body.into_bytes(),
            }),
            attempt: count.and_then(|count| count.parse().ok()).unwrap_or(1),
            receipt: Box::new(SqsReceipt {
                sqs: Arc::clone(&self.sqs),
                queue: Arc::clone(&self.queue),
                message,
            }),
        }
    }
}

impl Session for SqsSession {
    fn receive<'a>(
        &'a self,
        max: usize,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Outcome<Vec<Arrival>>> {
        Box::pin(async move {
            while !stop.is_cancelled() {
                let body = json!({
                    "QueueUrl": self.queue.url,
                    "MaxNumberOfMessages": max.min(BATCH),
                    "WaitTimeSeconds": LONG_POLL_SECONDS,
                    "VisibilityTimeout": self.sqs.visibility.as_secs(),
                    "MessageSystemAttributeNames": ["All"],
                    "MessageAttributeNames": ["All"],
                });
                let failed = "the queue cannot be read";
                let mut call = std::pin::pin!(self.sqs.call("ReceiveMessage", body, failed));
                let received: Received = tokio::select! {
                    received = &mut call => received?,
                    () = stop.cancelled() => {
                        // With messages in the queue, SQS would have answered already.
                        match tokio::time::timeout(LAST_ANSWER, call).await {
                            Ok(received) => received?,
                            Err(_) => break,
                        }
                    }
                };
                if !received.messages.is_empty() {
                    let messages = received.messages.into_iter();
                    return Ok(messages.map(|message| self.arrival(message)).collect());
                }
            }
            Ok(Vec::new())
        })
    }

    fn lag(&self) -> BoxFuture<'_, Outcome<Option<u64>>> {
        Box::pin(async {
            let attributes = self.sqs.attributes().await?;
            let count = attributes.get("ApproximateNumberOfMessages");
            Ok(count.and_then(|count| count.parse().ok()))
        })
    }

    fn close(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }
}

struct SqsReceipt {
    sqs: Arc<Sqs>,
    queue: Arc<Queue>,
    message: Message,
}

impl SqsReceipt {
    /// `false` when this delivery is over.
    async fn settle(&self, action: &'static str, seconds: Option<u64>) -> Outcome<bool> {
        let mut body = json!({
            "QueueUrl": self.queue.url,
            "ReceiptHandle": self.message.receipt_handle,
        });
        if let Some(seconds) = seconds {
            body["VisibilityTimeout"] = seconds.into();
        }
        let settled = self.sqs.call(action, body, "a message cannot be settled");
        match settled.await {
            Ok(Value::Null | Value::Object(_)) => Ok(true),
            Ok(_) => Err(SourceError::Failed(
                "SQS gave an answer that is not in its protocol",
            )),
            Err(error) if is_over(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn hide(&self, time: Duration) -> Outcome<bool> {
        let seconds = time.as_secs_f64().round() as u64;
        self.settle("ChangeMessageVisibility", Some(seconds)).await
    }
}

/// With our own first, since SQS takes only ten.
fn refused_attributes(original: &Map<String, Value>, refusal: Refusal) -> Map<String, Value> {
    let text = |text: &str| json!({ "DataType": "String", "StringValue": text });
    let mut attributes = Map::new();
    attributes.insert(REFUSAL_CODE.to_owned(), text(refusal.code.as_str()));
    attributes.insert(REFUSAL_REASON.to_owned(), text(refusal.reason));
    // The envelope belongs to the message.
    let (envelope, others): (Vec<_>, Vec<_>) = original
        .iter()
        .partition(|(name, _)| *name == ENVELOPE_ATTRIBUTE);
    for (name, value) in envelope.into_iter().chain(others) {
        if attributes.len() < MAX_ATTRIBUTES && !attributes.contains_key(name) {
            attributes.insert(name.clone(), value.clone());
        }
    }
    attributes
}

impl Receipt for SqsReceipt {
    fn accept(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async {
            // If the delivery is over, the message comes again, and its receipt is found.
            self.settle("DeleteMessage", None).await?;
            Ok(())
        })
    }

    fn keeps_refused(&self) -> bool {
        self.queue.dead_letters.is_some()
    }

    fn refuse(&mut self, refusal: Refusal) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(async move {
            let Some(url) = &self.queue.dead_letters else {
                return Ok(false);
            };
            let message = &self.message;
            let mut body = json!({
                "QueueUrl": url,
                "MessageBody": message.body,
                "MessageAttributes": refused_attributes(&message.message_attributes, refusal),
            });
            for name in ["MessageGroupId", "MessageDeduplicationId"] {
                if let Some(value) = message.attributes.get(name) {
                    body[name] = value.as_str().into();
                }
            }
            #[derive(Default, Deserialize)]
            struct Sent {
                #[serde(default, rename = "MessageId")]
                id: String,
            }
            match self.sqs.call::<Sent>("SendMessage", body, "").await {
                Ok(sent) if !sent.id.is_empty() => {}
                Ok(_) | Err(SourceError::Refused(..) | SourceError::SignIn(_)) => return Ok(false),
                Err(error) => return Err(error),
            }
            self.accept().await?;
            Ok(true)
        })
    }

    fn retry(&mut self, after: Duration) -> BoxFuture<'_, Outcome> {
        Box::pin(async move {
            self.hide(after).await?;
            Ok(())
        })
    }

    fn release(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async {
            self.hide(Duration::ZERO).await?;
            Ok(())
        })
    }

    fn lease(&self) -> Option<Duration> {
        Some(self.sqs.visibility)
    }

    fn renew(&mut self) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(self.hide(self.sqs.visibility))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_queue_decides_what_a_duplicate_is() {
        let message = |group: &str| Message {
            message_id: "m1".to_owned(),
            receipt_handle: "h1".to_owned(),
            body: String::new(),
            attributes: BTreeMap::from([
                ("MessageDeduplicationId".to_owned(), "d1".to_owned()),
                ("MessageGroupId".to_owned(), group.to_owned()),
            ]),
            message_attributes: Map::new(),
        };
        let queue = |names| Queue {
            url: String::new(),
            arn: "arn".to_owned(),
            dead_letters: None,
            deliveries: None,
            names,
        };
        let position = |names, group| {
            let position = queue(names).position(&message(group));
            position.map(|position| position.as_str().to_owned())
        };
        for names in [Names::Message, Names::Deduplication] {
            assert_eq!(position(names, "a"), position(names, "b"));
        }
        let in_group = Names::DeduplicationInGroup;
        assert_ne!(position(in_group, "a"), position(in_group, "b"));
        let all =
            [Names::Message, Names::Deduplication, in_group].map(|names| position(names, "a"));
        assert!(all.iter().all(Option::is_some) && all[0] != all[1] && all[1] != all[2]);
        let mut unnamed = message("a");
        unnamed.attributes.clear();
        assert!(queue(Names::Deduplication).position(&unnamed).is_none());
    }

    #[test]
    fn a_refused_message_keeps_its_envelope_and_has_room_for_the_reason() {
        let value = json!({ "DataType": "String", "StringValue": "x" });
        let names = (0..9).map(|n| format!("a{n}"));
        let names = names.chain([ENVELOPE_ATTRIBUTE.to_owned()]);
        let original = names.map(|name| (name, value.clone())).collect();
        let kept = refused_attributes(&original, ErrorCode::PolicyDenied.into());
        assert_eq!(kept.len(), MAX_ATTRIBUTES);
        assert!(kept.contains_key(ENVELOPE_ATTRIBUTE) && kept.contains_key("a6"));
        assert_eq!(kept[REFUSAL_CODE]["StringValue"], "policy_denied");
    }
}
