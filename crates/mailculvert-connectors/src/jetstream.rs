//! NATS JetStream, read with a durable pull consumer that exists already.
//!
//! **Identity:** the stream, the time it was created and the sequence of the message in it, so that a stream
//! that was deleted and made again, and starts at 1 again, is not taken for the old one. The time that the
//! server stored the message closes the moment between such a change and the next connection. The same
//! message published twice is two messages, unless the producer gives an `idempotency_key` or the stream
//! drops the second one by its `Nats-Msg-Id`.
//!
//! **Acknowledgement:** after the commit, and confirmed by the server. While a message is being stored, the
//! gateway says so before `ack_wait` ends. A refused message is published to the dead-letter subject, which
//! another stream must store, and acknowledged after that stream has confirmed it.
//!
//! **Deliveries:** the consumer must have no limit (`max_deliver` -1): after a limit the server would keep a
//! message that was never stored and not deliver it again. The limit is the gateway's: after 10 deliveries,
//! a message that it keeps failing on is refused.
//!
//! **Egress:** as for NATS Core.

use std::{sync::Arc, time::Duration};

use async_nats::{
    HeaderMap,
    jetstream::{
        self, AckKind, Context,
        consumer::{AckPolicy, PullConsumer, pull},
    },
};
use futures_util::StreamExt;
use mailculvert_app::{
    ports::{BoxFuture, TestStep},
    sources::StoredSource,
};
use mailculvert_domain::{error::ErrorCode, submission::SourcePosition};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::{
    connectors::{Shared, step},
    message::ENVELOPE_ATTRIBUTE,
    nats::{Access, LOST},
    settings::Settings,
    source::{Arrival, Client, Outcome, Payload, Receipt, Refusal, Session, SourceError},
};

/// How long a request for messages stays open at the server.
const EXPIRES: Duration = Duration::from_secs(5);
/// How long to wait for more of a burst before the first messages are handed over.
const GATHER: Duration = Duration::from_millis(5);
/// A message that is given back at once would go to the request that this session still has open.
const RELEASE_DELAY: Duration = Duration::from_secs(1);
const REFUSAL_CODE: &str = "mailculvert-refusal";
const REFUSAL_REASON: &str = "mailculvert-reason";
/// The server drops a second copy with the same one.
const MESSAGE_ID: &str = "Nats-Msg-Id";

const UNREADABLE: SourceError = SourceError::Failed("the stream cannot be read");

struct JetStream {
    access: Access,
    stream: String,
    consumer: String,
    dead_letters: Option<Arc<str>>,
    limit: u64,
}

pub(crate) fn client(source: &StoredSource, shared: &Shared) -> Outcome<Box<dyn Client>> {
    let settings = Settings::new(source)?;
    Ok(Box::new(JetStream {
        access: Access::new(&settings, &shared.egress)?,
        stream: settings.text("stream")?,
        consumer: settings.text("consumer")?,
        dead_letters: settings.optional("dead_letter_subject")?.map(Arc::from),
        limit: shared.limit(&source.record),
    }))
}

impl JetStream {
    /// Changes nothing at the server.
    async fn find(&self, client: async_nats::Client) -> Outcome<Found> {
        let context = jetstream::new(client);
        let stream = context.get_stream(&self.stream).await;
        let stream = stream.map_err(|_| SourceError::Failed("the stream cannot be used"))?;
        let created = stream.cached_info().created.unix_timestamp_nanos();
        let consumer = stream.get_consumer::<pull::Config>(&self.consumer).await;
        let consumer = consumer.map_err(|_| {
            SourceError::Failed("the consumer cannot be used; it must exist and be a pull consumer")
        })?;
        let config = &consumer.cached_info().config;
        if config.durable_name.is_none()
            || config.ack_policy != AckPolicy::Explicit
            || config.max_deliver > 0
            || config.headers_only
        {
            return Err(SourceError::Failed(
                "the consumer must be durable, give whole messages, expect an explicit acknowledgement \
                 and have max_deliver -1",
            ));
        }
        let ack_wait = config.ack_wait;
        if let Some(subject) = &self.dead_letters {
            let keeper = context.stream_by_subject(&**subject).await;
            if !keeper.is_ok_and(|keeper| keeper != self.stream) {
                return Err(SourceError::Failed(
                    "no other stream stores the subject for refused messages",
                ));
            }
        }
        Ok(Found {
            context,
            consumer,
            created,
            ack_wait,
        })
    }

    async fn consume(&self) -> Outcome<JetStreamSession> {
        let (client, broken) = self.access.connect(false).await?;
        let found = self.find(client.clone()).await?;
        let dead_letters = self.dead_letters.as_ref().map(|subject| DeadLetters {
            context: found.context,
            subject: Arc::clone(subject),
            stream: Arc::from(self.stream.as_str()),
        });
        Ok(JetStreamSession {
            client,
            broken,
            consumer: found.consumer,
            requested: Mutex::new(None),
            stream: self.stream.clone(),
            created: found.created,
            ack_wait: found.ack_wait,
            limit: self.limit,
            dead_letters,
        })
    }
}

struct Found {
    context: Context,
    consumer: PullConsumer,
    created: i128,
    ack_wait: Duration,
}

impl Client for JetStream {
    fn open(&self) -> BoxFuture<'_, Outcome<Box<dyn Session>>> {
        Box::pin(async { Ok(Box::new(self.consume().await?) as Box<dyn Session>) })
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(async {
            let mut steps = Vec::new();
            let connect = self.access.connect(false);
            let connected = step(
                &mut steps,
                "connection",
                "Connected and signed in.",
                connect,
            );
            if let Some((client, _)) = connected.await {
                let find = self.find(client);
                step(
                    &mut steps,
                    "consumer",
                    "The stream and consumer exist.",
                    find,
                )
                .await;
            }
            steps
        })
    }
}

struct JetStreamSession {
    client: async_nats::Client,
    broken: CancellationToken,
    consumer: PullConsumer,
    /// The request for messages that is open. What it still brings is read before another one is made.
    requested: Mutex<Option<pull::Batch>>,
    stream: String,
    created: i128,
    ack_wait: Duration,
    limit: u64,
    dead_letters: Option<DeadLetters>,
}

impl Session for JetStreamSession {
    fn receive<'a>(
        &'a self,
        max: usize,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Outcome<Vec<Arrival>>> {
        Box::pin(async move {
            let mut requested = self.requested.lock().await;
            let first = loop {
                let next = async {
                    let batch = match &mut *requested {
                        Some(batch) => batch,
                        None => {
                            let request = self.consumer.batch().max_messages(max).expires(EXPIRES);
                            let batch = request.messages().await.map_err(|_| UNREADABLE)?;
                            requested.insert(batch)
                        }
                    };
                    batch.next().await.transpose().map_err(|_| UNREADABLE)
                };
                let next = tokio::select! {
                    biased;
                    () = stop.cancelled() => return Ok(Vec::new()),
                    () = self.broken.cancelled() => return Err(LOST),
                    next = next => next?,
                };
                match next {
                    Some(message) => break message,
                    None => *requested = None,
                }
            };
            let mut arrivals = vec![self.arrival(first)];
            while arrivals.len() < max
                && let Some(batch) = &mut *requested
            {
                match tokio::time::timeout(GATHER, batch.next()).await {
                    Ok(Some(Ok(message))) => arrivals.push(self.arrival(message)),
                    // An error comes again with the next request.
                    Ok(Some(Err(_)) | None) => *requested = None,
                    Err(_) => break,
                }
            }
            Ok(arrivals)
        })
    }

    fn lag(&self) -> BoxFuture<'_, Outcome<Option<u64>>> {
        Box::pin(async {
            let info = self.consumer.get_info().await.map_err(|_| UNREADABLE)?;
            Ok(Some(info.num_pending))
        })
    }

    fn close(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            // Sends what was not confirmed first.
            let _ = self.client.flush().await;
            let _ = self.client.drain().await;
        })
    }
}

impl JetStreamSession {
    fn arrival(&self, message: jetstream::Message) -> Arrival {
        let info = message.info().ok();
        let attempt = info.as_ref().map_or(1, |info| {
            u32::try_from(info.delivered).unwrap_or(u32::MAX).max(1)
        });
        let position = info.and_then(|info| {
            let published = info.published.unix_timestamp_nanos();
            let parts = (&self.stream, self.created, info.stream_sequence, published);
            SourcePosition::try_from(serde_json::to_string(&parts).ok()?).ok()
        });
        let headers = message.headers.as_ref();
        let envelope = headers.and_then(|headers| headers.get(ENVELOPE_ATTRIBUTE));
        let envelope = envelope.map(|value| value.as_str().as_bytes());
        let id = position
            .as_ref()
            .map(|position| position.as_str().to_owned());
        Arrival {
            position: position.ok_or(Refusal::new(
                ErrorCode::Internal,
                "The server did not say where the message is in its stream.",
            )),
            size: message.payload.len() as u64,
            message: Payload::copy(envelope, &message.payload, self.limit),
            attempt,
            receipt: Box::new(JetStreamReceipt {
                message,
                id,
                ack_wait: self.ack_wait,
                dead_letters: self.dead_letters.clone(),
            }),
        }
    }
}

#[derive(Clone)]
struct DeadLetters {
    context: Context,
    subject: Arc<str>,
    /// The one that is read, which must not be the one that keeps refused messages.
    stream: Arc<str>,
}

struct JetStreamReceipt {
    message: jetstream::Message,
    id: Option<String>,
    ack_wait: Duration,
    dead_letters: Option<DeadLetters>,
}

/// Without the headers that tell a server how to store a publish: they could make it drop or reject the copy.
fn refused_headers(original: Option<&HeaderMap>, refusal: Refusal, id: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, values) in original.into_iter().flat_map(HeaderMap::iter) {
        let text: &str = name.as_ref();
        let prefix = text.get(..5);
        if !prefix.is_some_and(|prefix| prefix.eq_ignore_ascii_case("nats-")) {
            for value in values {
                headers.append(name.clone(), value.clone());
            }
        }
    }
    headers.insert(REFUSAL_CODE, refusal.code.as_str());
    headers.insert(REFUSAL_REASON, refusal.reason);
    if let Some(id) = id {
        headers.insert(MESSAGE_ID, id);
    }
    headers
}

impl JetStreamReceipt {
    async fn send(&self, kind: AckKind) -> Outcome {
        self.message.ack_with(kind).await.map_err(|_| LOST)
    }
}

impl Receipt for JetStreamReceipt {
    fn accept(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async { self.message.double_ack().await.map_err(|_| LOST) })
    }

    fn keeps_refused(&self) -> bool {
        self.dead_letters.is_some()
    }

    fn refuse(&mut self, refusal: Refusal) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(async move {
            let Some(dead_letters) = &self.dead_letters else {
                return Ok(false);
            };
            let headers = self.message.headers.as_ref();
            let headers = refused_headers(headers, refusal, self.id.as_deref());
            let published = dead_letters.context.publish_with_headers(
                dead_letters.subject.to_string(),
                headers,
                self.message.payload.clone(),
            );
            let confirmed = published.await.map_err(|_| LOST)?.await;
            if !confirmed.is_ok_and(|stored| *stored.stream != *dead_letters.stream) {
                return Ok(false);
            }
            self.accept().await?;
            Ok(true)
        })
    }

    fn retry(&mut self, after: Duration) -> BoxFuture<'_, Outcome> {
        Box::pin(self.send(AckKind::Nak(Some(after))))
    }

    fn release(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(self.send(AckKind::Nak(Some(RELEASE_DELAY))))
    }

    fn lease(&self) -> Option<Duration> {
        Some(self.ack_wait)
    }

    fn renew(&mut self) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(async {
            self.send(AckKind::Progress).await?;
            Ok(true)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_copy_cannot_be_dropped_or_rejected_by_its_own_headers() {
        let mut original = HeaderMap::new();
        for name in ["Nats-Msg-Id", "nats-expected-stream", "Nats-TTL", "x-order"] {
            original.insert(name, "1");
        }
        let refusal = Refusal::from(ErrorCode::PolicyDenied);
        let kept = refused_headers(Some(&original), refusal, Some("here"));
        let mut names: Vec<&str> = kept.iter().map(|(name, _)| AsRef::as_ref(name)).collect();
        names.sort_unstable();
        assert_eq!(names, [MESSAGE_ID, REFUSAL_REASON, REFUSAL_CODE, "x-order"]);
        let id = kept.get(MESSAGE_ID).map(|value| value.as_str());
        assert_eq!(id, Some("here"));
    }
}
