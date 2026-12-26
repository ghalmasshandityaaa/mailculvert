//! Redis Streams, read by a consumer group.
//!
//! An entry has the message in its field `payload`, and may have `mailculvert-envelope` next to it.
//!
//! **Identity:** the key of the stream, the ID of the entry and a mark. Entry IDs are times, and a stream that
//! was deleted and created again can use one twice. Redis has nothing that tells the two streams apart, but a
//! consumer group and its consumers are deleted together with their stream. So the mark is the name of a
//! consumer that reads nothing, with a random part, which the first gateway creates in the group.
//!
//! **Acknowledgement:** `XACK`, after the commit. An entry that was not acknowledged stays pending with its
//! consumer. While the gateway works on it, it keeps the idle time of the entry short; when the gateway dies,
//! the time passes and another consumer takes it with `XAUTOCLAIM`. Redis counts the deliveries. A refused
//! message is added to the dead-letter stream before it is acknowledged.
//!
//! **Loss:** trimming deletes entries, read or not. Each read asks for the counters of the stream in the same
//! transaction, so entries that were deleted unread are noticed and counted. Whether Redis itself keeps what it
//! has confirmed depends on its persistence; the connection test says what is set.
//!
//! **Egress:** the client gets a stream that is open already. An answer that points to another node is an
//! error, and never followed.

use std::{
    fmt::Write,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use mailculvert_app::{
    ports::{BoxFuture, TestStep},
    sources::StoredSource,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{error::ErrorCode, submission::SourcePosition};
use mailculvert_providers::egress::Egress;
use redis::{
    AsyncConnectionConfig, Cmd, FromRedisValue, RedisConnectionInfo, RedisError,
    aio::MultiplexedConnection,
    cmd, pipe,
    streams::{StreamInfoConsumersReply, StreamInfoGroupsReply, StreamPendingCountReply},
};
use rustls::pki_types::ServerName;
use tokio::{sync::Notify, time::Instant};
use tokio_rustls::TlsConnector;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use crate::{
    connectors::{Shared, step},
    message::ENVELOPE_ATTRIBUTE,
    runner::lock,
    settings::{Server, Settings, TLS_FAILED},
    source::{
        Arrival, Client, Outcome, Payload, Receipt, Refusal, Session, SourceError, check_size,
    },
};

const PAYLOAD: &[u8] = b"payload";
const REFUSAL_CODE: &str = "x-mailculvert-refusal";
const REFUSAL_REASON: &str = "x-mailculvert-reason";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one look for new entries waits. Shorter than any claim.
const BLOCK: Duration = Duration::from_secs(5);
const MARK: &str = "mailculvert-stream:";
const CONSUMER: &str = "mailculvert:";
/// Consumers of gateways that died are removed after this time, once nothing is pending with them.
const FORGET_AFTER: Duration = Duration::from_secs(60 * 60);

/// Finds the mark of the group or creates it, in one step, so that two gateways never have different ones.
const FIND_MARK: &str = "\
for _, consumer in ipairs(redis.call('XINFO', 'CONSUMERS', KEYS[1], ARGV[1])) do
  if string.sub(consumer[2], 1, #ARGV[2]) == ARGV[2] then return consumer[2] end
end
redis.call('XGROUP', 'CREATECONSUMER', KEYS[1], ARGV[1], ARGV[2] .. ARGV[3])
return ARGV[2] .. ARGV[3]";

const LOST: SourceError = SourceError::Failed("the connection to Redis was lost");

/// In their order, with everything the producer wrote.
type Fields = Vec<(Vec<u8>, Vec<u8>)>;
/// Without fields when the entry was deleted.
type Entry = (String, Option<Fields>);

struct RedisStream {
    server: Server,
    username: Option<String>,
    password: Option<Secret<String>>,
    database: i64,
    stream: String,
    group: String,
    dead_letters: Option<String>,
    claim: Duration,
    /// For the names of the consumer and of the mark.
    random: String,
    limit: u64,
    egress: Egress,
}

pub(crate) fn client(source: &StoredSource, shared: &Shared) -> Outcome<Box<dyn Client>> {
    let settings = Settings::new(source)?;
    let has_password = source.secrets.iter().any(|(name, _)| name == "password");
    let mut random = String::with_capacity(32);
    for byte in shared.random::<16>() {
        let _ = write!(random, "{byte:02x}");
    }
    Ok(Box::new(RedisStream {
        server: settings.server()?,
        username: settings.optional("username")?,
        password: has_password
            .then(|| settings.secret("password"))
            .transpose()?,
        database: settings.number("database")?,
        stream: settings.text("stream")?,
        group: settings.text("group")?,
        dead_letters: settings.optional("dead_letter_stream")?,
        claim: Duration::from_secs(settings.number("claim_seconds")?),
        random,
        limit: shared.limit(&source.record),
        egress: shared.egress.clone(),
    }))
}

/// Only the code: the texts of Redis name keys and users.
fn failed(what: &'static str) -> impl Fn(RedisError) -> SourceError {
    move |error| {
        if error.is_cluster_error() {
            return SourceError::Failed(
                "another node of the Redis cluster has the stream; the settings must name that node",
            );
        }
        if error.is_io_error() || error.is_connection_dropped() || error.is_timeout() {
            return LOST;
        }
        let code = error
            .code()
            .filter(|code| code.len() <= 20 && code.bytes().all(|byte| byte.is_ascii_uppercase()));
        match code {
            Some(code) => SourceError::Refused(what, code.to_owned()),
            None => SourceError::Failed(what),
        }
    }
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// Closed when the last of its clones and `_driver` are dropped.
struct Line {
    connection: MultiplexedConnection,
    _driver: AbortOnDropHandle<()>,
}

impl Line {
    async fn ask<T: FromRedisValue>(&self, command: &Cmd, what: &'static str) -> Outcome<T> {
        let mut connection = self.connection.clone();
        let answer = command.query_async(&mut connection).await;
        answer.map_err(failed(what))
    }
}

impl RedisStream {
    async fn connect(&self) -> Outcome<Line> {
        let connecting = tokio::time::timeout(CONNECT_TIMEOUT, self.connect_now()).await;
        connecting.map_err(|_| SourceError::Failed("Redis did not answer in time"))?
    }

    async fn connect_now(&self) -> Outcome<Line> {
        let policy = self.server.policy(&self.egress)?;
        let stream = policy.open(self.server.destination()).await?;
        let mut info = RedisConnectionInfo::default()
            .set_db(self.database)
            .set_skip_set_lib_name();
        if let Some(username) = &self.username {
            info = info.set_username(username);
        }
        if let Some(password) = &self.password {
            info = info.set_password(password.expose());
        }
        let config =
            AsyncConnectionConfig::new().set_response_timeout(Some(BLOCK + ANSWER_TIMEOUT));
        let refused = failed("the sign-in failed");
        // The same steps for two types of stream.
        macro_rules! start {
            ($stream:expr) => {{
                let started = MultiplexedConnection::new_with_config(&info, $stream, config).await;
                let (connection, driver) = started.map_err(refused)?;
                Line {
                    connection,
                    _driver: AbortOnDropHandle::new(tokio::spawn(driver)),
                }
            }};
        }
        if !self.server.encrypted {
            return Ok(start!(stream));
        }
        let host = self.server.host.trim_matches(['[', ']']).to_owned();
        let name = ServerName::try_from(host).map_err(|_| SourceError::Failed(TLS_FAILED))?;
        let tls = TlsConnector::from(self.server.tls_config()?);
        let stream = tls.connect(name, stream).await;
        Ok(start!(stream.map_err(|error| match error.kind() {
            std::io::ErrorKind::InvalidData => SourceError::Failed(TLS_FAILED),
            _ => LOST,
        })?))
    }

    /// Fails unless the stream has the group and the other stream, if there is one yet, can be used.
    async fn check(&self, line: &Line) -> Outcome {
        const UNUSABLE: &str = "the stream or its consumer group cannot be used";
        let groups: StreamInfoGroupsReply = line
            .ask(cmd("XINFO").arg("GROUPS").arg(&self.stream), UNUSABLE)
            .await?;
        if !groups.groups.iter().any(|group| group.name == self.group) {
            return Err(SourceError::Failed("the stream has no such consumer group"));
        }
        if let Some(stream) = &self.dead_letters {
            let unusable = "the stream for refused messages cannot be used";
            let kind: String = line.ask(cmd("TYPE").arg(stream), unusable).await?;
            if kind != "stream" && kind != "none" {
                return Err(SourceError::Failed(unusable));
            }
        }
        Ok(())
    }

    /// What a crash of Redis can cost.
    async fn persistence(line: &Line) -> Outcome<&'static str> {
        let command = cmd("CONFIG").arg("GET").arg("append*").take();
        let settings: std::collections::HashMap<String, String> = match line.ask(&command, "").await
        {
            Ok(settings) => settings,
            Err(LOST) => return Err(LOST),
            Err(_) => {
                return Ok(
                    "Redis does not tell its persistence settings. Only appendonly yes with \
                         appendfsync always keeps every message through a crash.",
                );
            }
        };
        let get = |name: &str| settings.get(name).map(String::as_str);
        Ok(match (get("appendonly"), get("appendfsync")) {
            (Some("yes"), Some("always")) => "Redis writes every message to disk at once.",
            (Some("yes"), Some("everysec")) => {
                "A crash of Redis can lose the last second: appendfsync is everysec, not always."
            }
            (Some("yes"), _) => {
                "A crash of Redis can lose the last half minute or more: appendfsync is no."
            }
            _ => "A crash of Redis loses everything since its last snapshot: appendonly is off.",
        })
    }

    async fn join(&self) -> Outcome<RedisSession> {
        const UNUSABLE: &str = "the consumer group cannot be used";
        let line = self.connect().await?;
        self.check(&line).await?;
        let mark: String = line
            .ask(
                cmd("EVAL")
                    .arg(FIND_MARK)
                    .arg(1)
                    .arg(&self.stream)
                    .arg(&self.group)
                    .arg(MARK)
                    .arg(&self.random),
                UNUSABLE,
            )
            .await?;
        let place = Place {
            stream: self.stream.clone(),
            group: self.group.clone(),
            consumer: format!("{CONSUMER}{}", self.random),
            dead_letters: self.dead_letters.clone(),
            claim: self.claim,
        };
        let consumers: StreamInfoConsumersReply = line
            .ask(&place.command("XINFO", "CONSUMERS"), UNUSABLE)
            .await?;
        for consumer in consumers.consumers {
            if consumer.name.starts_with(CONSUMER)
                && consumer.pending == 0
                && consumer.idle as u128 > FORGET_AFTER.as_millis()
            {
                let mut remove = place.command("XGROUP", "DELCONSUMER");
                let _: i64 = line.ask(remove.arg(consumer.name), UNUSABLE).await?;
            }
        }
        Ok(RedisSession {
            shared: std::sync::Arc::new(Joined {
                line,
                place,
                sweep: Notify::new(),
            }),
            waiting: self.connect().await?,
            mark,
            sweeping: Mutex::new(Sweeping {
                cursor: START.to_owned(),
                next: Instant::now(),
            }),
            missing: Mutex::default(),
            lost: AtomicU64::new(0),
            limit: self.limit,
        })
    }
}

impl Client for RedisStream {
    fn open(&self) -> BoxFuture<'_, Outcome<Box<dyn Session>>> {
        Box::pin(async { Ok(Box::new(self.join().await?) as Box<dyn Session>) })
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(async {
            let mut steps = Vec::new();
            let connected = step(
                &mut steps,
                "connection",
                "Connected and signed in.",
                self.connect(),
            );
            if let Some(line) = connected.await {
                let passed = "The stream has the consumer group.";
                step(&mut steps, "stream", passed, self.check(&line)).await;
                let persistence = Self::persistence(&line);
                let said = step(&mut steps, "persistence", "", persistence).await;
                if let (Some(said), Some(step)) = (said, steps.last_mut()) {
                    said.clone_into(&mut step.detail);
                }
            }
            steps
        })
    }
}

struct Place {
    stream: String,
    group: String,
    consumer: String,
    dead_letters: Option<String>,
    claim: Duration,
}

impl Place {
    /// With the stream and the group behind it.
    fn command(&self, name: &str, part: &str) -> Cmd {
        let mut command = cmd(name);
        if !part.is_empty() {
            command.arg(part);
        }
        command.arg(&self.stream).arg(&self.group).take()
    }
}

/// What the receipts need.
struct Joined {
    line: Line,
    place: Place,
    /// An entry was given back.
    sweep: Notify,
}

impl Joined {
    /// Whose entry it is and how often it was delivered. `None` when it is not pending any more.
    async fn pending(&self, id: &str) -> Outcome<Option<(String, usize)>> {
        let mut command = self.place.command("XPENDING", "");
        command.arg(id).arg(id).arg(1);
        let pending: StreamPendingCountReply = self
            .line
            .ask(&command, "the pending messages cannot be read")
            .await?;
        let entry = pending.ids.into_iter().next();
        Ok(entry.map(|entry| (entry.consumer, entry.times_delivered)))
    }

    /// Sets the idle time of an entry, unless another consumer has it.
    async fn hold(&self, id: &str, idle: Duration, deliveries: Option<u32>) -> Outcome<bool> {
        match self.pending(id).await? {
            Some((consumer, _)) if consumer != self.place.consumer => return Ok(false),
            // Trimmed or acknowledged. If it was trimmed, only this gateway still has it.
            None => return Ok(true),
            Some(_) => {}
        }
        let mut command = self.place.command("XCLAIM", "");
        command.arg(&self.place.consumer).arg(0).arg(id);
        command.arg("IDLE").arg(millis(idle));
        if let Some(deliveries) = deliveries {
            command.arg("RETRYCOUNT").arg(deliveries);
        }
        let _: Vec<String> = self
            .line
            .ask(command.arg("JUSTID"), "a message cannot be kept")
            .await?;
        Ok(true)
    }
}

const START: &str = "0-0";

struct Sweeping {
    /// Where the next look for abandoned entries starts.
    cursor: String,
    next: Instant,
}

/// Entries that were deleted before the group read them, as of a number of entries that it has read.
#[derive(Default)]
struct Missing {
    read: u64,
    count: u64,
}

impl Missing {
    /// How many are new. While the group reads nothing, the same ones are missing each time.
    fn update(&mut self, read: u64, count: u64) -> u64 {
        let known = if read == self.read { self.count } else { 0 };
        *self = Self { read, count };
        count.saturating_sub(known)
    }
}

struct RedisSession {
    shared: std::sync::Arc<Joined>,
    /// Only waits for new entries, which blocks a connection.
    waiting: Line,
    mark: String,
    sweeping: Mutex<Sweeping>,
    missing: Mutex<Missing>,
    lost: AtomicU64,
    limit: u64,
}

/// The parts of `XINFO STREAM` that count.
type Counters = std::collections::HashMap<String, redis::Value>;

fn counter(counters: &Counters, name: &str) -> Option<u64> {
    redis::from_redis_value_ref(counters.get(name)?).ok()
}

impl RedisSession {
    /// Entries that were given back, or whose consumer has not been heard of for too long.
    async fn sweep(&self, max: usize) -> Outcome<Vec<Arrival>> {
        const FAILED: &str = "abandoned messages cannot be taken over";
        let place = &self.shared.place;
        let cursor = {
            let sweeping = lock(&self.sweeping);
            if sweeping.cursor == START && Instant::now() < sweeping.next {
                return Ok(Vec::new());
            }
            sweeping.cursor.clone()
        };
        let mut command = place.command("XAUTOCLAIM", "");
        command
            .arg(&place.consumer)
            .arg(millis(place.claim))
            .arg(cursor)
            .arg("COUNT")
            .arg(max);
        let (cursor, entries, deleted): (String, Vec<Entry>, Vec<String>) =
            self.shared.line.ask(&command, FAILED).await?;
        {
            let mut sweeping = lock(&self.sweeping);
            sweeping.cursor = cursor;
            sweeping.next = Instant::now() + place.claim / 4;
        }
        self.lost.fetch_add(deleted.len() as u64, Ordering::Relaxed);
        let mut arrivals = Vec::with_capacity(entries.len());
        for entry in entries {
            let pending = self.shared.pending(&entry.0).await?;
            let attempt = pending.map_or(1, |(_, count)| count);
            arrivals.push(self.arrival(entry, u32::try_from(attempt).unwrap_or(u32::MAX)));
        }
        Ok(arrivals)
    }

    /// New entries, and the ID of the last one that the group has read.
    async fn read(&self, max: usize) -> Outcome<(Vec<Arrival>, String)> {
        const FAILED: &str = "the stream cannot be read";
        let place = &self.shared.place;
        let mut connection = self.shared.line.connection.clone();
        // One transaction, so that nothing is deleted between the counting and the reading.
        let answer = pipe()
            .atomic()
            .cmd("XINFO")
            .arg("STREAM")
            .arg(&place.stream)
            .cmd("XINFO")
            .arg("GROUPS")
            .arg(&place.stream)
            .cmd("XREADGROUP")
            .arg("GROUP")
            .arg(&place.group)
            .arg(&place.consumer)
            .arg("COUNT")
            .arg(max)
            .arg("STREAMS")
            .arg(&place.stream)
            .arg(">")
            .query_async(&mut connection)
            .await;
        type Read = Option<Vec<(String, Vec<Entry>)>>;
        let (stream, groups, read): (Counters, StreamInfoGroupsReply, Read) =
            answer.map_err(failed(FAILED))?;
        let mut groups = groups.groups.into_iter();
        let group = groups.find(|group| group.name == place.group);
        let group = group.ok_or(SourceError::Failed(FAILED))?;
        let added = counter(&stream, "entries-added");
        let added = added.ok_or(SourceError::Failed("Redis 7 or later is needed"))?;
        let length = counter(&stream, "length").unwrap_or(added);
        // Unknown after XGROUP SETID, until the group reads something.
        if let Some(read) = group.entries_read.map(|read| read as u64) {
            let missing = added.saturating_sub(length).saturating_sub(read);
            let new = lock(&self.missing).update(read, missing);
            self.lost.fetch_add(new, Ordering::Relaxed);
        }
        let entries = read.into_iter().flatten().flat_map(|(_, entries)| entries);
        let arrivals = entries.map(|entry| self.arrival(entry, 1)).collect();
        Ok((arrivals, group.last_delivered_id))
    }

    /// Returns when there is an entry behind this one, without taking it, or after a while.
    async fn wait(&self, last: &str) -> Outcome {
        let mut command = cmd("XREAD");
        command.arg("COUNT").arg(1).arg("BLOCK").arg(millis(BLOCK));
        command
            .arg("STREAMS")
            .arg(&self.shared.place.stream)
            .arg(last);
        let _: redis::Value = self
            .waiting
            .ask(&command, "the stream cannot be read")
            .await?;
        Ok(())
    }

    fn arrival(&self, (id, fields): Entry, attempt: u32) -> Arrival {
        let fields = fields.unwrap_or_default();
        let field = |name: &[u8]| {
            let mut fields = fields.iter();
            fields
                .find(|(known, _)| known == name)
                .map(|(_, value)| value.as_slice())
        };
        // With the fields that mean nothing here, which take memory all the same.
        let size = fields.iter().map(|(_, value)| value.len()).sum();
        let message = check_size(size, self.limit).and_then(|()| {
            let body = field(PAYLOAD).ok_or(Refusal::new(
                ErrorCode::ValidationFailed,
                "The entry has no field named payload.",
            ))?;
            Payload::copy(field(ENVELOPE_ATTRIBUTE.as_bytes()), body, self.limit)
        });
        let position = serde_json::to_string(&(&self.shared.place.stream, &self.mark, &id));
        let position = position
            .ok()
            .and_then(|text| SourcePosition::try_from(text).ok());
        Arrival {
            position: position.ok_or(Refusal::new(
                ErrorCode::ValidationFailed,
                "The message has no usable position.",
            )),
            size: size as u64,
            message,
            attempt,
            receipt: Box::new(RedisReceipt {
                shared: std::sync::Arc::clone(&self.shared),
                // Only the dead-letter stream needs them again.
                fields: match self.shared.place.dead_letters {
                    Some(_) => fields,
                    None => Fields::new(),
                },
                id,
                attempt,
            }),
        }
    }
}

impl Session for RedisSession {
    fn receive<'a>(
        &'a self,
        max: usize,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Outcome<Vec<Arrival>>> {
        Box::pin(async move {
            loop {
                let abandoned = self.sweep(max).await?;
                if !abandoned.is_empty() || stop.is_cancelled() {
                    return Ok(abandoned);
                }
                let (new, last) = self.read(max).await?;
                if !new.is_empty() || self.lost.load(Ordering::Relaxed) > 0 {
                    return Ok(new);
                }
                let next_sweep = lock(&self.sweeping).next;
                tokio::select! {
                    biased;
                    () = stop.cancelled() => return Ok(Vec::new()),
                    () = self.shared.sweep.notified() => {
                        lock(&self.sweeping).next = Instant::now();
                    }
                    () = tokio::time::sleep_until(next_sweep) => {}
                    waited = self.wait(&last) => waited?,
                }
            }
        })
    }

    fn lag(&self) -> BoxFuture<'_, Outcome<Option<u64>>> {
        Box::pin(async {
            let place = &self.shared.place;
            let command = cmd("XINFO").arg("GROUPS").arg(&place.stream).take();
            let line = &self.shared.line;
            let groups: StreamInfoGroupsReply =
                line.ask(&command, "the stream cannot be read").await?;
            let mut groups = groups.groups.into_iter();
            let group = groups.find(|group| group.name == place.group);
            Ok(group.and_then(|group| group.lag).map(|lag| lag as u64))
        })
    }

    fn lost(&self, _last: bool) -> u64 {
        self.lost.swap(0, Ordering::Relaxed)
    }

    fn close(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let Joined { line, place, .. } = &*self.shared;
            // Removing a consumer with pending entries would lose them.
            let mut pending = place.command("XPENDING", "");
            pending.arg("-").arg("+").arg(1).arg(&place.consumer);
            let pending: Outcome<StreamPendingCountReply> = line.ask(&pending, "").await;
            if pending.is_ok_and(|pending| pending.ids.is_empty()) {
                let mut remove = place.command("XGROUP", "DELCONSUMER");
                let _: Outcome<i64> = line.ask(remove.arg(&place.consumer), "").await;
            }
        })
    }
}

struct RedisReceipt {
    shared: std::sync::Arc<Joined>,
    id: String,
    fields: Fields,
    attempt: u32,
}

impl Receipt for RedisReceipt {
    fn accept(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async {
            let mut command = self.shared.place.command("XACK", "");
            let done = "a message cannot be acknowledged";
            let _: i64 = self.shared.line.ask(command.arg(&self.id), done).await?;
            Ok(())
        })
    }

    fn keeps_refused(&self) -> bool {
        self.shared.place.dead_letters.is_some()
    }

    fn refuse(&mut self, refusal: Refusal) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(async move {
            let Some(stream) = &self.shared.place.dead_letters else {
                return Ok(false);
            };
            let mut command = cmd("XADD");
            command.arg(stream).arg("*");
            let ours = [REFUSAL_CODE.as_bytes(), REFUSAL_REASON.as_bytes()];
            for (name, value) in &self.fields {
                if !ours.contains(&name.as_slice()) {
                    command.arg(name).arg(value);
                }
            }
            command.arg(REFUSAL_CODE).arg(refusal.code.as_str());
            command.arg(REFUSAL_REASON).arg(refusal.reason);
            let added: Outcome<String> = self.shared.line.ask(&command, "").await;
            match added {
                Ok(_) => {}
                Err(LOST) => return Err(LOST),
                Err(_) => return Ok(false),
            }
            self.accept().await?;
            Ok(true)
        })
    }

    /// Makes the entry look abandoned after the pause, so that whoever looks next takes it.
    fn retry(&mut self, after: Duration) -> BoxFuture<'_, Outcome> {
        Box::pin(async move {
            tokio::time::sleep(after).await;
            let shared = &self.shared;
            shared.hold(&self.id, shared.place.claim, None).await?;
            shared.sweep.notify_one();
            Ok(())
        })
    }

    /// The delivery does not count, because nothing was tried.
    fn release(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async {
            let claim = self.shared.place.claim;
            let earlier = self.attempt.saturating_sub(1);
            self.shared.hold(&self.id, claim, Some(earlier)).await?;
            Ok(())
        })
    }

    fn lease(&self) -> Option<Duration> {
        Some(self.shared.place.claim)
    }

    fn renew(&mut self) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(self.shared.hold(&self.id, Duration::ZERO, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_entries_are_counted_once() {
        let mut missing = Missing::default();
        assert_eq!(missing.update(2, 0), 0);
        assert_eq!(missing.update(2, 3), 3);
        assert_eq!(missing.update(2, 3), 0);
        assert_eq!(missing.update(2, 5), 2);
        // The group has read on, and its counter now includes them.
        assert_eq!(missing.update(8, 0), 0);
        assert_eq!(missing.update(8, 1), 1);
        assert_eq!(missing.update(9, 1), 1);
    }
}
