# Adding a message source

`rabbitmq.rs` is the example for a broker that pushes, `outbox.rs` for a source that is polled and has leases. Copy the closer one.

The promise: a message from a reliable source is neither lost nor accepted twice, wherever a process dies. It rests on one order that no connector may change: **commit message and receipt together, then acknowledge.** A lost acknowledgement leads to a second delivery, whose receipt is found.

## Files

| Where | What |
|---|---|
| `crates/mailculvert-app/src/sources/<kind>.rs` | The form. Add it to `SOURCES`. `place` names the fields that say where the messages are |
| `crates/mailculvert-connectors/src/<kind>.rs` | `Client`, `Session` and `Receipt` of `source.rs`. Add it to `client()` in `connectors.rs`, behind a feature of its own that is in `default` |
| `crates/mailculvert-connectors/tests/guarantees/<kind>.rs` | A `Harness`, then `scenarios::run` and `scenarios::ten_thousand` against a real server |

The runner does the rest: concurrency, prefetch, rate, backoff, pause, drain, health, the contract (`connector-message.schema.json`), and the decision between accepted, refused and retried.

## Steps

1. **Identity.** `Arrival::position` is the most stable name that the source has for the message, written with `serde_json` so that its parts cannot run together. Refuse a message without one. Say at the top of the file what counts as a duplicate and what does not.
2. **Receiving.** `receive` returns early when `stop` is cancelled and is never dropped half way. Give the count of deliveries as `attempt` if the source has one, or keep a count of failures there.
3. **Settling.** `accept` acknowledges. `keeps_refused` is true if the source has a dead-letter destination; `refuse` then returns `true` only after that copy is confirmed. Without one, the runner quarantines a description first and calls `refusing`, then `accept`, for a source that answers somebody. Dropping a receipt must lead to a redelivery, or, where the source has none, be counted as a loss.
4. **Leases.** If the source gives a message to others after a time, implement `lease` and `renew`. The gateway keeps messages for as long as its storage is down, so this happens in practice.
5. **Egress.** Call `Server::check` before every connection and give the client only the addresses that it returns. The host of the settings stays the name in the certificate. No TLS means `internal_only`.
6. **Errors.** Fixed texts and codes only: servers quote users, addresses and values. Use `SourceError::SignIn` where the server refuses the credentials or their rights, and nowhere else: it raises an alert that says so.
7. **Envelope attribute.** Where the source has headers, pass `mailculvert-envelope` as `Payload::envelope`; the body is then raw MIME. The contract reads it, and with it every address in `From` and `Sender`. A connector checks no senders itself.
8. **Memory.** Nothing that a producer sends may end the process: the message was not acknowledged, so it would come back after each restart. Call `Payload::copy`, or move the body, so that a message above `Shared::limit` is refused before it is copied or parsed. The runner asks `receive` for no more than `Shared::at_once`, and for nothing while the gateway holds too much. A client that takes messages by itself gets `at_once` as its prefetch, and `Memory::share` limits what waits in an `Inbox`. One that is asked learns its limit anew each time; one that is told once can follow `Memory::sources`.
9. **Loss.** A source that can lose messages says when in `SourceForm::loss_warning`, which the health shows, and counts in `Session::lost` what the gateway itself had to drop.

| Client | How it keeps the checked address |
|---|---|
| lapin | `Connection::connector` with our own closure, which dials the address |
| sqlx | PostgreSQL `hostaddr`; MySQL the address as host and `tls_sni_servername` |
| async-nats | The address as host, `tls_server_name`, own authorities through `tls_client_config`, `ignore_discovered_servers`, and `max_reconnects(1)` (0 means for ever): the client reconnects by itself, without a new check, so the session ends at `Disconnected` |
| redis | `MultiplexedConnection::new_with_config` takes a stream that is open already, so `Egress::open` dials and rustls checks the name. Redirects of a cluster come back as errors; the client without its cluster feature never follows them |
| rumqttc (two libraries) | `set_socket_connector` dials; the broker of the options stays the name in the certificate. It follows no redirect |
| SQS, without the SDK | Five JSON calls through the HTTP client of `mailculvert-providers`, which has the policy built in, signed like those to SES |
| krafka | A SOCKS5 listener on loopback with a random password (`kafka/tunnel.rs`). Every connection goes through it, also to brokers that only the metadata names. Internal ones must be listed in the settings |

## Memory

All sources together may hold 256 MiB, or two of the largest messages if that is more. A source is asked for as many messages in one go as fit into its share of that, the total divided by the enabled sources, and at least for one. The largest message counts as twice `max_size` and 1 MiB, and never as less than 16 MiB. So `prefetch` is an upper limit, and a source with a smaller `max_size` may take more at once, up to that.

This is a limit on what is asked for, not on what a server sends. The clients of RabbitMQ and MQTT read a message completely before they say how large it is, so what the server lets through counts. RabbitMQ 4 takes 16 MiB by default, RabbitMQ 3 up to 128 MiB (`max_message_size`). Lower this where producers are not trusted. An entry of Redis can have 512 MiB, so scripts measure the entries there, and one that is too large is refused without ever leaving Redis.

When sources are enabled or disabled, the shares change. A source that asks for messages itself (Redis, SQS, JetStream, the outbox tables) follows with its next request. RabbitMQ takes a new prefetch for a new consumer only, so the source cancels the old consumer and starts another one on the same connection. MQTT tells its limit when it connects, and the Kafka client has its own when it is made: these two keep the old one until the next connection. A change of the source, or a pause, makes a new one. The one message that each source may always take adds up as well, so a workspace can have 50 sources.

MQTT packets are taken up to twice the gateway's largest message and 1 MiB. An MQTT 5 broker is told so and drops a larger message without telling anybody, as the protocol wants it. An MQTT 3.1.1 broker would send it after every connection, so the source stops with a problem that says so. Remove the message by ending the session at the broker, which drops everything else that waits in it, then pause and resume the source.

## What to use, and what goes wrong

| Source | Identity | Acknowledge with | Trap |
|---|---|---|---|
| RabbitMQ (done) | Virtual host, queue, `message_id` | `basic.ack` | A quorum queue deletes a message after 20 failed deliveries, such as lost connections, unless `x-delivery-limit` is -1. Since 4.3 only `x-acquired-count` also counts messages that were given back. Classic queues do not count deliveries |
| Outbox (done) | Server, database, table, key | `UPDATE` that checks the claim | A key that is used again is a lost message. MySQL needs the index on `available_at` |
| Kafka (done) | Cluster ID, topic, topic ID, partition, offset, leader epoch | Offset commit | A commit covers everything before it. Commit only up to the first message that is not settled, per partition, and drop that state when the partition is taken away. A refused message must be in the dead-letter topic before its offset is passed. Without the topic ID, a topic that was created again looks like the old one, and without the epoch, so does a message after an unclean election. Kafka counts no deliveries, so failures stand in the metadata of the commit |
| JetStream (done) | Stream, its creation time, stream sequence, time of storing | `double_ack` | `ack` does not wait for the server. Send `AckKind::Progress` within `ack_wait`. A deleted and recreated stream starts at 1 again. After `max_deliver` a message is no longer delivered and stays unseen, so the consumer must have -1 and the gateway gives up itself. A pull request that is still open takes a message that is given back at once, so give it back with a delay. The client lets only 5,000 publishes wait for their confirmation |
| NATS Core (done) | None: only the `idempotency_key` of the message | Nothing; optionally a reply after the commit | No guarantee: whatever is published while nobody listens is gone, and a client that reads too slowly loses more. `Nats-Msg-Id` removes duplicate publishes in JetStream only. The reply subject is chosen by the publisher: never publish to one that starts with `$` |
| Redis Streams (done) | Key, a mark in the consumer group, entry ID | `XACK` | After a crash, entries stay pending with a consumer that no longer exists: run `XAUTOCLAIM` at the start and from time to time. `XGROUP DELCONSUMER` loses what is pending. `MAXLEN` deletes unread entries; `entries-added`, `length` and `entries-read`, read in one transaction, tell how many. See below for durability |
| SQS (done) | Queue ARN and message ID; in a FIFO queue the deduplication ID, unless it is made from the content | `DeleteMessage` | The visibility timeout ends while you work: renew it with `ChangeMessageVisibility`, 12 hours at most from the delivery. In a standard queue, a producer that sends again gets another message ID, so it needs an `idempotency_key`. So does a message that is moved back from a dead-letter queue. Receipt handles change with each delivery. Every delivery counts for `maxReceiveCount`, also one that a restart gave back |
| MQTT (done) | Topic and the producer's key, in a user property (v5) or the document | `PUBACK` or `PUBREC`, by hand | QoS 0 has no guarantee. QoS 1 and 2 need a fixed client ID and a persistent session. The packet identifier is used again and is no identity. Retained messages come again at each subscription. No count of deliveries, and nothing gives a message back. See below for the broker and the libraries |
| Signed webhook (done) | The sender's event ID | Status 200 after the commit | Sign the ID too, or a captured request passes under another one. Check the signature over the bytes as received, and the timestamp, before parsing. Answer 503 while storage is down, 200 for a duplicate, 422 for a refused message, which has no other place than the quarantine |

An `idempotency_key` works for 24 hours. A receipt has no age limit, because no source has one: a queue without expiry, a Kafka offset that was set back or a table row delivers again after any time. Receipts therefore live as long as their source, about 100 bytes for each message, and go 24 hours after it was removed. A source that is created again is a new one and knows none of them.

Files for `sqlite_outbox` belong into `sources/` in the data directory of the gateway.

## Who a message is from

The `sender` of the document and every address in `From` and `Sender` of the message must be among the allowed senders of the source. Otherwise the message is refused with `sender_not_authorized` or `from_not_authorized`, goes to the dead-letter destination or the quarantine with that code, and is not tried again. A producer that uses a bounce address of its own needs both addresses in the senders of the source, and both in those of the account. The null sender is no exception for `From`.

## Kafka

The connector commits per partition the offset of the first unfinished message. A crash therefore brings back finished messages behind an unfinished one, up to 10,000 of a partition; their receipts are found. `kafka/progress.rs` has this rule and `Group` in `kafka.rs` the one lock that keeps commits and rebalances apart. krafka's own `OffsetTracker` follows the same rule but cannot write metadata.

A crashed member blocks its partitions until the broker gives it up: 10 seconds in the classic protocol, and `group.consumer.session.timeout.ms` of the broker, 45 seconds by default, in that of Kafka 4.

Kafka deletes messages after the retention time, read or not, and the connector does not notice. A crash between the write to the dead-letter topic and the commit writes a second copy there.

## Redis

Entries have the message in the field `payload`, and the envelope of raw MIME in `mailculvert-envelope`. Redis 7 is the oldest that works. The user needs `XINFO`, `XLEN`, `XREADGROUP`, `XAUTOCLAIM`, `XCLAIM`, `XPENDING`, `XACK`, `XGROUP`, `TYPE`, `EVAL` and, for the dead-letter stream, `XADD` and `XRANGE`. New entries are looked for five times a second, because a blocking `XREAD` would send the next entry whatever its size.

An entry that is too large goes to the dead-letter stream inside Redis, with its first 3,000 fields. In a cluster that works only when both streams are in the same slot, for example `{mail}` and `{mail}-refused`; otherwise the entry stays pending and the health of the source says so. While a script handles an entry of some hundred MiB, Redis answers nobody else.

| Setting | What a crash of Redis can cost |
|---|---|
| `appendonly yes`, `appendfsync always` | Nothing that Redis has confirmed |
| `appendfsync everysec` (default of the append-only file) | About the last second: messages, and acknowledgements, whose receipts are then found |
| `appendfsync no` | What the system has not written yet, often 30 seconds |
| Snapshots only | Everything since the last one |

Replication is asynchronous, so a failover can lose confirmed messages with every setting, unless the producer uses `WAIT` or `WAITAOF`. An eviction policy for all keys can delete the whole stream.

The mark that tells a stream from its successor is a consumer named `mailculvert-stream:…`. Do not delete it, nor the group: entries that are read under a new mark are new messages. `XGROUP SETID` goes back without that.

## SQS

Refused messages go to the queue in the redrive policy, so there is no setting for it. With `credentials` set to `role`, the gateway uses the role of its container: through STS with the token of a service account, or from the addresses of ECS and EKS, which the egress policy opens for this purpose only. An instance administrator has to approve it, and the metadata address of the machine is never asked.

The tests run against ElasticMQ. They do not show that AWS accepts our signature (its published examples pass), nor the effect of IAM, throttling, the 12 hour limit, a size above 1 MiB, or deliveries that SQS repeats by itself, which the harness imitates.

## NATS

A JetStream source reads a durable pull consumer that exists already, with explicit acknowledgement and `max_deliver` -1; the stream for refused messages must be another one. A repeated publish is a second message unless the producer gives an `idempotency_key` or the stream removes it by its `Nats-Msg-Id`. A NATS Core source joins a queue group and holds up to 1,024 messages, or its share of the memory; what arrives beyond that is dropped and counted in the health of the source.

## MQTT

Mosquitto, as it comes, drops messages beyond 1,000 queued per client (`max_queued_messages`), refuses packets above 2,000,000 bytes (`max_packet_size`) and forgets everything at a restart without `persistence`. The broker keeps messages only from the gateway's first subscription on.

One client ID is one connection: a second gateway instance takes the session over, and the first one takes it back later. Nothing is lost or stored twice, but one instance works at a time, also with a shared subscription. The count of failed deliveries starts again when the gateway restarts.

rumqttc starts with a limit of 10 KiB for incoming packets, and `set_receive_maximum` and its like put it back, so set ours last. On a session that the broker kept and the library knows nothing about, the MQTT 5 library sends no `SUBSCRIBE` and no publish; `NothingKept` in `mqtt.rs` tells it that the session is empty. Both libraries have the crate name `rumqttc`, so the workspace renames them.

## Signed webhooks

As in the [Standard Webhooks](https://www.standardwebhooks.com/) specification: the headers `webhook-id` (without a dot), `webhook-timestamp` (Unix seconds) and `webhook-signature` (`v1,` and the base64 of HMAC-SHA256 over `id.timestamp.body`, several separated by spaces). The body is the JSON document of the contract; there is no envelope attribute, because a header is not signed. The HTTP layer calls `Webhooks` in `mailculvert-app` and answers with `WebhookAnswer::status`, without saying more.

## Outbox tables

`docs/outbox/` has the table and the smallest set of permissions for PostgreSQL, MySQL and SQLite; the tests run these files. A finished row keeps its message, so the application should delete old ones. With MySQL, the usual sign-in works only over TLS.

## Done

`cargo clippy -p mailculvert-connectors --all-targets --all-features -- -D warnings` and `cargo nextest run -p mailculvert-connectors --all-features` pass. The second needs Docker.
