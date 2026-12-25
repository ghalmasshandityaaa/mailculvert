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
2. **Receiving.** `receive` returns early when `stop` is cancelled and is never dropped half way. Give the count of deliveries as `attempt` if the source has one.
3. **Settling.** `accept` acknowledges. `keeps_refused` is true if the source has a dead-letter destination; `refuse` then returns `true` only after that copy is confirmed. Without one, the runner quarantines a description first. Dropping a receipt must lead to a redelivery.
4. **Leases.** If the source gives a message to others after a time, implement `lease` and `renew`. The gateway keeps messages for as long as its storage is down, so this happens in practice.
5. **Egress.** Call `Server::check` before every connection and give the client only the addresses that it returns. The host of the settings stays the name in the certificate. No TLS means `internal_only`.
6. **Errors.** Fixed texts and codes only: servers quote users, addresses and values.
7. **Envelope attribute.** Where the source has headers, pass `mailculvert-envelope` as `Payload::envelope`; the body is then raw MIME.

| Client | How it keeps the checked address |
|---|---|
| lapin | `Connection::connector` with our own closure, which dials the address |
| sqlx | PostgreSQL `hostaddr`; MySQL the address as host and `tls_sni_servername` |
| async-nats, not built yet | The address as host, `tls_server_name`, and `ignore_discovered_servers` |
| redis, not built yet | The address as host. The certificate name needs a custom resolver that returns only checked addresses |
| rumqttc, not built yet | `set_socket_connector` |
| aws-sdk-sqs, not built yet | A resolver in `aws-smithy-http-client`; check IP literals yourself. Static credentials only: the default lookup calls the metadata address |
| krafka, not built yet | A SOCKS5 listener on loopback with a password, bound to the policy, because brokers are named in metadata |

## What to use, and what goes wrong

| Source | Identity | Acknowledge with | Trap |
|---|---|---|---|
| RabbitMQ (done) | Virtual host, queue, `message_id` | `basic.ack` | A quorum queue deletes a message after 20 failed deliveries, such as lost connections, unless `x-delivery-limit` is -1. Since 4.3 only `x-acquired-count` also counts messages that were given back. Classic queues do not count deliveries |
| Outbox (done) | Server, database, table, key | `UPDATE` that checks the claim | A key that is used again is a lost message. MySQL needs the index on `available_at` |
| Kafka | Cluster ID, topic, partition, offset | Offset commit | A commit covers everything before it. Commit only up to the first message that is not settled, per partition, and drop that state when the partition is taken away. A refused message must be in the dead-letter topic before its offset is passed |
| JetStream | Domain, stream, stream sequence | `double_ack` | `ack` does not wait for the server. Send `in_progress` within `ack_wait`. A deleted and recreated stream starts at 1 again, so add its creation time. After `max_deliver` a message is no longer delivered and stays unseen |
| NATS Core | None; the producer's `Nats-Msg-Id` | Nothing | No guarantee: whatever is published while nobody listens is gone. Say so in the form |
| Redis Streams | Host, database, key, entry ID | `XACK` | After a crash, entries stay pending with a consumer that no longer exists: run `XAUTOCLAIM` at the start and from time to time. `MAXLEN` deletes unread entries. Durable only with `appendfsync always` |
| SQS | Queue ARN, message ID | `DeleteMessage` | The visibility timeout ends while you work: renew it with `ChangeMessageVisibility`, 12 hours at most. A producer's retry gets another message ID, so it needs an `idempotency_key`. Receipt handles change with each delivery |
| MQTT | The producer's message ID, in a property (v5) or the document | `PUBACK`, by hand | QoS 0 has no guarantee. QoS 1 needs a fixed client ID and a persistent session. The packet identifier is used again and is no identity. Retained messages come again at each subscription |
| Signed webhook | The sender's event ID | Status 2xx after the commit | Check the signature over the bytes as received, and the timestamp, before parsing. Answer 5xx while storage is down, 2xx for a duplicate. A refused message has no other place than the quarantine |

An `idempotency_key` works for 24 hours, a receipt for as long as the store keeps it. It must keep receipts longer than any source can deliver a message again.

## Outbox tables

`docs/outbox/` has the table and the smallest set of permissions for PostgreSQL, MySQL and SQLite; the tests run these files. A finished row keeps its message, so the application should delete old ones. With MySQL, the usual sign-in works only over TLS.

## Done

`cargo clippy -p mailculvert-connectors --all-targets --all-features -- -D warnings` and `cargo nextest run -p mailculvert-connectors --all-features` pass. The second needs Docker.
