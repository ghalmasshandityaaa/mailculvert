# Operations

How to run Mailculvert, upgrade it and get it going again. Backups and master keys are in [backup.md](backup.md), moving to another database in [storage.md](storage.md), members and lost access in [identity.md](identity.md).

Commands are written as `mailculvert ...`. With Compose, put `docker compose exec mailculvert` in front. For a command that needs the gateway stopped, use `docker compose run --rm mailculvert ...` instead.

## What to keep

| Place | Holds | Lose it and |
|---|---|---|
| `/data` | database, large message bodies, metrics, logs, generated certificate, backups | mail and history are gone, unless there is a backup |
| `/keys` | master keys | **nothing stored can be read, and neither can any backup** |

Both are volumes, so they outlive the container. `docker compose down` keeps them. `docker compose down --volumes` deletes them.

## Making it reachable

The compose files publish every port on this machine only. Before you change that:

1. **Dashboard and REST:** put a reverse proxy with HTTPS in front of port 8080. Section 12 of [architecture.md](architecture.md) lists what to set in the proxy. Name the proxy in `trusted_proxies`, or all its clients count as one.
2. Set `MAILCULVERT_PUBLIC_URL` to the address that people open, and `MAILCULVERT_PUBLIC_HOST` to the name that applications connect to for SMTP. After the name changes, existing passkeys stop working.
3. **SMTP:** ports 2525 and 4650 speak TLS themselves, so a proxy is not needed. The generated certificate is self-signed. Name your own with `tls_certificate` and `tls_private_key`; the gateway reads the files again when they change.

Every setting can be a key in a TOML file or a variable. `mailculvert serve --help` lists them.

## Is it healthy?

| Ask | Means |
|---|---|
| `GET /healthz` | the process runs. Restart it when this fails |
| `GET /readyz` | it can accept and store mail. Take it out of a load balancer when this fails |
| `mailculvert healthcheck` | the same from inside the container; Docker uses it |

The metrics database does not count for either: mail goes on without it, and the dashboard says so.

## Stopping and starting

On SIGTERM the gateway takes no new mail, gives sessions 20 seconds and running deliveries 30 seconds, and exits. Give the container 45 seconds, as the compose files do. A second signal ends it at once. That loses no accepted mail, but a delivery that was cut off after the hand-over ends as unknown and waits for your decision.

## Upgrading

1. Read the changelog between your version and the new one.
2. Make a backup: `mailculvert backup create`. Copy it away, and check that you have the exported keys.
3. Change the version of the image, and start it: `docker compose pull && docker compose up -d`. From a clone: `git checkout v<version> && docker compose up -d --build`.
4. With SQLite, the gateway makes a backup itself before it changes the schema. With PostgreSQL or MySQL it stops and asks you to confirm that you have one; [storage.md](storage.md) says how.

**Going back** to an older version works as long as the schema did not change. After a change, the older version refuses to start. Then restore the backup from before the upgrade. Mail accepted since is not in it.

Use a complete version such as `0.1.0` in production. `latest` and `stable` move.

## Several gateways

Several gateways can share the work, if:

- the database is PostgreSQL or MySQL. With SQLite a second gateway refuses to start.
- all have the same files in the key directory. Copy a new key to each of them before you activate it.
- the clocks agree within a few seconds.

Put a load balancer in front of all of them, for HTTP and for SMTP. Each message is claimed by one gateway at a time. When one dies, another takes over its messages within about a minute. An attempt that it had handed over but not finished ends as unknown.

Two things are counted by each gateway for itself: the circuit breakers and the response times that routing uses. An MQTT source runs on one gateway at a time.

One gateway is simpler, and enough unless you need it to survive the loss of a machine.

## What you can lose, and how long it takes

| Event | Accepted mail lost | Back after |
|---|---|---|
| The process or the machine crashes | none | the restart. Messages it was working on: about a minute |
| Power fails | none, if the disk keeps what it confirmed as written | the restart |
| One of several gateways is lost | none | about a minute |
| The database server is lost | what your database setup loses | what your database setup needs |
| The data volume is lost | everything since the last backup | the time to restore |
| The key volume is lost, and there is no export | **everything** | never |

With the default schedule the last backup is up to 24 hours old. Choose a shorter interval in the dashboard, or use PostgreSQL or MySQL with replication, if that is too much. Practice a restore on another machine before you need it.

## When something is wrong

Start with the overview in the dashboard. It lists known problems, open incidents and accounts that cannot send. Then open one message that failed: its timeline shows the account, the answer of the provider and why other accounts were not used.

| You see | Look at |
|---|---|
| Mail is accepted and stays queued | Queue: is the class paused? Sending accounts: is one enabled, and what does "Not usable" say? Quotas: is one used up? |
| "Outcome unknown" | The connection failed after the hand-over. Look for the message at the provider, then decide on the queue page |
| Applications get 535 or 401 | The credential was revoked, has expired, or is limited to other networks |
| Applications get 550 5.7.1 | The sender, or the address in `From`, is not among the allowed senders of the credential |
| Applications get 503 or 4xx over SMTP | Free disk space (`disk_reserve_mb`), a running storage move, or a full queue. They should send again |
| A certificate error over SMTP | The generated certificate is self-signed. Use your own |
| No bounces are shown | Set up the delivery reports of the account |
| "Metrics unavailable" | The metrics database. Mail is not affected |
| The gateway does not start | It prints one line with the reason and what to do. [storage.md](storage.md) explains those about the database |
| It says that a key version is missing | The key volume is not mounted, or is the wrong one. Do not delete anything. Import the exported keys |
| Nobody can sign in | `mailculvert recover-admin <address>` on the machine, see [identity.md](identity.md) |

For more detail set `MAILCULVERT_LOG_LEVEL=debug` and restart. The log holds no message content, complete addresses or secrets, so you can pass it on. Read it over first all the same.
