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

1. Set `MAILCULVERT_PUBLIC_URL` to the address that people open, and `MAILCULVERT_PUBLIC_HOST` to the name that applications connect to for SMTP. After the name changes, existing passkeys stop working.
2. Get a certificate, in one of the ways below. SMTP uses it on ports 2525 and 4650, which speak TLS themselves and need no proxy.
3. Publish the dashboard and REST only over HTTPS: with a reverse proxy, or with the gateway's own HTTPS.

### A certificate from Let's Encrypt

The gateway can order a certificate and renew it by itself. Port 80 of every name must lead to port 8080 of the gateway from the internet, because the authority checks there that the name is yours. A proxy in front has to pass on `/.well-known/acme-challenge/`.

| Setting | Value |
|---|---|
| `MAILCULVERT_ACME_NAMES` | all names, separated by commas, such as `mail.example.com`. Include `MAILCULVERT_PUBLIC_HOST` |
| `MAILCULVERT_ACME_CONTACT` | an email address, which the authority receives |
| `MAILCULVERT_ACME_ACCEPT_TERMS` | `true`, once you have read the terms of service of the authority |

For another authority, set `MAILCULVERT_ACME_DIRECTORY` to the address of its directory. A private one may also need `MAILCULVERT_ACME_ROOT`, a PEM file with its root certificate, and `MAILCULVERT_ACME_ALLOW_INTERNAL=true` if its address is internal. An authority that asks for an account of its own (external account binding) is not supported.

Until the first certificate is there, clients see the self-signed one. `GET /api/v1/certificate` shows the state, the last error and the time of the next attempt, and `POST /api/v1/certificate/renew` tries again now. If you test your setup, use the directory of the staging environment of Let's Encrypt first: the real one limits how often you can fail.

### Your own certificate

Name the files with `tls_certificate` and `tls_private_key`. The gateway reads them again when they change. This is also the way for wildcard names, and for a gateway that the authority cannot reach. Without any setting the certificate is self-signed, and applications have to be told to trust it.

### HTTPS with a reverse proxy

Put the proxy in front of port 8080. Section 12 of [architecture.md](architecture.md) lists what to set in the proxy. Name the proxy in `trusted_proxies`, or all its clients count as one.

### HTTPS without a proxy

The gateway serves the dashboard and REST over HTTPS itself, with the same certificate as SMTP. In `compose.override.yaml`:

```yaml
services:
  mailculvert:
    ports: !override
      - "80:8080"
      - "443:8443"
      - "2525:2525"
      - "4650:4650"
    environment:
      MAILCULVERT_PUBLIC_URL: https://mail.example.com
      MAILCULVERT_PUBLIC_HOST: mail.example.com
      MAILCULVERT_HTTPS_LISTEN: 0.0.0.0:8443
      MAILCULVERT_HTTPS_REDIRECT: "true"
      MAILCULVERT_ACME_NAMES: mail.example.com
      MAILCULVERT_ACME_CONTACT: you@example.com
      MAILCULVERT_ACME_ACCEPT_TERMS: "true"
```

`HTTPS_REDIRECT` sends browsers from port 80 to HTTPS and refuses everything else there. Keep it on when you publish port 80: without it the dashboard also works unencrypted.

An alert opens when the certificate in use ends in less than 14 days, whoever issued it. A managed one that lasts less than 42 days counts only when its renewal has failed.

Every setting can be a key in a TOML file or a variable. `mailculvert serve --help` lists them.

## Is it healthy?

| Ask | Means |
|---|---|
| `GET /healthz` | the process runs. Restart it when this fails |
| `GET /readyz` | it is not stopping and can read its database. Take it out of a load balancer when this fails. It does not check disk space: below the reserve, new mail is refused while this still answers 200 |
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

## Without internet

On a machine with internet and the wanted image, in a clone of the same version:

```sh
deploy/offline.sh docker.io/<namespace>/mailculvert:0.1.0
```

This writes `mailculvert-0.1.0-offline-<architecture>.tar.gz` with the image, a compose file, this documentation and checksums, and a `.sha256` file beside it. The image is the one for the machine that packs it. Copy both files, and on the other machine:

```sh
sha256sum -c mailculvert-0.1.0-offline-*.tar.gz.sha256
tar -xzf mailculvert-0.1.0-offline-*.tar.gz && cd mailculvert-0.1.0-offline-*/
sha256sum --quiet -c SHA256SUMS && docker load -i image.tar.gz && docker compose up -d
```

An upgrade is the same with a newer archive, after a backup. The gateway itself needs the internet only to reach your providers, and an authority if it orders its certificate.

## Several gateways

Several gateways can share the work, if:

- the database is PostgreSQL or MySQL. With SQLite a second gateway refuses to start.
- all have the same files in the key directory. Copy a new key to each of them before you activate it.
- the clocks agree within a few seconds.

Put a load balancer in front of all of them, for HTTP and for SMTP. Each message is claimed by one gateway at a time. When one dies, another takes over its messages within about a minute. An attempt that it had handed over but not finished ends as unknown.

Two things are counted by each gateway for itself: the circuit breakers and the response times that routing uses. An MQTT source runs on one gateway at a time.

One gateway is simpler, and enough unless you need it to survive the loss of a machine.

## Changing settings

Retention, workers, timeouts, message size, SMTP sessions, dashboard sessions, the disk reserve and the time zone are changed in the dashboard. Every gateway follows within seconds, and nothing restarts. Each change is a version with its author and reason, and you can go back to any of them. Before saving, the preview says how many messages, bodies and entries the change deletes. **What was deleted does not come back when you go back to an older version.**

Addresses, ports, directories, database URLs, certificates and the log level stay in the configuration file or in variables, and need a restart. The dashboard lists them with their source. With Docker, a changed port also needs a changed port mapping.

`workers` and `disk_reserve_mb` can be set in both places. In the configuration they go before the dashboard, for this gateway only.

### From staging to production

1. Export the configuration in staging. The file has the settings, provider accounts without secrets, routing policies and limits.
2. Create the workspaces, projects and credentials in production with the same names.
3. Import the file there. The preview names everything that would be created or changed, and everything that is wrong. The import does all of it or nothing.
4. Give the new accounts their secrets, test and enable them, and choose the policy of each project under **Routing**, or with `POST /api/v1/policies/{id}/bind` ([API](api-contract.md#operations)). Sources, alerts, members and suppressions are set up in each installation.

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
| Applications get 550 5.7.1 | The sender, or the address in `From`, is not among the allowed senders of the credential. Bounces and automatic replies have an empty sender, which the credential must allow |
| An SMTP account fails its test with a certificate error | The certificate of the server must be valid for the host in the account. If it is from an authority of your own, put the certificate of that authority into the account. The public ones are then not trusted for it |
| Applications get 503 or 4xx over SMTP | Free disk space (the disk reserve in the settings), a running storage move, or a full queue. They should send again |
| A certificate error over SMTP | The generated certificate is self-signed. Use a managed one or your own |
| The managed certificate does not come | `GET /api/v1/certificate` says why. Mostly port 80 of the name does not lead to the gateway |
| No bounces are shown | Set up the delivery reports of the account |
| "Metrics unavailable" | The metrics database. Mail is not affected |
| The gateway does not start | It prints one line with the reason and what to do. [storage.md](storage.md) explains those about the database |
| It says that a key version is missing | The key volume is not mounted, or is the wrong one. Do not delete anything. Import the exported keys |
| Nobody can sign in | `mailculvert recover-admin <address>` on the machine, see [identity.md](identity.md) |

For more detail set `MAILCULVERT_LOG_LEVEL=debug` and restart. The log holds no message content, complete addresses or secrets, so you can pass it on. Read it over first all the same.
