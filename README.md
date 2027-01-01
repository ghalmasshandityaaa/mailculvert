# Mailculvert

**[Website](https://ghalmasshandityaaa.github.io/mailculvert/)** | **[Documentation](https://ghalmasshandityaaa.github.io/mailculvert/docs/)** | **[Quickstart](https://ghalmasshandityaaa.github.io/mailculvert/docs/start/quickstart/)**

A self-hosted gateway for the email that your applications send. Applications hand it mail over SMTP, REST or a message broker. It stores each message, chooses one of your provider accounts by rules that you set, sends it, and records every step.

- **Accepted mail is not lost.** The answer to your application comes after the message is stored. A crash, a restart or a full disk does not lose it.
- **You can see why.** Each message has a timeline: what was accepted, which account was chosen, which were not and why, and what the provider answered.
- **Accepted by a provider is not shown as delivered.** Only a report from the provider counts as delivery.
- **An unclear result is not repeated on its own.** When the connection fails after the hand-over, the message is held until you decide, because sending it again could create a duplicate.

It sends through SMTP servers, Gmail and Google Workspace, Resend, Brevo, Amazon SES, Mailgun, SendGrid, Postmark, Mailjet, SMTP2GO, Microsoft 365 and MailerSend. **The adapters were tested against local stand-ins and not against the real services.** [docs/providers.md](docs/providers.md) says for each one what is checked.

## Install

You need Docker with Compose, or Rust and Node.js to build it yourself. All three ways listen on this machine only, until you change that.

| Address | What |
|---|---|
| http://localhost:8080 | Dashboard and REST |
| localhost:2525 | SMTP with STARTTLS |
| localhost:4650 | SMTP with TLS from the start |

### From a clone, with Docker

```sh
git clone <repository-url> mailculvert && cd mailculvert
docker compose up -d
```

### From a published image, without a clone

No image is published yet. Once there is one, replace `<namespace>` and the version:

```sh
docker run -d --name mailculvert --restart unless-stopped --stop-timeout 45 \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true --ulimit core=0 \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:2525:2525 -p 127.0.0.1:4650:4650 \
  -v mailculvert_data:/data -v mailculvert_keys:/keys \
  docker.io/<namespace>/mailculvert:0.1.0
```

Or take [deploy/compose.image.yaml](deploy/compose.image.yaml), which is one file:

```sh
MAILCULVERT_IMAGE=docker.io/<namespace>/mailculvert:0.1.0 docker compose -f compose.image.yaml up -d
```

### On a machine without internet

`deploy/offline.sh <image>:<version>` packs the image, a compose file and the documentation into one archive, and says how to load it. See [docs/operations.md](docs/operations.md#without-internet).

### From source, without Docker

Needs the Rust version in `rust-toolchain.toml`, a C compiler, Node.js 24 and pnpm 12.

```sh
pnpm --dir web install --frozen-lockfile && pnpm --dir web build
cargo build --release --locked --package mailculvert
MAILCULVERT_DATA_DIR="$PWD/data" MAILCULVERT_KEY_DIR="$PWD/keys" ./target/release/mailculvert serve
```

The program holds the dashboard, so the one file is all you need to copy. Other machines reach it once you set `http_listen` and `smtp_listen`; `serve --help` lists all settings.

## First message

1. Get the setup code. It works once and for a short time, and only somebody with access to this machine can ask for it:

   ```sh
   docker compose exec mailculvert mailculvert setup-code     # from a clone
   docker exec mailculvert mailculvert setup-code             # with docker run
   ./target/release/mailculvert setup-code                    # from source, with the same variables
   ```

2. Open http://localhost:8080, enter the code and create the first administrator.
3. Follow the setup: add a sending account, test it, create a credential and send a test message.

To try it without sending mail to anybody, start the test mailbox with `docker compose --profile sandbox up -d`. Choose Mailpit as the sending account, with the host `mailpit` and port 1025, and read the messages at http://localhost:8026.

## Before you rely on it

- **Export the master keys** and keep them apart from the backups: `mailculvert keys export`. Without them nobody can read a backup. See [docs/backup.md](docs/backup.md).
- **Set the public address** with `MAILCULVERT_PUBLIC_URL` and `MAILCULVERT_PUBLIC_HOST`. Passkeys and invitations belong to it.
- **Use HTTPS** for the dashboard, through a reverse proxy or the gateway's own HTTPS, before you publish the port. See [docs/operations.md](docs/operations.md).
- **Set up delivery reports** for each account that has them. Without them you do not learn of bounces.

## Documentation

Everything is at **[ghalmasshandityaaa.github.io/mailculvert/docs](https://ghalmasshandityaaa.github.io/mailculvert/docs/)**, with a search. It also covers the [libraries](https://ghalmasshandityaaa.github.io/mailculvert/docs/libraries/) for Node, NestJS, Python, Go and Rust, which send from inside an application without a gateway. The files in this repository:

| For | Read |
|---|---|
| Running it: upgrades, several gateways, recovery, troubleshooting | [operations](docs/operations.md), [backup](docs/backup.md), [storage](docs/storage.md) |
| Sending mail from an application | [API](docs/api-contract.md#submission), [sources and brokers](docs/connector-guide.md) |
| Provider accounts and sender domains | [providers](docs/providers.md), [deliverability](docs/deliverability.md) |
| Members, sign-in, keys for programs | [identity](docs/identity.md) |
| Watching it | [metrics](docs/metrics.md), [alerts](docs/alerts.md) |
| Security and personal data | [SECURITY.md](SECURITY.md), [threat model](docs/threat-model.md), [privacy](docs/privacy.md) |
| How it works, and why | [architecture](docs/architecture.md), [decisions](docs/adr) |
| Changing it | [CONTRIBUTING.md](CONTRIBUTING.md) |

Licensed under [Apache-2.0](LICENSE). [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) has the licenses of what it contains.
