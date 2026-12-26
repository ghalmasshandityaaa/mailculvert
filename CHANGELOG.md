# Changelog

Follows [Keep a Changelog](https://keepachangelog.com) and [Semantic Versioning](https://semver.org). [docs/versioning.md](docs/versioning.md) says what a version promises.

## Unreleased

The first version.

- Accepts mail over SMTP, REST, RabbitMQ, Kafka, NATS, JetStream, Redis Streams, SQS, MQTT, signed webhooks and database outboxes
- Sends through 12 kinds of provider account, with routing rules, 13 strategies, fallbacks and quotas
- Takes attachments and inline pictures in JSON, and the class and expiry of a message in its header
- Tells an application by a signed webhook, and a project by mail, what became of its mail
- Changes retention, delivery and session settings while it runs, with versions, and moves a configuration from one installation to another as a file
- Deletes old history, and finds, exports and erases what is stored about one person
- Dashboard for messages, queue, routing, quotas, analytics, incidents, members, audit trail, storage and backups
- Stores in SQLite, PostgreSQL or MySQL, and moves between them while mail flows
- Attachments in REST messages, and reports to the application when a message fails for good
- Monthly budgets, and quotas that take mail from outside the gateway into account
- Certificates from an ACME authority such as Let's Encrypt, and HTTPS without a proxy
- Settings that change without a restart, with versions, export and import
- Removes old messages after 90 days by default, and finds, exports and erases what is stored about an address
- Orders and renews its TLS certificate over ACME, and can serve the dashboard over HTTPS itself
