# Changelog

Follows [Keep a Changelog](https://keepachangelog.com) and [Semantic Versioning](https://semver.org). [docs/versioning.md](docs/versioning.md) says what a version promises.

## Unreleased

The first version.

- Accepts mail over SMTP, REST, RabbitMQ, Kafka, NATS, JetStream, Redis Streams, SQS, MQTT, signed webhooks and database outboxes
- Sends through 12 kinds of provider account, with routing rules, 13 strategies, fallbacks and quotas
- Dashboard for messages, queue, routing, quotas, analytics, incidents, members, audit trail, storage and backups
- Stores in SQLite, PostgreSQL or MySQL, and moves between them while mail flows
