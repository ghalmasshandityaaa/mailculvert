# Versions and compatibility

Versions follow [Semantic Versioning](https://semver.org). Before 1.0, a new minor version may break something; the changelog says what and how to change it.

From 1.0 on, these stay compatible within a major version:

- the REST API under `/v1` and `/api/v1`. New fields and new values can appear, so ignore what you do not know
- the codes of errors, and the message format for brokers and outbox tables
- the names of settings, variables and commands
- the volumes: a newer version reads the data of every older one with the same major version, and brings it up to date

Not covered: the texts of messages and log lines, the tables of the database, and the crates, which are not published.

A backup can be restored by the version that made it and by newer ones, not by older ones.

## Tags of the image

| Tag | Moves |
|---|---|
| `1.4.2` | never |
| `sha-<commit>` | never |
| `latest` | with every release that is not a pre-release |
| `stable` | when a maintainer promotes a release that has proved itself |
| `edge` | with every change on `main`. Not for production |

To be sure of the content, use the digest that the release names: `mailculvert@sha256:...`.
