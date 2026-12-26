# Storage

Which database holds the installation, how to move it to another one, and how to upgrade it. Backups and master keys are in `docs/backup.md`.

The critical store is one database: SQLite in the data directory, PostgreSQL or MySQL. SQLite serves one gateway. Several gateways need PostgreSQL or MySQL. The metrics database is separate and is not part of a move.

## Which database is in use

The answer is in the databases, not in the configuration. Every database of an installation holds one row that says `active`, `copy` or `retired`, and names the other database of the last move. The gateway opens the one that the configuration names and follows it to the active one.

`mailculvert storage status` says which one that is. After a move, name the new database in the configuration when it suits you. Until then, the old database must stay reachable, because the start goes through it.

The gateway refuses to start when the answer is not clear:

| Message | Meaning | What to do |
|---|---|---|
| holds no installation, but the key directory holds the keys of one | A wrong address, a volume that is not mounted, or an old database that was removed | Name the right database, or restore a backup into this one |
| was replaced by another one, which cannot be opened | The installation has moved, and the new database does not answer | Bring the new database back. Never empty the old one to start again |
| holds an unfinished copy | The configuration names the target of a move that did not end | Name the database that the move started from |
| do not agree on which of them is in use | One of the two was replaced or restored by other means | Name the one that you know to be right, and keep the other for analysis |

## The connection to PostgreSQL or MySQL

The gateway verifies the server that `database_url` and `metrics_database_url` name: the certificate must come from a known authority and be valid for the host name. An address of the same machine (`localhost`, a loopback address, a socket) may do without. Everything else has to be written into the URL:

| Situation | PostgreSQL | MySQL |
|---|---|---|
| A certificate authority of your own | `?sslrootcert=/path/to/ca.pem` | `?ssl-ca=/path/to/ca.pem` |
| Private network, encrypted, nobody proves who the server is | `?sslmode=require` | `?ssl-mode=REQUIRED` |
| Private network, the server may have no TLS | `?sslmode=disable` | `?ssl-mode=PREFERRED` |

In Compose, a database in a container of its own is another machine, so its URL needs one of these. Whoever can intercept a connection that is not verified can read the password and change everything in the database. The log says `storage.server_not_verified` at every such connection.

## Moving to another database

Create an empty database and a user that may create, change and remove tables in it. MySQL needs the character set `utf8mb4`.

1. **Check.** The gateway connects and reports each step: connection, content, version, character set, clock, largest packet, permissions. It leaves nothing behind. With TLS the certificate must be valid for the host name. Without TLS the database must have an internal address, and somebody must allow exactly that host and port. The gateway then still encrypts if the server can, but nobody proves who the server is.
2. **Copy.** Mail flows while the gateway copies. It compares all rows again in each round, so nothing depends on a list of changes.
3. **Ready.** The copy is kept up to date: the gateway compares again after a minute, and less often when nothing changes. The page shows how long the pause is going to take: the time of a complete comparison, and the time that the last changes took to copy. It is measured with your data and under your load. Deliveries that run at that moment come on top, up to two minutes. Nothing changes over until somebody asks for the switch.
4. **Switch.** The gateway stops to accept and to start deliveries, waits for the running ones, copies the last changes, and compares both databases: every row, the counts of each table and state, the quota, and the audit chain. One transaction in the old database then retires it. After that the gateway starts again inside the same process with the new one.

During the pause SMTP clients get a temporary error and REST clients get 503, so they send again later. The pause grows with the number of rows, because every row is compared once more. If deliveries do not end within two minutes, the pause is given up, mail flows again, and somebody has to ask for the switch again.

Bodies that are files in the data directory go into the new database. A body that is lost or damaged already is counted in the result.

A failure before the switch leaves the old database in use. The states and what follows them:

| State | Accepts mail | Next |
|---|---|---|
| `copying` | yes | `ready`, `failed`, `cancelled` |
| `ready` | yes | `draining`, `cancelled`, `failed` |
| `draining` | no | `finishing`; `ready` when deliveries do not end; `copying` after an interruption |
| `finishing` | no | `done`; `copying` after an interruption |
| `done` | in the new database | `undone`, only with `storage undo` |
| `failed`, `cancelled` | yes | |

A gateway that is killed goes on with the move when it starts again, and remembers whether the switch was asked for. If it is killed in the pause, nothing is accepted until the move is taken up again, which takes up to 30 seconds. Jobs that it had under way end their lease within a minute, and the pause waits for that before it begins.

The codes under `problem`:

| Code | Meaning |
|---|---|
| `target_unavailable`, `source_unavailable` | The database did not answer, after several tries |
| `target_full`, `source_full` | The disk is full |
| `target_not_empty`, `target_in_use` | The target holds other data, or serves a gateway |
| `target_schema` | The tables cannot be created |
| `target_conflict`, `target_damaged`, `copy_differs` | Something else changed the target. Empty it and begin again |
| `source_damaged`, `audit_chain` | The database in use has damaged rows, or its audit trail does not verify. Clear that up first |
| `still_sending` | Deliveries did not end in time. The move goes on |
| `abandoned_jobs` | A gateway that stopped still has jobs. The switch waits up to two minutes until their lease ends. If they are not free by then, the request is withdrawn, and somebody has to ask for the switch again. Mail flows meanwhile |

## Going back

**Once the new database has taken mail, going back is a move in the other direction.** The old database does not have the new mail, so there is no switch that leads back. Choose the previous database as the target: the gateway empties it, copies everything and switches as before.

The old database stays as it was, refuses every change, and is deleted only when an administrator asks for it. A small note stays in it that says where the installation is.

Only a switch that nobody has used can be taken back: stop the gateway and run `mailculvert storage undo`. The command refuses when the new database has served a gateway, or cannot be asked.

## Upgrades

A new version may change the schema when it starts.

- **SQLite:** the gateway first writes a backup into `backup_dir`. If that fails, it does not start and changes nothing.
- **PostgreSQL and MySQL:** the gateway refuses to start until you confirm that you have a backup. Stop every instance, make a backup with the tools of the database, and set `accept_migration` to the schema version that the message names. The setting counts for that version only, so it can stay.

### A MySQL migration that was interrupted

PostgreSQL and SQLite undo a migration that does not end. MySQL cannot undo changes to tables, so the gateway refuses to start and says that an earlier upgrade was interrupted. Nothing was sent since the backup, because the gateway did not run. So:

1. Leave every instance stopped.
2. Remove the database and create it again, empty, with `utf8mb4`.
3. Load the dump that you made before the upgrade.
4. Start the new version again, with the same `accept_migration`.

Load the dump of the database here, and not a backup of the gateway: `mailculvert restore` would pause every message that waits.
