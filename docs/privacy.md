# Personal data

For the operator who has to answer to a data protection officer, or to a person who asks what is stored about them. It describes what the gateway does. It is no legal advice, and it does not say that an installation follows any law: that depends on what you send, why, and how you run it.

Names of settings in this document are those of **Settings** in the dashboard and of `GET /api/v1/settings`.

## What is stored, where, and for how long

The times are the defaults. An administrator of the instance changes them while the gateway runs, and sees before saving how many messages, bodies and entries the change deletes.

| What | Where | Form | How long |
|---|---|---|---|
| Message body with subject, names and attachments | database, or a file in `/data/spool` | encrypted, a key for each body | `body_days`, 30 days after the last message that uses it has ended |
| Envelope: sender, authors, all recipients, idempotency key | database | encrypted | `history_days`, 90 days after the message has ended |
| Recipient, with state and time of each change | database | address encrypted, and a keyed hash of it for searching | the same |
| Attempts: account, answer code and text of the provider | database | the text of the answer is readable, and some providers repeat the address in it | the same |
| Reports of providers: delivered, bounced, complained, unsubscribed | database | without the address. One that arrives before its message has settled keeps it encrypted, for a day at most | the same |
| Domains of senders and recipients | database | **readable**, for routing and reports. The domain of a one-person company can point to a person | the same |
| Message IDs and request IDs that your application chose | database | **readable**. Do not put addresses or names into them | the same |
| Suppressions | database | address encrypted, with the hash. The reason is readable | until it expires or somebody removes it |
| Refused messages of a source (quarantine) | database | reason and size only | `quarantine_days`, 30 days |
| Members: address, name, roles | database | **readable** | until the member is removed |
| Sign-ins: person, time, IP address, method | database | **readable** | `sign_in_days`, 90 days |
| Open sessions: IP address, browser | database | **readable** | until the session ends, 24 hours at most |
| Invitations: address | database | **readable** | until used or expired |
| Audit trail: who changed what, with IP address | database | **readable**, protected against changes. Holds no recipient | `audit_days`, 730 days |
| Allowed senders of accounts, credentials and sources | database | **readable**. They can be addresses of people | as long as the account, credential or source |
| Saved searches | database | encrypted. One can hold the address that somebody searched for | until its owner deletes it |
| Receivers of alerts and of delivery reports | database | encrypted. Mostly colleagues | until they are changed. What was sent to them: `history_days` |
| Log | files in `/data/logs`, standard output, and 5000 events in memory | readable, without complete addresses, subjects or content | `log_days`, 14 days, for the files |
| Metrics | `/data/metrics.db` or a database of your own | counts by project, account and class. No address and no domain | see [metrics.md](metrics.md) |
| Backups | `/data/backups` or `backup_dir` | encrypted as a whole | the number of files that you chose, see below |
| Master keys | `/keys` | the files that open all of the above. Keep them apart from backups | until you retire them |

What is encrypted is safe from somebody who has only the disk or a backup. It is not hidden from whoever has the key directory too, nor from an administrator with the right to read it.

Deleting takes place in small steps, about every ten minutes and at once after a change of the settings. These stay longer than the table says:

- a message that waits, is paused, or whose outcome is unknown. Nothing of it is deleted before somebody decides about it.
- a body that a replay still needs.
- a message whose idempotency key is still remembered, which takes up to 24 hours.

Counts in the metrics stay after the messages are gone. They tell how much mail there was, and nothing about whom it went to.

### What deletion means in each database

- **SQLite**: deleted rows are overwritten in the file. After an erasure the gateway also empties the write-ahead log. Copies that the file system or the disk keeps, such as snapshots, are outside its reach.
- **PostgreSQL and MySQL**: the row is gone for everybody who asks the database. Its bytes stay in the files until the database cleans up (`VACUUM`, purge), and in write-ahead logs, binary logs and replicas for as long as you keep those. That is set there and not in the gateway.

## Who sees it

| Role | Sees |
|---|---|
| Viewer, Operator, Developer | messages with masked addresses, in their own projects or workspaces |
| Administrator of a workspace | the same, and can find, export and erase the data of one person there. Full addresses and content only with the extra right `message.read_sensitive` |
| Super administrator | everything |

Whoever opens an address or the content of a message leaves an entry in the audit trail. Roles are explained in [identity.md](identity.md).

## Answering a request

All of this needs the right `personal_data.manage`, which only administrators have by default, and a verification from the last ten minutes. It is for one workspace at a time: repeat it for each workspace that may have sent mail to the person. Every request is an entry in the audit trail, without the address.

First make sure that the person is who they say. The gateway cannot help you with that.

### What do you have about me?

1. `POST /api/v1/personal-data/find` with `{ "workspace_id", "address" }` says how much there is and from when: messages received and sent, bodies, reports, suppressions and saved searches. It shows no content.
2. `POST /api/v1/personal-data/export` returns the same as a JSON file to hand over: each message with time, state and what the provider reported, and the suppressions. It holds no address of anybody else, only the domain of the sender.
3. The file says which bodies are still stored. Whether a copy of the body belongs into your answer is your decision, because a body can name other people. Download it with `GET /api/v1/messages/{id}/source`.

Uppercase and lowercase are the same address. Another spelling, such as `ann+shop@example.com`, is another address: ask the person which ones they used.

### Delete it

1. `find` also says what an erasure would leave: messages that still wait, places in the configuration with this address, and backups with the date when the last of them is gone.
2. Decide about mail that waits. The erasure leaves it alone, and it will be sent. With `cancel_waiting: true` it is cancelled first. A message with several recipients is then cancelled for all of them.
3. Decide whether the person may get mail again. With `do_not_mail: true` the gateway keeps a keyed hash of the address in the workspace, and nothing else about it. It refuses mail to the address and cannot be turned back into it. With `false` even that goes, and so do suppressions after bounces and complaints: the next message to the person is sent.
4. `POST /api/v1/personal-data/erase`. When the answer says `complete: false` there was not enough time, so send it again. When it names waiting messages, repeat it after they have ended.

The erasure takes the address out of every message that has ended, deletes the whole body of these messages, for their other recipients too, and removes the texts of providers and the IDs of your application. Time, state and size of the message stay, so counts stay right. So does the identifier that the provider gave it, with which you can ask the provider. It cannot be undone.

It does not find:

- **an address that occurs only inside a body**, for example in a list of participants. Bodies are encrypted one by one and are not searched. They go after `body_days`.
- **an address in names that people typed**, such as the name of a project or the reason of a change.
- **members of the gateway.** Remove the member in the dashboard. Their identifier stays in the audit trail, which proves who changed what.

### Where else it is

The gateway can only delete what it has. Think of these too:

- **Your providers.** They have the message, their logs and often a suppression list of their own. Each has a way to ask for deletion; the account page shows which providers a workspace uses. While the provider suppresses the address itself, an erasure here does not lift that.
- **Backups.** An erasure does not change them. With a schedule, a backup is gone after `keep` × `every_hours`, which is 7 × 24 hours by default, and the answer says until when. Backups that somebody made with `mailculvert backup create`, or copied elsewhere, stay until somebody deletes them. **After a restore of an older backup, repeat the erasures that came after it.** The audit trail in the backup does not have them, so keep a list of the requests outside the gateway.
- **The database before a storage move**, until you delete it on the storage page.
- **Logs that you ship** from standard output to another system. The gateway writes no complete address into them, but keep them no longer than needed.
- **Applications** that gave the message to the gateway, message brokers and outbox tables that it was read from, and the mailbox of the recipient.
- **Whoever gets delivery reports** over a webhook or by mail.

## Choosing the times

Keep as little as your support and your bookkeeping need. Two examples:

- One-time codes only: `body_days` 1, `history_days` 14.
- Invoices that customers ask about months later: `body_days` 30, `history_days` 400. The invoice itself belongs into another system.

`history_days` is never below `body_days`. The audit trail stays at least 90 days. Only its beginning can be removed, and a sealed note keeps the rest verifiable: the check of the trail says up to which time entries were removed.

## Where the law asks for it

| Topic | GDPR | Law 27 of 2022 (UU PDP, Indonesia) | In the gateway |
|---|---|---|---|
| Access and a copy | Article 15 | Articles 7 and 32 | `find` and `export` |
| Erasure | Article 17 | Articles 8 and 43 | `erase` |
| Limited storage | Article 5 (1) (e) | Articles 43 and 44 | the retention settings |
| Security of processing | Article 32 | Article 35 | encryption, roles and audit trail, see [threat-model.md](threat-model.md) |
| Notice of a breach | Articles 33 and 34 | Article 46 | the audit trail and sign-ins help to find out what happened. The notice is yours |

The table says where to look, and is not complete. Both laws have deadlines and exceptions that the gateway does not know, among them records that you must keep.

Somebody who has only `/data` has the readable parts of the table above. Somebody who has `/data` and `/keys` has everything. That difference matters when you describe a breach.
