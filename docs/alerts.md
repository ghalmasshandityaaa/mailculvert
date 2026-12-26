# Alerts

Mailculvert watches itself. A **rule** looks at one condition. When the condition holds for a while, it opens an **incident**, and people get a **notice** through a **channel**. When the condition stays clear for a while, the incident is resolved.

## What a new installation has

All of these are on. They show incidents in the dashboard only, because no channel exists yet. Add a channel and name it in the rules that matter to you.

| Rule | Opens when | Severity | Holds for | Clear for |
|---|---|---|---|---|
| Quota running low | 10 % or less is left, or it runs out within 60 minutes | warning | 1 min | 10 min |
| One-time codes waiting | the oldest message of class `otp` waits longer than 60 seconds | critical | 30 s | 5 min |
| Long queue | more than 10,000 messages of one class and environment wait | warning | 5 min | 5 min |
| Account unhealthy | an account is unhealthy, or its breaker is open | warning | 2 min | 5 min |
| No route | no account can take the mail of an environment | critical | 1 min | 5 min |
| High bounce rate | above 5 %, from 200 messages on | warning | at once | 1 h |
| High complaint rate | above 0.1 %, from 1,000 messages on | warning | at once | 1 h |
| Unknown outcomes | a message waits for someone to decide what became of it | warning | 5 min | 5 min |
| Dead letters | 10 new ones within an hour | warning | at once | 10 min |
| Connector trouble | a connector is down, or more than 10,000 messages behind | warning | 2 min | 5 min |
| Disk almost full | free space is at most 1.5 times the reserve | critical | 1 min | 10 min |
| Database unavailable | the critical store does not answer | critical | 30 s | 2 min |
| Credential ending or refused | an account's or a source's credentials are refused, or an API key, SMTP password or service account token ended or ends within 14 days | warning | at once | 5 min |
| Audit trail broken | the chain does not verify | critical | at once | 5 min |
| Metrics gap | no metrics for 15 minutes | warning | at once | 5 min |
| Budget reached | 100 % is spent | warning | at once | 1 h |
| Backup missing | the latest backup failed, or the last good one is older than one and a half periods of the schedule | warning | at once | 5 min |

There are no budgets yet, so that rule stays quiet.

**Refused credentials.** The gateway learns of them when it uses them: an account at its next message, a source when it connects. This includes OAuth tokens that were revoked at Google or Microsoft, and rights that are missing at the broker or database. The incident ends by itself once the provider takes a message or the source is connected. After a restart, an account counts as fine until its next message.

A key, password or token that ended is told of until somebody revokes or rotates it. One that was revoked is not told of, because somebody wanted that. When a program still uses it, only the log says so: `credential.refused` for API keys and SMTP passwords, `service_token.refused` for service account tokens, with the ID of the credential.

When the gateway cannot find something out, for example the queue length while the database is down, that opens nothing and resolves nothing.

## An incident

`open` → `acknowledged` → `resolved`. There is at most one active incident per rule and subject.

- **Flapping.** A failure shorter than the hold time opens nothing. An open incident is resolved only after the condition was clear for the whole clear time without a break.
- **Escalation.** A rule can name a second group that is told when nobody has acknowledged the incident some time after the first notice.
- **Reminders** repeat until somebody acknowledges.
- **Recovery** is told to everybody who was told of the incident.
- **Closing by hand** resolves the incident at once. If the condition still holds after the hold time, a new incident opens.
- **History.** Every step is kept with its time. Manual steps have the person who took them and a note, and are in the audit trail too.
- Disabling or removing a rule ends its incidents without a notice.

The hold and clear times start again when the gateway restarts.

### Maintenance windows

A window covers an instance, workspace, project or environment, once or on chosen days of the week. Incidents are recorded as usual, but nobody is told. What is still open at the end of the window is told then, and the time until escalation starts there.

Times are those of a clock on the wall in the time zone of the window. A window from 01:00 to 04:00 therefore lasts two hours in the night when the clock goes forward, and four when it goes back. A start or end inside the hour that is skipped falls on the moment of the change. If an hour happens twice, the window starts at the first and ends at the second.

## Who is told

| Target | Gets it |
|---|---|
| Dashboard | everybody who may see the incident |
| Channel | the chat, room or URL that the channel leads to |
| Contact | one address, through an email channel |
| Members | everybody who holds a role where the subject lies, through an email channel |

- A member who has no rights because a required second factor is missing hears nothing until it is set up.
- A member hears only of what a grant with that role covers. A notice about one project does not reach members of another. Access is checked again before every attempt.
- A channel or contact sees what the scope of its rule covers. A rule can use only channels of exactly its own scope.
- A shared account or limit belongs to the instance. Tenants whose mail uses it are told that something shared is in trouble, without its name, identifier or numbers.
- Notices never hold recipients, subjects or bodies of messages. They do hold the names that you give to projects, accounts and rules, so do not put anything confidential there.

## Mail that does not depend on the mail

A notice about delivery must not wait in the queue that it is about.

- **Email through its own server** connects straight to an SMTP server that you name. It uses no queue, no account and no database.
- **Email through the gateway** is convenient, but stops when the gateway cannot deliver.

For every rule except connector trouble, a broken audit trail, a metrics gap and a missing backup:

- If email through the gateway would be the only target, the rule **cannot be saved**.
- If the dashboard is the only other target, the rule is saved and **flagged**, because the dashboard tells nobody who is not looking.

An independent server is refused when a sending account uses the same host and username, or when it is the gateway itself. If such an account is added later, the channel is flagged.

**When the database is down**, the gateway keeps the last loaded rules, channels and members in memory. Critical notices go out from there. A database that hangs counts as down after 5 seconds per call. Warnings wait until it is back, and then everything is recorded. Three limits:

- A gateway that starts while the database is down has no channels yet.
- If several instances lose the database, each of them sends its own notice.
- A process that ends before the database is back loses the record of what it sent, and may tell it again.

Nothing here helps when the whole host is down. Watch `/readyz` from outside.

## Limits

- One notice covers all subjects of a rule that changed at the same time. It names up to 10 and counts the rest.
- A destination (a channel, or one address of an email channel) gets at most **20 notices per hour**. Five of them are kept for critical ones. The hour starts with its first notice. At its end one summary says how many were held back.
- A notice that fails is tried again after 30 seconds, then 1, 2, 4 and every 5 minutes, for 4 hours. A wait that the service asks for is respected. After a refusal that repeating cannot change, such as a wrong token, it is not tried again. The incident shows what became of each notice to those who manage alerts.
- Notices to one destination arrive in order.
- Trouble with a channel never opens an incident.
- If a connection breaks before the answer, the notice is sent again and may arrive twice. Webhooks and mails carry the same ID both times.

## Channels

Each channel has a test that sends one notice at once. Secrets are encrypted and never shown again. If you change another setting of a channel, enter its secret again.

| Channel | Settings | Longest text | Asked to wait by |
|---|---|---|---|
| Email, own server | host, port, encryption, username, password, sender | none | 4xx reply |
| Email, gateway | workspace, project, environment, sender | none | the gateway's error |
| Telegram | bot token, chat ID or `@name` | 4,096 | 429 with `parameters.retry_after` |
| Discord | webhook URL | 2,000 | 429 with `Retry-After` or `retry_after` |
| Slack | webhook URL | 4,000 | 429 with `Retry-After` |
| Webhook | URL, signing secret | none | 429 or 503 with `Retry-After` |

Names appear as inline code, escaped as the service requires, so a name cannot mention anybody, add a link or change the format. Discord is also told to allow no mentions. Mail is plain text.

An address in your own network needs the approval of an instance administrator, for the webhook and for the independent mail server.

Sources, read in December 2026:

- Telegram: [sendMessage](https://core.telegram.org/bots/api#sendmessage), [HTML style](https://core.telegram.org/bots/api#html-style), [ResponseParameters](https://core.telegram.org/bots/api#responseparameters)
- Discord: [webhooks](https://github.com/discord/discord-api-docs/blob/main/developers/resources/webhook.mdx), [allowed mentions](https://github.com/discord/discord-api-docs/blob/main/developers/resources/message.mdx), [rate limits](https://github.com/discord/discord-api-docs/blob/main/developers/topics/rate-limits.mdx)
- Slack: [incoming webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/), [escaping](https://docs.slack.dev/messaging/formatting-message-text/), [rate limits](https://docs.slack.dev/apis/web-api/rate-limits/), [length of `text`](https://docs.slack.dev/reference/methods/chat.postMessage/)

The formats are tested against local servers that follow these documents, not against the real services. Use the test notice after you set up a channel.

## Receiving the webhook

`POST` with `Content-Type: application/json` and these headers:

| Header | Value |
|---|---|
| `Mailculvert-Timestamp` | seconds since 1970, when this attempt was made |
| `Mailculvert-Signature` | `v1=` and an HMAC-SHA256 in lowercase hexadecimal |
| `Mailculvert-Notice-Id` | the same when the notice is sent again |

```json
{
  "version": 1,
  "notice": {
    "id": "ntc_…",
    "kind": "opened",
    "severity": "warning",
    "condition": "account_unhealthy",
    "rule": "Account unhealthy",
    "at": "2026-01-01T00:00:05.000000Z",
    "subjects": [
      { "subject": { "kind": "account", "id": "acc_…" }, "name": "Main account", "detail": "unhealthy" }
    ],
    "more": 0,
    "unnamed": 0,
    "withheld": 0
  }
}
```

- `kind` is `opened`, `reminder`, `escalated`, `recovered`, `closed`, `summary` or `test`.
- `condition` and `rule` are `null` for `summary` and `test`.
- `more` counts subjects that are not listed. `unnamed` counts shared ones that the scope of the rule may not see. `withheld` is set for a summary.
- New fields and kinds can be added within version 1. Ignore what you do not know.

To check a call:

1. Take the body as the bytes that arrived, before any JSON parser.
2. Compute the HMAC-SHA256 of timestamp, a full stop and body, with the signing secret as the key.
3. Compare it with the signature in constant time.
4. Refuse a timestamp more than five minutes from your clock.
5. Remember the notice ID and ignore one that you already handled.

```python
import hashlib, hmac, time

def is_authentic(secret: bytes, headers, body: bytes) -> bool:
    timestamp = headers["Mailculvert-Timestamp"]
    signed = timestamp.encode() + b"." + body
    expected = "v1=" + hmac.new(secret, signed, hashlib.sha256).hexdigest()
    is_recent = abs(time.time() - int(timestamp)) < 300
    return is_recent and hmac.compare_digest(expected, headers["Mailculvert-Signature"])
```

Answer with any 2xx within 10 seconds. 408, 429 and 5xx are tried again. Every other status ends this notice, redirects included.
