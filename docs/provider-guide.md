# Adding a provider

`resend.rs` is the example for JSON fields, an idempotency key and signed webhooks; `ses.rs` for raw MIME, request signing and per-reply SMTP rules. Copy the closer one.

## Files

| Where | What |
|---|---|
| `crates/mailculvert-app/src/admin/providers/<kind>.rs` | The form. Add its `mod` line and its entry in `PROVIDERS` |
| `crates/mailculvert-providers/src/providers/<kind>.rs` | Everything else, tests included. Add its `mod` line and its entry in `KINDS` |
| `docs/providers.md` | One row |

Nothing else should need a change. If it does, the shared part is wrong: tell its owner instead of working around it.

## Steps

1. **Read the vendor's section** in `docs/research/providers-a.md` or `-b.md`. List every UNVERIFIED item that touches your code. For each, choose what stays safe if it is false, and say so in the comment at the top of your file.
2. **Form.** A vendor with two transports starts with `TRANSPORT`. Put a field that only one of them needs under `transport: Some(..)`. The webhook secret is always called `webhook_secret`.
3. **Manifest**, one per transport, starting from `cautious()`:
   - `RawMime` only if the vendor takes the stored bytes. Without it you get `Stored::Structured`, never both.
   - `max_size` is compared with the size of the MIME form, before base64.
   - `idempotency` only with a documented key and window.
   - Charge per recipient unless the vendor documents otherwise.
   - `hidden` says what happens to a recipient whom the header does not name: `Taken`, `NotAlone` when a message with only hidden ones would show them to each other, or `Refused`. It is `Refused` wherever recipients come from the header.
   - `files` holds the documented rules for attachments: extensions, characters in names, empty files, and whether a picture can be shown in the text.
4. **Settings.** Take every field with `Fields` and end with `finish()`. Check anything that becomes part of a host name, path or header line. Only `receive` uses `webhook_secret`, but `connect` must take it out.
5. **HTTP**: implement `Api`. It does no I/O.
   - Send only to the recipients of the attempt. `address()` splits them; a hidden one may go only where the vendor hides it.
   - Set `RECIPIENTS_FROM_HEADER` if raw MIME has no separate recipient list. The transport then refuses a message whose header names other people. It always removes `Bcc`.
   - Return JSON as `DraftBody::Json`, with `file_mark` in place of the content of each attachment. The transport fills in the Base64, so that a file is in memory once.
   - Set the `Message-ID` from `mailculvert_app::render::message_id` where the vendor documents that it keeps one.
   - `verdict` accepts only the documented success with its ID. Read failures that a success can hide with `Verdict::Mixed`. Give a permanent class only to a documented code; everything else goes to `answer.by_status()`.
   - `probe` must prove the credentials and send nothing.
6. **SMTP**: fill in `Vendor`. `classify` needs only the replies that the code alone does not explain. Set `recipients_from_header` when the research does not confirm that envelope recipients are honored.
7. **OAuth**: a `TokenCache`, with `Grant::Refresh` or `Grant::Direct`, for `SignIn::OAuth` and `VendorLogin::OAuth`.
8. **Webhooks**: `Webhook::Signed`, `Webhook::Unsigned` or `Webhook::Sns`. For an unsigned one, say in your file that nothing protects the body. Use the vendor's stable event ID and `per_recipient`. Unknown event types return an empty list, or the vendor repeats them.
9. **Tests**: run `HttpKit` and `SmtpKit` with every documented refusal, its text and its URL. Add a test for each webhook event of the documentation, for the published signature vector if there is one, and for every safe choice of step 1.

## Which class

| The vendor says | Class |
|---|---|
| Too fast | `Throttled` |
| Daily or monthly allowance used up | `Quota` |
| Wrong key, missing permission, account suspended | `Auth` |
| Try later | `Transient` |
| Sender not verified, too large, sandbox, plan or configuration | `Unsuitable`: another account may send it |
| This address does not exist | `Recipient` |
| The request can never be valid | `Malformed` |
| Unwanted content | `Policy` |

`Recipient`, `Malformed` and `Policy` end the message. When in doubt, use `Unsuitable`.

## Done

`cargo fmt`, `cargo clippy -p mailculvert-providers -p mailculvert-app --all-targets -- -D warnings` and `cargo nextest run -p mailculvert-providers -p mailculvert-app` pass. The verification status in `docs/providers.md` is `local double`; only a send through a real account may say `real service`.
