# Providers

Verification status: `documentation only` means written from the vendor's documentation, `local double` means tested against a local server that answers as documented, `real service` means mail was sent through a real account. No mail provider has been tested against its real service yet.

"Quota reading" is what the gateway reads now, not what the vendor offers.

| Provider | Transport | Raw MIME | Batch | Idempotency | Webhooks | Quota reading | Verification |
|---|---|---|---|---|---|---|---|
| Generic SMTP | SMTP | yes | 100 recipients | no | no | no | `local double`: Mailpit v1.35.1 |
| Mailpit | SMTP | yes | 100 recipients | no | no | no | `local double`: a real Mailpit v1.35.1 in a container |
| Amazon SES | HTTP | yes, 7-bit only | 50 recipients | no | SNS, signature verified | sent in 24 hours, off until turned on | `local double` |
| Amazon SES | SMTP | yes | 50 recipients | no | SNS, signature verified | no | `local double` |
| Resend | HTTP | no, structured messages only | 50 recipients | 24 hours | signed (Svix), 5 minutes | no | `local double` |
| Resend | SMTP | yes | 50 recipients | no | signed (Svix), 5 minutes | no | `local double` |
| Brevo | HTTP | no, structured messages only | 99 recipients | no | URL secret or basic authentication, body not authenticated | sends left | `local double` |
| Brevo | SMTP | yes | 99 recipients | no | URL secret or basic authentication, body not authenticated | no | `local double` |
| Postmark | HTTP | no, structured messages only | 50 recipients | no | URL secret or basic authentication, body not authenticated | no | `local double` |
| Postmark | SMTP (STARTTLS) | yes | 50 recipients | no | URL secret or basic authentication, body not authenticated | no | `local double` |
| Mailjet | HTTP | no, structured messages only | 50 recipients | no | URL secret or basic authentication, body not authenticated | no | `local double` |
| Mailjet | SMTP | yes | 50 recipients | no | URL secret or basic authentication, body not authenticated | no | `local double` |
| SMTP2GO | HTTP | yes | 100 recipients | no | URL secret or basic authentication, body not authenticated | sent in the billing cycle, off until turned on | `local double` |
| SMTP2GO | SMTP | yes | 100 recipients | no | URL secret or basic authentication, body not authenticated | no | `local double` |
| MailerSend | HTTP | no, structured messages only | 10 recipients | no | signed (HMAC-SHA256), no time | requests left today, off until turned on | `local double` |
| MailerSend | SMTP (STARTTLS) | yes, but custom header fields are refused | 10 recipients | no | signed (HMAC-SHA256), no time | no | `local double` |
| Gmail and Google Workspace | HTTP | yes | 500 recipients | no | no | no | `local double` |
| Gmail and Google Workspace | SMTP | yes | 100 recipients | no | no | no | `local double` |
| Microsoft 365 | HTTP | yes, up to 3 MB | 500 recipients | no | no | no | `local double` |
| Microsoft 365 | SMTP | yes | 500 recipients | no | no | no | `local double` |
| Mailgun | HTTP | yes | 1,000 recipients | no | signed, timestamp and token only, 9 hours, a token for one body only | no | `local double` |
| Mailgun | SMTP | yes | 1,000 recipients | no | signed, timestamp and token only, 9 hours, a token for one body only | no | `local double` |
| SendGrid | HTTP | no, structured messages only | 1,000 recipients | no | signed (ECDSA), 25 hours | credits used, off until turned on | `local double` |
| SendGrid | SMTP | yes | 1,000 recipients | no | signed (ECDSA), 25 hours | no | `local double` |

"Batch" is the number of recipients of one message in one request. Batch endpoints for several messages are not used.

An account of the kind `smtp` can name its own certificate authorities in `certificate_authorities`, as PEM. Then only these are trusted for it, and the public ones are not. A change counts like one of the server: an account that sends is tested before the new list is used, any other becomes a draft.

## Quota reading

Read in the vendors' documentation on 2026-12-26. "Off until turned on" means that the credentials need more than sending does.

| Provider | Request | Needs | Source |
|---|---|---|---|
| Amazon SES | `GET /v2/email/account` | `ses:GetAccount` | [SendQuota](https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_SendQuota.html) |
| Brevo | `GET /v3/account` | nothing more. When credits come back is not documented: a free plan is read as a day, a subscription as a month | [Get your account](https://developers.brevo.com/reference/get-account) |
| SMTP2GO | `POST /v3/stats/email_cycle` | a key that may call it | [Email cycle](https://developers.smtp2go.com/reference/email-cycle) |
| SendGrid | `GET /v3/user/credits` | `user.credits.read` | [Retrieve your credit balance](https://www.twilio.com/docs/sendgrid/api-reference/users-api/retrieve-your-credit-balance) |
| MailerSend | `GET /v1/api-quota` | a scope that is not documented | [Checking API quota](https://developers.mailersend.com/guides/checking-api-quota) |

Rate limit headers of an answer lower what is left for Brevo, Resend, SendGrid, MailerSend and Mailgun, over HTTP. For the other providers no such count is read; state it by hand.

## What vendors change, and what we do about unknowns

| Provider | Changes | Not confirmed by the vendor, and our choice |
|---|---|---|
| Amazon SES | Overwrites `Date`, `Message-ID` and `Return-Path` | Whether it removes `Bcc`: we remove it. Whether the size limit counts the outer base64: HTTP accounts take 29 MB |
| Resend, HTTP | Writes its own `Message-ID` | Whether a custom `Message-ID` is kept: none is sent. A message with only hidden recipients, and more than one, is refused, because each would see another |
| Resend, SMTP | Probably replaces the envelope sender | Whether recipients outside the header get the message: such a message is refused, so mail with hidden recipients does not go this way. Whether it removes `Bcc`: we remove it. What a repeated idempotency key is answered: no key is used |
| Gmail and Google Workspace | Answers success for some minutes after the daily limit is reached. Reports no delivery, bounce or complaint events: delivery events are not available | The API takes recipients from the header, and whether it removes `Bcc` is unknown: it refuses a message with a recipient that `To` and `Cc` do not name. Use SMTP or the relay for hidden recipients. A 502 or 504 of the API is held as unknown |
| Microsoft 365 | Reports no delivery events. The API gives no message ID | As for Gmail, the API refuses a message with hidden recipients; use SMTP for those. A 502 or 504 is held as unknown. More than 3 MB over the API is refused: sending it would rebuild the message and lose its header and signature |
| Mailgun | Adds `X-Mailgun-*` header fields | How a used up allowance is answered: it is read by the status alone. SMTP replies: only their codes count. A webhook signature does not cover the event, only its timestamp and token |
| SendGrid | Replaces the envelope sender | Whether an SMTP reply ID matches its events. How old a repeated webhook call may be: 25 hours are accepted, and a repetition inside them reports the same event IDs |
| Brevo, HTTP | Writes its own `Message-ID`; Title-Cases custom header names | The spelling of the idempotency key: none is sent. The code for an unverified sender: a refusal that speaks of a sender does not end the message |
| Brevo, both | Queues or drops mail over the free 300 a day instead of refusing it: set a quota for the account | What SMTP replies mean: only a reply about the address ends a message. Whether SMTP serves recipients outside the header, and removes `Bcc`: such mail is refused, and `Bcc` removed |
| Postmark, HTTP | Writes its own `Message-ID` (a custom one is not sent). Every message goes to the stream of the account, `outbound` unless set. A success can leave inactive recipients out, which is read | The answers for a spent monthly allowance and an unconfirmed sender: the message is left to another account |
| Postmark, SMTP | Accepts first and can refuse later, reported only as an `SMTPApiError` bounce, which carries no ID that the attempt has. `X-PM-KeepID` keeps our `Message-ID` | SMTP replies and recipients outside the header: as for Brevo |
| Mailjet | Writes its own `Message-ID` over HTTP and one ID per recipient; the attempt keeps the first. An error status can name messages that were sent, which count as sent. The free plan queues over 200 a day: set a quota | The US host `api.us.mailjet.com`: a choice, not the default. The answer for a spent allowance. SMTP replies and recipients outside the header: as for Brevo |
| SMTP2GO, HTTP | A 200 can report failures without saying whose: a refusal of one address ends no message with several | HTTP errors for quota, sender and suppression: the SMTP texts are read, everything else is left to another account. Recipients come from the header, so a message with any other is refused |
| SMTP2GO, SMTP | Sends throttling as 550 | What a 550 without a known text means: it ends no message unless its enhanced code is about the address |
| MailerSend, HTTP | Writes its own `Message-ID`. Custom headers need a paid plan there. A 202 can mean that every recipient is suppressed. A spent monthly quota is a 422 | The token scope of the quota endpoint: a token without it passes the test with a remark. Unapproved accounts take one recipient per field; a larger message is left to another account |
| MailerSend, SMTP | Drops custom header fields, so a message that has any is refused. Sends permanent errors as 450, classed by their text | Recipients outside the header: such a message is refused |

A refusal of this kind leaves the message to another account. Without one, it is retried until the policy gives up.

## Hidden recipients and attachments

An account that cannot take one of these is not used for the message. The simulator shows the reason, `needs_hidden_recipients` or `needs_attachments`. "Alone" means that the gateway sends to each hidden recipient in a request of its own, so that nobody sees another; each counts as an attempt.

| Provider | Hidden recipients | Attachments of structured messages |
|---|---|---|
| Generic SMTP, Mailpit, Amazon SES, Mailgun | yes | all |
| SendGrid, HTTP | yes | no empty files, and no `;` or `,` in names |
| SendGrid, SMTP | yes | all |
| Resend | HTTP: alone. SMTP: no | not the 90 extensions of the vendor's list, such as `exe` or `js` |
| Brevo | HTTP: alone. SMTP: no | HTTP: only the extensions of the vendor's list, and no pictures inside the text |
| Postmark | HTTP: alone. SMTP: no | not the extensions that the vendor forbids |
| Mailjet | HTTP: alone. SMTP: no | all |
| MailerSend | HTTP: alone. SMTP: no | only the types of the vendor's list |
| SMTP2GO | no | all |
| Gmail, Microsoft 365 | HTTP: no. SMTP: yes | all |

Raw MIME is not looked into: a provider that refuses a file in it answers so itself.

## Webhook setup

- **Amazon SES**: publish events to an SNS topic, list the topic ARN in the account, and subscribe the webhook URL over HTTPS. The gateway confirms the subscription itself. Raw message delivery must stay off, because it removes the signature. Set the topic attribute `SignatureVersion` to `2`; version 1 uses SHA-1 and is accepted because it is still the default. A complaint can name every recipient at the complaining domain, not only the person who complained.
- **Resend**: create the webhook with the address, and then put its signing secret (`whsec_…`) into the account.
- **Brevo, Postmark, Mailjet, SMTP2GO**: these do not sign. Make up a long random webhook secret, put it into the account, and give the vendor the event address of the account. That address holds a secret of its own, so the vendor does not have to send the webhook secret; it only turns the events on. **The body itself is not authenticated**: whoever learns the secret can report anything, and a repeated call is only recognised by its event ID. Always use HTTPS.
  - **Brevo** discards an event for good after a 5xx, and after any 4xx but 429, so the receiver stores the events before it answers. Leave batched webhooks off.
  - **Postmark**: switch `EnableSmtpApiErrorHooks` on for the server when the account uses SMTP, or late refusals stay unseen.
  - **Mailjet**: grouped events (version 2) and single ones are both read.
  - **SMTP2GO**: choose the JSON output format; the default is a form, which is refused.
- **MailerSend**: it signs the body, without a time, so a repeated call is only recognised by its event ID. The registration sends a test call signed with a public test secret, which the gateway accepts and ignores; then put the signing secret that MailerSend shows into the account.
- **Mailgun**: put the account's HTTP webhook signing key, not the API key, into the account, and add the webhook URL for the domain for every event. The signature covers only the timestamp and a token: **the body of the event is not protected**, so use HTTPS and keep the URL private. A repeated call with the same token and body is accepted and reports the same events; the same token with another body is refused. This memory is lost on restart and is not shared between instances.
- **SendGrid**: turn on the Signed Event Webhook and put its verification key into the account.
- **Gmail, Google Workspace and Microsoft 365**: there are no webhooks. Delivery events are not available; a bounce arrives as mail in the sending mailbox.
