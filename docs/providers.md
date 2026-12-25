# Providers

Verification status: `documentation only` means written from the vendor's documentation, `local double` means tested against a local server that answers as documented, `real service` means mail was sent through a real account. No mail provider has been tested against its real service yet.

"Quota reading" is what the gateway reads now, not what the vendor offers.

| Provider | Transport | Raw MIME | Batch | Idempotency | Webhooks | Quota reading | Verification |
|---|---|---|---|---|---|---|---|
| Generic SMTP | SMTP | yes | 100 recipients | no | no | no | `local double`: Mailpit v1.35.1 |
| Mailpit | SMTP | yes | 100 recipients | no | no | no | `local double`: a real Mailpit v1.35.1 in a container |
| Amazon SES | HTTP | yes, 7-bit only | 50 recipients | no | SNS, signature verified | shown by the connection test | `local double` |
| Amazon SES | SMTP | yes | 50 recipients | no | SNS, signature verified | no | `local double` |
| Resend | HTTP | no, structured messages only | 50 recipients | 24 hours | signed (Svix), 5 minutes | no | `local double` |
| Resend | SMTP | yes | 50 recipients | no | signed (Svix), 5 minutes | no | `local double` |

"Batch" is the number of recipients of one message in one request. Batch endpoints for several messages are not used.

## What vendors change, and what we do about unknowns

| Provider | Changes | Not confirmed by the vendor, and our choice |
|---|---|---|
| Amazon SES | Overwrites `Date`, `Message-ID` and `Return-Path` | Whether it removes `Bcc`: we remove it. Whether the size limit counts the outer base64: HTTP accounts take 29 MB |
| Resend, HTTP | Writes its own `Message-ID` | Whether a custom `Message-ID` is kept: none is sent. A message with only hidden recipients, and more than one, is refused, because each would see another |
| Resend, SMTP | Probably replaces the envelope sender | Whether recipients outside the header get the message: such a message is refused, so mail with hidden recipients does not go this way. Whether it removes `Bcc`: we remove it. What a repeated idempotency key is answered: no key is used |

A refusal of this kind leaves the message to another account. Without one, it is retried until the policy gives up.

## Webhook setup

- **Amazon SES**: publish events to an SNS topic, list the topic ARN in the account, and subscribe the webhook URL over HTTPS. The gateway confirms the subscription itself. Raw message delivery must stay off, because it removes the signature. Set the topic attribute `SignatureVersion` to `2`; version 1 uses SHA-1 and is accepted because it is still the default. A complaint can name every recipient at the complaining domain, not only the person who complained.
- **Resend**: put the signing secret (`whsec_…`) of the webhook into the account.
