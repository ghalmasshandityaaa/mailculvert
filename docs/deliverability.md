# Deliverability: the DNS records of a sending domain

Mail is accepted when the receiver can tell that it is really from your domain. Three DNS records say so, and the domain diagnostics check them. The diagnostics only read DNS; they change nothing and send no mail.

## What to publish

| Record | Where | What it does |
|---|---|---|
| SPF (TXT) | the domain of the envelope sender | lists the servers that may send |
| DKIM (TXT or CNAME) | `<selector>._domainkey.<domain>` | holds the public key that signatures are checked with |
| DMARC (TXT) | `_dmarc.<domain>` | says what to do with mail that fails, and where to send reports |
| MX | the domain | takes bounces and replies |

Your provider shows its records when you add the domain there; the diagnostics name the same ones and say where to find what differs from account to account.

## Order of work

1. **DKIM first.** It survives forwarding, and every provider here signs with your domain once its records exist.
2. **One SPF record.** Two records are an error. Merge them into one, with one `include:` per provider that asks for it, ending in `~all`. Never `+all`. Receivers stop after 10 DNS lookups, counted through every include; more than 2 lookups that find nothing is also an error.
3. **Return path.** SendGrid, Postmark, Resend, SMTP2GO, MailerSend, Amazon SES and others send with their own envelope sender. SPF then helps DMARC only after you set up the return path subdomain that they offer.
4. **DMARC in steps.** Start with `v=DMARC1; p=none; rua=mailto:dmarc@example.com` and read the reports. Move to `p=quarantine`, then `p=reject`, when all your mail passes. Do not use `p=reject` if only SPF passes, or if users of the domain post to mailing lists.

## Reading a report

| Status | Meaning |
|---|---|
| pass | As it should be |
| warn | Works, but weaker than it could be |
| fail | Mail will fail a check, or the record is ignored |
| unknown | DNS did not answer in time, or DNS alone cannot tell. Run it again; it is not an error in your records |

Each finding has a stable code, the DNS name, the record that was found, and, where it is certain, the exact record to publish. Changes to DNS can take hours to be seen.

## DMARC has changed

DMARC is RFC 9989 to 9991 (it replaced RFC 7489). Receivers find a policy by asking for `_dmarc` at your domain and then at each parent, not from a list of public suffixes. The tags `pct`, `rf` and `ri` are retired; `t=y` replaces `pct=0`. To have reports sent to another organization, that organization publishes `v=DMARC1` at `<your domain>._report._dmarc.<their host>`.

## Limits of the check

- It cannot see which servers you send from: for your own SMTP server, make sure your SPF record lists its addresses.
- DKIM selectors cannot be discovered from DNS; only the selectors that are given are checked.
- It does not compare a published key with a private key, and does not look at block lists or reputation.
