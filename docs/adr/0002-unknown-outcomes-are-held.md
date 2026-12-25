# 0002: An unknown outcome is held, not retried

**Status:** accepted

**Decision.** An attempt records `committing` durably just before the bytes that let a provider accept the message. If the connection or the process dies after that without a reply, the recipients become `unknown` and the job is held.

**Why.** SMTP cannot tell us whether the message was accepted. Of the 12 providers we studied, only Resend and Brevo document idempotency keys. Retrying automatically would send some one-time codes and receipts twice.

**Cost.** One extra durable write per attempt, and an operator or a provider event must resolve the held job. Delivery is at least once only where an operator accepts that risk.
