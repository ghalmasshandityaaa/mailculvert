# 0009: Outgoing HTTP uses hyper directly

**Status:** accepted

**Decision.** Provider calls, webhooks and alerts use one HTTP/1.1 client built on hyper, over the same dial function as SMTP. reqwest is not used.

**Why.** An attempt must be connected before it records `committing`, and a request that a dead pooled connection never wrote must not be reported as `unknown` (ADR 0002). reqwest exposes neither. It also skips custom resolvers for IP-literal hosts, which would bypass the egress policy.

**Cost.** Redirects, pooling, and size and time limits are our own code and need their own tests. There is no HTTP/2.
