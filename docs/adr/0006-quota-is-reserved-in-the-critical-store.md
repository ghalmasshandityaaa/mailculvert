# 0006: Quota is reserved in the critical store

**Status:** accepted

**Decision.** Every limit that applies to an attempt is reserved in the transaction that records the attempt. Limit rows are locked in ascending ID order.

**Why.** Counting after sending oversells: SmartRelay sent 10 messages against a limit of 1 when 10 clients connected at once (`docs/smartrelay-parity.md`, D-02). Metrics are delayed and may be replaced, so they never authorize a send.

**Cost.** Attempts that share a limit are serialized for the length of one short transaction. That is the throughput ceiling for one shared account group.
