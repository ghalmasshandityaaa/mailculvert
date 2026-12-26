# 0007: krafka for Kafka, behind a feature

**Status:** accepted, to be revisited

**Decision.** The Kafka connector uses `krafka`, pinned to an exact version, in the `kafka` Cargo feature.

**Why.** `rdkafka` needs OpenSSL for TLS and a C++ build. That breaks the single TLS stack and makes the arm64 build harder.

**Cost.** krafka is pre-1.0 and mostly one author's work. The connector reaches it only through our own port. If the conformance tests for rebalancing and contiguous commits fail, we switch to `rdkafka` in a separate image variant.

**Result.** krafka 0.41.0 passes the guarantee kit on Kafka 4.3 with the new group protocol and on Kafka 3.9 with the classic one: contiguous commits, forced rebalances with no commit ahead of an unfinished message, and the egress policy for every announced broker.
