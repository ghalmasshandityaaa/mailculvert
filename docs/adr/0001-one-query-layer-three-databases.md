# 0001: One query layer for SQLite, PostgreSQL and MySQL

**Status:** accepted

**Decision.** Repositories use portable SQL with `?` placeholders through sqlx 0.9, over an enum of three typed pools. Columns are BIGINT, text or binary. One dialect module holds every difference: placeholders, casts, upserts, locking clauses and column types.

**Why.** Three hand-written repositories would drift apart, and the storage copy needs the same rows everywhere. sqlx's `Any` driver hides types we need. This design was tested against all three databases (`docs/research/crates.md` section 5).

**Cost.** No compile-time query checking. Every repository test therefore runs against all three databases in CI.
