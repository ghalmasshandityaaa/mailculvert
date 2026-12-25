# 0003: Bodies are encrypted; small ones live in the database

**Status:** accepted

**Decision.** Each body has its own data key and is encrypted in 64 KiB chunks with XChaCha20-Poly1305. A versioned master key on a separate volume wraps the data keys. Bodies up to 32 KiB are stored in the database row. Larger ones go to a spool file, unless `payload_backend = database`.

**Why.** Most transactional mail is small. Storing it in the row makes acceptance one durable commit instead of a file sync, a directory sync and a commit. The same path serves multi-instance installations, which share no disk.

**Cost.** Two storage paths to test. The 32 KiB threshold is an estimate until the load measurements confirm or change it.
