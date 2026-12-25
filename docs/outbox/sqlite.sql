-- The table that an application writes to, in the transaction of its own change:
--   INSERT INTO mail_outbox (payload) VALUES ('{"version": "v1", ...}');
-- Names can differ; the source has a setting for each. AUTOINCREMENT matters: without it SQLite gives the
-- key of a deleted last row to the next one, and the new message would count as received already.
CREATE TABLE mail_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  payload TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  -- Seconds since 1970. NULL once the row is sent or failed.
  available_at INTEGER DEFAULT 0,
  reason TEXT
);
CREATE INDEX mail_outbox_open ON mail_outbox (available_at, id);
