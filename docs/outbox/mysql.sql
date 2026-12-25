-- The table that an application writes to, in the transaction of its own change:
--   INSERT INTO mail_outbox (payload) VALUES ('{"version": "v1", ...}');
-- Names can differ; the source has a setting for each. The key can also be CHAR or VARCHAR. It must be
-- unique, and a value must never be used twice, not even after its row was deleted: do not TRUNCATE.
CREATE TABLE mail_outbox (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  payload LONGTEXT NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'pending',
  attempts BIGINT NOT NULL DEFAULT 0,
  -- Seconds since 1970. NULL once the row is sent or failed.
  available_at BIGINT DEFAULT 0,
  reason VARCHAR(255),
  -- Without this index one instance locks the rows that another one could take.
  KEY mail_outbox_open (available_at, id)
);

-- Everything that the gateway needs. It cannot add or delete rows, nor change a message.
CREATE USER mailculvert_source IDENTIFIED BY 'change-me';
GRANT SELECT, UPDATE (status, attempts, available_at, reason) ON mail_outbox TO mailculvert_source;
