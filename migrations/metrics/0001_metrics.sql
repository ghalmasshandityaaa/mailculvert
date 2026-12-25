-- The metrics store: a database of its own, separate from the critical store.
-- Tokens and types are explained in ../critical/0001_core.sql.

-- One row. batch and batch_events are the consumer's position: the last batch that was added, and the outbox
-- entries it was made of. They change in the same transaction as the numbers.
-- The numbers are complete from complete_from until complete_to. Rows older than *_from are deleted.
-- copied_from names the database this one is being filled from, until it takes its first batch.
CREATE TABLE consumer (
  id BIGINT NOT NULL PRIMARY KEY CHECK (id = 1),
  database_id {KEY} NOT NULL,
  zone {KEY} NOT NULL,
  batch BIGINT NOT NULL,
  batch_events {TEXT} NOT NULL,
  hold_until BIGINT NOT NULL,
  complete_from BIGINT,
  complete_to BIGINT,
  minute_from BIGINT NOT NULL,
  hour_from BIGINT NOT NULL,
  day_from BIGINT NOT NULL,
  next_series BIGINT NOT NULL,
  copied_from {KEY}
) {TABLE};

-- Each combination of dimension values once. 'none' stands for a value that does not apply, 'other' for one
-- beyond the limit. reports is 1 when the account reports deliveries.
CREATE TABLE series (
  id BIGINT NOT NULL PRIMARY KEY,
  workspace {KEY} NOT NULL,
  project {KEY} NOT NULL,
  environment {KEY} NOT NULL,
  class {KEY} NOT NULL,
  ingress {KEY} NOT NULL,
  provider {KEY} NOT NULL,
  account {KEY} NOT NULL,
  outcome {KEY} NOT NULL,
  reports BIGINT NOT NULL
) {TABLE};

-- level is 0 for minutes, 1 for hours, 2 for days. metric is a number from the catalogue in the code.
-- changed is the batch that last wrote the row; a move to another database copies by it.
CREATE TABLE counters (
  level BIGINT NOT NULL,
  metric BIGINT NOT NULL,
  bucket_at BIGINT NOT NULL,
  series_id BIGINT NOT NULL,
  value BIGINT NOT NULL,
  changed BIGINT NOT NULL,
  PRIMARY KEY (level, metric, bucket_at, series_id)
) {TABLE};

-- sketch is an HdrHistogram in its V2 format, in milliseconds.
CREATE TABLE sketches (
  level BIGINT NOT NULL,
  metric BIGINT NOT NULL,
  bucket_at BIGINT NOT NULL,
  series_id BIGINT NOT NULL,
  samples BIGINT NOT NULL,
  sketch {BLOB} NOT NULL,
  changed BIGINT NOT NULL,
  PRIMARY KEY (level, metric, bucket_at, series_id)
) {TABLE};

-- Events that were lost, with the time in which they were recorded.
CREATE TABLE gaps (
  id {KEY} NOT NULL PRIMARY KEY,
  reason {KEY} NOT NULL,
  from_at BIGINT NOT NULL,
  to_at BIGINT NOT NULL,
  events BIGINT NOT NULL
) {TABLE};
