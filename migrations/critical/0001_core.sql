-- Core tables of the critical store. One file serves SQLite, PostgreSQL and MySQL.
-- The migration runner replaces {TEXT}, {BLOB} and {TABLE} per dialect:
--   SQLite      TEXT      BLOB      STRICT
--   PostgreSQL  TEXT      BYTEA     (empty)
--   MySQL       LONGTEXT  LONGBLOB  ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
-- {KEY} is a short indexable string: TEXT on SQLite, VARCHAR(191) elsewhere. {ADDRESS} is the same with room
-- for the 254 characters of an email address.
-- BIGINT becomes INTEGER on SQLite, whose STRICT tables have no BIGINT.
-- Foreign keys are table constraints: MySQL 8.4 parses REFERENCES on a column and ignores it.
-- Booleans are BIGINT 0/1. Times are BIGINT microseconds UTC. JSON is {TEXT}.
-- Encrypted columns end in _enc and carry their own key version and nonce.

CREATE TABLE meta (
  name {KEY} NOT NULL PRIMARY KEY,
  value {TEXT} NOT NULL
) {TABLE};
-- Raised when this database is replaced by another. An instance that started earlier then stops writing.
INSERT INTO meta (name, value) VALUES ('store_epoch', '1');

CREATE TABLE instances (
  id {KEY} NOT NULL PRIMARY KEY,
  store_epoch BIGINT NOT NULL,
  started_at BIGINT NOT NULL,
  heartbeat_at BIGINT NOT NULL
) {TABLE};

-- Tenancy and identity -------------------------------------------------------

CREATE TABLE workspaces (
  id {KEY} NOT NULL PRIMARY KEY,
  name {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  archived_at BIGINT
) {TABLE};

CREATE TABLE projects (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY} NOT NULL,
  name {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  archived_at BIGINT,
  UNIQUE (workspace_id, name),
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id)
) {TABLE};

CREATE TABLE setup_codes (
  id {KEY} NOT NULL PRIMARY KEY,
  verifier {BLOB} NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  failed_attempts BIGINT NOT NULL,
  consumed_at BIGINT
) {TABLE};

CREATE TABLE users (
  id {KEY} NOT NULL PRIMARY KEY,
  email {ADDRESS} NOT NULL UNIQUE,
  display_name {KEY} NOT NULL,
  password_hash {TEXT},
  totp_secret_enc {BLOB},
  totp_last_step BIGINT,
  created_at BIGINT NOT NULL,
  disabled_at BIGINT
) {TABLE};

CREATE TABLE sessions (
  id {KEY} NOT NULL PRIMARY KEY,
  user_id {KEY} NOT NULL,
  verifier {BLOB} NOT NULL,
  csrf_verifier {BLOB} NOT NULL,
  created_at BIGINT NOT NULL,
  last_seen_at BIGINT NOT NULL,
  verified_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  revoked_at BIGINT,
  source_ip {KEY} NOT NULL,
  user_agent {TEXT} NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users (id)
) {TABLE};
CREATE INDEX sessions_user ON sessions (user_id, revoked_at);
CREATE INDEX sessions_expiry ON sessions (expires_at);

CREATE TABLE login_events (
  id {KEY} NOT NULL PRIMARY KEY,
  user_id {KEY},
  at BIGINT NOT NULL,
  method {KEY} NOT NULL,
  succeeded BIGINT NOT NULL,
  source_ip {KEY} NOT NULL
) {TABLE};
CREATE INDEX login_events_user ON login_events (user_id, at);

CREATE TABLE custom_roles (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY},
  name {KEY} NOT NULL,
  permissions {TEXT} NOT NULL,
  version BIGINT NOT NULL,
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id)
) {TABLE};

-- workspace_id, project_id, environment and resource_id narrow the scope left to right.
CREATE TABLE role_grants (
  id {KEY} NOT NULL PRIMARY KEY,
  principal_kind {KEY} NOT NULL,
  principal_id {KEY} NOT NULL,
  role {KEY} NOT NULL,
  workspace_id {KEY},
  project_id {KEY},
  environment {KEY},
  resource_id {KEY},
  granted_by {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT,
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id),
  FOREIGN KEY (project_id) REFERENCES projects (id)
) {TABLE};
CREATE INDEX role_grants_principal ON role_grants (principal_kind, principal_id);

-- API keys and SMTP credentials. lookup is the public half; only a verifier of the secret is kept.
CREATE TABLE credentials (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY} NOT NULL,
  project_id {KEY} NOT NULL,
  environment {KEY} NOT NULL,
  kind {KEY} NOT NULL,
  name {KEY} NOT NULL,
  lookup {KEY} NOT NULL UNIQUE,
  verifier {BLOB} NOT NULL,
  allowed_senders {TEXT} NOT NULL,
  allow_null_sender BIGINT NOT NULL,
  allowed_classes {TEXT} NOT NULL,
  allowed_networks {TEXT} NOT NULL,
  delivery_mode {KEY} NOT NULL,
  replaces_id {KEY},
  created_by {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT,
  revoked_at BIGINT,
  last_used_at BIGINT,
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id),
  FOREIGN KEY (project_id) REFERENCES projects (id)
) {TABLE};
CREATE INDEX credentials_project ON credentials (project_id, environment);

-- Providers and routing ------------------------------------------------------

CREATE TABLE quota_groups (
  id {KEY} NOT NULL PRIMARY KEY,
  provider {KEY} NOT NULL,
  name {KEY} NOT NULL
) {TABLE};

-- workspace_id is NULL for accounts shared by the instance. account_access then lists who may use them,
-- and no row there means every workspace.
CREATE TABLE accounts (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY},
  quota_group_id {KEY},
  provider {KEY} NOT NULL,
  kind {KEY} NOT NULL,
  name {KEY} NOT NULL,
  state {KEY} NOT NULL,
  settings {TEXT} NOT NULL,
  secret_enc {BLOB},
  secret_names {TEXT} NOT NULL,
  max_concurrency BIGINT NOT NULL,
  cost_micros BIGINT,
  cost_currency {KEY},
  version BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  tested_at BIGINT,
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id),
  FOREIGN KEY (quota_group_id) REFERENCES quota_groups (id)
) {TABLE};

CREATE TABLE account_access (
  account_id {KEY} NOT NULL,
  workspace_id {KEY} NOT NULL,
  PRIMARY KEY (account_id, workspace_id),
  FOREIGN KEY (account_id) REFERENCES accounts (id),
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id)
) {TABLE};

-- pattern is a full address or a domain written as @example.com.
CREATE TABLE account_senders (
  account_id {KEY} NOT NULL,
  pattern {ADDRESS} NOT NULL,
  method {KEY} NOT NULL,
  verified_at BIGINT,
  PRIMARY KEY (account_id, pattern),
  FOREIGN KEY (account_id) REFERENCES accounts (id)
) {TABLE};

CREATE TABLE account_health (
  account_id {KEY} NOT NULL PRIMARY KEY,
  breaker {KEY} NOT NULL,
  detail {TEXT} NOT NULL,
  version BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  FOREIGN KEY (account_id) REFERENCES accounts (id)
) {TABLE};

-- edit is raised by every change, an activation included, so that two operators notice each other.
CREATE TABLE routing_policies (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY} NOT NULL,
  name {KEY} NOT NULL,
  active_version BIGINT NOT NULL,
  edit BIGINT NOT NULL,
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id)
) {TABLE};

CREATE TABLE routing_policy_versions (
  policy_id {KEY} NOT NULL,
  version BIGINT NOT NULL,
  document {TEXT} NOT NULL,
  created_by {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (policy_id, version),
  FOREIGN KEY (policy_id) REFERENCES routing_policies (id)
) {TABLE};

CREATE TABLE policy_bindings (
  project_id {KEY} NOT NULL,
  environment {KEY} NOT NULL,
  policy_id {KEY} NOT NULL,
  PRIMARY KEY (project_id, environment),
  FOREIGN KEY (project_id) REFERENCES projects (id),
  FOREIGN KEY (policy_id) REFERENCES routing_policies (id)
) {TABLE};

CREATE TABLE selection_cursors (
  policy_id {KEY} NOT NULL,
  pool_id {KEY} NOT NULL,
  cursor_state {TEXT} NOT NULL,
  PRIMARY KEY (policy_id, pool_id)
) {TABLE};

-- Quotas ---------------------------------------------------------------------

-- Updating lock_seq is what serializes concurrent reservations of one limit.
-- workspace_id, project_id and environment repeat the owner's scope; all NULL for instance-wide owners.
-- purpose is 'cap', or 'free_allowance' for one that is counted and never enforced. A deleted limit keeps
-- its row, because reservations and adjustments refer to it.
CREATE TABLE quota_limits (
  id {KEY} NOT NULL PRIMARY KEY,
  owner_kind {KEY} NOT NULL,
  owner_id {KEY} NOT NULL,
  workspace_id {KEY},
  project_id {KEY},
  environment {KEY},
  purpose {KEY} NOT NULL,
  unit {KEY} NOT NULL,
  cap BIGINT NOT NULL,
  period {TEXT} NOT NULL,
  lock_seq BIGINT NOT NULL,
  version BIGINT NOT NULL,
  deleted_at BIGINT
) {TABLE};
CREATE INDEX quota_limits_owner ON quota_limits (owner_kind, owner_id);

CREATE TABLE quota_buckets (
  limit_id {KEY} NOT NULL,
  bucket_at BIGINT NOT NULL,
  consumed BIGINT NOT NULL CHECK (consumed >= 0),
  reserved BIGINT NOT NULL CHECK (reserved >= 0),
  PRIMARY KEY (limit_id, bucket_at),
  FOREIGN KEY (limit_id) REFERENCES quota_limits (id)
) {TABLE};

CREATE TABLE quota_adjustments (
  id {KEY} NOT NULL PRIMARY KEY,
  limit_id {KEY} NOT NULL,
  bucket_at BIGINT NOT NULL,
  delta BIGINT NOT NULL,
  source {KEY} NOT NULL,
  reason {TEXT} NOT NULL,
  actor {KEY} NOT NULL,
  at BIGINT NOT NULL,
  FOREIGN KEY (limit_id) REFERENCES quota_limits (id)
) {TABLE};
CREATE INDEX quota_adjustments_limit ON quota_adjustments (limit_id, id);

-- Submissions, messages and queue ---------------------------------------------

-- location is 'inline' (body_enc holds the ciphertext) or 'spool' (a file named after id).
-- A message and its replays share one row. deleted_at is set when retention removed the body and its key.
CREATE TABLE payloads (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY} NOT NULL,
  project_id {KEY} NOT NULL,
  location {KEY} NOT NULL,
  body_enc {BLOB},
  data_key_enc {BLOB} NOT NULL,
  key_version BIGINT NOT NULL,
  ciphertext_sha256 {BLOB} NOT NULL,
  plain_size BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  deleted_at BIGINT
) {TABLE};
CREATE INDEX payloads_key_version ON payloads (key_version);
CREATE INDEX payloads_age ON payloads (deleted_at, created_at);

-- ingress is 'smtp', 'rest', 'connector' or 'test'. credential_id, source_id, or user_id with account_id
-- says who sent it.
CREATE TABLE submissions (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY} NOT NULL,
  project_id {KEY} NOT NULL,
  environment {KEY} NOT NULL,
  ingress {KEY} NOT NULL,
  credential_id {KEY},
  source_id {KEY},
  user_id {KEY},
  account_id {KEY},
  request_id {KEY} NOT NULL,
  external_request_id {TEXT},
  smtp_session_id {KEY},
  received_at BIGINT NOT NULL,
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id),
  FOREIGN KEY (project_id) REFERENCES projects (id)
) {TABLE};
CREATE INDEX submissions_request ON submissions (request_id);

CREATE TABLE idempotency_records (
  project_id {KEY} NOT NULL,
  environment {KEY} NOT NULL,
  credential_kind {KEY} NOT NULL,
  key_sha256 {KEY} NOT NULL,
  fingerprint {BLOB} NOT NULL,
  submission_id {KEY} NOT NULL,
  expires_at BIGINT NOT NULL,
  PRIMARY KEY (project_id, environment, credential_kind, key_sha256),
  FOREIGN KEY (project_id) REFERENCES projects (id),
  FOREIGN KEY (submission_id) REFERENCES submissions (id)
) {TABLE};
CREATE INDEX idempotency_expiry ON idempotency_records (expires_at);

-- What a reliable input already delivered. position_sha256 hashes the source's own stable identity.
CREATE TABLE source_receipts (
  source_id {KEY} NOT NULL,
  position_sha256 {KEY} NOT NULL,
  submission_id {KEY},
  outcome {KEY} NOT NULL,
  received_at BIGINT NOT NULL,
  PRIMARY KEY (source_id, position_sha256)
) {TABLE};
CREATE INDEX source_receipts_age ON source_receipts (received_at);

-- dead_at and dead_reason are set when the job ends with recipients that were refused, expired or given up.
CREATE TABLE messages (
  id {KEY} NOT NULL PRIMARY KEY,
  submission_id {KEY} NOT NULL,
  parent_message_id {KEY},
  workspace_id {KEY} NOT NULL,
  project_id {KEY} NOT NULL,
  environment {KEY} NOT NULL,
  payload_id {KEY} NOT NULL,
  class {KEY} NOT NULL,
  delivery_mode {KEY} NOT NULL,
  envelope_enc {BLOB} NOT NULL,
  sender_domain {TEXT} NOT NULL,
  external_message_id {TEXT},
  size_bytes BIGINT NOT NULL,
  recipient_count BIGINT NOT NULL,
  state {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  finished_at BIGINT,
  dead_at BIGINT,
  dead_reason {KEY},
  FOREIGN KEY (submission_id) REFERENCES submissions (id),
  FOREIGN KEY (payload_id) REFERENCES payloads (id)
) {TABLE};
CREATE INDEX messages_scope ON messages (project_id, environment, created_at, id);
CREATE INDEX messages_workspace ON messages (workspace_id, created_at, id);
CREATE INDEX messages_age ON messages (created_at, id);
CREATE INDEX messages_submission ON messages (submission_id);
-- At most one replay per message.
CREATE UNIQUE INDEX messages_parent ON messages (parent_message_id);
CREATE INDEX messages_payload ON messages (payload_id);
CREATE INDEX messages_dead ON messages (dead_at, id);

-- address_enc holds the address. address_mac is a keyed hash in hex, for exact search and suppression.
-- position is the place in the envelope, counted from 0.
CREATE TABLE recipients (
  id {KEY} NOT NULL PRIMARY KEY,
  message_id {KEY} NOT NULL,
  position BIGINT NOT NULL,
  address_enc {BLOB} NOT NULL,
  address_mac {KEY} NOT NULL,
  domain {TEXT} NOT NULL,
  state {KEY} NOT NULL,
  reason {KEY},
  smtp_code BIGINT,
  enhanced_code {KEY},
  accepted_attempt_id {KEY},
  updated_at BIGINT NOT NULL,
  UNIQUE (message_id, position),
  FOREIGN KEY (message_id) REFERENCES messages (id)
) {TABLE};
CREATE INDEX recipients_message ON recipients (message_id, state);
CREATE INDEX recipients_address ON recipients (address_mac);

-- requested_order is what an operator asked for while the job was leased: 'pause' or 'cancel'.
-- lane is '<project>/<environment>'. due_lane and due_at are set only while a worker may claim the job, so
-- finished jobs do not slow the claim down. A held job is due only for an idempotent replay; otherwise its run_at is the maximum.
CREATE TABLE jobs (
  id {KEY} NOT NULL PRIMARY KEY,
  message_id {KEY} NOT NULL UNIQUE,
  workspace_id {KEY} NOT NULL,
  project_id {KEY} NOT NULL,
  environment {KEY} NOT NULL,
  lane {KEY} NOT NULL,
  class {KEY} NOT NULL,
  state {KEY} NOT NULL,
  reason {KEY},
  run_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  first_attempt_at BIGINT,
  attempt_count BIGINT NOT NULL,
  fence BIGINT NOT NULL,
  lease_owner {KEY},
  lease_expires_at BIGINT,
  requested_order {KEY},
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  due_lane {KEY} GENERATED ALWAYS AS
    (CASE WHEN state IN ('scheduled', 'queued', 'deferred', 'held') THEN lane END) STORED,
  due_at BIGINT GENERATED ALWAYS AS
    (CASE WHEN state IN ('scheduled', 'queued', 'deferred', 'held') THEN run_at END) STORED,
  FOREIGN KEY (message_id) REFERENCES messages (id)
) {TABLE};
CREATE INDEX jobs_due ON jobs (class, due_lane, due_at, id);
CREATE INDEX jobs_lease ON jobs (state, lease_expires_at);
CREATE INDEX jobs_state ON jobs (state, project_id, environment, class, created_at);

-- A paused part of the queue. An empty lane or class stands for all of them. Jobs keep their state: the
-- claim passes them over, and a worker that already has one gives it back before its next attempt.
CREATE TABLE queue_pauses (
  lane {KEY} NOT NULL,
  class {KEY} NOT NULL,
  reason {KEY} NOT NULL,
  paused_at BIGINT NOT NULL,
  PRIMARY KEY (lane, class)
) {TABLE};

CREATE TABLE attempts (
  id {KEY} NOT NULL PRIMARY KEY,
  job_id {KEY} NOT NULL,
  message_id {KEY} NOT NULL,
  ordinal BIGINT NOT NULL,
  account_id {KEY} NOT NULL,
  fence BIGINT NOT NULL,
  policy_id {KEY} NOT NULL,
  policy_version BIGINT NOT NULL,
  decision {TEXT} NOT NULL,
  phase {KEY} NOT NULL,
  outcome {KEY},
  upstream_id {KEY},
  smtp_code BIGINT,
  enhanced_code {KEY},
  error {TEXT},
  started_at BIGINT NOT NULL,
  committing_at BIGINT,
  finished_at BIGINT,
  UNIQUE (job_id, ordinal),
  FOREIGN KEY (job_id) REFERENCES jobs (id),
  FOREIGN KEY (message_id) REFERENCES messages (id),
  FOREIGN KEY (account_id) REFERENCES accounts (id)
) {TABLE};
CREATE INDEX attempts_message ON attempts (message_id, ordinal);
CREATE INDEX attempts_upstream ON attempts (upstream_id, account_id);
CREATE INDEX attempts_open ON attempts (phase, account_id);

CREATE TABLE attempt_recipients (
  attempt_id {KEY} NOT NULL,
  recipient_id {KEY} NOT NULL,
  outcome {KEY},
  smtp_code BIGINT,
  enhanced_code {KEY},
  PRIMARY KEY (attempt_id, recipient_id),
  FOREIGN KEY (attempt_id) REFERENCES attempts (id),
  FOREIGN KEY (recipient_id) REFERENCES recipients (id)
) {TABLE};
CREATE INDEX attempt_recipients_recipient ON attempt_recipients (recipient_id);

-- state is 'reserved' or 'settled'. consumed is the part of amount that settlement kept.
CREATE TABLE quota_reservations (
  id {KEY} NOT NULL PRIMARY KEY,
  attempt_id {KEY} NOT NULL,
  limit_id {KEY} NOT NULL,
  bucket_at BIGINT NOT NULL,
  amount BIGINT NOT NULL CHECK (amount > 0),
  consumed BIGINT NOT NULL CHECK (consumed >= 0),
  state {KEY} NOT NULL,
  UNIQUE (attempt_id, limit_id),
  FOREIGN KEY (attempt_id) REFERENCES attempts (id),
  FOREIGN KEY (limit_id) REFERENCES quota_limits (id)
) {TABLE};
CREATE INDEX quota_reservations_limit ON quota_reservations (limit_id, id);

-- The timeline. detail is sanitized JSON and never holds an address, subject or body.
CREATE TABLE message_events (
  id {KEY} NOT NULL PRIMARY KEY,
  message_id {KEY} NOT NULL,
  recipient_id {KEY},
  attempt_id {KEY},
  kind {KEY} NOT NULL,
  detail {TEXT} NOT NULL,
  at BIGINT NOT NULL,
  FOREIGN KEY (message_id) REFERENCES messages (id)
) {TABLE};
CREATE INDEX message_events_message ON message_events (message_id, at, id);
CREATE INDEX message_events_age ON message_events (at, id);

-- Provider events as received. The unique key makes repeated webhooks harmless.
CREATE TABLE recipient_events (
  id {KEY} NOT NULL PRIMARY KEY,
  account_id {KEY} NOT NULL,
  provider_event_id {KEY} NOT NULL,
  recipient_id {KEY},
  upstream_id {KEY},
  kind {KEY} NOT NULL,
  occurred_at BIGINT NOT NULL,
  received_at BIGINT NOT NULL,
  detail {TEXT} NOT NULL,
  UNIQUE (account_id, provider_event_id),
  FOREIGN KEY (account_id) REFERENCES accounts (id)
) {TABLE};
CREATE INDEX recipient_events_recipient ON recipient_events (recipient_id, occurred_at);
CREATE INDEX recipient_events_upstream ON recipient_events (account_id, upstream_id);

-- project_key is the project ID, or empty for the whole workspace.
CREATE TABLE suppressions (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY} NOT NULL,
  project_key {KEY} NOT NULL,
  address_mac {KEY} NOT NULL,
  address_enc {BLOB} NOT NULL,
  reason {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT,
  UNIQUE (address_mac, workspace_id, project_key),
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id)
) {TABLE};
CREATE INDEX suppressions_workspace ON suppressions (workspace_id, created_at);

-- Settings, audit and event forwarding ----------------------------------------

CREATE TABLE setting_versions (
  version BIGINT NOT NULL PRIMARY KEY,
  document {TEXT} NOT NULL,
  created_by {KEY} NOT NULL,
  created_at BIGINT NOT NULL
) {TABLE};

-- The end of the audit chain. mac repeats that of entry seq. seal covers both, so that entries cannot be
-- removed from the end without the key. All three are NULL before the first entry.
CREATE TABLE audit_head (
  id BIGINT NOT NULL PRIMARY KEY CHECK (id = 1),
  seq BIGINT NOT NULL,
  mac {BLOB},
  key_version BIGINT,
  seal {BLOB}
) {TABLE};
INSERT INTO audit_head (id, seq) VALUES (1, 0);

-- seq starts at 1 and has no gaps. mac covers every other column and the previous entry's mac.
CREATE TABLE audit_entries (
  seq BIGINT NOT NULL PRIMARY KEY,
  id {KEY} NOT NULL UNIQUE,
  at BIGINT NOT NULL,
  actor_kind {KEY} NOT NULL,
  actor_id {KEY} NOT NULL,
  workspace_id {KEY},
  project_id {KEY},
  action {KEY} NOT NULL,
  resource {KEY} NOT NULL,
  before_value {TEXT},
  after_value {TEXT},
  result {KEY} NOT NULL,
  source_ip {KEY},
  request_id {KEY},
  key_version BIGINT NOT NULL,
  mac {BLOB} NOT NULL
) {TABLE};
CREATE INDEX audit_scope ON audit_entries (workspace_id, at);

-- Rows leave only after every consumer has confirmed them.
CREATE TABLE outbox (
  id {KEY} NOT NULL PRIMARY KEY,
  topic {KEY} NOT NULL,
  body {TEXT} NOT NULL,
  created_at BIGINT NOT NULL
) {TABLE};
CREATE INDEX outbox_topic ON outbox (topic, id);
