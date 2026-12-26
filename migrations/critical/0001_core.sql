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

-- What this database is: one row, which every writing transaction reads and locks.
-- role is 'active' in the database of the gateway, 'copy' in one that is being filled, and 'retired' in one that
-- was replaced. epoch rises with every change of role; an instance that started before it then stops writing.
-- gate is 'open', 'draining' (no new mail, no new attempts) or 'frozen' (no change at all).
-- installation is empty until a gateway has used the database. A copy and a retired database name the move, and
-- in peer_* the other database: where the copy comes from, or what replaced it. verified tells that a copy is
-- complete.
CREATE TABLE storage_role (
  id BIGINT NOT NULL PRIMARY KEY CHECK (id = 1),
  epoch BIGINT NOT NULL,
  role {KEY} NOT NULL,
  gate {KEY} NOT NULL,
  installation {KEY},
  move_id {KEY},
  verified BIGINT NOT NULL,
  peer_label {TEXT},
  peer_enc {BLOB}
) {TABLE};
INSERT INTO storage_role (id, epoch, role, gate, verified) VALUES (1, 1, 'active', 'open', 0);

-- Moves to another database. state is 'copying', 'ready', 'draining', 'finishing', 'done', 'failed', 'cancelled'
-- or 'undone'. The instance in runner does the work until runner_until and then another one may take over.
-- source_* is where the installation was, which is how the old database is found again.
CREATE TABLE storage_moves (
  id {KEY} NOT NULL PRIMARY KEY,
  state {KEY} NOT NULL,
  source_label {TEXT} NOT NULL,
  source_enc {BLOB} NOT NULL,
  target_label {TEXT} NOT NULL,
  target_enc {BLOB} NOT NULL,
  started_by {KEY} NOT NULL,
  started_at BIGINT NOT NULL,
  confirmed_at BIGINT,
  cancelled_at BIGINT,
  switched_at BIGINT,
  finished_at BIGINT,
  source_deleted_at BIGINT,
  runner {KEY},
  runner_until BIGINT NOT NULL,
  runs BIGINT NOT NULL,
  rows_total BIGINT NOT NULL,
  rows_done BIGINT NOT NULL,
  pause_expected BIGINT,
  pause_started_at BIGINT,
  pause_micros BIGINT,
  problem {KEY},
  report {TEXT}
) {TABLE};
CREATE INDEX storage_moves_started ON storage_moves (started_at);

-- every_hours is empty when backups are made only on request. keep is how many files stay.
CREATE TABLE backup_settings (
  id BIGINT NOT NULL PRIMARY KEY CHECK (id = 1),
  every_hours BIGINT,
  keep BIGINT NOT NULL,
  version BIGINT NOT NULL
) {TABLE};
INSERT INTO backup_settings (id, every_hours, keep, version) VALUES (1, 24, 7, 1);

-- cause is 'schedule', 'request', 'command' or 'upgrade'. state is 'running', 'done' or 'failed'. file is a
-- name in the backup directory, and empty once retention has removed it. key_version is the master key that
-- opens the file; the keys for what is inside can be older.
CREATE TABLE backups (
  id {KEY} NOT NULL PRIMARY KEY,
  cause {KEY} NOT NULL,
  state {KEY} NOT NULL,
  runner {KEY},
  key_version BIGINT,
  started_at BIGINT NOT NULL,
  finished_at BIGINT,
  file {TEXT},
  bytes BIGINT,
  messages BIGINT,
  bodies_missing BIGINT,
  problem {KEY}
) {TABLE};
CREATE INDEX backups_started ON backups (started_at);

-- One row after a restore, until somebody has decided about the mail that was not finished in the backup.
CREATE TABLE restorations (
  id {KEY} NOT NULL PRIMARY KEY,
  backup_at BIGINT NOT NULL,
  restored_at BIGINT NOT NULL,
  quotas_marked_at BIGINT,
  decided_at BIGINT
) {TABLE};

CREATE TABLE instances (
  id {KEY} NOT NULL PRIMARY KEY,
  store_epoch BIGINT NOT NULL,
  started_at BIGINT NOT NULL,
  heartbeat_at BIGINT NOT NULL,
  -- Versions of the master key that this instance knows, uses now, and used since it started. JSON.
  key_versions {TEXT}
) {TABLE};

-- Tenancy and identity -------------------------------------------------------

CREATE TABLE workspaces (
  id {KEY} NOT NULL PRIMARY KEY,
  name {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  archived_at BIGINT,
  require_second_factor BIGINT DEFAULT 0 NOT NULL,
  version BIGINT DEFAULT 1 NOT NULL
) {TABLE};

-- Rules for signing in. version is what If-Match compares.
CREATE TABLE identity_settings (
  id BIGINT NOT NULL PRIMARY KEY CHECK (id = 1),
  require_second_factor BIGINT NOT NULL,
  password_sign_in BIGINT NOT NULL,
  version BIGINT NOT NULL
) {TABLE};
INSERT INTO identity_settings (id, require_second_factor, password_sign_in, version) VALUES (1, 0, 1, 1);

-- environments is a JSON list of those in use. cancels_waiting is set while the waiting mail of an archived
-- project is being cancelled.
CREATE TABLE projects (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY} NOT NULL,
  name {KEY} NOT NULL,
  environments {KEY} DEFAULT '["development","staging","production"]' NOT NULL,
  created_at BIGINT NOT NULL,
  archived_at BIGINT,
  cancels_waiting BIGINT DEFAULT 0 NOT NULL,
  version BIGINT DEFAULT 1 NOT NULL,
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

-- From the console, to let a super administrator back in. id is the public half of the code.
CREATE TABLE admin_recoveries (
  id {KEY} NOT NULL PRIMARY KEY,
  verifier {BLOB} NOT NULL,
  email {ADDRESS} NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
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

-- document is the public key with its counter, as webauthn-rs writes it. credential_sha256 is in hex.
CREATE TABLE passkeys (
  id {KEY} NOT NULL PRIMARY KEY,
  user_id {KEY} NOT NULL,
  name {KEY} NOT NULL,
  credential_sha256 {KEY} NOT NULL UNIQUE,
  document {TEXT} NOT NULL,
  created_at BIGINT NOT NULL,
  last_used_at BIGINT,
  FOREIGN KEY (user_id) REFERENCES users (id)
) {TABLE};
CREATE INDEX passkeys_user ON passkeys (user_id);

-- verifier is a keyed hash in hex.
CREATE TABLE recovery_codes (
  user_id {KEY} NOT NULL,
  verifier {KEY} NOT NULL,
  used_at BIGINT,
  PRIMARY KEY (user_id, verifier),
  FOREIGN KEY (user_id) REFERENCES users (id)
) {TABLE};

-- Challenges travel with the client, sealed. Their identifiers are kept here after use, until they expire.
CREATE TABLE used_challenges (
  id {KEY} NOT NULL PRIMARY KEY,
  expires_at BIGINT NOT NULL
) {TABLE};
CREATE INDEX used_challenges_expiry ON used_challenges (expires_at);

-- OpenID Connect providers. domains and rules are JSON.
CREATE TABLE identity_providers (
  id {KEY} NOT NULL PRIMARY KEY,
  name {KEY} NOT NULL,
  issuer {KEY} NOT NULL,
  client_id {KEY} NOT NULL,
  client_secret_enc {BLOB},
  groups_claim {KEY} NOT NULL,
  domains {TEXT} NOT NULL,
  rules {TEXT} NOT NULL,
  satisfies_second_factor BIGINT NOT NULL,
  allow_internal BIGINT NOT NULL,
  enabled BIGINT NOT NULL,
  version BIGINT NOT NULL,
  created_at BIGINT NOT NULL
) {TABLE};

-- Accounts are linked by issuer and subject, never by address.
CREATE TABLE identity_links (
  id {KEY} NOT NULL PRIMARY KEY,
  provider_id {KEY} NOT NULL,
  issuer {KEY} NOT NULL,
  subject {ADDRESS} NOT NULL,
  user_id {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  last_used_at BIGINT,
  UNIQUE (issuer, subject),
  FOREIGN KEY (provider_id) REFERENCES identity_providers (id),
  FOREIGN KEY (user_id) REFERENCES users (id)
) {TABLE};
CREATE INDEX identity_links_user ON identity_links (user_id);

-- second_factor says that one was shown in this session.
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
  second_factor BIGINT NOT NULL,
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

-- workspace_id, project_id, environment and resource_id narrow the scope left to right. provider_id is set
-- when the groups of an identity provider gave the grant; it then ends with the session.
CREATE TABLE role_grants (
  id {KEY} NOT NULL PRIMARY KEY,
  principal_kind {KEY} NOT NULL,
  principal_id {KEY} NOT NULL,
  role {KEY} NOT NULL,
  workspace_id {KEY},
  project_id {KEY},
  environment {KEY},
  resource_id {KEY},
  provider_id {KEY},
  granted_by {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT,
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id),
  FOREIGN KEY (project_id) REFERENCES projects (id)
) {TABLE};
CREATE INDEX role_grants_principal ON role_grants (principal_kind, principal_id);

-- lookup is the public half of the link. One role for one address.
CREATE TABLE invitations (
  id {KEY} NOT NULL PRIMARY KEY,
  lookup {KEY} NOT NULL UNIQUE,
  verifier {BLOB} NOT NULL,
  email {ADDRESS} NOT NULL,
  role {KEY} NOT NULL,
  workspace_id {KEY},
  project_id {KEY},
  environment {KEY},
  resource_id {KEY},
  grant_expires_at BIGINT,
  invited_by {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  accepted_at BIGINT,
  revoked_at BIGINT,
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id),
  FOREIGN KEY (project_id) REFERENCES projects (id)
) {TABLE};

-- For programs that use the management API. Their rights are in role_grants.
CREATE TABLE service_accounts (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY},
  name {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  disabled_at BIGINT,
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id)
) {TABLE};

CREATE TABLE service_account_tokens (
  id {KEY} NOT NULL PRIMARY KEY,
  service_account_id {KEY} NOT NULL,
  name {KEY} NOT NULL,
  lookup {KEY} NOT NULL UNIQUE,
  verifier {BLOB} NOT NULL,
  allowed_networks {TEXT} NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  revoked_at BIGINT,
  last_used_at BIGINT,
  FOREIGN KEY (service_account_id) REFERENCES service_accounts (id)
) {TABLE};
CREATE INDEX service_account_tokens_account ON service_account_tokens (service_account_id);

-- API keys and SMTP credentials. lookup is the public half; only a verifier of the secret is kept. After a
-- rotation the secret before works until previous_expires_at.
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
  previous_lookup {KEY} UNIQUE,
  previous_verifier {BLOB},
  previous_expires_at BIGINT,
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

-- Accounts of one organization at a provider, which share its limits.
CREATE TABLE quota_groups (
  id {KEY} NOT NULL PRIMARY KEY,
  provider {KEY} NOT NULL,
  name {KEY} NOT NULL,
  version BIGINT DEFAULT 1 NOT NULL
) {TABLE};

-- workspace_id is NULL for accounts shared by the instance. shared_with_all then offers them to every
-- workspace; without it, account_access lists who may use them.
-- events_path_enc is the secret part of the address that the provider calls with its events.
-- An archived account has sent mail, so its row stays for the history, without what signs in.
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
  events_path_enc {BLOB},
  last_event_at BIGINT,
  shared_with_all BIGINT DEFAULT 1 NOT NULL,
  archived_at BIGINT,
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

-- pattern is a full address or a domain written as @example.com. workspaces is a JSON list: of an account that
-- the instance shares, only these workspaces may use the sender. It means nothing for other accounts.
CREATE TABLE account_senders (
  account_id {KEY} NOT NULL,
  pattern {ADDRESS} NOT NULL,
  workspaces {TEXT} NOT NULL,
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
-- kept_free is left to others who send through the same provider account. follows_provider makes the gateway ask
-- the provider regularly. With the purpose 'budget', the unit is 'cost', cap is in millionths of currency, stops is
-- a JSON list of message classes, and nothing before counted_from counts.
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
  kept_free BIGINT DEFAULT 0 NOT NULL,
  follows_provider BIGINT DEFAULT 0 NOT NULL,
  currency {KEY},
  stops {TEXT},
  counted_from BIGINT,
  lock_seq BIGINT NOT NULL,
  version BIGINT NOT NULL,
  deleted_at BIGINT
) {TABLE};
CREATE INDEX quota_limits_owner ON quota_limits (owner_kind, owner_id);

-- elsewhere is what the provider counted beyond consumed.
CREATE TABLE quota_buckets (
  limit_id {KEY} NOT NULL,
  bucket_at BIGINT NOT NULL,
  consumed BIGINT NOT NULL CHECK (consumed >= 0),
  reserved BIGINT NOT NULL CHECK (reserved >= 0),
  elsewhere BIGINT DEFAULT 0 NOT NULL CHECK (elsewhere >= 0),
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

-- When to ask the provider of an account for its count, and how the last question went. next_at is also the lease
-- of whoever asks now. failures counts those in a row.
CREATE TABLE usage_readings (
  account_id {KEY} NOT NULL PRIMARY KEY,
  state {KEY} NOT NULL,
  detail {TEXT},
  read_at BIGINT,
  next_at BIGINT NOT NULL,
  failures BIGINT NOT NULL,
  FOREIGN KEY (account_id) REFERENCES accounts (id)
) {TABLE};

-- Submissions, messages and queue ---------------------------------------------

-- location is 'inline' (body_enc holds the ciphertext) or 'spool' (a file named after id).
-- A message and its replays share one row. deleted_at is set when retention removed the body and its key.
-- body_enc is last: SQLite reads a row from the front, and would read every body to get at what follows it.
CREATE TABLE payloads (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY} NOT NULL,
  project_id {KEY} NOT NULL,
  location {KEY} NOT NULL,
  data_key_enc {BLOB} NOT NULL,
  key_version BIGINT NOT NULL,
  ciphertext_sha256 {BLOB} NOT NULL,
  plain_size BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  deleted_at BIGINT,
  body_enc {BLOB}
) {TABLE};
CREATE INDEX payloads_key_version ON payloads (deleted_at, key_version);
CREATE INDEX payloads_age ON payloads (deleted_at, created_at);

-- ingress is 'smtp', 'rest', 'connector', 'test' or 'alert'. credential_id, source_id, or user_id with
-- account_id says who sent it. Alert mail of the gateway itself has none of them.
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
CREATE INDEX submissions_smtp_session ON submissions (smtp_session_id);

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
CREATE INDEX idempotency_submission ON idempotency_records (submission_id);

-- Through what mail can come in, for the whole installation. version rises with every change of the set.
CREATE TABLE input_set (
  id BIGINT NOT NULL PRIMARY KEY CHECK (id = 1),
  version BIGINT NOT NULL,
  smtp BIGINT NOT NULL,
  rest BIGINT NOT NULL
) {TABLE};
INSERT INTO input_set (id, version, smtp, rest) VALUES (1, 1, 1, 1);

-- Brokers and databases that messages come from. A removed one keeps its row without settings and secrets, for
-- the name in the history and until its receipts are gone.
CREATE TABLE sources (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY} NOT NULL,
  project_id {KEY} NOT NULL,
  environment {KEY} NOT NULL,
  kind {KEY} NOT NULL,
  name {KEY} NOT NULL,
  settings {TEXT} NOT NULL,
  secret_enc {BLOB},
  secret_names {TEXT} NOT NULL,
  senders {TEXT} NOT NULL,
  null_sender BIGINT NOT NULL,
  classes {TEXT} NOT NULL,
  max_size BIGINT NOT NULL,
  max_recipients BIGINT NOT NULL,
  concurrency BIGINT NOT NULL,
  prefetch BIGINT NOT NULL,
  rate_per_second BIGINT,
  enabled BIGINT NOT NULL,
  paused BIGINT NOT NULL,
  version BIGINT NOT NULL,
  removed_at BIGINT,
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id),
  FOREIGN KEY (project_id) REFERENCES projects (id)
) {TABLE};

-- Refused messages of sources that have no place for them. Never what was in them. position_sha256 is as in
-- source_receipts, and empty for a message that had nothing to tell it apart by.
CREATE TABLE source_quarantine (
  id {KEY} NOT NULL PRIMARY KEY,
  source_id {KEY} NOT NULL,
  workspace_id {KEY} NOT NULL,
  project_id {KEY} NOT NULL,
  environment {KEY} NOT NULL,
  position_sha256 {KEY},
  code {KEY} NOT NULL,
  reason {TEXT} NOT NULL,
  size_bytes BIGINT NOT NULL,
  at BIGINT NOT NULL,
  UNIQUE (source_id, position_sha256),
  FOREIGN KEY (source_id) REFERENCES sources (id)
) {TABLE};
CREATE INDEX source_quarantine_age ON source_quarantine (at);

-- What a reliable input already delivered. position_sha256 hashes the source's own stable identity. The rows
-- stay as long as their source: queues and tables have no limit after which they deliver nothing again. So
-- submission_id and message_id can name something that the history does not hold any more.
CREATE TABLE source_receipts (
  source_id {KEY} NOT NULL,
  position_sha256 {KEY} NOT NULL,
  submission_id {KEY},
  message_id {KEY},
  outcome {KEY} NOT NULL,
  received_at BIGINT NOT NULL,
  PRIMARY KEY (source_id, position_sha256)
) {TABLE};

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
-- For retention.
CREATE INDEX messages_finished ON messages (finished_at, id);
-- For lists by state, and for counting a period without reading the rows.
CREATE INDEX messages_state ON messages (state, created_at, workspace_id, project_id, environment);

-- Who sent a message: the envelope sender and every author that readers see, as the hash in recipients. The
-- addresses themselves are in envelope_enc.
CREATE TABLE message_authors (
  message_id {KEY} NOT NULL,
  address_mac {KEY} NOT NULL,
  PRIMARY KEY (message_id, address_mac),
  FOREIGN KEY (message_id) REFERENCES messages (id)
) {TABLE};
CREATE INDEX message_authors_address ON message_authors (address_mac, message_id);

-- address_enc holds the address. address_mac is a keyed hash in hex, for exact search and suppression.
-- position is the place in the envelope, counted from 0.
CREATE TABLE recipients (
  id {KEY} NOT NULL PRIMARY KEY,
  message_id {KEY} NOT NULL,
  position BIGINT NOT NULL,
  address_enc {BLOB} NOT NULL,
  address_mac {KEY} NOT NULL,
  domain {ADDRESS} NOT NULL,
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
CREATE INDEX recipients_address ON recipients (address_mac, message_id);
CREATE INDEX recipients_domain ON recipients (domain, message_id);

-- requested_order is what an operator asked for while the job was leased: 'pause' or 'cancel'.
-- lane is '<project>/<environment>'. due_lane and due_at are set only while a worker may claim the job, so
-- finished jobs do not slow the claim down. A held job is due only for an idempotent replay; otherwise its run_at is the maximum.
-- ready_at never changes: the later one of acceptance and the requested send time.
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
  ready_at BIGINT NOT NULL,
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

-- cause is 'first', 'batch', 'retry' or 'fallback'. due_at is when the job was due, or empty when the attempt
-- followed another one under the same lease. reports_delivery tells whether the account would have reported a
-- delivery at that time.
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
  cause {KEY} NOT NULL,
  due_at BIGINT,
  reports_delivery BIGINT NOT NULL,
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
CREATE INDEX attempts_result ON attempts (account_id, outcome, id);
-- An identifier begins with its time, so this finds what an account did in a period.
CREATE INDEX attempts_account ON attempts (account_id, id);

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
-- recipient_id is empty when nobody was found. The event may have come before the result of its attempt: then
-- waiting_until and address_enc are set, until the result arrives or that time is over.
CREATE TABLE recipient_events (
  id {KEY} NOT NULL PRIMARY KEY,
  account_id {KEY} NOT NULL,
  provider_event_id {KEY} NOT NULL,
  recipient_id {KEY},
  upstream_id {KEY},
  address_enc {BLOB},
  kind {KEY} NOT NULL,
  occurred_at BIGINT NOT NULL,
  received_at BIGINT NOT NULL,
  waiting_until BIGINT,
  UNIQUE (account_id, provider_event_id),
  FOREIGN KEY (account_id) REFERENCES accounts (id)
) {TABLE};
CREATE INDEX recipient_events_recipient ON recipient_events (recipient_id, occurred_at);
CREATE INDEX recipient_events_upstream ON recipient_events (account_id, upstream_id);
CREATE INDEX recipient_events_waiting ON recipient_events (waiting_until);

-- project_key is the project ID, or empty for the whole workspace. After an erasure address_enc holds a
-- placeholder, and address_mac still keeps mail from the person.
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

-- Settings that change while the gateways run. Without a row, the defaults of the program count.
CREATE TABLE setting_versions (
  version BIGINT NOT NULL PRIMARY KEY,
  document {TEXT} NOT NULL,
  reason {KEY} NOT NULL,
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

-- Where the chain begins, once retention has removed entries. seq and mac are those of the last one that was
-- removed, and the first one left was made with that mac. removed_until is the time of that entry. seal covers
-- all three, so that nobody can remove more without the key. All but seq are NULL before the first removal.
CREATE TABLE audit_start (
  id BIGINT NOT NULL PRIMARY KEY CHECK (id = 1),
  seq BIGINT NOT NULL,
  mac {BLOB},
  removed_until BIGINT,
  key_version BIGINT,
  seal {BLOB}
) {TABLE};
INSERT INTO audit_start (id, seq) VALUES (1, 0);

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

-- One row: what the last walk over the whole chain found. broken_seq is empty when every entry was genuine.
CREATE TABLE audit_checks (
  id BIGINT NOT NULL PRIMARY KEY,
  checked_at BIGINT NOT NULL,
  duration_micros BIGINT NOT NULL,
  entries BIGINT,
  broken_seq BIGINT
) {TABLE};

-- Searches that somebody keeps. filter_enc can hold the address of a recipient.
CREATE TABLE saved_filters (
  id {KEY} NOT NULL PRIMARY KEY,
  user_id {KEY} NOT NULL,
  name {KEY} NOT NULL,
  filter_enc {BLOB} NOT NULL,
  created_at BIGINT NOT NULL,
  UNIQUE (user_id, name),
  FOREIGN KEY (user_id) REFERENCES users (id)
) {TABLE};

-- The last diagnosis of a sending domain. workspace_key is empty for accounts that the instance shares.
CREATE TABLE domain_reports (
  workspace_key {KEY} NOT NULL,
  domain {ADDRESS} NOT NULL,
  selectors {TEXT} NOT NULL,
  report {TEXT} NOT NULL,
  checked_at BIGINT NOT NULL,
  PRIMARY KEY (workspace_key, domain)
) {TABLE};

-- Where an application hears what became of its mail. kind is 'webhook' or 'mail', and destination_enc is JSON:
-- the URL with its secret, or the two addresses. What waits is in the outbox, under the ID of the target. For
-- mail, code_enc proves that somebody reads it. A complete address is shown only while the principal in
-- set_up_by_id may read it.
CREATE TABLE outcome_targets (
  id {KEY} NOT NULL PRIMARY KEY,
  workspace_id {KEY} NOT NULL,
  project_id {KEY} NOT NULL,
  environment {KEY} NOT NULL,
  kind {KEY} NOT NULL,
  destination_enc {BLOB} NOT NULL,
  events {TEXT} NOT NULL,
  enabled BIGINT NOT NULL,
  shows_addresses BIGINT NOT NULL,
  set_up_by_kind {KEY} NOT NULL,
  set_up_by_id {KEY} NOT NULL,
  verified_at BIGINT,
  code_enc {BLOB},
  code_sent_at BIGINT,
  code_expires_at BIGINT,
  code_tries BIGINT DEFAULT 0 NOT NULL,
  version BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  next_at BIGINT DEFAULT 0 NOT NULL,
  leased_until BIGINT DEFAULT 0 NOT NULL,
  failures BIGINT DEFAULT 0 NOT NULL,
  problem {KEY},
  last_sent_at BIGINT,
  lost BIGINT DEFAULT 0 NOT NULL,
  UNIQUE (project_id, environment, kind),
  FOREIGN KEY (workspace_id) REFERENCES workspaces (id),
  FOREIGN KEY (project_id) REFERENCES projects (id)
) {TABLE};

-- Events in the transaction of what they describe. For the metrics store, the topic is 'metrics', or
-- 'metrics.gap' for the one row that stands for events that were dropped. For an application, it is the ID of
-- its outcome target. A row leaves when the consumer has confirmed it. There is no reading position, because IDs
-- do not follow the order of the commits.
CREATE TABLE outbox (
  id {KEY} NOT NULL PRIMARY KEY,
  topic {KEY} NOT NULL,
  body {TEXT} NOT NULL,
  created_at BIGINT NOT NULL
) {TABLE};
CREATE INDEX outbox_topic ON outbox (topic, id);

-- The certificate that an authority issues over ACME, for all gateways. One row, with an empty plan until a
-- gateway asks for one. plan is JSON: the names, and the directory of the authority. account_enc is the account
-- there, order_enc an order under way with its private key, and certificate_enc the certificate in use with its
-- own. version counts certificates. The next attempt is at attempt_at, and never before blocked_until, which the
-- authority has set. info_at is when to ask it again for the time of the renewal. The instance in runner orders.
CREATE TABLE managed_certificate (
  id {KEY} NOT NULL PRIMARY KEY,
  plan {TEXT},
  account_enc {BLOB},
  order_enc {BLOB},
  certificate_enc {BLOB},
  version BIGINT NOT NULL,
  issued_at BIGINT,
  expires_at BIGINT,
  attempt_at BIGINT NOT NULL,
  info_at BIGINT NOT NULL,
  blocked_until BIGINT NOT NULL,
  failures BIGINT NOT NULL,
  failed_at BIGINT,
  problem {TEXT},
  runner {KEY}
) {TABLE};
INSERT INTO managed_certificate (id, version, attempt_at, info_at, blocked_until, failures)
  VALUES ('acme', 0, 0, 0, 0, 0);

-- What the authority finds at /.well-known/acme-challenge/<id>, on any gateway.
CREATE TABLE acme_challenges (
  id {KEY} NOT NULL PRIMARY KEY,
  answer_enc {BLOB} NOT NULL,
  expires_at BIGINT NOT NULL
) {TABLE};

-- Alerts. document_enc holds rules, channels and maintenance windows as JSON, encrypted because contacts are
-- addresses; it is empty before the first change. version counts its changes. revision names one state of the
-- incidents and deliveries that are not over.
CREATE TABLE alert_settings (
  id {KEY} NOT NULL PRIMARY KEY,
  version BIGINT NOT NULL,
  document_enc {BLOB},
  revision {KEY}
) {TABLE};
INSERT INTO alert_settings (id, version) VALUES ('alerts', 0);

-- id is that of the channel.
CREATE TABLE alert_channel_secrets (
  id {KEY} NOT NULL PRIMARY KEY,
  secret_enc {BLOB} NOT NULL
) {TABLE};

-- subject is JSON. permission is what it takes to hear of it, in the scope of the columns that follow.
CREATE TABLE alert_incidents (
  id {KEY} NOT NULL PRIMARY KEY,
  rule_id {KEY} NOT NULL,
  rule_name {TEXT} NOT NULL,
  condition_kind {KEY} NOT NULL,
  severity {KEY} NOT NULL,
  subject {TEXT} NOT NULL,
  permission {KEY} NOT NULL,
  workspace_id {KEY},
  project_id {KEY},
  environment {KEY},
  resource_id {KEY},
  name {TEXT} NOT NULL,
  detail {TEXT} NOT NULL,
  state {KEY} NOT NULL,
  opened_at BIGINT NOT NULL,
  announced_at BIGINT,
  reminded_at BIGINT,
  escalated_at BIGINT,
  acknowledged_at BIGINT,
  resolved_at BIGINT,
  muted BIGINT NOT NULL
) {TABLE};
CREATE INDEX alert_incidents_opened ON alert_incidents (opened_at, id);
CREATE INDEX alert_incidents_state ON alert_incidents (state, opened_at, id);

-- Workspaces outside the scope of the incident that use its subject.
CREATE TABLE alert_incident_shares (
  incident_id {KEY} NOT NULL,
  workspace_id {KEY} NOT NULL,
  PRIMARY KEY (incident_id, workspace_id),
  FOREIGN KEY (incident_id) REFERENCES alert_incidents (id)
) {TABLE};

-- The history, never changed. group_id is shared by the events that were told in the same notices.
CREATE TABLE alert_events (
  id {KEY} NOT NULL PRIMARY KEY,
  incident_id {KEY} NOT NULL,
  at BIGINT NOT NULL,
  kind {TEXT} NOT NULL,
  actor {KEY},
  note {TEXT},
  group_id {KEY},
  in_app BIGINT NOT NULL,
  FOREIGN KEY (incident_id) REFERENCES alert_incidents (id)
) {TABLE};
CREATE INDEX alert_events_incident ON alert_events (incident_id, at, id);
CREATE INDEX alert_events_at ON alert_events (at, id);

-- Notices on their way out. The scope is that of the rule. reader and notice are JSON; a notice names subjects
-- and never holds an address.
CREATE TABLE alert_deliveries (
  id {KEY} NOT NULL PRIMARY KEY,
  group_id {KEY},
  workspace_id {KEY},
  project_id {KEY},
  environment {KEY},
  channel_id {KEY} NOT NULL,
  address_enc {BLOB},
  reader {TEXT},
  notice {TEXT} NOT NULL,
  state {KEY} NOT NULL,
  created_at BIGINT NOT NULL,
  attempts BIGINT NOT NULL,
  next_at BIGINT NOT NULL,
  claimed_until BIGINT,
  trouble {TEXT}
) {TABLE};
CREATE INDEX alert_deliveries_state ON alert_deliveries (state, created_at, id);
CREATE INDEX alert_deliveries_group ON alert_deliveries (group_id);

-- What each destination got in its current hour. id is the channel, with a keyed hash of the address if there
-- is one.
CREATE TABLE alert_hours (
  id {KEY} NOT NULL PRIMARY KEY,
  channel_id {KEY} NOT NULL,
  address_enc {BLOB},
  started_at BIGINT NOT NULL,
  sent BIGINT NOT NULL,
  withheld BIGINT NOT NULL
) {TABLE};

-- What only one process can see, for the others: breakers and connectors. id is that of the instance.
CREATE TABLE alert_observations (
  id {KEY} NOT NULL PRIMARY KEY,
  at BIGINT NOT NULL,
  document {TEXT} NOT NULL
) {TABLE};

-- One row: the metrics database that counts, and its last confirmed batch.
CREATE TABLE metrics_consumer (
  id BIGINT NOT NULL PRIMARY KEY CHECK (id = 1),
  database_id {KEY},
  batch BIGINT NOT NULL
) {TABLE};
INSERT INTO metrics_consumer (id, batch) VALUES (1, 0);

-- How to reach a metrics database that is not the configured one, by its ID.
CREATE TABLE metrics_databases (
  id {KEY} NOT NULL PRIMARY KEY,
  label {TEXT} NOT NULL,
  address_enc {BLOB} NOT NULL,
  created_at BIGINT NOT NULL
) {TABLE};
