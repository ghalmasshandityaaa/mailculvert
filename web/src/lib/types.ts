// Checked against the server's openapi.json by crates/mailculvert-http/tests/contract.rs.
export type Environment = 'development' | 'staging' | 'production'
export type Page<T> = { items: T[]; next_cursor: string | null }

export type Session = {
  user: { id: string; email: string; display_name: string }
  csrf_token: string
  verified_at: string
  // 'enroll': set one up; the rights that need one are withheld until then. 'verify': nothing is allowed
  // before POST /session/verify.
  second_factor: 'enroll' | 'verify' | null
  grants: { role: string; scope: Record<string, string>; permissions: string[]; expires_at: string | null }[]
  // Of the settings, such as 'Asia/Jakarta'. Show times in it.
  time_zone: string
}
export type SignInOptions = {
  password: boolean
  passkeys: boolean
  identity_providers: { id: string; name: string }[]
}
// `options` goes to navigator.credentials; the answer goes back together with `challenge`.
export type PasskeyChallenge = { challenge: string; options: Record<string, unknown> }
export type Factors = {
  password: boolean
  totp: boolean
  passkeys: { id: string; name: string; created_at: string; last_used_at: string | null }[]
  recovery_codes_left: number
}
export type TotpEnrollment = { challenge: string; secret: string; url: string }
// The codes are shown once, and only with the first second factor.
export type Enrolled = { recovery_codes: string[] | null }
export type OpenSession = {
  id: string
  current: boolean
  created_at: string
  last_seen_at: string
  expires_at: string
  source: string
  user_agent: string
}
export type SignInEvent = { id: string; at: string; method: string; succeeded: boolean; source: string }
export type IdentityLink = {
  id: string
  identity_provider_id: string
  name: string
  created_at: string
  last_used_at: string | null
}

export type Grant = {
  id: string
  principal_id: string
  // The code of a builtin role, or the identifier of a custom one.
  role: string
  role_name: string
  permissions: string[]
  scope: Record<string, string>
  expires_at: string | null
  // Set when it comes from a rule of this provider. It then changes only with the next sign-in there.
  identity_provider_id: string | null
  granted_by: string
  created_at: string
}
export type Member = {
  id: string
  email: string
  display_name: string
  disabled: boolean
  second_factor: boolean
  created_at: string
  last_sign_in_at: string | null
  grants: Grant[]
}
export type EffectivePermission = { permission: string; grant_id: string }
export type CustomRole = {
  id: string
  workspace_id: string | null
  name: string
  permissions: string[]
  version: number
}
export type Invitation = {
  id: string
  email: string
  role: string
  scope: Record<string, string>
  grant_expires_at: string | null
  invited_by: string
  created_at: string
  expires_at: string
}
export type IssuedInvitation = { invitation: Invitation; link: string }
export type Security = { require_second_factor: boolean; password_sign_in: boolean; version: number }
export type IdentityProvider = {
  id: string
  name: string
  issuer: string
  client_id: string
  client_secret_set: boolean
  groups_claim: string
  domains: string[]
  // Without a group, a rule is for everybody who signs in there.
  rules: {
    group: string | null
    role: string
    workspace_id: string | null
    project_id: string | null
    environment: Environment | null
  }[]
  satisfies_second_factor: boolean
  allow_internal_destination: boolean
  enabled: boolean
  version: number
}
export type ServiceToken = {
  id: string
  name: string
  allowed_networks: string[]
  created_at: string
  expires_at: string
  revoked_at: string | null
  last_used_at: string | null
}
export type ServiceAccount = {
  id: string
  workspace_id: string | null
  name: string
  disabled: boolean
  created_at: string
  grants: Grant[]
  tokens: ServiceToken[]
}
export type IssuedServiceToken = { token: ServiceToken; secret: string }
export type ExpiringCredential = {
  // 'api', 'smtp', 'service_account_token', or 'previous_secret' of a rotated credential.
  kind: string
  id: string
  name: string
  scope: Record<string, string>
  expires_at: string
}
export type SetupState = 'needs_admin' | 'needs_account' | 'needs_credential' | 'needs_test' | 'complete'
export type Workspace = { id: string; name: string; archived_at: string | null; version: number }
export type Project = {
  id: string
  workspace_id: string
  name: string
  // Those in use, as far as the caller's grants reach.
  environments: Environment[]
  // Set while the project or its workspace is archived. It takes no mail then.
  archived_at: string | null
  version: number
}
// Accounts of one organization at a provider. A limit with this owner counts the mail of all of them.
export type QuotaGroup = { id: string; provider: string; name: string; account_ids: string[]; version: number }
// Of an account that the instance shares. `everybody` includes workspaces that are created later.
// Only the workspaces named for a sender may use it.
export type AccountAccess = {
  everybody: boolean
  workspace_ids: string[]
  senders: { pattern: string; workspace_ids: string[] }[]
  version: number
}
export type AccountRemoval = { outcome: 'deleted' | 'archived' }

export type ProviderField = {
  name: string
  label: string
  // `certificates` is PEM, with more than one line.
  kind: 'text' | 'number' | 'select' | 'certificates'
  required: boolean
  secret: boolean
  // The choice of the field `transport` that this one exists for. Null for every choice.
  transport: string | null
  options: { value: string; label: string }[]
}
export type ProviderManifest = {
  kind: string
  name: string
  transports: string[]
  fields: ProviderField[]
  capture_only: boolean
  verification: string
  usage: { permission: string | null } | null
}
// Millionths of the currency unit.
export type Money = { micros: number; currency: string }
export type Account = {
  id: string
  workspace_id: string | null
  provider: string
  name: string
  state: 'draft' | 'tested' | 'enabled' | 'draining' | 'disabled'
  health: 'healthy' | 'degraded' | 'unhealthy'
  breaker: 'closed' | 'open' | 'half_open'
  settings: Record<string, unknown>
  secrets_set: string[]
  // Of a shared account, `workspace_ids` has the workspaces that may use the sender. Null for the account of a
  // workspace, and when `details_hidden` is set.
  senders: { pattern: string; verified_at: string | null; workspace_ids: string[] | null }[]
  max_concurrency: number
  cost: Money | null
  capture_only: boolean
  version: number
  blocked_reasons: string[]
  // What the provider reports about delivery. `configured` means that its calls can be checked.
  events: { supported: boolean; configured: boolean; last_event_at: string | null }
  // The instance shares it, and the caller only uses it: settings, secrets and price are left out, and only
  // senders of the caller's workspaces are there.
  details_hidden: boolean
}
export type AccountTest = {
  ok: boolean
  steps: { name: string; status: 'passed' | 'failed' | 'skipped'; detail: string; duration_ms: number }[]
}
export type Credential = {
  id: string
  project_id: string
  environment: Environment
  kind: 'api' | 'smtp'
  name: string
  // May send with the empty sender `<>`.
  null_sender: boolean
  created_at: string
  expires_at: string | null
  revoked_at: string | null
  // Until then the secret from before the last rotation works too.
  previous_expires_at: string | null
}
export type IssuedCredential = {
  credential: Credential
  username: string
  secret: string
  // The addresses clients should use, from settings: Docker may map the ports differently.
  smtp_endpoint: { host: string; starttls_port: number; tls_port: number } | null
}

export type MessageSummary = {
  id: string
  submission_id: string
  parent_message_id: string | null
  project_id: string
  environment: Environment
  class: string
  state: string
  ingress: string
  sender: string
  recipients_preview: string[]
  recipient_count: number
  size_bytes: number
  created_at: string
  expires_at: string
  finished_at: string | null
}
export type Recipient = {
  id: string
  address: string
  state: string
  reason: string | null
  smtp_code: number | null
  enhanced_code: string | null
  updated_at: string
}
export type Message = MessageSummary & {
  recipients: Recipient[]
  request_id: string
  external_message_id: string | null
}
export type TimelineEvent = {
  id: string
  at: string
  kind: string
  recipient_id: string | null
  attempt_id: string | null
  summary: string
  detail: Record<string, unknown>
}
export type Attempt = {
  id: string
  ordinal: number
  account_id: string
  account_name: string
  phase: string
  outcome: string | null
  upstream_id: string | null
  smtp_code: number | null
  enhanced_code: string | null
  error: string | null
  started_at: string
  finished_at: string | null
  policy_id: string
  policy_version: number
  decision: {
    path: string[]
    strategy: string
    excluded: { account_id: string; reason: string }[]
    fallback: string[]
    scores: { account_id: string; score: number }[]
  }
}

export type MessageClass =
  | 'otp'
  | 'authentication'
  | 'reset'
  | 'transactional'
  | 'notification'
  | 'marketing'
export type JobState =
  | 'scheduled'
  | 'queued'
  | 'leased'
  | 'deferred'
  | 'held'
  | 'paused'
  | 'done'
  | 'dead'
  | 'cancelled'
  | 'expired'
export type QueueDepth = {
  project_id: string
  environment: Environment
  class: MessageClass
  state: JobState
  paused: boolean
  jobs: number
  oldest_at: string
  oldest_age_seconds: number
}
export type QueuedJob = {
  id: string
  message_id: string
  project_id: string
  environment: Environment
  class: MessageClass
  state: JobState
  reason: string | null
  next_attempt_at: string | null
  expires_at: string
  first_attempt_at: string | null
  attempt_count: number
  requested_order: 'pause' | 'resume' | 'cancel' | null
  paused: boolean
  created_at: string
}
export type QueuePause = {
  project_id: string | null
  environment: Environment | null
  class: MessageClass | null
  reason: string
  paused_at: string
}
export type OrderResult = {
  state: JobState
  // False: it counts before the next attempt.
  in_effect: boolean
  may_have_been_sent: boolean
}
export type UnknownOutcome = {
  message_id: string
  project_id: string
  environment: Environment
  class: MessageClass
  held_since: string
  expires_at: string
  repeats_at: string | null
  attempt_id: string
  account_id: string
  account_name: string
  upstream_id: string | null
  unknown_recipients: number
  waiting_recipients: number
}
export type DeadLetter = {
  message_id: string
  project_id: string
  environment: Environment
  class: MessageClass
  reason: string
  created_at: string
  ended_at: string
  expires_at: string
  failed_recipients: number
  recipient_count: number
  policy_id: string | null
  policy_version: number | null
  payload_kept_until: string | null
  payload_deleted: boolean
  replayed_by: string | null
  attempts: Attempt[]
}
export type ReplayRefusal = 'not_found' | 'not_finished' | 'already_replayed' | 'nothing_to_replay' | 'payload_deleted' | 'payload_damaged' | 'expired_for_good' | 'expired' | 'sender_not_authorized' | 'recipient_suppressed' | 'policy_denied' | 'project_closed'
export type ReplayResult = {
  message_id: string
  can_replay: boolean
  refusal: ReplayRefusal | null
  recipients: number
  replay_id: string | null
}

export type RuleAction = { use_pool: string } | 'deny' | 'capture'
export type Weekday =
  | 'monday'
  | 'tuesday'
  | 'wednesday'
  | 'thursday'
  | 'friday'
  | 'saturday'
  | 'sunday'
export type RuleCondition =
  | 'always'
  | { all: RuleCondition[] }
  | { any: RuleCondition[] }
  | { not: RuleCondition }
  | { sender: string }
  | { recipient_domain: string }
  | { project: string }
  | { environment: Environment }
  | { credential: string }
  | { class: MessageClass }
  | { size_above: number }
  | { recipients_above: number }
  | { time_of_day: { zone: string; from: string; until: string } }
  | { weekday: { zone: string; days: Weekday[] } }
  | { remaining_quota_below: { target: string; percent: number } }
  | { health: { target: string; is: Account['health'] } }
  | { latency_above: { target: string; millis: number } }
  | { cost_above: { target: string; cost: Money } }
export type PolicyDocument = {
  rules: { name: string; when: RuleCondition; action: RuleAction }[]
  default: RuleAction
  pools: {
    id: string
    name: string
    strategy: 'priority' | 'round_robin' | 'weighted_round_robin' | 'random' | 'weighted_random' | 'least_used' | 'least_active' | 'most_remaining_quota' | 'lowest_latency' | 'highest_success_rate' | 'cost_based' | 'free_tier_first' | 'adaptive'
    members: { target: string; weight?: number | null; priority?: number | null; cost?: Money | null }[]
    fallback?: { pool: string; on: string[] }[] | null
  }[]
  // null takes the default of the settings.
  limits: { max_attempts?: number | null; max_elapsed_seconds?: number | null; cooldown_seconds: number }
  sampling?: {
    min_attempts?: number | null
    window_seconds?: number | null
    max_age_seconds?: number | null
  } | null
}
export type RoutingPolicy = {
  id: string
  workspace_id: string
  name: string
  // For If-Match.
  version: number
  active_version: number
  latest_version: number
  bindings: { project_id: string; environment: Environment }[]
}
export type PolicyVersion = { version: number; created_by: string; created_at: string }
export type StoredPolicy = { policy_id: string; version: number; document: PolicyDocument }
export type PolicyDifference = { path: string; before: unknown; after: unknown }
export type RouteStep = { account_id: string; pools: string[]; on: string[] | null }
export type SimulatedRoute = {
  // Positions among the recipients that are asked about.
  recipients: number[]
  policy_id: string | null
  policy_version: number | null
  rule: { index: number; name: string } | null
  skipped_rules: {
    index: number
    name: string
    because: { path: string; condition: string; reason: string }[]
  }[]
  route: 'send' | 'deny' | 'capture' | 'unavailable'
  selected: RouteStep | null
  fallbacks: RouteStep[]
  retry_at: string | null
  exclusions: { account_id: string; reasons: string[] }[]
  scores: {
    pool_id: string
    strategy: string
    members: { target: string; value: number | null; basis: string }[]
  }[]
  is_exploration: boolean
}
export type Simulation = { routes: SimulatedRoute[] }

export type Period =
  | { kind: 'second' | 'minute' | 'hour' | 'rolling_24_hours' }
  | { kind: 'day'; zone: string; at: string }
  | { kind: 'week'; zone: string; starts_on: Weekday; at: string }
  | { kind: 'month'; zone: string; day: number; at: string }
  | {
      kind: 'custom'
      zone: string
      first: string
      at: string
      every: { days: number } | { months: number }
    }
  | { kind: 'sliding'; length: number }
export type QuotaLimit = {
  id: string
  owner: {
    kind: 'account' | 'provider' | 'quota_group' | 'workspace' | 'project' | 'credential'
    id: string
  }
  purpose: 'cap' | 'free_allowance'
  unit: 'messages' | 'recipients' | 'bytes'
  cap: number
  period: Period
  version: number
  // Others use it too: the next five and exhausted_at are null.
  is_shared: boolean
  consumed: number | null
  reserved: number | null
  // Counted by the provider beyond what the gateway sent.
  elsewhere: number | null
  kept_free: number | null
  provider_reading: {
    state: 'waiting' | 'read' | 'no_match' | 'forbidden' | 'unreachable' | 'unreadable'
    detail: string | null
    read_at: string | null
    next_at: string | null
  } | null
  remaining: number
  next_reset_at: string
  exhausted_at: string | null
}
export type LimitAdjustment = {
  id: string
  at: string
  delta: number
  source: string
  reason: string
  actor: string
}
export type LimitPeriod = { at: string; consumed: number; reserved: number; elsewhere: number }
// Amounts are null when they would tell the price of an account that the instance shares.
export type Budget = {
  id: string
  owner: { kind: 'account' | 'workspace' | 'project'; id: string }
  amount: Money | null
  spent: Money | null
  reserved: Money | null
  spent_percent: number
  currency: string
  zone: string
  // Mail of these classes waits when nothing is left. All other mail goes on.
  stops: MessageClass[]
  counted_from: string
  resets_at: string
  forecast: { spent: Money | null; spent_percent: number; reached_at: string | null } | null
  uncounted_account_ids: string[]
  version: number
}

export type Suppression = {
  id: string
  workspace_id: string
  project_id: string | null
  address: string
  reason: string
  created_at: string
  expires_at: string | null
  sensitive: boolean
}
export type SuppressionImport = { added: number; already_present: number; invalid: number[] }

export type OutcomeEvent = 'failed' | 'provider_accepted' | 'delivered' | 'bounced' | 'complained'
export type OutcomeDestination =
  | { kind: 'webhook'; url: string; allow_internal_destination: boolean }
  // verified_at is null until somebody has confirmed the address.
  | { kind: 'mail'; from: string; to: string; verified_at: string | null }
export type OutcomeTarget = {
  id: string
  workspace_id: string
  project_id: string
  environment: Environment
  destination: OutcomeDestination
  events: OutcomeEvent[]
  enabled: boolean
  shows_addresses: boolean
  version: number
  waiting: number
  failures: number
  problem: string | null
  last_sent_at: string | null
  lost: number
}
// The secret comes only once, when the gateway made it.
export type ChangedOutcomeTarget = { target: OutcomeTarget; secret: string | null }
export type OutcomeTargetTest = { ok: boolean; problem: string | null }

export type StorageTarget =
  | {
      kind: 'server'
      engine: 'postgres' | 'mysql'
      host: string
      port: number
      database: string
      username: string
      // Never returned.
      password: string
      tls: boolean
      allow_internal_destination: boolean
      certificate_authorities: string | null
    }
  | { kind: 'sqlite' }
  // Going back after new mail is a move in the other direction, never a switch back.
  | { kind: 'previous'; move_id: string }
export type StorageMove = {
  id: string
  state:
    | 'copying'
    | 'ready'
    | 'draining'
    | 'finishing'
    | 'done'
    | 'failed'
    | 'cancelled'
    | 'undone'
  source: string
  target: string
  started_by: string
  started_at: string
  switch_requested_at: string | null
  switched_at: string | null
  finished_at: string | null
  source_deleted_at: string | null
  rows_total: number
  rows_done: number
  expected_pause_ms: number | null
  pause_started_at: string | null
  pause_ms: number | null
  // A code of docs/storage.md. A move that is not over goes on after it.
  problem: string | null
  verified: Record<string, number> | null
  bodies_missing: number | null
}
export type Storage = { active: string; is_configured: boolean; moves: StorageMove[] }

export type Backup = {
  id: string
  cause: string
  state: string
  started_at: string
  finished_at: string | null
  file: string | null
  bytes: number | null
  messages: number | null
  bodies_missing: number | null
  key_version: number | null
  problem: string | null
}
// `source` and `names` are of the certificate in use. `managed` is null when no authority is asked.
export type TlsCertificate = {
  source: 'generated' | 'files' | 'managed'
  names: string[]
  expires_at: string | null
  managed: {
    state: 'waiting' | 'ordering' | 'active' | 'failing'
    authority: string
    names: string[]
    last_error: string | null
    failed_at: string | null
    next_attempt_at: string
  } | null
}
export type Backups = {
  directory: string
  every_hours: number | null
  keep: number
  version: number
  last_done_at: string | null
  failed: string | null
  overdue: boolean
  backups: Backup[]
}
export type Restoration = {
  backup_at: string
  restored_at: string
  paused: number
  paused_before: number
  held: number
  quotas_marked_at: string | null
  decided_at: string | null
}

export type MasterKeys = {
  versions: {
    version: number
    state: 'active' | 'available' | 'retired'
    values: number
    backups: number
    in_use_by: number
  }[]
  counted_at: string | null
  remaining: number
  unreadable: number
}

// `address` is to be entered at the provider. Its last part is a secret.
export type AccountEvents = {
  supported: boolean
  configured: boolean
  address: string
  last_event_at: string | null
  refused_calls: number
  sns_topics: string | null
  version: number
}

// Something is wrong with the gateway itself, while mail goes on.
export type KnownProblem = {
  name: 'metrics_unavailable' | 'metrics_lost' | 'audit_chain_broken' | (string & {})
  detail: string
  since: string
}
// Messages accepted in the period, each once, by its state now. The parts add up to `accepted`.
export type MessageCounts = {
  from: string
  to: string
  accepted: number
  delivered: number
  // A provider took them and has not said more. This is not delivery.
  provider_accepted: number
  partial: number
  failed: number
  unknown: number
  waiting: number
  states: Record<string, number>
}
export type Overview = {
  messages: MessageCounts
  messages_before: MessageCounts
  waiting: { class: MessageClass; messages: number; oldest_at: string }[]
  // Null without provider.read and quota.read.
  blocked_accounts:
    | { id: string; name: string; provider: string; state: Account['state']; blocked_reasons: string[] }[]
    | null
  low_limits: QuotaLimit[] | null
  // GET /messages?account_id=…&outcome=… lists the messages.
  account_troubles: {
    account_id: string
    account_name: string
    outcome: string
    attempts: number
    messages: number
    last_at: string
  }[]
  problems: KnownProblem[]
}

export type AuditEntry = {
  seq: number
  id: string
  at: string
  actor_kind: string
  actor_id: string
  workspace_id: string | null
  project_id: string | null
  action: string
  resource: string
  before: Record<string, unknown> | null
  after: Record<string, unknown> | null
  source: string | null
  request_id: string | null
}
export type AuditChainCheck = {
  checked_at: string
  duration_ms: number
  intact: boolean
  entries: number | null
  broken_at: number | null
  // Retention has removed the entries up to this time.
  removed_until: string | null
}

export type LogEntry = {
  seq: number
  at: string
  level: string
  target: string
  event: string
  fields: Record<string, unknown>
}
export type RecentLogs = Page<LogEntry> & { dropped_events: number; kept_from: string | null }

export type DnsRecord = { name: string; kind: string; value: string | null; note: string | null }
export type SendingDomain = {
  workspace_id: string | null
  domain: string
  providers: string[]
  // Null before the first diagnosis.
  report: {
    checked_at: string
    age_seconds: number
    selectors: string[]
    findings: {
      check: string
      status: string
      code: string
      name: string
      // As found in DNS, so anybody can have written it.
      record: string | null
      message: string
      publish: DnsRecord | null
    }[]
    setup: { provider: string; records: DnsRecord[]; sources: string[] }[]
  } | null
}

// `filter` holds parameters for GET /messages.
export type SavedFilter = { id: string; name: string; filter: Record<string, string>; created_at: string }
export type MessageContent = {
  subject: string | null
  headers: { name: string; value: string }[]
  text: string | null
  // Show it only as `srcdoc` of an iframe with an empty `sandbox`.
  html: string | null
  blocked_images: number
  attachments: { name: string | null; content_type: string | null; size_bytes: number }[]
  truncated: boolean
}

// `value` is null when it is not known, which is not zero; `note` says why.
export type MetricPoint = { from: string; to: string; value: number | null; sample: number; note: string | null }
export type MetricAnswer = {
  measure: string
  unit: string
  from: string
  to: string
  time_zone: string
  complete_to: string | null
  complete_from: string | null
  gaps: { from: string; to: string; reason: string; events: number | null }[]
  group_by: string[]
  total: MetricPoint
  series: { key: string[]; total: MetricPoint; change: number | null; points: MetricPoint[] }[]
  omitted_series: number
  // Some mail of this range is counted under `other`, because there were too many distinct values.
  folded: boolean
  reporting: {
    accounts: number
    silent_accounts: number
    recipients: number
    silent_recipients: number
  } | null
  comparison: MetricAnswer | null
}
export type MetricAnomaly = {
  from: string
  to: string
  verdict: string
  value: number | null
  usual: number | null
  score: number | null
  weeks: number
}
export type CostEstimate = {
  from: string
  to: string
  accounts: { account_id: string; attempts: number; charged_units: number | null; cost: Money | null }[]
  totals: Money[]
  saving: { reference_account_id: string; micros: number; currency: string; left_out: string[] } | null
  confidence: string
  doubts: string[]
}
export type RuntimeReading = { gauge: string; origin: string; value: number | null; reason: string | null }

export type SourceField = {
  name: string
  label: string
  kind: 'text' | 'port' | 'seconds' | 'select' | 'certificates'
  required: boolean
  // Goes into `secrets` and is never returned.
  secret: boolean
  default: string | null
  min: number | null
  max: number | null
  options: { value: string; label: string }[]
}
// In a change of a source or an alert channel. Null removes the secret that is stored. One that is not named stays
// while the settings do; after a change of the settings the server asks for it with the code `secret_required`.
export type SecretChanges = Record<string, string | null>
export type SourceKind = {
  kind: string
  name: string
  fields: SourceField[]
  advice: string
  // Needs the approval of an instance administrator, like an internal destination.
  reads_local_file: boolean
}
export type Source = {
  id: string
  workspace_id: string
  project_id: string
  environment: Environment
  kind: string
  name: string
  settings: Record<string, unknown>
  secrets_set: string[]
  allow_internal_destination: boolean
  senders: string[]
  null_sender: boolean
  classes: MessageClass[]
  max_size: number
  max_recipients: number
  concurrency: number
  prefetch: number
  rate_per_second: number | null
  enabled: boolean
  // For maintenance. A paused source still counts as an enabled input.
  paused: boolean
  // Path for the senders of a signed webhook.
  endpoint: string | null
  loss_warning: string | null
  status: 'disabled' | 'starting' | 'connecting' | 'running' | 'paused' | 'waiting' | 'failing' | 'stopped'
  // As the instance that answers sees it, since it started. Null while it does not run there.
  health: {
    since: string
    problem: string | null
    lag: number | null
    in_flight: number
    accepted: number
    duplicates: number
    refused: number
    retried: number
    last_accepted_at: string | null
    lost: number | null
  } | null
}
// `version` goes into If-Match and counts changes of the whole set.
export type Inputs = { version: number; smtp: boolean; rest: boolean; sources: Source[] }
export type QuarantinedMessage = {
  id: string
  source_id: string
  source_name: string
  project_id: string
  environment: Environment
  code: string
  reason: string
  size_bytes: number
  at: string
}

export type AlertSeverity = 'warning' | 'critical'
export type AlertChannelKindCode = 'smtp' | 'gateway' | 'telegram' | 'discord' | 'slack' | 'webhook'
export type AlertChannelKind = {
  kind: AlertChannelKindCode
  name: string
  fields: {
    name: string
    label: string
    kind: 'text' | 'port' | 'select'
    required: boolean
    secret: boolean
    options: { value: string; label: string }[]
  }[]
  advice: string
  may_be_internal: boolean
  // Targets need an address or a role. The other kinds lead to one place.
  is_email: boolean
}
export type AlertCondition =
  | { kind: 'quota_low'; remaining_percent: number; runs_out_within_minutes?: number | null }
  | { kind: 'oldest_queued'; class: MessageClass; seconds: number }
  | { kind: 'queue_depth'; messages: number }
  | { kind: 'failure_rate'; failure: 'bounce' | 'complaint'; per_mille: number; min_sample: number }
  | { kind: 'unknown_outcomes'; waiting: number }
  | { kind: 'dead_letters_growing'; per_hour: number }
  | { kind: 'connector_trouble'; lag: number }
  | { kind: 'disk_reserve_near'; margin_percent: number }
  | { kind: 'credential_trouble'; days: number }
  | { kind: 'metrics_gap'; minutes: number }
  | { kind: 'budget_reached'; percent: number }
  | { kind: 'account_unhealthy' }
  | { kind: 'no_eligible_route' }
  | { kind: 'storage_unavailable' }
  | { kind: 'audit_chain_broken' }
  | { kind: 'backup_trouble' }
export type AlertTarget =
  | { kind: 'in_app' }
  | { kind: 'channel'; channel: string }
  | { kind: 'contact'; channel: string; address: string }
  | {
      kind: 'members'
      channel: string
      role: { builtin: string } | { custom: { workspace?: string | null; name: string } }
    }
// Empty for the whole instance; otherwise workspace_id, project_id and environment.
export type AlertScope = Record<string, string>
export type AlertRule = {
  id: string
  scope: AlertScope
  name: string
  enabled: boolean
  severity: AlertSeverity
  condition: AlertCondition
  hold_seconds: number
  clear_seconds: number
  notify: AlertTarget[]
  escalate_after_seconds: number | null
  escalate_to: AlertTarget[]
  remind_every_seconds: number | null
}
export type AlertChannel = {
  id: string
  scope: AlertScope
  kind: AlertChannelKindCode
  name: string
  settings: Record<string, unknown>
  secrets_set: string[]
  allow_internal_destination: boolean
}
export type MaintenanceWindow = {
  id: string
  scope: AlertScope
  name: string
  zone: string
  schedule:
    | { repeats: 'once'; from: string; to: string }
    | { repeats: 'weekly'; days: Weekday[]; from: string; to: string }
}
export type Alerting = {
  version: number
  rules: AlertRule[]
  channels: AlertChannel[]
  windows: MaintenanceWindow[]
  // Show them: this configuration may stay silent when it matters.
  concerns: (
    | { kind: 'only_through_gateway'; rule_id: string }
    | { kind: 'shares_delivery'; channel_id: string }
  )[]
}
export type AlertChannelTest = { arrived: boolean; trouble: string | null }
// subject, detail and rule are null for something shared whose name the caller may not see.
export type Incident = {
  id: string
  condition: AlertCondition['kind']
  title: string
  severity: AlertSeverity
  state: 'open' | 'acknowledged' | 'resolved'
  name: string
  subject: { kind: string; id: string | null; scope: AlertScope; class: string | null } | null
  detail: string | null
  rule: string | null
  opened_at: string
  acknowledged_at: string | null
  escalated_at: string | null
  resolved_at: string | null
}
export type IncidentStep =
  | 'opened'
  | 'announced'
  | 'suppressed'
  | 'reminded'
  | 'escalated'
  | 'acknowledged'
  | 'resolved'
  | 'closed'
  | 'rule_ended'
export type IncidentReport = {
  incident: Incident
  history: { id: string; at: string; kind: IncidentStep; actor: string | null; reason: string | null }[]
  // Only for those who manage alerts in the scope of the rule.
  deliveries: {
    id: string
    channel_id: string
    address: string | null
    state: 'pending' | 'sent' | 'failed' | 'withheld'
    created_at: string
    attempts: number
    trouble: string | null
  }[]
}
export type InAppNotice = { id: string; at: string; kind: IncidentStep; count: number; incident: Incident }

export type MetricsDatabase = {
  database_id: string | null
  problem: KnownProblem | null
  waiting_events: number
  oldest_waiting_at: string | null
  latest_move: {
    state: string
    target: string
    started_at: string
    finished_at: string | null
    rows_total: number
    rows_done: number
    problem: string | null
  } | null
}

// Settings. A change sends only what it changes: PATCH { changes: { retention: { body_days: 7 } }, reason } with If-Match.
export type GatewaySettings = {
  retention: { body_days: number; history_days: number; quarantine_days: number; sign_in_days: number; log_days: number; audit_days: number | null }
  delivery: {
    workers: number
    attempt_timeout_seconds: number
    connect_timeout_seconds: number
    default_max_attempts: number
    default_max_elapsed_seconds: number
    max_message_bytes: number
    disk_reserve_mb: number
  }
  smtp: {
    max_sessions: number
    max_sessions_per_address: number
    sign_in_timeout_seconds: number
    command_timeout_seconds: number
    data_timeout_seconds: number
    message_timeout_seconds: number
  }
  dashboard: { session_idle_minutes: number; session_hours: number; time_zone: string }
}
export type CurrentSettings = {
  // 0 while these are the defaults.
  version: number
  settings: GatewaySettings
  changed_by: string | null
  changed_at: string | null
  reason: string | null
  // A start-up key of this gateway goes before the stored value.
  pinned: { path: string; value: number; key: string }[]
}
export type SettingsVersion = {
  version: number
  settings: GatewaySettings
  changed_by: string
  changed_at: string | null
  reason: string
  differences: PolicyDifference[]
}
export type SettingsEffect = {
  kind: 'bodies_deleted' | 'messages_deleted' | 'quarantine_deleted' | 'sign_ins_deleted' | 'audit_entries_deleted' | 'sessions_ended'
  count: number
}
export type SettingsEffects = { differences: PolicyDifference[]; effects: SettingsEffect[] }
export type StartupValue = {
  key: string
  value: string | null
  source: 'default' | 'file' | 'variable'
  change: 'restart' | 'restart_and_ports'
}
export type ImportedConfiguration = {
  // The import wants the one of its preview.
  fingerprint: string
  items: {
    kind: 'settings' | 'account' | 'policy' | 'limit'
    action: 'create' | 'change' | 'keep'
    name: string
    differences: PolicyDifference[]
  }[]
  effects: SettingsEffect[]
}

// Personal data. The address goes into the body, never into a URL.
export type EarlierCopies = { backups: number; backups_until: string | null; previous_database: boolean }
export type PersonalFindings = {
  found: {
    kind: 'messages_received' | 'messages_sent' | 'message_contents' | 'provider_events' | 'suppressions' | 'saved_searches'
    count: number
    first_at: string | null
    last_at: string | null
  }[]
  waiting: { messages: number; with_others: number }
  elsewhere: ('member' | 'sender')[]
  earlier_copies: EarlierCopies
}
export type ErasedData = {
  messages: number
  suppressions: number
  saved_searches: number
  cancelled: number
  // false: send the same request again.
  complete: boolean
  waiting: number
  earlier_copies: EarlierCopies
}
