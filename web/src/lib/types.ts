// Checked against the server's openapi.json by crates/mailculvert-http/tests/contract.rs.
export type Environment = 'development' | 'staging' | 'production'
export type Page<T> = { items: T[]; next_cursor: string | null }

export type Session = {
  user: { id: string; email: string; display_name: string }
  csrf_token: string
  verified_at: string
  grants: { role: string; scope: Record<string, string>; permissions: string[]; expires_at: string | null }[]
}
export type SetupState = 'needs_admin' | 'needs_account' | 'needs_credential' | 'needs_test' | 'complete'
export type Project = { id: string; workspace_id: string; name: string; environments: Environment[] }

export type ProviderField = {
  name: string
  label: string
  kind: 'text' | 'number' | 'select' | 'boolean'
  required: boolean
  secret: boolean
  options: { value: string; label: string }[]
}
export type ProviderManifest = {
  kind: string
  name: string
  transports: string[]
  fields: ProviderField[]
  capture_only: boolean
  verification: string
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
  senders: { pattern: string; verified_at: string | null }[]
  max_concurrency: number
  cost: Money | null
  capture_only: boolean
  version: number
  blocked_reasons: string[]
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
  created_at: string
  expires_at: string | null
  revoked_at: string | null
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
export type ReplayRefusal = 'not_found' | 'not_finished' | 'already_replayed' | 'nothing_to_replay' | 'payload_deleted' | 'payload_damaged' | 'expired_for_good' | 'expired' | 'sender_not_authorized' | 'recipient_suppressed' | 'policy_denied'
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
  limits: { max_attempts: number; max_elapsed_seconds: number; cooldown_seconds: number }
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
  // Others use it too: the next two and exhausted_at are null.
  is_shared: boolean
  consumed: number | null
  reserved: number | null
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
export type LimitPeriod = { at: string; consumed: number; reserved: number }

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
