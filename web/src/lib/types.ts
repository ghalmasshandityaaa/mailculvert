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
