export type FieldError = { path: string; code: string; message: string }

/** An RFC 9457 problem, or a network failure with status 0. */
export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly requestId: string | null
  readonly errors: FieldError[]

  constructor(status: number, code: string, message: string, requestId: string | null, errors: FieldError[] = []) {
    super(message)
    this.status = status
    this.code = code
    this.requestId = requestId
    this.errors = errors
  }
}

let csrfToken = ''
export function setCsrfToken(token: string) {
  csrfToken = token
}

let verify: (() => Promise<boolean>) | undefined
let verifying: Promise<boolean> | undefined
/** Registers the password prompt. Returns the function that removes it. */
export function handleVerification(prompt: () => Promise<boolean>) {
  verify = prompt
  return () => {
    verify = undefined
  }
}

type Options = { method?: string; body?: unknown; ifMatch?: number; signal?: AbortSignal; /** The answer is a file, returned as a Blob. */ blob?: boolean }

export async function api<T>(path: string, options: Options = {}): Promise<T> {
  const { method = 'GET', body, ifMatch, signal, blob } = options
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (method !== 'GET') headers['X-CSRF-Token'] = csrfToken
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (ifMatch !== undefined) headers['If-Match'] = `"${ifMatch}"`

  let response: Response
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      signal,
      credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch (cause) {
    if (signal?.aborted) throw cause
    throw new ApiError(0, 'unreachable', 'The gateway did not answer. Check that it is running.', null)
  }

  if (response.status === 204) return undefined as T
  if (response.ok && blob) {
    // The connection breaks off when the gateway cannot finish the file.
    return response.blob().catch(() => { throw new ApiError(0, 'incomplete', 'The connection ended before the file was complete, so nothing was saved. Try again.', null) }) as Promise<T>
  }
  const payload: unknown = await response.json().catch(() => null)
  if (response.ok) return payload as T

  const problem = (payload ?? {}) as { code?: string; detail?: string; title?: string; request_id?: string; errors?: FieldError[] }
  if (problem.code === 'verification_required' && verify) {
    // Requests refused at the same time share one prompt.
    verifying ??= verify().finally(() => {
      verifying = undefined
    })
    if (await verifying) return api<T>(path, options)
  }
  throw new ApiError(
    response.status,
    problem.code ?? 'unexpected_response',
    problem.detail ?? problem.title ?? `The gateway answered with status ${response.status}.`,
    problem.request_id ?? response.headers.get('X-Request-Id'),
    problem.errors ?? [],
  )
}

export function query(params: Record<string, string | number | undefined | null>): string {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') search.set(key, String(value))
  }
  const text = search.toString()
  return text ? `?${text}` : ''
}

/** A whole list, for choices and names that must not stop at the first page. */
export async function all<T>(path: string, params: Record<string, string | undefined> = {}): Promise<{ items: T[] }> {
  const items: T[] = []
  let cursor: string | null = null
  do {
    const page: { items: T[]; next_cursor: string | null } = await api(`${path}${query({ ...params, cursor })}`)
    items.push(...page.items)
    cursor = page.next_cursor
  } while (cursor)
  return { items }
}
