import { useState, type FormEvent } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { CopyValue } from '@/components/copy'
import { OutcomeTargets } from '@/components/outcome-targets'
import { Field, PageHeader } from '@/components/page'
import { NativeSelect } from '@/components/native-select'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { projectsQuery, useMay } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { humanize } from '@/lib/format'
import { SettingsSection } from '@/pages/settings'

const examples = (origin: string, host: string) => ({
  curl: `curl ${origin}/v1/messages \\
  -H "Authorization: Bearer $MAILCULVERT_KEY" \\
  -H "Idempotency-Key: order-1042-receipt" \\
  -H "Content-Type: application/json" \\
  -d '{
    "from": { "address": "shop@example.com", "name": "Shop" },
    "to": [{ "address": "customer@example.net" }],
    "subject": "Your receipt",
    "text": "Thank you for your order.",
    "attachments": [{
      "name": "receipt.pdf",
      "content_type": "application/pdf",
      "content": "'"$(base64 < receipt.pdf | tr -d '\\n')"'"
    }]
  }'`,
  Node: `import { readFile } from 'node:fs/promises'

const receipt = await readFile('receipt.pdf', 'base64')
const response = await fetch('${origin}/v1/messages', {
  method: 'POST',
  headers: {
    Authorization: \`Bearer \${process.env.MAILCULVERT_KEY}\`,
    'Idempotency-Key': 'order-1042-receipt',
    'Content-Type': 'application/json',
  },
  body: JSON.stringify({
    from: { address: 'shop@example.com', name: 'Shop' },
    to: [{ address: 'customer@example.net' }],
    subject: 'Your receipt',
    text: 'Thank you for your order.',
    attachments: [{ name: 'receipt.pdf', content_type: 'application/pdf', content: receipt }],
  }),
})
if (!response.ok) throw new Error((await response.json()).detail)
const { message_id } = await response.json()`,
  'Python over SMTP': `import os, smtplib, ssl
from email.message import EmailMessage

message = EmailMessage()
message["From"] = "Shop <shop@example.com>"
message["To"] = "customer@example.net"
message["Subject"] = "Your receipt"
# For the gateway only, and removed there. Both may be left out.
message["X-Mailculvert-Class"] = "transactional"
message["X-Mailculvert-Expires"] = "2099-01-31T12:00:00Z"
message.set_content("Thank you for your order.")

# Host and port are shown when you create a credential.
with smtplib.SMTP("${host}", 2525) as smtp:
    smtp.starttls(context=ssl.create_default_context())
    smtp.login(os.environ["MAILCULVERT_USER"], os.environ["MAILCULVERT_PASSWORD"])
    smtp.send_message(message)`,
})

// The checks of Standard Webhooks, as the gateway signs: HMAC-SHA256 over id, time and the exact bytes of the body.
const receiver = `import { createHmac, timingSafeEqual } from 'node:crypto'
import { createServer } from 'node:http'

// The signing secret is whsec_ and the key in Base64.
const key = Buffer.from(process.env.MAILCULVERT_WEBHOOK_SECRET.replace('whsec_', ''), 'base64')

function isGenuine(headers, body) {
  const { 'webhook-id': id, 'webhook-timestamp': time, 'webhook-signature': signatures } = headers
  if (!id || !time || !signatures) return false
  // Older calls may be copies that somebody sends again.
  if (!(Math.abs(Date.now() / 1000 - Number(time)) < 300)) return false
  const expected = createHmac('sha256', key).update(\`\${id}.\${time}.\`).update(body).digest()
  return signatures.split(' ').some((signature) => {
    const [version, value = ''] = signature.split(',')
    const given = Buffer.from(value, 'base64')
    return version === 'v1' && given.length === expected.length && timingSafeEqual(given, expected)
  })
}

createServer(async (request, response) => {
  const chunks = []
  for await (const chunk of request) chunks.push(chunk)
  const body = Buffer.concat(chunks)
  if (!isGenuine(request.headers, body)) return response.writeHead(401).end()
  for (const event of JSON.parse(body).events) {
    // An event can come twice: skip an event.id that you have worked on.
    console.log(event.id, event.event, event.message_id, event.recipient)
  }
  // Any 2xx confirms all events. Otherwise they come again.
  response.writeHead(204).end()
}).listen(3000)`

type Answer = { status: number; body: unknown }

function Playground() {
  const { environment } = useScope()
  const [key, setKey] = useState('')
  const send = useMutation({
    mutationFn: async (body: unknown): Promise<Answer> => {
      const response = await fetch('/v1/messages', { method: 'POST', credentials: 'omit', headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() }, body: JSON.stringify(body) })
      return { status: response.status, body: await response.json().catch(() => null) }
    },
  })
  const messageId = (send.data?.body as { message_id?: string } | null)?.message_id
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    send.mutate({ from: { address: form.get('from') }, to: [{ address: form.get('to') }], subject: form.get('subject'), text: form.get('text'), class: form.get('class') })
  }
  return (
    <form onSubmit={submit} className="grid max-w-xl gap-4">
      <Field id="play-key" label="API key" hint={`Stays in this tab and is gone when you leave the page. The key decides the project and environment, not the ${environment} chosen on the left.`}><Input id="play-key" type="password" required autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)} aria-describedby="play-key-hint" /></Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field id="play-from" label="From"><Input id="play-from" name="from" type="email" required /></Field>
        <Field id="play-to" label="To"><Input id="play-to" name="to" type="email" required /></Field>
        <Field id="play-subject" label="Subject"><Input id="play-subject" name="subject" required defaultValue="Test from Mailculvert" /></Field>
        <Field id="play-class" label="Class"><NativeSelect id="play-class" name="class" defaultValue="transactional">{['otp', 'authentication', 'reset', 'transactional', 'notification', 'marketing'].map((c) => <option key={c} value={c}>{humanize(c)}</option>)}</NativeSelect></Field>
      </div>
      <Field id="play-text" label="Text"><Textarea id="play-text" name="text" required rows={3} defaultValue="This is a test." /></Field>
      <div><Button type="submit" disabled={send.isPending}>{send.isPending ? 'Sending' : 'Send this message'}</Button></div>
      <div role="status" className="text-sm">
        {send.isError && <p className="text-destructive">The gateway did not answer.</p>}
        {send.data && <><p>Answer {send.data.status}{messageId && <>. <Link to="/messages/$messageId" params={{ messageId }} className="text-primary underline underline-offset-2">Open the message</Link></>}</p><pre className="mt-1 overflow-x-auto rounded border bg-muted p-2 text-xs" tabIndex={0}>{JSON.stringify(send.data.body, null, 2)}</pre></>}
      </div>
    </form>
  )
}

export function Developers() {
  const [language, setLanguage] = useState<'curl' | 'Node' | 'Python over SMTP'>('curl')
  const { origin, hostname } = window.location
  const { projectId, environment } = useScope()
  const project = useQuery(projectsQuery).data?.items.find((p) => p.id === projectId)
  const place = project && { workspace_id: project.workspace_id, project_id: project.id, environment }
  const manages = useMay('credential.manage')
  const code = examples(origin, hostname)
  return (
    <>
      <PageHeader title="Developer tools" />
      <SettingsSection title="Submit mail" text={<>Create a <Link to="/credentials" className="text-primary underline underline-offset-2">credential</Link> for your application first. The answer 202 means that the message is stored and will be sent, not that it was delivered.</>}>
        <CopyValue label="REST address" value={`${origin}/v1/messages`} />
        <div role="group" aria-label="Example" className="mt-3 flex flex-wrap gap-1">{(Object.keys(code) as (keyof typeof code)[]).map((name) => <Button key={name} size="sm" variant={name === language ? 'secondary' : 'ghost'} aria-pressed={name === language} onClick={() => setLanguage(name)}>{name}</Button>)}</div>
        <pre className="mt-2 overflow-x-auto rounded border bg-muted p-3 text-xs" tabIndex={0} aria-label={`${language} example`}>{code[language]}</pre>
        <p className="mt-2 text-sm text-muted-foreground">Repeat a request with the same Idempotency-Key when you got no answer: the message is not sent twice. Attachments count towards the size limit as Base64, about 37 percent more than the file.</p>
      </SettingsSection>
      {place && manages(place) && <OutcomeTargets key={JSON.stringify(place)} place={place} />}
      <SettingsSection title="Check a webhook call" text="Anybody can call your URL. Check the signature before you believe a call. This is a complete receiver for Node, without any package.">
        <pre className="overflow-x-auto rounded border bg-muted p-3 text-xs" tabIndex={0} aria-label="Webhook example">{receiver}</pre>
      </SettingsSection>
      <SettingsSection title="API description" text="Every endpoint, request and answer in OpenAPI 3.1 format, for your client generator." action={<Button variant="outline" nativeButton={false} render={<a href="/api/v1/openapi.json" download="mailculvert-openapi.json" />}>Download</Button>} />
      <SettingsSection title="Try it" text="This sends a real message. To see it without sending it to anybody, use a key of an environment whose only sending account is Mailpit."><Playground /></SettingsSection>
    </>
  )
}
