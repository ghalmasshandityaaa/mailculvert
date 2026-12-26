// Submits over REST. bench/load.py starts it; by hand:
//   k6 run -e URL=http://127.0.0.1:8080 -e KEY=... -e SHAPE=small -e DURATION=30s bench/rest.js
import http from 'k6/http'
import { check } from 'k6'
import { Counter } from 'k6/metrics'
import { randomBytes } from 'k6/crypto'
import encoding from 'k6/encoding'

const accepted = new Counter('accepted_messages')
const shapes = {
  small: { recipients: 1, attachment: 0, class: 'otp' },
  many: { recipients: 50, attachment: 0, class: 'transactional' },
  large: { recipients: 1, attachment: 5 * 1024 * 1024, class: 'transactional' },
}
const shape = shapes[__ENV.SHAPE || 'small']
const file = shape.attachment ? encoding.b64encode(randomBytes(shape.attachment)) : null

export const options = {
  scenarios: { load: { executor: 'constant-vus', vus: Number(__ENV.VUS || 16), duration: __ENV.DURATION || '30s' } },
  summaryTrendStats: ['med', 'p(95)', 'p(99)', 'max'],
}

export default function () {
  const n = `${__VU}-${__ITER}`
  const body = {
    from: { address: 'load@example.com' },
    to: Array.from({ length: shape.recipients }, (_, i) => ({ address: `r${i}-${n}@example.net` })),
    subject: `Code ${n}`,
    text: 'Your code is 123456. It is valid for ten minutes.',
    class: shape.class,
  }
  if (file) body.attachments = [{ name: 'report.pdf', content_type: 'application/pdf', content: file }]
  const answer = http.post(`${__ENV.URL}/v1/messages`, JSON.stringify(body), { headers: { Authorization: `Bearer ${__ENV.KEY}`, 'Content-Type': 'application/json' }, timeout: '60s' })
  if (check(answer, { 'answer is 202': (r) => r.status === 202 })) accepted.add(1)
}
