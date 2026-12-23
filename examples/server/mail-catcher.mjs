// A development mail catcher for the delivery webhook: it checks the Standard
// Webhooks signature, then prints the link token instead of sending a mail.
// Copy the check, not the printing: a real mailer emails the link and never logs the token.
//   WEBHOOK_SECRET_FILE=/path/to/secret node mail-catcher.mjs
import { createHmac, timingSafeEqual } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'

const secret = Buffer.from(readFileSync(process.env.WEBHOOK_SECRET_FILE, 'utf8').trim().replace(/^whsec_/u, ''), 'base64')
const valid = (id, timestamp, body, header) => {
  // A missing or non-numeric timestamp must fail too: NaN is never "more than 300 s away".
  if (!id || !header || !/^\d{1,12}$/u.test(timestamp ?? '')) return false
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false
  const expected = createHmac('sha256', secret).update(`${id}.${timestamp}.${body}`).digest()
  return header.split(' ').some((entry) => {
    if (!entry.startsWith('v1,')) return false
    const given = Buffer.from(entry.slice(3), 'base64')
    return given.length === expected.length && timingSafeEqual(given, expected)
  })
}

createServer((request, response) => {
  const chunks = []
  request.on('data', (chunk) => chunks.push(chunk))
  request.on('end', () => {
    const body = Buffer.concat(chunks).toString('utf8')
    const { 'webhook-id': id, 'webhook-timestamp': timestamp, 'webhook-signature': signature } = request.headers
    if (request.method !== 'POST' || !valid(id, timestamp, body, signature)) return void response.writeHead(401).end()
    const mail = JSON.parse(body)
    console.log(`${mail.type === 'email_verification' ? 'verify' : 'reset'} ${mail.recipient} #token=${mail.token}`)
    response.writeHead(204).end()
  })
}).listen(9099, '127.0.0.1', () => console.log('mail catcher on 127.0.0.1:9099'))
