/**
 * Where targets deliver verification and reset links. The Rust server posts
 * Standard Webhooks to it (signature verified here); the TypeScript BFF's
 * delivery callbacks write to it directly.
 */
import { createHmac, timingSafeEqual } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'

export interface Letter {
  type: 'email_verification' | 'password_reset' | 'password_reset_code'
  recipient: string
  token: string
}

export const WEBHOOK_SECRET = `whsec_${Buffer.alloc(32, 9).toString('base64')}`

function signatureValid(id: string, timestamp: string, body: string, header: string): boolean {
  const key = Buffer.from(WEBHOOK_SECRET.slice('whsec_'.length), 'base64')
  const expected = createHmac('sha256', key).update(`${id}.${timestamp}.${body}`).digest()
  const fresh = Math.abs(Date.now() / 1000 - Number(timestamp)) < 300
  return fresh && header.split(' ').some((entry) => {
    if (!entry.startsWith('v1,')) return false
    const candidate = Buffer.from(entry.slice(3), 'base64')
    return candidate.length === expected.length && timingSafeEqual(candidate, expected)
  })
}

export class Mailbox {
  private readonly letters: Letter[] = []
  private readonly waiters: Array<() => void> = []
  private server: Server | null = null
  /** Requests whose signature did not verify; must stay 0. */
  forged = 0

  deliver(letter: Letter): void {
    this.letters.push(letter)
    for (const wake of this.waiters.splice(0)) wake()
  }

  /** The next letter of `type` for `recipient`, removed from the box. */
  async take(type: Letter['type'], recipient: string, timeoutMs = 15_000): Promise<Letter> {
    const deadline = Date.now() + timeoutMs
    for (;;) {
      const index = this.letters.findIndex((letter) => letter.type === type && letter.recipient === recipient)
      if (index >= 0) return this.letters.splice(index, 1)[0] as Letter
      const left = deadline - Date.now()
      if (left <= 0) throw new Error(`no ${type} letter for ${recipient}`)
      await new Promise<void>((resolve) => {
        this.waiters.push(resolve)
        setTimeout(resolve, Math.min(left, 250))
      })
    }
  }

  /** Letters for `recipient` that arrived, without removing them. */
  count(recipient: string): number {
    return this.letters.filter((letter) => letter.recipient === recipient).length
  }

  /** Starts the webhook receiver on loopback; returns its URL. */
  async listen(): Promise<string> {
    this.server = createServer((request, response) => {
      const chunks: Buffer[] = []
      request.on('data', (chunk: Buffer) => chunks.push(chunk))
      request.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        const id = String(request.headers['webhook-id'] ?? '')
        const timestamp = String(request.headers['webhook-timestamp'] ?? '')
        const signature = String(request.headers['webhook-signature'] ?? '')
        if (!signatureValid(id, timestamp, body, signature)) {
          this.forged += 1
          response.writeHead(401).end()
          return
        }
        const parsed = JSON.parse(body) as Letter
        this.deliver({ type: parsed.type, recipient: parsed.recipient, token: parsed.token })
        response.writeHead(204).end()
      })
    })
    await new Promise<void>((resolve) => this.server?.listen(0, '127.0.0.1', resolve))
    const { port } = this.server.address() as AddressInfo
    return `http://127.0.0.1:${port}/hooks/sdk-auth`
  }

  async close(): Promise<void> {
    await new Promise<void>((resolve) => (this.server ? this.server.close(() => resolve()) : resolve()))
  }
}
