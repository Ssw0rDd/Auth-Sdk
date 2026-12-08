/**
 * A raw HTTP/1.1 client: the suite controls every byte, so it can send what
 * fetch refuses (repeated headers, a wrong Origin, no Origin at all).
 */
import { connect } from 'node:net'

export type Headers = ReadonlyArray<readonly [string, string]>

export interface Reply {
  status: number
  headers: Array<[string, string]>
  body: string
  /** The only value of `name`; fails the test when it repeats. */
  header(name: string): string | undefined
  all(name: string): string[]
  json(): any
}

function dechunk(raw: Buffer): Buffer {
  const parts: Buffer[] = []
  let at = 0
  for (;;) {
    const end = raw.indexOf('\r\n', at)
    if (end < 0) throw new Error('truncated chunked body')
    const size = Number.parseInt(raw.subarray(at, end).toString('latin1').split(';')[0] ?? '', 16)
    if (!Number.isFinite(size)) throw new Error('invalid chunk size')
    if (size === 0) return Buffer.concat(parts)
    parts.push(raw.subarray(end + 2, end + 2 + size))
    at = end + 2 + size + 2
  }
}

export async function send(
  base: URL,
  method: string,
  path: string,
  headers: Headers = [],
  body = '',
): Promise<Reply> {
  const lines = [`${method} ${path} HTTP/1.1`, `Host: ${base.host}`, 'Connection: close']
  for (const [name, value] of headers) lines.push(`${name}: ${value}`)
  if (body.length > 0 || method === 'POST') lines.push(`Content-Length: ${Buffer.byteLength(body)}`)
  const request = Buffer.concat([Buffer.from(lines.join('\r\n') + '\r\n\r\n', 'latin1'), Buffer.from(body, 'utf8')])
  const raw = await new Promise<Buffer>((resolve, reject) => {
    const socket = connect(Number(base.port), base.hostname)
    const chunks: Buffer[] = []
    socket.setTimeout(30_000, () => socket.destroy(new Error('timeout')))
    socket.on('data', (chunk) => chunks.push(chunk))
    socket.on('end', () => resolve(Buffer.concat(chunks)))
    socket.on('error', reject)
    socket.write(request)
  })
  const split = raw.indexOf('\r\n\r\n')
  if (split < 0) throw new Error('no response head')
  const [statusLine = '', ...headerLines] = raw.subarray(0, split).toString('latin1').split('\r\n')
  const status = Number(statusLine.split(' ')[1])
  const parsed: Array<[string, string]> = headerLines.map((line) => {
    const colon = line.indexOf(':')
    return [line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim()]
  })
  let payload = raw.subarray(split + 4)
  if (parsed.some(([name, value]) => name === 'transfer-encoding' && value.toLowerCase() === 'chunked')) {
    payload = dechunk(payload)
  }
  const text = payload.toString('utf8')
  const reply: Reply = {
    status,
    headers: parsed,
    body: text,
    header(name) {
      const values = this.all(name)
      if (values.length > 1) throw new Error(`header ${name} repeated`)
      return values[0]
    },
    all(name) {
      return parsed.filter(([key]) => key === name.toLowerCase()).map(([, value]) => value)
    },
    json() {
      return text.length === 0 ? null : JSON.parse(text)
    },
  }
  return reply
}

/** Cookies a browser would keep, from `Set-Cookie` answers. */
export class CookieJar {
  readonly values = new Map<string, string>()

  absorb(reply: Reply): void {
    for (const line of reply.all('set-cookie')) {
      const [pair = '', ...attributes] = line.split(';').map((part) => part.trim())
      const at = pair.indexOf('=')
      const name = pair.slice(0, at)
      const expired = attributes.some((attribute) => /^max-age=0$/iu.test(attribute))
      if (expired) this.values.delete(name)
      else this.values.set(name, pair.slice(at + 1))
    }
  }

  header(): string {
    return [...this.values].map(([name, value]) => `${name}=${value}`).join('; ')
  }
}
