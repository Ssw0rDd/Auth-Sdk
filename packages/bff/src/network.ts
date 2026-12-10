/**
 * An address as the Rust server writes it before hashing. A port, brackets
 * and a zone id are dropped first, as the server's socket and
 * `X-Forwarded-For` readers do (`[fe80::1%eth0]:443` is `fe80::1`,
 * `203.0.113.7:443` is `203.0.113.7`). Then an IPv6 address becomes its /64
 * network (`2001:db8:1:2::/64`), or the IPv4 address when IPv4-mapped.
 * Anything else, including an address already written as a network, is
 * returned unchanged. IPv6 with a port needs brackets (`[v6]:443`): an
 * unbracketed port (`::ffff:203.0.113.7:51234`) cannot be told from an
 * address group, and one that makes the address invalid throws
 * `invalid network address` instead of becoming a bucket of its own.
 */
export function ipv6Network(address: string): string {
  const ipv4 = /^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/u.exec(address)?.[1]
  if (ipv4) return ipv4
  const bare = (/^\[([^\]]+)\](?::\d{1,5})?$/u.exec(address)?.[1] ?? address).replace(
    /%.{1,64}$/su,
    '',
  )
  // Only hex digits, colons and dots reach the URL parser, so the bracketed
  // host cannot be escaped.
  if (!/^[\d.a-f]*:[\d.:a-f]*$/iu.test(bare)) return address
  let host: string
  try {
    // Canonical form: lowercase, no leading zeros, IPv4-mapped as `::ffff:x:y`.
    host = new URL(`http://[${bare}]`).hostname.slice(1, -1)
  } catch {
    throw new Error('invalid network address')
  }
  const mapped = /^::ffff:(\w+):(\w+)$/u.exec(host)
  if (mapped) {
    return mapped
      .slice(1)
      .map((group) => {
        const value = Number.parseInt(group, 16)
        return `${value >> 8}.${value & 255}`
      })
      .join('.')
  }
  const [left = '', right = ''] = host.split('::')
  const head = left ? left.split(':') : []
  const tail = right ? right.split(':') : []
  const network = [...head, ...Array<string>(8 - head.length - tail.length).fill('0'), ...tail]
    .slice(0, 4)
  // RFC 5952, as Rust prints it: the four zero groups of the interface ID,
  // plus any zero groups just before them, are the longest run to compress.
  while (network.at(-1) === '0') network.pop()
  return `${network.join(':')}::/64`
}
