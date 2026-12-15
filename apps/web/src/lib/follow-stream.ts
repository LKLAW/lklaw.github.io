/**
 * Follow Stream (Wireshark's Analyze › Follow): wiregasm's `follow(proto, filter)` returns a
 * conversation's reassembled payloads, like sharkd's `follow` request. Each frame lists the
 * streams it belongs to as `[proto, filter]` pairs, e.g. `['TCP', 'tcp.stream eq 0']`.
 */

export interface FollowPayload {
  number: number
  /** Non-zero when the server sent it */
  server: number
  /** Base64 */
  data: string
}

export interface FollowResult {
  shost: string
  sport: string
  /** Mislabelled by sharkd (these are the client's bytes and cbytes the server's): count the payloads instead */
  sbytes: number
  chost: string
  cport: string
  cbytes: number
  payloads: FollowPayload[]
}

export interface FollowCandidate {
  proto: string
  filter: string
}

export interface StreamChunk {
  frame: number
  fromServer: boolean
  bytes: Uint8Array
}

export type FollowDirection = 'both' | 'client' | 'server'
export type FollowFormat = 'ascii' | 'utf8' | 'hex' | 'raw'

/** The streams a frame can be followed in, from its `follow` field. */
export function followCandidates(follow: unknown): FollowCandidate[] {
  if (!Array.isArray(follow)) return []
  return follow.flatMap((entry) =>
    Array.isArray(entry) && typeof entry[0] === 'string' && typeof entry[1] === 'string' && entry[0] && entry[1]
      ? [{ proto: entry[0], filter: entry[1] }]
      : [],
  )
}

function decodePayload(data: string): Uint8Array {
  try {
    return Uint8Array.from(atob(data), (c) => c.charCodeAt(0))
  } catch {
    return new TextEncoder().encode(data)
  }
}

export function streamChunks(result: FollowResult): StreamChunk[] {
  return (result.payloads ?? []).map((p) => ({
    frame: p.number,
    fromServer: p.server !== 0,
    bytes: decodePayload(p.data),
  }))
}

export function chunksInDirection(chunks: StreamChunk[], direction: FollowDirection): StreamChunk[] {
  if (direction === 'both') return chunks
  return chunks.filter((c) => c.fromServer === (direction === 'server'))
}

export function concatChunks(chunks: StreamChunk[]): Uint8Array {
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.bytes.length, 0))
  let offset = 0
  for (const c of chunks) {
    out.set(c.bytes, offset)
    offset += c.bytes.length
  }
  return out
}

const printable = (b: number) => b >= 0x20 && b < 0x7f

/** Printable ASCII, newlines and tabs as they are, CR dropped, anything else as '.' (like Wireshark). */
export function asciiText(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) {
    if (b === 0x0d) continue
    s += b === 0x0a || b === 0x09 || printable(b) ? String.fromCharCode(b) : '.'
  }
  return s
}

const hex2 = (b: number) => b.toString(16).padStart(2, '0')

/** 16 bytes a line: offset, hex in two groups of 8, then ASCII. */
export function hexDump(bytes: Uint8Array, startOffset = 0): string {
  const lines: string[] = []
  for (let i = 0; i < bytes.length; i += 16) {
    const row = bytes.subarray(i, i + 16)
    const hex = Array.from(row, hex2)
    const left = hex.slice(0, 8).join(' ').padEnd(23)
    const right = hex.slice(8).join(' ').padEnd(23)
    const ascii = Array.from(row, (b) => (printable(b) ? String.fromCharCode(b) : '.')).join('')
    lines.push(`${(startOffset + i).toString(16).padStart(8, '0')}  ${left}  ${right}  ${ascii}`)
  }
  return lines.join('\n')
}

/**
 * Each chunk as text in `format`. Hex dump offsets count up per direction, as in Wireshark.
 */
export function formatChunks(chunks: StreamChunk[], format: FollowFormat): string[] {
  const utf8 = new TextDecoder('utf-8')
  const offsets = { client: 0, server: 0 }
  return chunks.map((c) => {
    if (format === 'ascii') return asciiText(c.bytes)
    if (format === 'utf8') return utf8.decode(c.bytes).replace(/\r\n/g, '\n')
    if (format === 'raw') return Array.from(c.bytes, hex2).join('')
    const side = c.fromServer ? 'server' : 'client'
    const text = hexDump(c.bytes, offsets[side])
    offsets[side] += c.bytes.length
    return text
  })
}

/** A file name for the saved stream, e.g. `tcp-stream-0-client.bin`. */
export function streamFileName(candidate: FollowCandidate, direction: FollowDirection): string {
  const stream = candidate.filter.match(/(\d+)\s*$/)?.[1]
  const base = [candidate.proto.toLowerCase().replace(/[^a-z0-9]+/g, '-'), 'stream', stream].filter(Boolean).join('-')
  return `${base}${direction === 'both' ? '' : `-${direction}`}.bin`
}
