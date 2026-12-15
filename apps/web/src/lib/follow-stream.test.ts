// @vitest-environment node
import { describe, expect, it } from 'vitest'
import {
  asciiText,
  chunksInDirection,
  concatChunks,
  type FollowResult,
  followCandidates,
  formatChunks,
  hexDump,
  streamChunks,
  streamFileName,
} from './follow-stream'

const b64 = (s: string) => btoa(s)

const result: FollowResult = {
  shost: '10.0.0.2',
  sport: '80',
  sbytes: 19,
  chost: '10.0.0.1',
  cport: '51234',
  cbytes: 18,
  payloads: [
    { number: 4, server: 0, data: b64('GET / HTTP/1.1\r\n\r\n') },
    { number: 6, server: 1, data: b64('HTTP/1.1 200 OK\r\n\r\n') },
  ],
}

describe('followCandidates', () => {
  it('reads [proto, filter] pairs and skips anything else', () => {
    expect(followCandidates([['TCP', 'tcp.stream eq 0'], ['HTTP', 'tcp.stream eq 0'], ['bad'], 'x'])).toEqual([
      { proto: 'TCP', filter: 'tcp.stream eq 0' },
      { proto: 'HTTP', filter: 'tcp.stream eq 0' },
    ])
    expect(followCandidates(undefined)).toEqual([])
  })
})

describe('streamChunks', () => {
  it('decodes payloads and their direction', () => {
    const chunks = streamChunks(result)
    expect(chunks.map((c) => [c.frame, c.fromServer, c.bytes.length])).toEqual([
      [4, false, 18],
      [6, true, 19],
    ])
    expect(chunksInDirection(chunks, 'server').map((c) => c.frame)).toEqual([6])
    expect(chunksInDirection(chunks, 'client').map((c) => c.frame)).toEqual([4])
    expect(concatChunks(chunks).length).toBe(37)
  })
})

describe('formats', () => {
  it('shows ASCII like Wireshark', () => {
    expect(asciiText(new Uint8Array([0x41, 0x0d, 0x0a, 0x00, 0x7f, 0x09, 0x42]))).toBe('A\n..\tB')
  })

  it('hex dumps 16 bytes a line', () => {
    const dump = hexDump(new TextEncoder().encode('GET / HTTP/1.1\r\nHost'), 0x10)
    expect(dump.split('\n')).toEqual([
      '00000010  47 45 54 20 2f 20 48 54  54 50 2f 31 2e 31 0d 0a  GET / HTTP/1.1..',
      '00000020  48 6f 73 74                                       Host',
    ])
  })

  it('counts hex dump offsets per direction', () => {
    const chunks = streamChunks({
      ...result,
      payloads: [
        { number: 1, server: 0, data: b64('ab') },
        { number: 2, server: 1, data: b64('cde') },
        { number: 3, server: 0, data: b64('f') },
      ],
    })
    expect(formatChunks(chunks, 'hex').map((s) => s.slice(0, 8))).toEqual(['00000000', '00000000', '00000002'])
    expect(formatChunks(chunks, 'raw')).toEqual(['6162', '636465', '66'])
  })
})

describe('streamFileName', () => {
  it('names the file after the stream and direction', () => {
    expect(streamFileName({ proto: 'TCP', filter: 'tcp.stream eq 3' }, 'both')).toBe('tcp-stream-3.bin')
    expect(streamFileName({ proto: 'HTTP/2', filter: 'tcp.stream eq 1 and http2.streamid eq 5' }, 'server')).toBe(
      'http-2-stream-5-server.bin',
    )
  })
})
