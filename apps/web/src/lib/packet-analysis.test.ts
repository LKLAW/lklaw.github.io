// @vitest-environment node
import { describe, expect, it } from 'vitest'
import {
  applyCompletion,
  buildHierarchy,
  columnFormat,
  combineFilter,
  completionToken,
  conversationFollow,
  filterField,
  flattenHierarchy,
  formatBytes,
  groupExpert,
  hierarchyFilter,
  ioGraphInput,
  niceTicks,
  parseExpertLabel,
} from './packet-analysis'

describe('buildHierarchy', () => {
  it('sums packets and bytes down each protocol stack', () => {
    const tree = buildHierarchy([
      { stack: 'eth:ethertype:ip:tcp', packets: 30, bytes: 3000 },
      { stack: 'eth:ethertype:ip:tcp:http', packets: 10, bytes: 9000 },
      { stack: 'eth:ethertype:ip:udp:dns', packets: 4, bytes: 400 },
    ])
    const flat = flattenHierarchy(tree).map(({ node, depth }) => [
      depth,
      node.proto,
      node.packets,
      node.bytes,
      node.endPackets,
    ])
    expect(flat).toEqual([
      [0, 'eth', 44, 12400, 0],
      [1, 'ethertype', 44, 12400, 0],
      [2, 'ip', 44, 12400, 0],
      [3, 'tcp', 40, 12000, 30],
      [4, 'http', 10, 9000, 10],
      [3, 'udp', 4, 400, 0],
      [4, 'dns', 4, 400, 4],
    ])
    expect(tree[0]!.children[0]!.children[0]!.children[0]!.path).toEqual(['eth', 'ethertype', 'ip', 'tcp'])
  })

  it('filters a node by its stack prefix', () => {
    expect(hierarchyFilter(['eth', 'ip'])).toBe('frame.protocols == "eth:ip" || frame.protocols matches "^eth:ip:"')
  })
})

describe('expert info', () => {
  it('parses tree labels', () => {
    expect(parseExpertLabel('[Expert Info (Warning/Sequence): Previous segment not captured]')).toEqual({
      severity: 'Warning',
      group: 'Sequence',
      summary: 'Previous segment not captured',
    })
    expect(parseExpertLabel('Expert Info (Chat/Sequence): GET / HTTP/1.1\\r\\n')).toMatchObject({ severity: 'Chat' })
    expect(parseExpertLabel('Hypertext Transfer Protocol')).toBeNull()
  })

  it('groups by severity first, then count', () => {
    const groups = groupExpert([
      { frame: 1, severity: 'Chat', group: 'Sequence', summary: 'GET', protocol: 'http' },
      { frame: 2, severity: 'Warning', group: 'Sequence', summary: 'Lost', protocol: 'tcp' },
      { frame: 3, severity: 'Chat', group: 'Sequence', summary: 'GET', protocol: 'http' },
      { frame: 3, severity: 'Chat', group: 'Sequence', summary: 'GET', protocol: 'http' },
    ])
    expect(groups.map((g) => [g.severity, g.summary, g.frames])).toEqual([
      ['Warning', 'Lost', [2]],
      ['Chat', 'GET', [1, 3]],
    ])
  })
})

describe('filters', () => {
  it('combines like Apply as Filter', () => {
    expect(combineFilter('', 'tcp.port == 80', 'and')).toBe('tcp.port == 80')
    expect(combineFilter('http', 'tcp.port == 80', 'and')).toBe('http && (tcp.port == 80)')
    expect(combineFilter('ip.src == 1.2.3.4', 'tcp', 'or')).toBe('(ip.src == 1.2.3.4) || tcp')
    expect(combineFilter('http', 'tcp.port == 80', 'andNot')).toBe('http && !(tcp.port == 80)')
    expect(combineFilter('http', 'tcp.port == 80', 'not')).toBe('!(tcp.port == 80)')
    expect(combineFilter('http', 'dns', 'apply')).toBe('dns')
  })

  it('finds the field of a filter', () => {
    expect(filterField('http.host == "a"')).toBe('http.host')
    expect(filterField('tcp')).toBe('tcp')
    expect(filterField('')).toBeNull()
  })

  it('completes the token at the cursor', () => {
    expect(completionToken('ip.src == 1 && tc')).toEqual({ start: 15, token: 'tc' })
    expect(completionToken('http.host == "exa')).toBeNull()
    expect(completionToken('tcp && ')).toBeNull()
    expect(applyCompletion('ip && tc', 8, 'tcp.port')).toEqual({ text: 'ip && tcp.port', cursor: 14 })
    expect(applyCompletion('tc && ip', 2, 'tcp')).toEqual({ text: 'tcp && ip', cursor: 3 })
  })
})

describe('conversationFollow', () => {
  it('follows TCP and UDP conversations by stream index', () => {
    expect(conversationFollow('TCP', { conv_id: 3 })).toEqual({ proto: 'TCP', filter: 'tcp.stream eq 3' })
    expect(conversationFollow('UDP', { conv_id: 0 })).toEqual({ proto: 'UDP', filter: 'udp.stream eq 0' })
    expect(conversationFollow('IPv4', { conv_id: 2 })).toBeNull()
    expect(conversationFollow('TCP', { conv_id: -1 })).toBeNull()
  })
})

describe('columnFormat', () => {
  it('writes the gui.column.format preference', () => {
    expect(columnFormat({ time: 'absoluteDate', custom: [{ title: 'Host', field: 'http.host' }] })).toBe(
      '"No.", "%m", "Time", "%Yt", "Source", "%s", "Destination", "%d", "Protocol", "%p", "Length", "%L", ' +
        '"Host", "%Cus:http.host:0:R", "Info", "%i"',
    )
  })
})

describe('ioGraphInput', () => {
  it('builds wiregasm iograph input', () => {
    expect(
      ioGraphInput(
        [
          { name: 'All', filter: '', unit: 'packets', field: '', enabled: true },
          { name: 'TCP len', filter: 'tcp', unit: 'sum', field: 'tcp.len', enabled: true },
        ],
        100,
        'ip',
      ),
    ).toEqual({
      interval: '100',
      graph0: 'packets',
      filter0: 'ip',
      graph1: 'sum:tcp.len',
      filter1: '(ip) && (tcp) && (tcp.len)',
    })
  })
})

describe('formatting', () => {
  it('formats sizes and axis ticks', () => {
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(18070)).toBe('18 KiB')
    expect(formatBytes(1536)).toBe('1.5 KiB')
    expect(niceTicks(9)).toEqual([0, 2.5, 5, 7.5, 10])
    expect(niceTicks(0)).toEqual([0, 1])
  })
})
