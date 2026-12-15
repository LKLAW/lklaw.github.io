/**
 * Pure helpers behind the Packet Dissector's Wireshark-style windows: Statistics (conversations,
 * endpoints, protocol hierarchy, expert info, I/O graph), Export Objects, filter building and
 * completion, and column formats. The worker (workers/wiregasm.worker.ts) gathers the raw data.
 */

// ---------------------------------------------------------------------------------------------
// Taps (shapes as returned by wiregasm's tap())

export interface Conversation {
  saddr: string
  daddr: string
  sport: string
  dport: string
  /** Frames and bytes A → B */
  txf: number
  txb: number
  /** Frames and bytes B → A */
  rxf: number
  rxb: number
  /** Seconds relative to the first packet */
  start: number
  stop: number
  filter: string
  /** Stream index for TCP/UDP (-1 when there is none) */
  conv_id: number
}

export interface Endpoint {
  host: string
  port: string
  txf: number
  txb: number
  rxf: number
  rxb: number
  filter: string
}

export interface ConvTap {
  proto: string
  tap: string
  type: string
  convs: Conversation[]
  hosts: Endpoint[]
}

export interface ExportObject {
  hostname: string
  pkt: number
  type: string
  filename: string
  _download: string
  len: number
}

export interface ExportObjectTap {
  proto: string
  tap: string
  objects: ExportObject[]
}

/** Protocols whose conversations and endpoints the Statistics window lists, as wiregasm names them */
export const CONVERSATION_PROTOCOLS = ['Ethernet', 'IPv4', 'IPv6', 'TCP', 'UDP'] as const

/** Export Objects protocols to try; ones this Wireshark build doesn't have are skipped */
export const EXPORT_OBJECT_PROTOCOLS = ['http', 'http2', 'smb', 'tftp', 'imf', 'dicom', 'ftp-data'] as const

/** The Follow Stream request for a TCP/UDP conversation, which wiregasm numbers by stream */
export function conversationFollow(proto: string, conv: Pick<Conversation, 'conv_id'>) {
  if (conv.conv_id < 0) return null
  if (proto === 'TCP') return { proto: 'TCP', filter: `tcp.stream eq ${conv.conv_id}` }
  if (proto === 'UDP') return { proto: 'UDP', filter: `udp.stream eq ${conv.conv_id}` }
  return null
}

// ---------------------------------------------------------------------------------------------
// Protocol hierarchy

export interface ProtocolStack {
  /** frame.protocols, e.g. "eth:ethertype:ip:tcp:http" */
  stack: string
  packets: number
  bytes: number
}

export interface HierarchyNode {
  /** Protocol filter name, e.g. "tcp" */
  proto: string
  /** Filter for the packets in this node: the protocol stack up to here */
  path: string[]
  packets: number
  bytes: number
  /** Packets and bytes whose stack ends here */
  endPackets: number
  endBytes: number
  children: HierarchyNode[]
}

/** Builds the Protocol Hierarchy tree from the distinct frame.protocols stacks and their totals. */
export function buildHierarchy(stacks: ProtocolStack[]): HierarchyNode[] {
  const root: HierarchyNode = {
    proto: '',
    path: [],
    packets: 0,
    bytes: 0,
    endPackets: 0,
    endBytes: 0,
    children: [],
  }
  for (const { stack, packets, bytes } of stacks) {
    let node = root
    const protos = stack.split(':').filter(Boolean)
    for (const [i, proto] of protos.entries()) {
      let child = node.children.find((c) => c.proto === proto)
      if (!child) {
        child = {
          proto,
          path: protos.slice(0, i + 1),
          packets: 0,
          bytes: 0,
          endPackets: 0,
          endBytes: 0,
          children: [],
        }
        node.children.push(child)
      }
      child.packets += packets
      child.bytes += bytes
      if (i === protos.length - 1) {
        child.endPackets += packets
        child.endBytes += bytes
      }
      node = child
    }
  }
  const sort = (nodes: HierarchyNode[]) => {
    nodes.sort((a, b) => b.packets - a.packets || a.proto.localeCompare(b.proto))
    for (const n of nodes) sort(n.children)
  }
  sort(root.children)
  return root.children
}

/** Flattens the tree in display order, with each node's depth */
export function flattenHierarchy(nodes: HierarchyNode[], depth = 0): { node: HierarchyNode; depth: number }[] {
  return nodes.flatMap((node) => [{ node, depth }, ...flattenHierarchy(node.children, depth + 1)])
}

/** A Wireshark string literal */
export const quote = (s: string) => `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`

/** Display filter for the packets under a hierarchy node (their stack starts with its path) */
export function hierarchyFilter(path: string[]) {
  const prefix = path.join(':')
  return `frame.protocols == ${quote(prefix)} || frame.protocols matches ${quote(`^${escapeRegex(prefix)}:`)}`
}

const escapeRegex = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

// ---------------------------------------------------------------------------------------------
// Expert information

export type ExpertSeverity = 'Error' | 'Warning' | 'Note' | 'Chat' | 'Comment'
export const EXPERT_SEVERITIES: ExpertSeverity[] = ['Error', 'Warning', 'Note', 'Chat', 'Comment']

export interface ExpertItem {
  frame: number
  severity: string
  group: string
  summary: string
  protocol: string
}

/** Reads a tree label such as "[Expert Info (Warning/Sequence): Previous segment not captured]" */
export function parseExpertLabel(label: string) {
  const m = label.match(/^\[?Expert Info \(([^/)]+)\/([^)]+)\): ([\s\S]*?)\]?$/)
  return m ? { severity: m[1]!, group: m[2]!, summary: m[3]! } : null
}

export interface ExpertGroup {
  severity: string
  group: string
  summary: string
  protocol: string
  frames: number[]
}

/** Groups expert items like Wireshark's Expert Information window: by severity, then summary */
export function groupExpert(items: ExpertItem[]): ExpertGroup[] {
  const groups = new Map<string, ExpertGroup>()
  for (const it of items) {
    const key = [it.severity, it.group, it.protocol, it.summary].join('\u0000')
    let g = groups.get(key)
    if (!g) {
      g = { severity: it.severity, group: it.group, summary: it.summary, protocol: it.protocol, frames: [] }
      groups.set(key, g)
    }
    if (!g.frames.includes(it.frame)) g.frames.push(it.frame)
  }
  const rank = (s: string) => {
    const i = EXPERT_SEVERITIES.indexOf(s as ExpertSeverity)
    return i < 0 ? EXPERT_SEVERITIES.length : i
  }
  return [...groups.values()].sort(
    (a, b) =>
      rank(a.severity) - rank(b.severity) || b.frames.length - a.frames.length || a.summary.localeCompare(b.summary),
  )
}

// ---------------------------------------------------------------------------------------------
// Display filters

export type FilterMode = 'apply' | 'and' | 'or' | 'andNot' | 'orNot' | 'not'

/** Combines the current filter with a field's filter, like Wireshark's Apply/Prepare as Filter submenu */
export function combineFilter(current: string, selected: string, mode: FilterMode): string {
  const cur = current.trim()
  const wrap = (f: string) => (/^[\w.]+$/.test(f) ? f : `(${f})`)
  switch (mode) {
    case 'apply':
      return selected
    case 'not':
      return `!${wrap(selected)}`
    case 'and':
      return cur ? `${wrap(cur)} && ${wrap(selected)}` : selected
    case 'or':
      return cur ? `${wrap(cur)} || ${wrap(selected)}` : selected
    case 'andNot':
      return cur ? `${wrap(cur)} && !${wrap(selected)}` : `!${wrap(selected)}`
    case 'orNot':
      return cur ? `${wrap(cur)} || !${wrap(selected)}` : `!${wrap(selected)}`
  }
}

/** The field name at the start of a filter expression, e.g. "http.host" from `http.host == "a"` */
export function filterField(filter: string): string | null {
  return filter.match(/^\s*([A-Za-z_][\w.-]*)/)?.[1] ?? null
}

/** The field-name prefix being typed at the cursor, for completion */
export function completionToken(text: string, cursor = text.length): { start: number; token: string } | null {
  const before = text.slice(0, cursor)
  const m = before.match(/[A-Za-z_][\w.-]*$/)
  if (!m) return null
  // Not inside a string literal: an even number of quotes before the token
  const quotes = (before.slice(0, m.index).match(/"/g) ?? []).length
  if (quotes % 2) return null
  return { start: m.index!, token: m[0] }
}

/** Replaces the token at the cursor with a completion, returning the new text and cursor */
export function applyCompletion(text: string, cursor: number, completion: string) {
  const t = completionToken(text, cursor)
  const start = t ? t.start : cursor
  const after = text.slice(cursor).replace(/^[\w.-]*/, '')
  const next = text.slice(0, start) + completion + after
  return { text: next, cursor: start + completion.length }
}

// ---------------------------------------------------------------------------------------------
// Columns (Wireshark's gui.column.format preference)

export type TimeFormat = 'relative' | 'absolute' | 'absoluteDate' | 'utcDate' | 'delta' | 'deltaDisplayed'

export const TIME_FORMATS: { value: TimeFormat; label: string; fmt: string }[] = [
  { value: 'relative', label: 'Seconds since start of capture', fmt: '%Rt' },
  { value: 'absolute', label: 'Time of day', fmt: '%At' },
  { value: 'absoluteDate', label: 'Date and time of day', fmt: '%Yt' },
  { value: 'utcDate', label: 'UTC date and time of day', fmt: '%Yut' },
  { value: 'delta', label: 'Seconds since previous captured packet', fmt: '%Tt' },
  { value: 'deltaDisplayed', label: 'Seconds since previous displayed packet', fmt: '%Gt' },
]

export interface ColumnConfig {
  time: TimeFormat
  /** Custom columns: a field (or field expression) each */
  custom: { title: string; field: string }[]
}

export const DEFAULT_COLUMNS: ColumnConfig = { time: 'relative', custom: [] }

/** The gui.column.format preference value for a column configuration */
export function columnFormat(config: ColumnConfig): string {
  const time = TIME_FORMATS.find((t) => t.value === config.time) ?? TIME_FORMATS[0]!
  const cols: [string, string][] = [
    ['No.', '%m'],
    ['Time', time.fmt],
    ['Source', '%s'],
    ['Destination', '%d'],
    ['Protocol', '%p'],
    ['Length', '%L'],
    ...config.custom.map((c): [string, string] => [c.title, `%Cus:${c.field}:0:R`]),
    ['Info', '%i'],
  ]
  return cols.map(([title, fmt]) => `${quote(title)}, ${quote(fmt)}`).join(', ')
}

// ---------------------------------------------------------------------------------------------
// I/O graph

export const IO_INTERVALS: { ms: number; label: string }[] = [
  { ms: 1, label: '1 ms' },
  { ms: 10, label: '10 ms' },
  { ms: 100, label: '100 ms' },
  { ms: 1000, label: '1 s' },
  { ms: 10_000, label: '10 s' },
  { ms: 60_000, label: '1 min' },
  { ms: 600_000, label: '10 min' },
]

export type IoUnit = 'packets' | 'bytes' | 'bits' | 'sum' | 'frames' | 'max' | 'min' | 'avg' | 'load'

export const IO_UNITS: { value: IoUnit; label: string; field: boolean }[] = [
  { value: 'packets', label: 'Packets', field: false },
  { value: 'bytes', label: 'Bytes', field: false },
  { value: 'bits', label: 'Bits', field: false },
  { value: 'sum', label: 'SUM(field)', field: true },
  { value: 'frames', label: 'COUNT FRAMES(field)', field: true },
  { value: 'max', label: 'MAX(field)', field: true },
  { value: 'min', label: 'MIN(field)', field: true },
  { value: 'avg', label: 'AVG(field)', field: true },
  { value: 'load', label: 'LOAD(field)', field: true },
]

export interface IoGraphSpec {
  name: string
  filter: string
  unit: IoUnit
  field: string
  enabled: boolean
}

/** wiregasm iograph() input for the enabled graphs; `base` is ANDed into every graph's filter */
export function ioGraphInput(graphs: IoGraphSpec[], intervalMs: number, base = ''): Record<string, string> {
  const input: Record<string, string> = { interval: String(intervalMs) }
  graphs.forEach((g, i) => {
    const unit = IO_UNITS.find((u) => u.value === g.unit)
    input[`graph${i}`] = unit?.field ? `${g.unit}:${g.field.trim()}` : g.unit
    const filters = [base.trim(), g.filter.trim()].filter(Boolean)
    // A field graph only counts packets that have the field
    if (unit?.field && g.field.trim()) filters.push(g.field.trim())
    const filter = filters.map((f) => (filters.length > 1 ? `(${f})` : f)).join(' && ')
    if (filter) input[`filter${i}`] = filter
  })
  return input
}

/** The largest interval wiregasm accepts (it converts to microseconds in an int) */
export const MAX_IO_INTERVAL_MS = Math.floor(2147483647 / 1000)

// ---------------------------------------------------------------------------------------------
// Formatting

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB']
  let v = n / 1024
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}`
}

export const percent = (part: number, whole: number) => (whole > 0 ? (100 * part) / whole : 0)

export function formatSeconds(s: number): string {
  return s < 10 ? s.toFixed(4) : s < 1000 ? s.toFixed(2) : s.toFixed(0)
}

/** A compact axis number: 1.2k, 3.4M */
export function compactNumber(n: number): string {
  const abs = Math.abs(n)
  if (abs >= 1e9) return `${(n / 1e9).toFixed(abs >= 1e10 ? 0 : 1)}G`
  if (abs >= 1e6) return `${(n / 1e6).toFixed(abs >= 1e7 ? 0 : 1)}M`
  if (abs >= 1e3) return `${(n / 1e3).toFixed(abs >= 1e4 ? 0 : 1)}k`
  return Number.isInteger(n) ? String(n) : n.toFixed(abs < 1 ? 3 : 1)
}

/** Round axis ticks from 0 to at least max */
export function niceTicks(max: number, count = 4): number[] {
  if (!(max > 0)) return [0, 1]
  const raw = max / count
  const mag = 10 ** Math.floor(Math.log10(raw))
  const step = ([1, 2, 2.5, 5, 10].find((m) => m * mag >= raw) ?? 10) * mag
  const ticks: number[] = []
  for (let v = 0; v < max + step * 0.999; v += step) ticks.push(Number(v.toPrecision(12)))
  return ticks
}
