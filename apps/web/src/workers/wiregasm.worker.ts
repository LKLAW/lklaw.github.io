/// <reference lib="webworker" />
/**
 * Wireshark (wiregasm) running in a dedicated worker.
 *
 * Protocol: the page posts `{ id, method, args }`; the worker answers `{ id, result }` or `{ id, error }`.
 * Unsolicited events (`{ event: 'status' | 'ready' | 'error', ... }`) report startup progress.
 * See src/lib/wiregasm-client.ts for the typed client.
 */
import { vectorToArray, Wiregasm, type WiregasmLoader } from '@goodtools/wiregasm'
// @ts-expect-error emscripten loader ships without types
import loadWiregasm from '@goodtools/wiregasm/dist/wiregasm'
import dataPath from '@goodtools/wiregasm/dist/wiregasm.data.gz?url'
import wasmPath from '@goodtools/wiregasm/dist/wiregasm.wasm.gz?url'
import { fetchInflated } from '@/lib/fetch-inflated'
import {
  CONVERSATION_PROTOCOLS,
  EXPORT_OBJECT_PROTOCOLS,
  type ExpertItem,
  MAX_IO_INTERVAL_MS,
  type ProtocolStack,
  parseExpertLabel,
  quote,
} from '@/lib/packet-analysis'

declare const self: DedicatedWorkerGlobalScope

const wg = new Wiregasm()

const status = (message: string) => self.postMessage({ event: 'status', message })

const ready = (async () => {
  status('Downloading Wireshark…')
  const [wasmBinary, data] = await Promise.all([fetchInflated(wasmPath), fetchInflated(dataPath)])
  status('Starting Wireshark…')
  await wg.init(loadWiregasm as WiregasmLoader, {
    wasmBinary,
    getPreloadedPackage: () => data,
    handleStatus: (_type: number, message: string) => status(message),
  })
})()

ready.then(
  () => self.postMessage({ event: 'ready' }),
  (e: unknown) => self.postMessage({ event: 'error', message: errorMessage(e) }),
)

function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/** Embind vectors aren't cloneable; convert them to arrays recursively. */
function plain<T>(value: T): T {
  return JSON.parse(
    JSON.stringify(value, (_key, v: unknown) =>
      (v as { constructor?: { name?: string } } | null)?.constructor?.name?.startsWith('Vector')
        ? vectorToArray(v as Parameters<typeof vectorToArray>[0])
        : v,
    ),
  ) as T
}

interface TreeNode {
  label: string
  filter?: string
  tree?: TreeNode[]
}
interface FramesPage {
  frames: { number: number }[]
  matched: number
}

/** Path of the open capture in the wasm FS, to recreate its session when the columns change */
let capturePath = ''

type IoGraphItems = { error: string; iograph: { items: number[] }[] }
const iograph = (input: Record<string, string>) => {
  const res = plain(wg.iograph(input)) as unknown as IoGraphItems
  if (res.error) throw new Error(res.error)
  return res.iograph.map((g) => g.items)
}

/**
 * Re-dissects the open capture in a fresh session. A plain session.load() would keep the
 * session's cached display-filter results, so filters would still match the old dissection.
 */
const reopen = () => {
  if (!wg.session || !capturePath) return null
  wg.session.delete()
  wg.session = new wg.lib.DissectSession(capturePath)
  return plain(wg.session.load())
}

const frames = (filter: string, skip: number, limit: number) =>
  plain(wg.frames(filter, skip, limit)) as unknown as FramesPage
const tree = (number: number) => (plain(wg.frame(number)) as unknown as { tree: TreeNode[] }).tree
const and = (filter: string, rest: string) => (filter.trim() ? `(${filter}) && ${rest}` : rest)

function findNode(nodes: TreeNode[], test: (n: TreeNode) => boolean): TreeNode | undefined {
  for (const n of nodes) {
    if (test(n)) return n
    const hit = n.tree && findNode(n.tree, test)
    if (hit) return hit
  }
  return undefined
}

/** frame.protocols of a frame, read from its tree ("[Protocols in frame: eth:ethertype:ip]") */
function frameProtocols(number: number): string | null {
  const node = findNode(tree(number), (n) => !!n.filter?.startsWith('frame.protocols'))
  if (!node) return null
  return node.filter?.match(/^frame\.protocols == "(.*)"$/)?.[1] ?? node.label.split(': ').pop() ?? null
}

const MAX_STACKS = 400
const MAX_EXPERT_FRAMES = 3000

const methods = {
  version: () => wg.lib.wiresharkVersion(),
  columns: () => wg.columns(),
  checkFilter: (filter: string) => {
    const res = wg.lib.checkFilter(filter)
    if (!res.ok) throw new Error(res.error)
    return true
  },
  load: (name: string, data: ArrayBuffer) => {
    capturePath = `${wg.uploadDir}/${name}`
    return plain(wg.load(name, new Uint8Array(data)))
  },
  reload: () => (wg.session ? plain(wg.session.load()) : null),
  frames: (filter: string, skip: number, limit: number) => plain(wg.frames(filter, skip, limit)),
  frame: (number: number) => plain(wg.frame(number)),
  /** Follow Stream: `follow` and `filter` come from a frame's `follow` candidates (src/lib/follow-stream.ts) */
  follow: (follow: string, filter: string) => plain(wg.follow(follow, filter)),
  listModules: () => plain(wg.listModules()),
  listPrefs: (module: string) => plain(wg.listPrefs(module)),
  setPref: (module: string, key: string, value: string) => wg.setPref(module, key, value),
  applyPrefs: () => wg.applyPrefs(),
  /** Statistics › Conversations or Endpoints, for every protocol in CONVERSATION_PROTOCOLS */
  conversations: (kind: 'conv' | 'endpt', filter: string) => {
    const input: Record<string, string> = {}
    CONVERSATION_PROTOCOLS.forEach((proto, i) => {
      input[`tap${i}`] = `${kind}:${proto}`
      if (filter.trim()) input[`filter${i}`] = filter
    })
    const res = plain(wg.tap(input))
    if (res.error) throw new Error(res.error)
    return res.taps
  },
  /** Export Objects for every protocol this build supports */
  exportObjects: () =>
    EXPORT_OBJECT_PROTOCOLS.flatMap((proto) => {
      try {
        const res = plain(wg.tap({ tap0: `eo:${proto}` }))
        return res.error ? [] : res.taps
      } catch {
        return []
      }
    }),
  download: (token: string) => {
    const res = plain(wg.download(token))
    if (res.error) throw new Error(res.error)
    return res.download
  },
  iograph,
  /**
   * Statistics › Protocol Hierarchy. Finds each distinct protocol stack (frame.protocols) with one
   * filtered pass per stack, then totals packets and bytes per stack with the I/O graph tap.
   */
  protocolHierarchy: (filter: string) => {
    const stacks: string[] = []
    let truncated = false
    for (;;) {
      if (stacks.length >= MAX_STACKS) {
        truncated = true
        break
      }
      const rest = stacks.length ? `!(frame.protocols in {${stacks.map(quote).join(', ')}})` : 'frame'
      const first = frames(and(filter, rest), 0, 1).frames[0]
      if (!first) break
      const stack = frameProtocols(first.number)
      if (!stack || stacks.includes(stack)) break
      stacks.push(stack)
    }
    const totals: ProtocolStack[] = []
    for (let i = 0; i < stacks.length; i += 4) {
      const batch = stacks.slice(i, i + 4)
      const input: Record<string, string> = { interval: String(MAX_IO_INTERVAL_MS) }
      batch.forEach((stack, j) => {
        const f = and(filter, `frame.protocols == ${quote(stack)}`)
        input[`graph${2 * j}`] = 'packets'
        input[`filter${2 * j}`] = f
        input[`graph${2 * j + 1}`] = 'sum:frame.len'
        input[`filter${2 * j + 1}`] = f
      })
      const series = iograph(input)
      const sum = (k: number) => (series[k] ?? []).reduce((a, b) => a + b, 0)
      batch.forEach((stack, j) => {
        totals.push({ stack, packets: sum(2 * j), bytes: sum(2 * j + 1) })
      })
    }
    return { stacks: totals, truncated }
  },
  /** Analyze › Expert Information: the expert items in each packet's tree */
  expertInfo: (filter: string) => {
    const page = frames(and(filter, '_ws.expert'), 0, MAX_EXPERT_FRAMES)
    const items: ExpertItem[] = []
    for (const { number } of page.frames) {
      for (const top of tree(number)) {
        const walk = (nodes: TreeNode[] | undefined) => {
          for (const n of nodes ?? []) {
            const e = parseExpertLabel(n.label)
            if (e) items.push({ frame: number, protocol: top.filter || top.label, ...e })
            else walk(n.tree)
          }
        }
        walk(top.tree)
      }
    }
    return { items, matched: page.matched, truncated: page.matched > page.frames.length }
  },
  /** Where a packet is in the list for a filter, or shown: false when the filter hides it */
  locate: (number: number, filter: string) => {
    const shown = frames(and(filter, `frame.number == ${number}`), 0, 1).matched > 0
    return { shown, index: shown ? frames(and(filter, `frame.number < ${number}`), 0, 1).matched : -1 }
  },
  /** First packet at or after a time (seconds since the first packet) */
  frameAtTime: (seconds: number, filter: string) =>
    frames(and(filter, `frame.time_relative >= ${seconds}`), 0, 1).frames[0]?.number ?? null,
  complete: (prefix: string) =>
    plain(wg.completeFilter(prefix).fields)
      .sort((a, b) => a.field.length - b.field.length || a.field.localeCompare(b.field))
      .slice(0, 50),
  listProtocols: () => plain(wg.listProtocols()),
  listHeuristics: () => plain(wg.listHeuristicDissectors()),
  /** Analyze › Enabled Protocols: applies changes, then dissects the capture again */
  setEnabled: (protocols: [number, boolean][], heuristics: [string, boolean][]) => {
    const failed: string[] = []
    for (const [id, on] of protocols) if (!wg.setProtocolEnabled(id, on)) failed.push(String(id))
    for (const [name, on] of heuristics) if (!wg.setHeuristicEnabled(name, on)) failed.push(name)
    return { failed, load: reopen() }
  },
  /** Sets the packet list columns (gui.column.format) and reopens the capture with them */
  setColumns: (format: string) => {
    wg.setPref('gui', 'column.format', format)
    return { columns: wg.columns(), load: reopen() }
  },
  /** Writes a file (e.g. TLS keylog) into the wasm FS and returns its path. */
  uploadFile: (name: string, data: ArrayBuffer) => {
    const path = `${wg.uploadDir}/${name.replace(/[/\\]/g, '_')}`
    wg.lib.FS.writeFile(path, new Uint8Array(data))
    return path
  },
}

export type WiregasmMethods = typeof methods

self.onmessage = async (e: MessageEvent<{ id: number; method: keyof WiregasmMethods; args: unknown[] }>) => {
  const { id, method, args } = e.data
  try {
    await ready
    const fn = methods[method] as (...a: unknown[]) => unknown
    self.postMessage({ id, result: fn(...args) })
  } catch (err) {
    self.postMessage({ id, error: errorMessage(err) })
  }
}
