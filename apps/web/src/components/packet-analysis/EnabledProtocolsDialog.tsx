import { useVirtualizer } from '@tanstack/react-virtual'
import { useMemo, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Segmented } from '@/components/ui/segmented'
import { cn } from '@/lib/utils'
import { type AnalysisContext, AnalysisDialog, LoadState, useAnalysis } from './shared'

interface ProtocolInfo {
  id: number
  name: string
  long_name: string
  enabled: boolean
  enabled_by_default: boolean
  can_toggle: boolean
}

interface HeuristicInfo {
  short_name: string
  display_name: string
  list_name: string
  protocol_name: string
  enabled: boolean
  enabled_by_default: boolean
}

interface Row {
  key: string
  name: string
  description: string
  enabled: boolean
  byDefault: boolean
  canToggle: boolean
}

interface Props {
  ctx: AnalysisContext
  open: boolean
  onClose: () => void
  /** Applies the changes in the worker and re-dissects the capture */
  onApply: (protocols: [number, boolean][], heuristics: [string, boolean][]) => Promise<void>
}

/** Analyze › Enabled Protocols */
export default function EnabledProtocolsDialog({ ctx, open, onClose, onApply }: Props) {
  const [tab, setTab] = useState<'protocols' | 'heuristics'>('protocols')
  const [search, setSearch] = useState('')
  const [only, setOnly] = useState<'all' | 'disabled' | 'changed'>('all')
  const [changes, setChanges] = useState<Map<string, boolean>>(new Map())
  const [applying, setApplying] = useState(false)
  const [version, setVersion] = useState(0)
  const { data, error, loading } = useAnalysis(open, async () => {
    const [protocols, heuristics] = await Promise.all([
      ctx.call('listProtocols') as Promise<ProtocolInfo[]>,
      ctx.call('listHeuristics') as Promise<HeuristicInfo[]>,
    ])
    return { protocols, heuristics }
  }, [ctx.nonce, version])

  const rows = useMemo((): Row[] => {
    if (!data) return []
    return tab === 'protocols'
      ? data.protocols
          .map((p) => ({
            key: `p:${p.id}`,
            name: p.name,
            description: p.long_name,
            enabled: p.enabled,
            byDefault: p.enabled_by_default,
            canToggle: p.can_toggle,
          }))
          .sort((a, b) => a.name.localeCompare(b.name))
      : data.heuristics
          .map((h) => ({
            key: `h:${h.short_name}`,
            name: h.short_name,
            description: `${h.display_name} (${h.protocol_name} over ${h.list_name})`,
            enabled: h.enabled,
            byDefault: h.enabled_by_default,
            canToggle: true,
          }))
          .sort((a, b) => a.name.localeCompare(b.name))
  }, [data, tab])

  const state = (r: Row) => changes.get(r.key) ?? r.enabled
  const q = search.trim().toLowerCase()
  const shown = rows.filter(
    (r) =>
      (!q || r.name.toLowerCase().includes(q) || r.description.toLowerCase().includes(q)) &&
      (only === 'all' || (only === 'disabled' ? !state(r) : changes.has(r.key) || r.enabled !== r.byDefault)),
  )

  const set = (r: Row, on: boolean) =>
    setChanges((c) => {
      const next = new Map(c)
      if (on === r.enabled) next.delete(r.key)
      else next.set(r.key, on)
      return next
    })

  const scrollRef = useRef<HTMLDivElement>(null)
  const virtual = useVirtualizer({
    count: shown.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 26,
    overscan: 20,
  })

  const apply = async () => {
    setApplying(true)
    try {
      const protocols: [number, boolean][] = []
      const heuristics: [string, boolean][] = []
      for (const [key, on] of changes) {
        if (key.startsWith('p:')) protocols.push([Number(key.slice(2)), on])
        else heuristics.push([key.slice(2), on])
      }
      await onApply(protocols, heuristics)
      setChanges(new Map())
      setVersion((v) => v + 1)
    } finally {
      setApplying(false)
    }
  }

  const visibleToggleable = shown.filter((r) => r.canToggle)

  return (
    <AnalysisDialog
      open={open}
      onClose={onClose}
      title='Enabled Protocols'
      subtitle='Disable a dissector to see the packets without it; heuristics guess protocols on unusual ports'
      controls={
        <>
          <Segmented
            label='List'
            value={tab}
            options={[
              ['protocols', `Protocols${data ? ` ${data.protocols.length}` : ''}`],
              ['heuristics', `Heuristics${data ? ` ${data.heuristics.length}` : ''}`],
            ]}
            onChange={setTab}
          />
          <Segmented
            label='Show'
            value={only}
            options={[
              ['all', 'All'],
              ['disabled', 'Disabled'],
              ['changed', 'Not default'],
            ]}
            onChange={setOnly}
          />
          <input
            type='search'
            aria-label='Search protocols'
            placeholder='Search'
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className='h-7 w-44 rounded-md border border-input bg-background px-2 text-xs'
          />
        </>
      }
      footer={
        <>
          <Button
            size='sm'
            variant='ghost'
            className='mr-auto'
            disabled={!visibleToggleable.length}
            onClick={() => {
              for (const r of visibleToggleable) set(r, true)
            }}
          >
            Enable shown
          </Button>
          <Button
            size='sm'
            variant='ghost'
            disabled={!visibleToggleable.length}
            onClick={() => {
              for (const r of visibleToggleable) set(r, false)
            }}
          >
            Disable shown
          </Button>
          <Button size='sm' variant='ghost' disabled={!changes.size} onClick={() => setChanges(new Map())}>
            Discard changes
          </Button>
          <Button size='sm' disabled={!changes.size || applying} onClick={() => void apply()}>
            {applying ? 'Applying…' : `Apply ${changes.size || ''} and re-dissect`}
          </Button>
        </>
      }
    >
      <LoadState loading={loading} error={error} label='Listing dissectors…' />
      {data && (
        <div ref={scrollRef} className='min-h-0 flex-1 overflow-auto rounded-md border bg-card text-xs'>
          <div style={{ height: virtual.getTotalSize(), position: 'relative' }}>
            {virtual.getVirtualItems().map((v) => {
              const r = shown[v.index]!
              const on = state(r)
              return (
                <label
                  key={r.key}
                  className={cn(
                    'absolute inset-x-0 flex h-[26px] items-center gap-2 px-2 hover:bg-accent',
                    !r.canToggle && 'opacity-50',
                  )}
                  style={{ top: v.start }}
                  title={r.canToggle ? undefined : 'This dissector cannot be turned off'}
                >
                  <input
                    type='checkbox'
                    className='size-3.5 accent-foreground'
                    checked={on}
                    disabled={!r.canToggle}
                    onChange={(e) => set(r, e.target.checked)}
                  />
                  <span className={cn('w-44 shrink-0 truncate font-mono', changes.has(r.key) && 'font-semibold')}>
                    {r.name}
                  </span>
                  <span className='truncate text-muted-foreground'>{r.description}</span>
                  {on !== r.byDefault && (
                    <span className='ml-auto shrink-0 text-[11px] text-muted-foreground'>
                      {r.byDefault ? 'off (default on)' : 'on (default off)'}
                    </span>
                  )}
                </label>
              )
            })}
          </div>
          {shown.length === 0 && <p className='px-2 py-3 text-muted-foreground'>Nothing matches.</p>}
        </div>
      )}
    </AnalysisDialog>
  )
}
