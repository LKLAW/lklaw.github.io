import { ChevronRight } from 'lucide-react'
import { useMemo, useState } from 'react'
import { EXPERT_SEVERITIES, type ExpertItem, groupExpert } from '@/lib/packet-analysis'
import { cn } from '@/lib/utils'
import { type AnalysisContext, AnalysisDialog, LimitToFilter, LoadState, RowButton, useAnalysis } from './shared'

interface Props {
  ctx: AnalysisContext
  open: boolean
  onClose: () => void
}

const severityClass: Record<string, string> = {
  Error: 'bg-destructive/15 text-destructive',
  Warning: 'bg-warning/15 text-warning',
  Note: 'bg-muted text-foreground',
  Chat: 'bg-muted text-muted-foreground',
  Comment: 'bg-muted text-muted-foreground',
}

function Severity({ name }: { name: string }) {
  return (
    <span className={cn('rounded px-1.5 py-px font-sans text-[11px] font-medium', severityClass[name])}>{name}</span>
  )
}

/** Analyze › Expert Information */
export default function ExpertInfoDialog({ ctx, open, onClose }: Props) {
  const [limit, setLimit] = useState(false)
  const [hidden, setHidden] = useState<Set<string>>(new Set())
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  const [search, setSearch] = useState('')
  const useFilter = limit && !!ctx.filter
  const { data, error, loading } = useAnalysis(
    open,
    () =>
      ctx.call('expertInfo', useFilter ? ctx.filter : '') as Promise<{
        items: ExpertItem[]
        matched: number
        truncated: boolean
      }>,
    [useFilter, ctx.filter, ctx.nonce],
  )
  const groups = useMemo(() => groupExpert(data?.items ?? []), [data])
  const counts = useMemo(() => {
    const c = new Map<string, number>()
    for (const g of groups) c.set(g.severity, (c.get(g.severity) ?? 0) + g.frames.length)
    return c
  }, [groups])
  const q = search.trim().toLowerCase()
  const shown = groups.filter(
    (g) =>
      !hidden.has(g.severity) &&
      (!q || `${g.summary} ${g.group} ${g.protocol}`.toLowerCase().includes(q)),
  )
  const keyOf = (g: (typeof groups)[number]) => `${g.severity}|${g.group}|${g.protocol}|${g.summary}`
  const toggle = (set: Set<string>, v: string) => {
    const next = new Set(set)
    if (next.has(v)) next.delete(v)
    else next.add(v)
    return next
  }

  return (
    <AnalysisDialog
      open={open}
      onClose={onClose}
      title='Expert Information'
      subtitle={data && `${data.matched.toLocaleString()} packets with expert items`}
      controls={
        <>
          {EXPERT_SEVERITIES.filter((s) => counts.has(s)).map((s) => (
            <label key={s} className='inline-flex items-center gap-1 text-xs'>
              <input
                type='checkbox'
                className='size-3.5 accent-foreground'
                checked={!hidden.has(s)}
                onChange={() => setHidden((h) => toggle(h, s))}
              />
              {s} <span className='tabular-nums text-muted-foreground'>{counts.get(s)}</span>
            </label>
          ))}
          <input
            type='search'
            aria-label='Search expert items'
            placeholder='Search'
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className='h-7 w-40 rounded-md border border-input bg-background px-2 text-xs'
          />
          <LimitToFilter filter={ctx.filter} checked={limit} onChange={setLimit} />
        </>
      }
    >
      <LoadState loading={loading} error={error} label='Collecting expert items…' />
      {data && (
        <div className='min-h-0 flex-1 overflow-auto rounded-md border bg-card text-xs'>
          <table className='min-w-full'>
            <thead className='sticky top-0 z-10 bg-muted text-muted-foreground'>
              <tr>
                {['Severity', 'Summary', 'Group', 'Protocol', 'Count'].map((h) => (
                  <th
                    key={h}
                    scope='col'
                    className={cn('border-b px-2 py-1.5 font-medium', h === 'Count' ? 'text-right' : 'text-left')}
                  >
                    {h}
                  </th>
                ))}
                <th scope='col' className='border-b'>
                  <span className='sr-only'>Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {shown.map((g) => {
                const key = keyOf(g)
                const open = expanded.has(key)
                return [
                  <tr key={key} className='h-6 align-top hover:bg-accent'>
                    <td className='px-2 py-0.5'>
                      <Severity name={g.severity} />
                    </td>
                    <td className='px-2 py-0.5 font-mono break-all'>
                      <button
                        type='button'
                        aria-expanded={open}
                        onClick={() => setExpanded((e) => toggle(e, key))}
                        className='inline-flex items-start gap-1 text-left'
                      >
                        <ChevronRight
                          className={cn('mt-0.5 size-3 shrink-0 opacity-60 transition-transform', open && 'rotate-90')}
                        />
                        {g.summary}
                      </button>
                    </td>
                    <td className='px-2 py-0.5 whitespace-nowrap'>{g.group}</td>
                    <td className='px-2 py-0.5 font-mono whitespace-nowrap'>{g.protocol}</td>
                    <td className='px-2 py-0.5 text-right tabular-nums'>{g.frames.length}</td>
                    <td className='px-1 text-right whitespace-nowrap'>
                      <RowButton onClick={() => ctx.goToFrame(g.frames[0]!)}>Go to first</RowButton>
                    </td>
                  </tr>,
                  open && (
                    <tr key={`${key}-frames`}>
                      <td />
                      <td colSpan={5} className='px-2 pb-1.5'>
                        <div className='flex flex-wrap gap-1 font-mono'>
                          {g.frames.slice(0, 500).map((f) => (
                            <RowButton key={f} onClick={() => ctx.goToFrame(f)} title={`Go to packet ${f}`}>
                              {f}
                            </RowButton>
                          ))}
                          {g.frames.length > 500 && (
                            <span className='text-muted-foreground'>and {g.frames.length - 500} more</span>
                          )}
                        </div>
                      </td>
                    </tr>
                  ),
                ]
              })}
              {shown.length === 0 && (
                <tr>
                  <td colSpan={6} className='px-2 py-3 text-muted-foreground'>
                    No expert items.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
          {data.truncated && (
            <p className='px-2 py-2 text-muted-foreground'>
              Only the first 3,000 of {data.matched.toLocaleString()} packets with expert items were read. Apply a
              display filter and tick “Limit to display filter” to look at the rest.
            </p>
          )}
        </div>
      )}
    </AnalysisDialog>
  )
}
