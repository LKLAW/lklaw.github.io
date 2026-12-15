import { Plus, Trash2 } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Segmented } from '@/components/ui/segmented'
import { useToolState } from '@/hooks/useToolState'
import { compactNumber, IO_INTERVALS, IO_UNITS, type IoGraphSpec, ioGraphInput, niceTicks } from '@/lib/packet-analysis'
import { cn } from '@/lib/utils'
import { type AnalysisContext, AnalysisDialog, LimitToFilter, LoadState, useAnalysis } from './shared'

interface Props {
  ctx: AnalysisContext
  open: boolean
  onClose: () => void
}

/** Categorical series slots, in fixed order (theme tokens --series-1…5, light and dark) */
const SERIES = [1, 2, 3, 4, 5].map((i) => `var(--series-${i})`)
const MAX_GRAPHS = SERIES.length

const DEFAULT_GRAPHS: IoGraphSpec[] = [
  { name: 'All packets', filter: '', unit: 'packets', field: '', enabled: true },
  { name: 'TCP errors', filter: 'tcp.analysis.flags', unit: 'packets', field: '', enabled: true },
]

const fieldClass = 'h-7 rounded-md border border-input bg-background px-2 text-xs'

/** Statistics › I/O Graphs */
export default function IoGraphDialog({ ctx, open, onClose }: Props) {
  const [graphs, setGraphs] = useToolState<IoGraphSpec[]>('pd:ioGraphs', DEFAULT_GRAPHS)
  const [applied, setApplied] = useState(graphs)
  const [interval, setIntervalMs] = useToolState('pd:ioInterval', 1000)
  const [limit, setLimit] = useState(false)
  const [view, setView] = useState<'chart' | 'table'>('chart')
  const base = limit && ctx.filter ? ctx.filter : ''
  // Each enabled graph keeps its slot (and colour) by its position in the list
  const active = applied.map((g, slot) => ({ g, slot })).filter(({ g }) => g.enabled)

  const { data, error, loading } = useAnalysis(
    open && active.length > 0,
    () =>
      ctx.call(
        'iograph',
        ioGraphInput(
          active.map(({ g }) => g),
          interval,
          base,
        ),
      ) as Promise<number[][]>,
    [JSON.stringify(active), interval, base, ctx.nonce],
  )

  const dirty = JSON.stringify(graphs) !== JSON.stringify(applied)
  const update = (i: number, patch: Partial<IoGraphSpec>, apply = false) => {
    const next = graphs.map((g, j) => (j === i ? { ...g, ...patch } : g))
    setGraphs(next)
    if (apply) setApplied(next)
  }
  const replace = (next: IoGraphSpec[]) => {
    setGraphs(next)
    setApplied(next)
  }

  const series = active.map(({ g, slot }, k) => ({
    name: g.name || `Graph ${slot + 1}`,
    color: SERIES[slot]!,
    items: data?.[k] ?? [],
  }))
  const unitLabel = (() => {
    const units = new Set(active.map(({ g }) => IO_UNITS.find((u) => u.value === g.unit)?.label))
    return units.size === 1 ? [...units][0] : 'Value'
  })()

  return (
    <AnalysisDialog
      open={open}
      onClose={onClose}
      title='I/O Graphs'
      subtitle='Click the chart to go to the first packet in that interval'
      controls={
        <>
          <label className='inline-flex items-center gap-1.5 text-xs'>
            Interval
            <select className={fieldClass} value={interval} onChange={(e) => setIntervalMs(Number(e.target.value))}>
              {IO_INTERVALS.map((i) => (
                <option key={i.ms} value={i.ms}>
                  {i.label}
                </option>
              ))}
            </select>
          </label>
          <LimitToFilter filter={ctx.filter} checked={limit} onChange={setLimit} />
          <Segmented
            label='View'
            value={view}
            options={[
              ['chart', 'Chart'],
              ['table', 'Table'],
            ]}
            onChange={setView}
          />
        </>
      }
    >
      <div className='min-h-0 flex-1 rounded-md border bg-card p-2'>
        <LoadState loading={loading} error={error} label='Graphing…' />
        {!loading &&
          !error &&
          data &&
          active.length > 0 &&
          (view === 'chart' ? (
            <IoChart
              series={series}
              intervalMs={interval}
              unitLabel={unitLabel ?? 'Value'}
              onPick={async (seconds) => {
                const frame = (await ctx.call('frameAtTime', seconds, base)) as number | null
                if (frame != null) ctx.goToFrame(frame)
              }}
            />
          ) : (
            <IoTable series={series} intervalMs={interval} />
          ))}
        {active.length === 0 && <p className='text-sm text-muted-foreground'>Turn on a graph below.</p>}
      </div>

      <div className='overflow-auto rounded-md border'>
        <table className='min-w-full text-xs'>
          <thead className='bg-muted text-muted-foreground'>
            <tr>
              {['', 'Name', 'Display filter', 'Y axis', 'Y field', ''].map((h, i) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: static header
                <th key={i} scope='col' className='px-2 py-1 text-left font-medium'>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {graphs.map((g, i) => {
              const unit = IO_UNITS.find((u) => u.value === g.unit)
              return (
                // biome-ignore lint/suspicious/noArrayIndexKey: rows are edited in place by position
                <tr key={i} className='border-t'>
                  <td className='px-2 py-1'>
                    <label className='inline-flex items-center gap-1.5'>
                      <input
                        type='checkbox'
                        aria-label={`Show ${g.name || `graph ${i + 1}`}`}
                        className='size-3.5 accent-foreground'
                        checked={g.enabled}
                        onChange={(e) => update(i, { enabled: e.target.checked }, true)}
                      />
                      <span aria-hidden className='h-0.5 w-4 rounded-full' style={{ background: SERIES[i] }} />
                    </label>
                  </td>
                  <td className='px-2 py-1'>
                    <input
                      aria-label='Graph name'
                      className={cn(fieldClass, 'w-36')}
                      value={g.name}
                      onChange={(e) => update(i, { name: e.target.value })}
                      onKeyDown={(e) => e.key === 'Enter' && setApplied(graphs)}
                    />
                  </td>
                  <td className='px-2 py-1'>
                    <input
                      aria-label='Display filter'
                      placeholder='All packets'
                      spellCheck={false}
                      className={cn(fieldClass, 'w-72 font-mono')}
                      value={g.filter}
                      onChange={(e) => update(i, { filter: e.target.value })}
                      onKeyDown={(e) => e.key === 'Enter' && setApplied(graphs)}
                    />
                  </td>
                  <td className='px-2 py-1'>
                    <select
                      aria-label='Y axis'
                      className={fieldClass}
                      value={g.unit}
                      onChange={(e) => update(i, { unit: e.target.value as IoGraphSpec['unit'] }, true)}
                    >
                      {IO_UNITS.map((u) => (
                        <option key={u.value} value={u.value}>
                          {u.label}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td className='px-2 py-1'>
                    <input
                      aria-label='Y field'
                      placeholder={unit?.field ? 'e.g. tcp.len' : ''}
                      disabled={!unit?.field}
                      spellCheck={false}
                      className={cn(fieldClass, 'w-40 font-mono disabled:opacity-40')}
                      value={g.field}
                      onChange={(e) => update(i, { field: e.target.value })}
                      onKeyDown={(e) => e.key === 'Enter' && setApplied(graphs)}
                    />
                  </td>
                  <td className='px-1 py-1 text-right'>
                    <Button
                      size='icon-sm'
                      variant='ghost'
                      aria-label='Remove graph'
                      disabled={graphs.length === 1}
                      onClick={() => replace(graphs.filter((_, j) => j !== i))}
                    >
                      <Trash2 />
                    </Button>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      <div className='flex items-center gap-2'>
        <Button
          size='sm'
          variant='ghost'
          disabled={graphs.length >= MAX_GRAPHS}
          onClick={() => replace([...graphs, { name: '', filter: '', unit: 'packets', field: '', enabled: true }])}
        >
          <Plus /> Add graph
        </Button>
        <Button size='sm' variant={dirty ? 'default' : 'ghost'} disabled={!dirty} onClick={() => setApplied(graphs)}>
          Update graphs
        </Button>
        <span className='text-xs text-muted-foreground'>Press Enter in a field to update.</span>
      </div>
    </AnalysisDialog>
  )
}

interface Series {
  name: string
  color: string
  items: number[]
}

const formatTime = (s: number) => (s >= 100 ? s.toFixed(0) : s >= 10 ? s.toFixed(1) : s.toFixed(s % 1 ? 3 : 0))

function IoChart({
  series,
  intervalMs,
  unitLabel,
  onPick,
}: {
  series: Series[]
  intervalMs: number
  unitLabel: string
  onPick: (seconds: number) => void
}) {
  const ref = useRef<HTMLDivElement>(null)
  const [size, setSize] = useState({ width: 800, height: 300 })
  const [hover, setHover] = useState<number | null>(null)
  useEffect(() => {
    const el = ref.current
    if (!el) return
    const ro = new ResizeObserver(([e]) => e && setSize({ width: e.contentRect.width, height: e.contentRect.height }))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  const count = Math.max(1, ...series.map((s) => s.items.length))
  const max = Math.max(0, ...series.flatMap((s) => s.items))
  const ticks = niceTicks(max)
  const top = ticks[ticks.length - 1]!
  const pad = { left: 52, right: 12, top: 10, bottom: 28 }
  const w = Math.max(100, size.width - pad.left - pad.right)
  const h = Math.max(60, size.height - pad.top - pad.bottom - (series.length > 1 ? 22 : 0))
  const x = (i: number) => pad.left + (count > 1 ? (i / (count - 1)) * w : w / 2)
  const y = (v: number) => pad.top + h - (v / top) * h
  const seconds = (i: number) => (i * intervalMs) / 1000

  // At most ~2 points per pixel; keep each bucket's peak so spikes stay visible
  // biome-ignore lint/correctness/useExhaustiveDependencies: x and y follow from these
  const paths = useMemo(() => {
    const step = Math.max(1, Math.floor(count / (w * 2)))
    return series.map((s) => {
      let d = ''
      for (let i = 0; i < s.items.length; i += step) {
        let v = 0
        for (let j = i; j < Math.min(i + step, s.items.length); j++) v = Math.max(v, s.items[j] ?? 0)
        d += `${d ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`
      }
      return d
    })
  }, [series, count, w, h, top])

  // biome-ignore lint/correctness/useExhaustiveDependencies: seconds follows from intervalMs
  const xTicks = useMemo(() => {
    const total = seconds(count - 1)
    return niceTicks(total || 1, Math.max(2, Math.floor(w / 90))).filter((t) => t <= total + 1e-9)
  }, [count, intervalMs, w])

  const indexAt = (clientX: number) => {
    const rect = ref.current?.getBoundingClientRect()
    if (!rect) return null
    const i = Math.round(((clientX - rect.left - pad.left) / w) * (count - 1))
    return i < 0 || i >= count ? null : i
  }

  return (
    <div className='flex h-full min-h-56 flex-col'>
      {series.length > 1 && (
        <div className='mb-1 flex flex-wrap gap-3 px-1 text-xs text-muted-foreground'>
          {series.map((s) => (
            <span key={s.name} className='inline-flex items-center gap-1.5'>
              <span aria-hidden className='h-0.5 w-4 rounded-full' style={{ background: s.color }} />
              {s.name}
            </span>
          ))}
        </div>
      )}
      <div ref={ref} className='relative min-h-0 flex-1'>
        <svg
          width={size.width}
          height={size.height - (series.length > 1 ? 22 : 0)}
          role='img'
          aria-label={`I/O graph of ${series.map((s) => s.name).join(', ')}`}
          className='cursor-crosshair select-none'
          onPointerMove={(e) => setHover(indexAt(e.clientX))}
          onPointerLeave={() => setHover(null)}
          onClick={(e) => {
            const i = indexAt(e.clientX)
            if (i != null) onPick(seconds(i))
          }}
        >
          {ticks.map((t) => (
            <g key={t}>
              <line x1={pad.left} x2={pad.left + w} y1={y(t)} y2={y(t)} className='stroke-border' strokeWidth={1} />
              <text
                x={pad.left - 6}
                y={y(t)}
                dy='0.32em'
                textAnchor='end'
                className='fill-muted-foreground text-[10px]'
              >
                {compactNumber(t)}
              </text>
            </g>
          ))}
          {xTicks.map((t) => {
            const px = pad.left + (count > 1 ? (t / seconds(count - 1)) * w : w / 2)
            return (
              <text
                key={t}
                x={px}
                y={pad.top + h + 16}
                textAnchor='middle'
                className='fill-muted-foreground text-[10px]'
              >
                {formatTime(t)}s
              </text>
            )
          })}
          <text
            x={12}
            y={pad.top + h / 2}
            transform={`rotate(-90 12 ${pad.top + h / 2})`}
            textAnchor='middle'
            className='fill-muted-foreground text-[10px]'
          >
            {unitLabel} / {IO_INTERVALS.find((i) => i.ms === intervalMs)?.label ?? `${intervalMs} ms`}
          </text>
          {paths.map((d, k) => (
            <path
              key={series[k]!.name + k}
              d={d}
              fill='none'
              stroke={series[k]!.color}
              strokeWidth={2}
              strokeLinejoin='round'
              strokeLinecap='round'
            />
          ))}
          {hover != null && (
            <g>
              <line x1={x(hover)} x2={x(hover)} y1={pad.top} y2={pad.top + h} className='stroke-foreground/40' />
              {series.map((s, k) => (
                <circle
                  // biome-ignore lint/suspicious/noArrayIndexKey: one marker per series
                  key={k}
                  cx={x(hover)}
                  cy={y(s.items[hover] ?? 0)}
                  r={4}
                  fill={s.color}
                  className='stroke-card'
                  strokeWidth={2}
                />
              ))}
            </g>
          )}
        </svg>
        {hover != null && (
          <div
            className='pointer-events-none absolute z-10 rounded-md border bg-popover px-2 py-1.5 text-xs shadow-md'
            style={{
              left: Math.min(x(hover) + 10, size.width - 190),
              top: pad.top,
            }}
          >
            <div className='mb-0.5 text-muted-foreground'>
              {formatTime(seconds(hover))}s – {formatTime(seconds(hover + 1))}s
            </div>
            {series.map((s, k) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: one line per series
              <div key={k} className='flex items-center gap-1.5'>
                <span aria-hidden className='h-0.5 w-3 rounded-full' style={{ background: s.color }} />
                <span className='text-muted-foreground'>{s.name}</span>
                <span className='ml-auto pl-3 font-mono tabular-nums'>{(s.items[hover] ?? 0).toLocaleString()}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

function IoTable({ series, intervalMs }: { series: Series[]; intervalMs: number }) {
  const count = Math.max(0, ...series.map((s) => s.items.length))
  const rows = Math.min(count, 5000)
  return (
    <div className='h-full overflow-auto font-mono text-xs'>
      <table className='min-w-full'>
        <thead className='sticky top-0 bg-muted text-muted-foreground'>
          <tr>
            <th scope='col' className='px-2 py-1 text-right font-medium'>
              Interval start (s)
            </th>
            {series.map((s, k) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: one column per series
              <th key={k} scope='col' className='px-2 py-1 text-right font-medium'>
                {s.name}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {Array.from({ length: rows }, (_, i) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: intervals are positional
            <tr key={i} className='hover:bg-accent'>
              <td className='px-2 text-right tabular-nums'>{formatTime((i * intervalMs) / 1000)}</td>
              {series.map((s, k) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: one cell per series
                <td key={k} className='px-2 text-right tabular-nums'>
                  {(s.items[i] ?? 0).toLocaleString()}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {count > rows && <p className='px-2 py-2 text-muted-foreground'>Showing the first {rows} intervals.</p>}
    </div>
  )
}
