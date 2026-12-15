import {
  Dialog,
  DialogBackdrop,
  DialogPanel,
  DialogTitle,
  MenuItem as HeadlessMenuItem,
  Menu,
  MenuButton,
  MenuItems,
} from '@headlessui/react'
import { ArrowDown, ArrowUp, ChevronDown } from 'lucide-react'
import { type ReactNode, useEffect, useMemo, useRef, useState } from 'react'
import { Alert } from '@/components/ui/alert'
import { Button, buttonClass } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import type { FilterMode } from '@/lib/packet-analysis'
import { cn } from '@/lib/utils'
import type { WiregasmClient } from '@/lib/wiregasm-client'

/** What every analysis window can do back in the Packet Dissector */
export interface AnalysisContext {
  call: WiregasmClient['call']
  /** The display filter applied to the packet list */
  filter: string
  /** Changes the packet list's display filter (and applies it) */
  applyFilter: (filter: string, mode?: FilterMode) => void
  /** Selects a packet and scrolls the packet list to it */
  goToFrame: (frame: number) => void
  /** Opens Follow Stream */
  follow: (candidate: { proto: string; filter: string }) => void
  /** Bumped when the capture is reloaded, so open windows refetch */
  nonce: number
}

interface AnalysisDialogProps {
  open: boolean
  onClose: () => void
  title: string
  subtitle?: ReactNode
  /** Controls in the header row, on the right */
  controls?: ReactNode
  /** Footer buttons, left of Close */
  footer?: ReactNode
  children: ReactNode
  className?: string
}

/** A large window for the Statistics / Analyze views, styled like the other Packet Dissector dialogs */
export function AnalysisDialog({
  open,
  onClose,
  title,
  subtitle,
  controls,
  footer,
  children,
  className,
}: AnalysisDialogProps) {
  return (
    <Dialog open={open} onClose={onClose} className='relative z-50'>
      <DialogBackdrop
        transition
        className='fixed inset-0 bg-black/40 backdrop-blur-[2px] transition-opacity duration-150 data-closed:opacity-0'
      />
      <div className='fixed inset-0 flex items-center justify-center p-4'>
        <DialogPanel
          transition
          className={cn(
            'flex h-[85vh] w-full max-w-6xl flex-col gap-3 rounded-xl border bg-popover p-5 text-popover-foreground shadow-2xl transition duration-150 data-closed:scale-[0.98] data-closed:opacity-0',
            className,
          )}
        >
          <div className='flex flex-wrap items-center gap-x-3 gap-y-2'>
            <DialogTitle className='text-sm font-semibold'>{title}</DialogTitle>
            {subtitle && <span className='text-xs text-muted-foreground'>{subtitle}</span>}
            <div className='ml-auto flex flex-wrap items-center gap-2'>{controls}</div>
          </div>
          {children}
          <div className='flex flex-wrap items-center justify-end gap-2'>
            {footer}
            <Button size='sm' variant='outline' onClick={onClose}>
              Close
            </Button>
          </div>
        </DialogPanel>
      </div>
    </Dialog>
  )
}

/** Runs a worker request while the window is open; refetches when deps change */
export function useAnalysis<T>(open: boolean, load: () => Promise<T>, deps: unknown[]) {
  const [state, setState] = useState<{ data: T | null; error: string | null; loading: boolean }>({
    data: null,
    error: null,
    loading: false,
  })
  // biome-ignore lint/correctness/useExhaustiveDependencies: callers list what the request depends on
  useEffect(() => {
    if (!open) return
    let cancelled = false
    setState((s) => ({ ...s, loading: true, error: null }))
    load().then(
      (data) => !cancelled && setState({ data, error: null, loading: false }),
      (e: unknown) =>
        !cancelled && setState({ data: null, error: e instanceof Error ? e.message : String(e), loading: false }),
    )
    return () => {
      cancelled = true
    }
  }, [open, ...deps])
  return state
}

export function LoadState({ loading, error, label }: { loading: boolean; error: string | null; label: string }) {
  if (error) return <Alert>{error}</Alert>
  if (loading) return <Spinner className='size-4' label={label} />
  return null
}

export interface StatColumn<T> {
  key: string
  header: string
  /** Sort key; also the cell text unless render is given */
  value: (row: T) => string | number
  render?: (row: T) => ReactNode
  numeric?: boolean
  title?: string
}

interface StatTableProps<T> {
  columns: StatColumn<T>[]
  rows: T[]
  rowKey: (row: T, index: number) => string
  /** Buttons in a last column */
  actions?: (row: T) => ReactNode
  onRowDoubleClick?: (row: T) => void
  initialSort?: { key: string; desc: boolean }
  empty?: string
  className?: string
}

const MAX_ROWS = 5000

/** A dense sortable table for statistics; click a header to sort */
export function StatTable<T>({
  columns,
  rows,
  rowKey,
  actions,
  onRowDoubleClick,
  initialSort,
  empty = 'Nothing to show.',
  className,
}: StatTableProps<T>) {
  const [sort, setSort] = useState(initialSort ?? null)
  const sorted = useMemo(() => {
    const col = sort && columns.find((c) => c.key === sort.key)
    if (!col || !sort) return rows
    const dir = sort.desc ? -1 : 1
    return [...rows].sort((a, b) => {
      const x = col.value(a)
      const y = col.value(b)
      return (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y))) * dir
    })
  }, [rows, columns, sort])
  const shown = sorted.slice(0, MAX_ROWS)

  return (
    <div className={cn('min-h-0 flex-1 overflow-auto rounded-md border bg-card font-mono text-xs', className)}>
      <table className='min-w-full'>
        <thead className='sticky top-0 z-10 bg-muted text-muted-foreground'>
          <tr>
            {columns.map((c) => (
              <th
                key={c.key}
                scope='col'
                aria-sort={sort?.key === c.key ? (sort.desc ? 'descending' : 'ascending') : undefined}
                className={cn(
                  'border-b px-2 py-1.5 font-medium whitespace-nowrap',
                  c.numeric ? 'text-right' : 'text-left',
                )}
                title={c.title}
              >
                <button
                  type='button'
                  className='inline-flex items-center gap-1 hover:text-foreground'
                  onClick={() =>
                    setSort((s) =>
                      s?.key === c.key ? { key: c.key, desc: !s.desc } : { key: c.key, desc: !!c.numeric },
                    )
                  }
                >
                  {c.header}
                  {sort?.key === c.key &&
                    (sort.desc ? <ArrowDown className='size-3' /> : <ArrowUp className='size-3' />)}
                </button>
              </th>
            ))}
            {actions && (
              <th scope='col' className='sticky right-0 border-b bg-muted px-2 py-1.5'>
                <span className='sr-only'>Actions</span>
              </th>
            )}
          </tr>
        </thead>
        <tbody className='whitespace-nowrap'>
          {shown.map((row, i) => (
            <tr
              key={rowKey(row, i)}
              className='group h-6 hover:bg-accent'
              onDoubleClick={onRowDoubleClick ? () => onRowDoubleClick(row) : undefined}
            >
              {columns.map((c) => (
                <td key={c.key} className={cn('px-2', c.numeric && 'text-right tabular-nums')}>
                  {c.render ? c.render(row) : c.value(row)}
                </td>
              ))}
              {actions && (
                <td className='sticky right-0 bg-card px-1 text-right shadow-[-6px_0_6px_-6px_rgb(0_0_0/0.25)] group-hover:bg-accent'>
                  {actions(row)}
                </td>
              )}
            </tr>
          ))}
          {rows.length === 0 && (
            <tr>
              <td colSpan={columns.length + (actions ? 1 : 0)} className='px-2 py-3 text-muted-foreground'>
                {empty}
              </td>
            </tr>
          )}
        </tbody>
      </table>
      {rows.length > MAX_ROWS && (
        <p className='px-2 py-2 text-muted-foreground'>
          Showing the first {MAX_ROWS.toLocaleString()} of {rows.length.toLocaleString()} rows (in the current sort
          order).
        </p>
      )}
    </div>
  )
}

/** A small text button for table rows */
export function RowButton({ children, onClick, title }: { children: ReactNode; onClick: () => void; title?: string }) {
  return (
    <button
      type='button'
      title={title}
      onClick={onClick}
      className='rounded-sm px-1.5 py-0.5 font-sans text-[11px] text-muted-foreground hover:bg-background hover:text-foreground'
    >
      {children}
    </button>
  )
}

export interface MenuItem {
  label: string
  onSelect: () => void
  disabled?: boolean
}

/** A right-click menu at the pointer; Escape or a click elsewhere closes it */
export function ContextMenu({
  at,
  items,
  onClose,
}: {
  at: { x: number; y: number } | null
  items: (MenuItem | 'separator')[]
  onClose: () => void
}) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!at) return
    const close = (e: Event) => {
      if (e instanceof KeyboardEvent ? e.key === 'Escape' : !ref.current?.contains(e.target as Node)) onClose()
    }
    window.addEventListener('pointerdown', close)
    window.addEventListener('keydown', close)
    window.addEventListener('blur', onClose)
    ref.current?.querySelector<HTMLButtonElement>('button:not([disabled])')?.focus()
    return () => {
      window.removeEventListener('pointerdown', close)
      window.removeEventListener('keydown', close)
      window.removeEventListener('blur', onClose)
    }
  }, [at, onClose])
  if (!at) return null
  // Keep the menu on screen
  const left = Math.min(at.x, window.innerWidth - 240)
  const top = Math.min(at.y, window.innerHeight - items.length * 26 - 12)
  return (
    <div
      ref={ref}
      role='menu'
      style={{ left, top }}
      className='fixed z-50 min-w-52 rounded-md border bg-popover p-1 text-xs text-popover-foreground shadow-lg'
    >
      {items.map((item, i) =>
        item === 'separator' ? (
          <div key={i} role='separator' className='my-1 border-t' />
        ) : (
          <button
            key={item.label}
            type='button'
            role='menuitem'
            disabled={item.disabled}
            onClick={() => {
              item.onSelect()
              onClose()
            }}
            className='block w-full rounded-sm px-2 py-1 text-left outline-none hover:bg-accent focus-visible:bg-accent disabled:opacity-40'
          >
            {item.label}
          </button>
        ),
      )}
    </div>
  )
}

/** The "Limit to display filter" toggle Wireshark's statistics windows have */
export function LimitToFilter({
  filter,
  checked,
  onChange,
}: {
  filter: string
  checked: boolean
  onChange: (v: boolean) => void
}) {
  return (
    <label
      className={cn('inline-flex items-center gap-1.5 text-xs', !filter && 'opacity-50')}
      title={filter ? `Only packets matching: ${filter}` : 'No display filter is applied'}
    >
      <input
        type='checkbox'
        className='size-3.5 accent-foreground'
        checked={checked && !!filter}
        disabled={!filter}
        onChange={(e) => onChange(e.target.checked)}
      />
      Limit to display filter
    </label>
  )
}

/** A toolbar dropdown (Statistics ▾ etc.) */
export function ToolbarMenu({
  label,
  icon,
  items,
  disabled,
}: {
  label: string
  icon?: ReactNode
  items: MenuItem[]
  disabled?: boolean
}) {
  return (
    <Menu>
      <MenuButton className={buttonClass('ghost', 'sm')} disabled={disabled}>
        {icon} {label} <ChevronDown className='opacity-60' />
      </MenuButton>
      <MenuItems
        anchor='bottom start'
        transition
        className='z-40 mt-1 min-w-48 rounded-md border bg-popover p-1 text-xs text-popover-foreground shadow-lg outline-none transition duration-100 data-closed:opacity-0'
      >
        {items.map((item) => (
          <HeadlessMenuItem key={item.label} disabled={item.disabled}>
            <button
              type='button'
              onClick={item.onSelect}
              className='block w-full rounded-sm px-2 py-1 text-left data-disabled:opacity-40 data-focus:bg-accent'
            >
              {item.label}
            </button>
          </HeadlessMenuItem>
        ))}
      </MenuItems>
    </Menu>
  )
}
