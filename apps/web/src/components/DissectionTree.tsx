import { ChevronRight, CornerDownRight, Dot } from 'lucide-react'
import { useEffect, useState } from 'react'
import { cn } from '@/lib/utils'

interface DissectionNode {
  label: string
  tree?: DissectionNode[]
  length: number
  data_source_idx: number
  start: number
  /** Display filter matching this field, e.g. `tcp.port == 80` */
  filter?: string
  /** "framenum" for references to another packet ([Response in: 6]) */
  type?: string
  fnum?: number
}

/** Actions the packet details offer on a field */
interface DissectionActions {
  /** Right-click on a field (with the field's node) */
  onFieldMenu?: (node: DissectionNode, at: { x: number; y: number }) => void
  /** Follow a reference to another packet */
  onGoToFrame?: (frame: number) => void
}

interface DissectionSelection {
  id: string
  idx: number
  start: number
  length: number
}

export const NO_SELECTION: DissectionSelection = { id: '', idx: 0, start: 0, length: 0 }

interface DissectionSubTreeProps extends DissectionActions {
  id: string
  node: DissectionNode
  select: (selection: DissectionSelection) => void
  selected: string
}

function DissectionSubTree({ id, node, select, selected, onFieldMenu, onGoToFrame }: DissectionSubTreeProps) {
  const frameRef = node.type === 'framenum' && node.fnum ? node.fnum : null
  const [open, setOpen] = useState(false)
  const hasChildren = !!node.tree?.length
  const containsSelection = selected.startsWith(`${id}-`)

  // Reveal the field picked from the hex dump
  useEffect(() => {
    if (containsSelection) setOpen(true)
  }, [containsSelection])

  const setExpanded = (next: boolean) => {
    if (!next && containsSelection) select(NO_SELECTION)
    setOpen(next)
  }

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (!hasChildren) return
    if (e.key === 'ArrowRight' && !open) setExpanded(true)
    else if (e.key === 'ArrowLeft' && open) setExpanded(false)
    else return
    e.preventDefault()
  }

  return (
    <>
      <div
        className={cn(
          'flex w-full items-center rounded-sm',
          id === selected ? 'bg-primary text-primary-foreground' : 'hover:bg-accent',
        )}
      >
        {hasChildren ? (
          <ChevronRight
            aria-hidden='true'
            onClick={() => setExpanded(!open)}
            className={cn('size-4 shrink-0 cursor-pointer opacity-60 transition-transform', open && 'rotate-90')}
          />
        ) : (
          <Dot aria-hidden='true' className='size-4 shrink-0 opacity-40' />
        )}
        <button
          type='button'
          aria-expanded={hasChildren ? open : undefined}
          onClick={() => {
            if (node.length > 0) select({ id, idx: node.data_source_idx, start: node.start, length: node.length })
            else if (hasChildren) setExpanded(!open)
          }}
          onDoubleClick={() => {
            if (frameRef && onGoToFrame) onGoToFrame(frameRef)
            else if (hasChildren) setExpanded(!open)
          }}
          onContextMenu={(e) => {
            if (!onFieldMenu) return
            e.preventDefault()
            onFieldMenu(node, { x: e.clientX, y: e.clientY })
          }}
          onKeyDown={(e) => {
            // Shift+F10 or the context-menu key open the field menu from the keyboard
            if (onFieldMenu && (e.key === 'ContextMenu' || (e.key === 'F10' && e.shiftKey))) {
              e.preventDefault()
              const r = e.currentTarget.getBoundingClientRect()
              onFieldMenu(node, { x: r.left + 24, y: r.bottom })
              return
            }
            onKeyDown(e)
          }}
          className='ml-1 w-full cursor-default py-0.5 text-left outline-none focus-visible:ring-2 focus-visible:ring-ring'
        >
          {node.label}
        </button>
        {frameRef && onGoToFrame && (
          <button
            type='button'
            title={`Go to packet ${frameRef}`}
            aria-label={`Go to packet ${frameRef}`}
            onClick={() => onGoToFrame(frameRef)}
            className='mr-1 shrink-0 rounded-sm px-1 opacity-60 hover:bg-background hover:opacity-100'
          >
            <CornerDownRight className='size-3.5' />
          </button>
        )}
      </div>
      {hasChildren && open && (
        <DissectionTree
          id={id}
          tree={node.tree!}
          select={select}
          selected={selected}
          onFieldMenu={onFieldMenu}
          onGoToFrame={onGoToFrame}
        />
      )}
    </>
  )
}

interface DissectionTreeProps extends DissectionActions {
  id: string
  tree: DissectionNode[]
  select?: (selection: DissectionSelection) => void
  root?: boolean
  selected?: string
}

function DissectionTree({
  id,
  tree,
  select = () => {},
  root = false,
  selected = '',
  onFieldMenu,
  onGoToFrame,
}: DissectionTreeProps) {
  return (
    <ul className={cn(!root && 'ml-2 border-l pl-2')}>
      {tree.map((n, i) => (
        <li key={`${id}-${i}`}>
          <DissectionSubTree
            id={`${id}-${i}`}
            node={n}
            select={select}
            selected={selected}
            onFieldMenu={onFieldMenu}
            onGoToFrame={onGoToFrame}
          />
        </li>
      ))}
    </ul>
  )
}

export default DissectionTree
export type { DissectionNode, DissectionSelection }
