import { useEffect, useId, useRef, useState } from 'react'
import { Input } from '@/components/ui/input'
import { applyCompletion, completionToken } from '@/lib/packet-analysis'
import { cn } from '@/lib/utils'

interface Completion {
  field: string
  name: string
}

interface Props {
  value: string
  onChange: (value: string) => void
  /** Enter with no suggestion picked */
  onApply: () => void
  complete: (prefix: string) => Promise<Completion[]>
  invalid: boolean
  describedBy?: string
  placeholder?: string
}

/** The display filter box, with field-name completion like Wireshark's (↑/↓, Tab or Enter to pick) */
export default function DisplayFilterInput({
  value,
  onChange,
  onApply,
  complete,
  invalid,
  describedBy,
  placeholder,
}: Props) {
  const ref = useRef<HTMLInputElement>(null)
  const listId = useId()
  const [items, setItems] = useState<Completion[]>([])
  const [active, setActive] = useState(-1)
  const [cursor, setCursor] = useState(0)
  const [focused, setFocused] = useState(false)
  const [dismissed, setDismissed] = useState(false)

  const token = completionToken(value, cursor)
  const prefix = token && token.token.length >= 2 ? token.token : ''

  useEffect(() => {
    if (!prefix || !focused) {
      setItems([])
      return
    }
    let cancelled = false
    const t = setTimeout(() => {
      complete(prefix).then(
        (res) => {
          if (cancelled) return
          // Nothing to offer when the token is already a complete field and the only match
          setItems(res.length === 1 && res[0]!.field === prefix ? [] : res)
          setActive(-1)
        },
        () => !cancelled && setItems([]),
      )
    }, 80)
    return () => {
      cancelled = true
      clearTimeout(t)
    }
  }, [prefix, focused, complete])

  const open = focused && !dismissed && items.length > 0

  const pick = (c: Completion) => {
    const next = applyCompletion(value, cursor, c.field)
    onChange(next.text)
    setItems([])
    requestAnimationFrame(() => {
      ref.current?.setSelectionRange(next.cursor, next.cursor)
      setCursor(next.cursor)
    })
  }

  return (
    <div className='relative min-w-0 flex-1'>
      <Input
        ref={ref}
        type='text'
        name='filter'
        role='combobox'
        aria-label='Display filter'
        aria-expanded={open}
        aria-controls={listId}
        aria-autocomplete='list'
        aria-activedescendant={open && active >= 0 ? `${listId}-${active}` : undefined}
        aria-invalid={invalid}
        aria-describedby={describedBy}
        className={cn(
          'h-8 font-mono',
          invalid && 'border-destructive focus:border-destructive focus:ring-destructive/25',
        )}
        placeholder={placeholder}
        value={value}
        autoComplete='off'
        spellCheck={false}
        onFocus={() => setFocused(true)}
        onBlur={() => setTimeout(() => setFocused(false), 120)}
        onSelect={(e) => setCursor(e.currentTarget.selectionStart ?? e.currentTarget.value.length)}
        onChange={(e) => {
          setDismissed(false)
          setCursor(e.target.selectionStart ?? e.target.value.length)
          onChange(e.target.value)
        }}
        onKeyDown={(e) => {
          if (open && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
            e.preventDefault()
            const step = e.key === 'ArrowDown' ? 1 : -1
            setActive((a) => (a + step + items.length) % items.length)
          } else if (open && (e.key === 'Tab' || (e.key === 'Enter' && active >= 0))) {
            e.preventDefault()
            pick(items[Math.max(active, 0)]!)
          } else if (open && e.key === 'Escape') {
            e.preventDefault()
            setDismissed(true)
          } else if (e.key === 'Enter') {
            setDismissed(true)
            onApply()
          }
        }}
      />
      {open && (
        <div
          id={listId}
          role='listbox'
          aria-label='Field suggestions'
          className='absolute inset-x-0 top-full z-30 mt-1 max-h-72 overflow-auto rounded-md border bg-popover p-1 text-xs shadow-lg'
        >
          {items.map((c, i) => (
            // biome-ignore lint/a11y/useKeyWithClickEvents: keyboard selection is handled on the input (combobox)
            <div
              key={c.field}
              id={`${listId}-${i}`}
              role='option'
              tabIndex={-1}
              aria-selected={i === active}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => pick(c)}
              className={cn(
                'flex cursor-default items-baseline gap-3 rounded-sm px-2 py-0.5',
                i === active ? 'bg-accent' : 'hover:bg-accent',
              )}
            >
              <span className='font-mono'>{c.field}</span>
              {c.name && <span className='truncate text-muted-foreground'>{c.name}</span>}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
