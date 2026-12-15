import { Plus, Trash2 } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Alert } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { type ColumnConfig, filterField, TIME_FORMATS, type TimeFormat } from '@/lib/packet-analysis'
import { AnalysisDialog } from './shared'

interface Props {
  open: boolean
  onClose: () => void
  config: ColumnConfig
  onApply: (config: ColumnConfig) => Promise<void>
}

const fieldClass = 'h-7 rounded-md border border-input bg-background px-2 text-xs'

/** View › Time Display Format and Edit › Preferences › Columns, in one window */
export default function ColumnsDialog({ open, onClose, config, onApply }: Props) {
  const [draft, setDraft] = useState(config)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    if (open) setDraft(config)
  }, [open, config])

  const apply = async () => {
    setError(null)
    setBusy(true)
    try {
      const custom = draft.custom
        .map((c) => ({ field: c.field.trim(), title: c.title.trim() || c.field.trim() }))
        .filter((c) => c.field)
      await onApply({ ...draft, custom })
      onClose()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AnalysisDialog
      open={open}
      onClose={onClose}
      title='Columns'
      subtitle='Time format and custom columns of the packet list'
      className='h-auto max-h-[85vh] max-w-2xl'
      footer={
        <>
          <Button
            size='sm'
            variant='ghost'
            className='mr-auto'
            onClick={() => setDraft({ time: 'relative', custom: [] })}
          >
            Reset to default
          </Button>
          <Button size='sm' disabled={busy} onClick={() => void apply()}>
            {busy ? 'Applying…' : 'Apply'}
          </Button>
        </>
      }
    >
      <Alert>{error}</Alert>
      <fieldset className='space-y-1.5'>
        <legend className='mb-1 text-xs font-medium'>Time display format</legend>
        {TIME_FORMATS.map((t) => (
          <label key={t.value} className='flex items-center gap-2 text-xs'>
            <input
              type='radio'
              name='time-format'
              className='accent-foreground'
              checked={draft.time === t.value}
              onChange={() => setDraft((d) => ({ ...d, time: t.value as TimeFormat }))}
            />
            {t.label}
          </label>
        ))}
      </fieldset>
      <div className='space-y-1.5'>
        <div className='text-xs font-medium'>Custom columns</div>
        <p className='text-xs text-muted-foreground'>
          Shown before Info. Use any field, e.g. <code className='font-mono'>http.host</code> or{' '}
          <code className='font-mono'>tcp.stream</code>, or right-click a field in the packet details and choose “Apply
          as Column”.
        </p>
        {draft.custom.map((c, i) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: edited in place by position
          <div key={i} className='flex items-center gap-2'>
            <input
              aria-label='Column title'
              placeholder='Title'
              className={`${fieldClass} w-40`}
              value={c.title}
              onChange={(e) =>
                setDraft((d) => ({
                  ...d,
                  custom: d.custom.map((x, j) => (j === i ? { ...x, title: e.target.value } : x)),
                }))
              }
            />
            <input
              aria-label='Field'
              placeholder='Field, e.g. http.host'
              spellCheck={false}
              className={`${fieldClass} flex-1 font-mono`}
              value={c.field}
              onChange={(e) =>
                setDraft((d) => ({
                  ...d,
                  custom: d.custom.map((x, j) =>
                    j === i ? { ...x, field: filterField(e.target.value) ?? e.target.value } : x,
                  ),
                }))
              }
            />
            <Button
              size='icon-sm'
              variant='ghost'
              aria-label='Remove column'
              onClick={() => setDraft((d) => ({ ...d, custom: d.custom.filter((_, j) => j !== i) }))}
            >
              <Trash2 />
            </Button>
          </div>
        ))}
        <Button
          size='sm'
          variant='ghost'
          onClick={() => setDraft((d) => ({ ...d, custom: [...d.custom, { title: '', field: '' }] }))}
        >
          <Plus /> Add column
        </Button>
      </div>
    </AnalysisDialog>
  )
}
