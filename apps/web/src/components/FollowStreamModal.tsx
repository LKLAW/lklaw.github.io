import { Dialog, DialogBackdrop, DialogPanel, DialogTitle } from '@headlessui/react'
import { Download, Filter } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Alert } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { CopyButton } from '@/components/ui/copy-button'
import { Segmented } from '@/components/ui/segmented'
import { Spinner } from '@/components/ui/spinner'
import { useToolState } from '@/hooks/useToolState'
import {
  chunksInDirection,
  concatChunks,
  type FollowCandidate,
  type FollowDirection,
  type FollowFormat,
  type FollowResult,
  formatChunks,
  type StreamChunk,
  streamChunks,
  streamFileName,
} from '@/lib/follow-stream'
import { cn, downloadBlob } from '@/lib/utils'

/** Rendering more than this freezes the page; copy and save still cover the whole stream. */
const MAX_RENDERED_BYTES = 512 * 1024

interface FollowStreamModalProps {
  candidate: FollowCandidate | null
  result: FollowResult | null
  loading: boolean
  error: string | null
  onClose: () => void
  /** Show only this stream in the packet list */
  onFilter: (filter: string) => void
  /** Select a packet in the packet list */
  onSelectFrame: (frame: number) => void
}

const FORMATS: [FollowFormat, string][] = [
  ['ascii', 'ASCII'],
  ['utf8', 'UTF-8'],
  ['hex', 'Hex dump'],
  ['raw', 'Raw'],
]

function FollowStreamModal({
  candidate,
  result,
  loading,
  error,
  onClose,
  onFilter,
  onSelectFrame,
}: FollowStreamModalProps) {
  const [direction, setDirection] = useState<FollowDirection>('both')
  const [format, setFormat] = useToolState<FollowFormat>('pd:followFormat', 'ascii')

  const chunks = useMemo(() => (result ? streamChunks(result) : []), [result])
  const selected = useMemo(() => chunksInDirection(chunks, direction), [chunks, direction])

  // Only the chunks that fit the rendering budget are formatted for display
  const rendered = useMemo(() => {
    let used = 0
    const shown: StreamChunk[] = []
    for (const c of selected) {
      if (used >= MAX_RENDERED_BYTES) break
      shown.push(c)
      used += c.bytes.length
    }
    return { chunks: shown, text: formatChunks(shown, format), truncated: shown.length < selected.length }
  }, [selected, format])

  const directions: [FollowDirection, string][] = result
    ? [
        ['both', 'Entire conversation'],
        ['client', `${result.chost}:${result.cport} → ${result.shost}:${result.sport}`],
        ['server', `${result.shost}:${result.sport} → ${result.chost}:${result.cport}`],
      ]
    : [['both', 'Entire conversation']]

  // Counted from the payloads: sharkd's cbytes/sbytes are labelled the other way round
  const bytes = useMemo(() => {
    const sent = { client: 0, server: 0 }
    for (const c of chunks) sent[c.fromServer ? 'server' : 'client'] += c.bytes.length
    return sent
  }, [chunks])

  return (
    <Dialog open={candidate != null} onClose={onClose} className='relative z-50'>
      <DialogBackdrop
        transition
        className='fixed inset-0 bg-black/40 backdrop-blur-[2px] transition-opacity duration-150 data-closed:opacity-0'
      />
      <div className='fixed inset-0 flex items-center justify-center p-4'>
        <DialogPanel
          transition
          className='flex h-[85vh] w-full max-w-5xl flex-col gap-3 rounded-xl border bg-popover p-5 text-popover-foreground shadow-2xl transition duration-150 data-closed:scale-[0.98] data-closed:opacity-0'
        >
          <div className='flex flex-wrap items-baseline gap-x-3 gap-y-1'>
            <DialogTitle className='text-sm font-semibold'>Follow {candidate?.proto} stream</DialogTitle>
            <span className='font-mono text-xs text-muted-foreground'>{candidate?.filter}</span>
          </div>

          <Alert>{error}</Alert>

          {result != null && (
            <p className='text-xs text-muted-foreground'>
              {chunks.length.toLocaleString()} {chunks.length === 1 ? 'payload' : 'payloads'},{' '}
              {(bytes.client + bytes.server).toLocaleString()} bytes:{' '}
              <span className='text-client'>
                client {result.chost}:{result.cport} sent {bytes.client.toLocaleString()}
              </span>
              ,{' '}
              <span className='text-server'>
                server {result.shost}:{result.sport} sent {bytes.server.toLocaleString()}
              </span>
              . Click a block to select its packet.
            </p>
          )}

          <div className='flex flex-wrap items-center gap-2'>
            <Segmented label='Direction' value={direction} options={directions} onChange={setDirection} />
            <Segmented label='Show data as' value={format} options={FORMATS} onChange={setFormat} />
          </div>

          <div className='min-h-0 flex-1 overflow-auto rounded-md border bg-card p-2 font-mono text-xs'>
            {loading ? (
              <Spinner className='size-4' label='Following stream…' />
            ) : result != null && selected.length === 0 ? (
              <p className='text-muted-foreground'>No payload in this direction.</p>
            ) : (
              rendered.chunks.map((c, i) => (
                <button
                  key={`${c.frame}-${i}`}
                  type='button'
                  title={`Packet ${c.frame}`}
                  onClick={() => onSelectFrame(c.frame)}
                  className={cn(
                    'block w-full cursor-pointer rounded-sm px-1 text-left break-all whitespace-pre-wrap hover:ring-1 hover:ring-ring',
                    format === 'hex' && 'break-normal whitespace-pre',
                    c.fromServer ? 'bg-server/10 text-server' : 'bg-client/10 text-client',
                    c.fromServer && format === 'hex' && 'pl-8',
                  )}
                >
                  {rendered.text[i]}
                </button>
              ))
            )}
            {rendered.truncated && (
              <p className='mt-2 text-muted-foreground'>
                Showing the first {(MAX_RENDERED_BYTES / 1024).toLocaleString()} KiB. Copy or save to get the rest.
              </p>
            )}
          </div>

          <div className='flex flex-wrap items-center justify-end gap-2'>
            <Button
              size='sm'
              variant='ghost'
              className='mr-auto'
              disabled={candidate == null}
              onClick={() => candidate && onFilter(candidate.filter)}
            >
              <Filter /> Show only this stream
            </Button>
            <CopyButton
              variant='ghost'
              disabled={selected.length === 0}
              value={() => formatChunks(selected, format).join(format === 'hex' || format === 'raw' ? '\n' : '')}
            />
            <Button
              size='sm'
              variant='ghost'
              disabled={selected.length === 0 || candidate == null}
              onClick={() => candidate && downloadBlob(concatChunks(selected), streamFileName(candidate, direction))}
            >
              <Download /> Save raw bytes
            </Button>
            <Button size='sm' variant='outline' onClick={onClose}>
              Close
            </Button>
          </div>
        </DialogPanel>
      </div>
    </Dialog>
  )
}

export default FollowStreamModal
