import { zipSync } from 'fflate'
import { Download } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Button } from '@/components/ui/button'
import { TabButton, TabGroup, TabPanel, TabPanels, Tabs } from '@/components/ui/tabs'
import { type ExportObject, type ExportObjectTap, formatBytes } from '@/lib/packet-analysis'
import { downloadBlob } from '@/lib/utils'
import { type AnalysisContext, AnalysisDialog, LoadState, RowButton, StatTable, useAnalysis } from './shared'

interface Props {
  ctx: AnalysisContext
  open: boolean
  onClose: () => void
}

const decodeBase64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))

/** A file name that is safe to save: the last path segment without its query, or a fallback */
export function objectFileName(o: Pick<ExportObject, 'filename' | 'pkt'>, used?: Set<string>): string {
  const base =
    o.filename
      .split(/[?#]/)[0]!
      .split(/[\\/]/)
      .filter(Boolean)
      .pop()
      ?.replace(/[^\w.\- ()]+/g, '_')
      .slice(0, 120) || `object-${o.pkt}`
  if (!used) return base
  let name = base
  for (let i = 2; used.has(name); i++) name = base.replace(/(\.[^.]*)?$/, (ext) => `-${i}${ext}`)
  used.add(name)
  return name
}

/** File › Export Objects */
export default function ExportObjectsDialog({ ctx, open, onClose }: Props) {
  const [tab, setTab] = useState(0)
  const [search, setSearch] = useState('')
  const [busy, setBusy] = useState<string | null>(null)
  const [saveError, setSaveError] = useState<string | null>(null)
  const { data, error, loading } = useAnalysis(
    open,
    async () => ((await ctx.call('exportObjects')) as ExportObjectTap[]).filter((t) => t.objects.length > 0),
    [ctx.nonce],
  )
  const q = search.trim().toLowerCase()
  const filtered = useMemo(
    () =>
      (data ?? []).map((t) => ({
        ...t,
        objects: q
          ? t.objects.filter((o) => `${o.hostname} ${o.type} ${o.filename}`.toLowerCase().includes(q))
          : t.objects,
      })),
    [data, q],
  )
  const current = filtered[tab]

  const fetchObject = async (o: ExportObject) => {
    const d = (await ctx.call('download', o._download)) as { file: string; mime: string; data: string }
    return { bytes: decodeBase64(d.data), mime: d.mime }
  }

  const save = async (o: ExportObject) => {
    setSaveError(null)
    setBusy(o._download)
    try {
      const { bytes, mime } = await fetchObject(o)
      downloadBlob(bytes, objectFileName(o), mime || 'application/octet-stream')
    } catch (e) {
      setSaveError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(null)
    }
  }

  const saveAll = async () => {
    if (!current) return
    setSaveError(null)
    setBusy('all')
    try {
      const files: Record<string, Uint8Array> = {}
      const used = new Set<string>()
      for (const o of current.objects) files[objectFileName(o, used)] = (await fetchObject(o)).bytes
      downloadBlob(zipSync(files, { level: 0 }), `${current.proto.toLowerCase()}-objects.zip`, 'application/zip')
    } catch (e) {
      setSaveError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(null)
    }
  }

  return (
    <AnalysisDialog
      open={open}
      onClose={onClose}
      title='Export Objects'
      subtitle='Files carried by HTTP, SMB, TFTP, IMF (email), DICOM and FTP data'
      controls={
        <input
          type='search'
          aria-label='Filter objects'
          placeholder='Text filter'
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className='h-7 w-48 rounded-md border border-input bg-background px-2 text-xs'
        />
      }
      footer={
        <>
          {saveError && <span className='mr-auto text-xs text-destructive'>{saveError}</span>}
          <Button
            size='sm'
            variant='ghost'
            disabled={!current?.objects.length || busy != null}
            onClick={() => void saveAll()}
          >
            <Download /> {busy === 'all' ? 'Saving…' : `Save all ${current?.proto ?? ''} as .zip`}
          </Button>
        </>
      }
    >
      <LoadState loading={loading} error={error} label='Looking for objects…' />
      {data && data.length === 0 && (
        <p className='text-sm text-muted-foreground'>No exportable objects in this capture.</p>
      )}
      {data && data.length > 0 && (
        <TabGroup selectedIndex={tab} onChange={setTab} className='flex min-h-0 flex-1 flex-col gap-2'>
          <Tabs className='self-start'>
            {filtered.map((t) => (
              <TabButton key={t.tap}>
                {t.proto} <span className='ml-1 tabular-nums opacity-60'>{t.objects.length}</span>
              </TabButton>
            ))}
          </Tabs>
          <TabPanels className='flex min-h-0 flex-1 flex-col'>
            {filtered.map((t) => (
              <TabPanel key={t.tap} className='flex min-h-0 flex-1 flex-col'>
                <StatTable
                  rows={t.objects}
                  rowKey={(o) => o._download}
                  initialSort={{ key: 'pkt', desc: false }}
                  columns={[
                    {
                      key: 'pkt',
                      header: 'Packet',
                      value: (o) => o.pkt,
                      numeric: true,
                      render: (o) => (
                        <RowButton onClick={() => ctx.goToFrame(o.pkt)} title='Go to packet'>
                          {o.pkt}
                        </RowButton>
                      ),
                    },
                    { key: 'host', header: 'Hostname', value: (o) => o.hostname },
                    { key: 'type', header: 'Content Type', value: (o) => o.type },
                    {
                      key: 'len',
                      header: 'Size',
                      value: (o) => o.len,
                      numeric: true,
                      render: (o) => <span title={`${o.len.toLocaleString()} bytes`}>{formatBytes(o.len)}</span>,
                    },
                    {
                      key: 'file',
                      header: 'Filename',
                      value: (o) => o.filename,
                      render: (o) => (
                        <span className='block max-w-[28rem] truncate' title={o.filename}>
                          {o.filename}
                        </span>
                      ),
                    },
                  ]}
                  actions={(o) => (
                    <RowButton onClick={() => void save(o)} title={`Save as ${objectFileName(o)}`}>
                      {busy === o._download ? 'Saving…' : 'Save'}
                    </RowButton>
                  )}
                  empty='No objects match the text filter.'
                />
              </TabPanel>
            ))}
          </TabPanels>
        </TabGroup>
      )}
    </AnalysisDialog>
  )
}
