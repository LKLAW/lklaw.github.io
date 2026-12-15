import { useEffect, useState } from 'react'
import { TabButton, TabGroup, TabPanel, TabPanels, Tabs } from '@/components/ui/tabs'
import {
  CONVERSATION_PROTOCOLS,
  type Conversation,
  type ConvTap,
  conversationFollow,
  type Endpoint,
  formatBytes,
  formatSeconds,
} from '@/lib/packet-analysis'
import {
  type AnalysisContext,
  AnalysisDialog,
  LimitToFilter,
  LoadState,
  RowButton,
  type StatColumn,
  StatTable,
  useAnalysis,
} from './shared'

interface Props {
  ctx: AnalysisContext
  kind: 'conv' | 'endpt' | null
  onClose: () => void
}

const bytes = (n: number) => <span title={`${n.toLocaleString()} bytes`}>{formatBytes(n)}</span>

const convColumns = (ports: boolean): StatColumn<Conversation>[] => [
  { key: 'a', header: 'Address A', value: (c) => c.saddr },
  ...(ports
    ? [{ key: 'pa', header: 'Port A', value: (c: Conversation) => Number(c.sport) || c.sport, numeric: true }]
    : []),
  { key: 'b', header: 'Address B', value: (c) => c.daddr },
  ...(ports
    ? [{ key: 'pb', header: 'Port B', value: (c: Conversation) => Number(c.dport) || c.dport, numeric: true }]
    : []),
  { key: 'packets', header: 'Packets', value: (c) => c.txf + c.rxf, numeric: true },
  { key: 'bytes', header: 'Bytes', value: (c) => c.txb + c.rxb, render: (c) => bytes(c.txb + c.rxb), numeric: true },
  { key: 'pab', header: 'Packets A → B', value: (c) => c.txf, numeric: true },
  { key: 'bab', header: 'Bytes A → B', value: (c) => c.txb, render: (c) => bytes(c.txb), numeric: true },
  { key: 'pba', header: 'Packets B → A', value: (c) => c.rxf, numeric: true },
  { key: 'bba', header: 'Bytes B → A', value: (c) => c.rxb, render: (c) => bytes(c.rxb), numeric: true },
  {
    key: 'start',
    header: 'Rel Start',
    value: (c) => c.start,
    render: (c) => formatSeconds(c.start),
    numeric: true,
    title: 'Seconds since the first packet',
  },
  {
    key: 'duration',
    header: 'Duration',
    value: (c) => c.stop - c.start,
    render: (c) => formatSeconds(c.stop - c.start),
    numeric: true,
    title: 'Seconds',
  },
]

const endpointColumns = (ports: boolean): StatColumn<Endpoint>[] => [
  { key: 'host', header: 'Address', value: (e) => e.host },
  ...(ports ? [{ key: 'port', header: 'Port', value: (e: Endpoint) => Number(e.port) || e.port, numeric: true }] : []),
  { key: 'packets', header: 'Packets', value: (e) => e.txf + e.rxf, numeric: true },
  { key: 'bytes', header: 'Bytes', value: (e) => e.txb + e.rxb, render: (e) => bytes(e.txb + e.rxb), numeric: true },
  { key: 'txp', header: 'Tx Packets', value: (e) => e.txf, numeric: true },
  { key: 'txb', header: 'Tx Bytes', value: (e) => e.txb, render: (e) => bytes(e.txb), numeric: true },
  { key: 'rxp', header: 'Rx Packets', value: (e) => e.rxf, numeric: true },
  { key: 'rxb', header: 'Rx Bytes', value: (e) => e.rxb, render: (e) => bytes(e.rxb), numeric: true },
]

/** Statistics › Conversations and Statistics › Endpoints */
export default function ConversationsDialog({ ctx, kind, onClose }: Props) {
  const [limit, setLimit] = useState(false)
  const [tab, setTab] = useState(3) // TCP, like Wireshark's usual starting point
  const useFilter = limit && !!ctx.filter
  const { data, error, loading } = useAnalysis(
    kind != null,
    async () => (await ctx.call('conversations', kind ?? 'conv', useFilter ? ctx.filter : '')) as ConvTap[],
    [kind, useFilter, ctx.filter, ctx.nonce],
  )
  // Keep the last kind while the dialog animates closed, so its title doesn't flip.
  const [shownKind, setShownKind] = useState(kind ?? 'conv')
  useEffect(() => {
    if (kind) setShownKind(kind)
  }, [kind])
  const conv = (kind ?? shownKind) === 'conv'
  const byProto = (proto: string) => data?.find((t) => t.proto === proto)

  return (
    <AnalysisDialog
      open={kind != null}
      onClose={onClose}
      title={conv ? 'Conversations' : 'Endpoints'}
      subtitle='Double-click a row to filter on it'
      controls={<LimitToFilter filter={ctx.filter} checked={limit} onChange={setLimit} />}
    >
      <LoadState loading={loading} error={error} label='Counting…' />
      {data && (
        <TabGroup selectedIndex={tab} onChange={setTab} className='flex min-h-0 flex-1 flex-col gap-2'>
          <Tabs className='self-start'>
            {CONVERSATION_PROTOCOLS.map((p) => {
              const t = byProto(p)
              const n = (conv ? t?.convs.length : t?.hosts.length) ?? 0
              return (
                <TabButton key={p}>
                  {p} <span className='ml-1 tabular-nums opacity-60'>{n}</span>
                </TabButton>
              )
            })}
          </Tabs>
          <TabPanels className='flex min-h-0 flex-1 flex-col'>
            {CONVERSATION_PROTOCOLS.map((p) => {
              const t = byProto(p)
              const ports = p === 'TCP' || p === 'UDP'
              return (
                <TabPanel key={p} className='flex min-h-0 flex-1 flex-col'>
                  {conv ? (
                    <StatTable
                      columns={convColumns(ports)}
                      rows={t?.convs ?? []}
                      rowKey={(c, i) => `${c.filter}#${i}`}
                      initialSort={{ key: 'packets', desc: true }}
                      onRowDoubleClick={(c) => ctx.applyFilter(c.filter)}
                      empty={`No ${p} conversations.`}
                      actions={(c) => {
                        const follow = conversationFollow(p, c)
                        return (
                          <>
                            <RowButton onClick={() => ctx.applyFilter(c.filter)} title={c.filter}>
                              Filter
                            </RowButton>
                            {follow && (
                              <RowButton onClick={() => ctx.follow(follow)} title={follow.filter}>
                                Follow
                              </RowButton>
                            )}
                          </>
                        )
                      }}
                    />
                  ) : (
                    <StatTable
                      columns={endpointColumns(ports)}
                      rows={t?.hosts ?? []}
                      rowKey={(e, i) => `${e.filter}#${i}`}
                      initialSort={{ key: 'packets', desc: true }}
                      onRowDoubleClick={(e) => ctx.applyFilter(e.filter)}
                      empty={`No ${p} endpoints.`}
                      actions={(e) => (
                        <RowButton onClick={() => ctx.applyFilter(e.filter)} title={e.filter}>
                          Filter
                        </RowButton>
                      )}
                    />
                  )}
                </TabPanel>
              )
            })}
          </TabPanels>
        </TabGroup>
      )}
    </AnalysisDialog>
  )
}
