import { useMemo, useState } from 'react'
import {
  buildHierarchy,
  flattenHierarchy,
  formatBytes,
  hierarchyFilter,
  type ProtocolStack,
  percent,
} from '@/lib/packet-analysis'
import { type AnalysisContext, AnalysisDialog, LimitToFilter, LoadState, RowButton, useAnalysis } from './shared'

interface Props {
  ctx: AnalysisContext
  open: boolean
  onClose: () => void
}

function Bar({ value }: { value: number }) {
  return (
    <span className='inline-flex w-28 items-center gap-1.5'>
      <span className='h-2 flex-1 overflow-hidden rounded-full bg-muted'>
        <span className='block h-full rounded-full bg-foreground/60' style={{ width: `${Math.min(value, 100)}%` }} />
      </span>
      <span className='w-11 text-right tabular-nums'>{value.toFixed(1)}%</span>
    </span>
  )
}

/** Statistics › Protocol Hierarchy */
export default function ProtocolHierarchyDialog({ ctx, open, onClose }: Props) {
  const [limit, setLimit] = useState(false)
  const useFilter = limit && !!ctx.filter
  const { data, error, loading } = useAnalysis(
    open,
    async () => {
      const [res, protocols] = await Promise.all([
        ctx.call('protocolHierarchy', useFilter ? ctx.filter : '') as Promise<{
          stacks: ProtocolStack[]
          truncated: boolean
        }>,
        ctx.call('listProtocols') as Promise<{ name: string; long_name: string }[]>,
      ])
      return { ...res, names: new Map(protocols.map((p) => [p.name, p.long_name])) }
    },
    [useFilter, ctx.filter, ctx.nonce],
  )

  const rows = useMemo(() => (data ? flattenHierarchy(buildHierarchy(data.stacks)) : []), [data])
  const total = useMemo(
    () => (data?.stacks ?? []).reduce((t, s) => ({ packets: t.packets + s.packets, bytes: t.bytes + s.bytes }), {
      packets: 0,
      bytes: 0,
    }),
    [data],
  )

  return (
    <AnalysisDialog
      open={open}
      onClose={onClose}
      title='Protocol Hierarchy'
      subtitle={data && `${total.packets.toLocaleString()} packets, ${formatBytes(total.bytes)}`}
      controls={<LimitToFilter filter={ctx.filter} checked={limit} onChange={setLimit} />}
    >
      <LoadState loading={loading} error={error} label='Walking the protocol stacks…' />
      {data && (
        <div className='min-h-0 flex-1 overflow-auto rounded-md border bg-card font-mono text-xs'>
          <table className='min-w-full'>
            <thead className='sticky top-0 z-10 bg-muted text-muted-foreground'>
              <tr>
                {['Protocol', 'Percent Packets', 'Packets', 'Percent Bytes', 'Bytes', 'End Packets', 'End Bytes'].map(
                  (h, i) => (
                    <th
                      key={h}
                      scope='col'
                      className={`border-b px-2 py-1.5 font-medium whitespace-nowrap ${i ? 'text-right' : 'text-left'}`}
                    >
                      {h}
                    </th>
                  ),
                )}
                <th scope='col' className='border-b'>
                  <span className='sr-only'>Actions</span>
                </th>
              </tr>
            </thead>
            <tbody className='whitespace-nowrap'>
              {rows.map(({ node, depth }) => (
                <tr key={node.path.join(':')} className='h-6 hover:bg-accent'>
                  <td className='px-2' style={{ paddingLeft: `${0.5 + depth * 1.1}rem` }} title={node.proto}>
                    {data.names.get(node.proto) ?? node.proto}
                  </td>
                  <td className='px-2 text-right'>
                    <Bar value={percent(node.packets, total.packets)} />
                  </td>
                  <td className='px-2 text-right tabular-nums'>{node.packets.toLocaleString()}</td>
                  <td className='px-2 text-right'>
                    <Bar value={percent(node.bytes, total.bytes)} />
                  </td>
                  <td className='px-2 text-right tabular-nums' title={`${node.bytes.toLocaleString()} bytes`}>
                    {formatBytes(node.bytes)}
                  </td>
                  <td className='px-2 text-right tabular-nums'>{node.endPackets.toLocaleString()}</td>
                  <td className='px-2 text-right tabular-nums'>{formatBytes(node.endBytes)}</td>
                  <td className='px-1 text-right'>
                    <RowButton onClick={() => ctx.applyFilter(node.proto)} title={node.proto}>
                      Filter
                    </RowButton>
                    <RowButton
                      onClick={() => ctx.applyFilter(hierarchyFilter(node.path))}
                      title='Only packets with exactly this protocol stack prefix'
                    >
                      Filter stack
                    </RowButton>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {data.truncated && (
            <p className='px-2 py-2 text-muted-foreground'>
              This capture has more distinct protocol stacks than are counted here.
            </p>
          )}
        </div>
      )}
      <p className='text-xs text-muted-foreground'>
        Bytes are the frame lengths of the packets that contain each protocol. End Packets have that protocol as
        their last layer.
      </p>
    </AnalysisDialog>
  )
}
