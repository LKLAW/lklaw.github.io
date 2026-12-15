import { Allotment } from 'allotment'
import {
  ArrowLeftRight,
  BarChart3,
  Columns3,
  FileDown,
  FileUp,
  FlaskConical,
  Info,
  ListTree,
  Settings2,
  ToggleRight,
} from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import DissectionDump from '@/components/DissectionDump'
import DissectionTree, {
  type DissectionNode,
  type DissectionSelection,
  NO_SELECTION,
} from '@/components/DissectionTree'
import { FileButton } from '@/components/ui/file-button'
import 'allotment/dist/style.css'
import FollowStreamModal from '@/components/FollowStreamModal'
import PacketSummaryModal, { type PacketSummary } from '@/components/PacketSummaryModal'
import PacketVirtualTable, { type PacketRow } from '@/components/PacketVirtualTable'
import ColumnsDialog from '@/components/packet-analysis/ColumnsDialog'
import ConversationsDialog from '@/components/packet-analysis/ConversationsDialog'
import DisplayFilterInput from '@/components/packet-analysis/DisplayFilterInput'
import EnabledProtocolsDialog from '@/components/packet-analysis/EnabledProtocolsDialog'
import ExpertInfoDialog from '@/components/packet-analysis/ExpertInfoDialog'
import ExportObjectsDialog from '@/components/packet-analysis/ExportObjectsDialog'
import IoGraphDialog from '@/components/packet-analysis/IoGraphDialog'
import ProtocolHierarchyDialog from '@/components/packet-analysis/ProtocolHierarchyDialog'
import { type AnalysisContext, ContextMenu, type MenuItem, ToolbarMenu } from '@/components/packet-analysis/shared'
import { Alert } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { TabButton, TabGroup, TabPanel, TabPanels, Tabs } from '@/components/ui/tabs'
import { Toolbar } from '@/components/ui/toolbar'
import type { Preference } from '@/components/WiregasmModulePreferences'
import WiregasmPreferencesModal from '@/components/WiregasmPreferencesModal'
import type { ModuleNode } from '@/components/WiregasmPreferenceTree'
import { useToolState } from '@/hooks/useToolState'
import { type FollowCandidate, type FollowResult, followCandidates } from '@/lib/follow-stream'
import {
  type ColumnConfig,
  columnFormat,
  combineFilter,
  DEFAULT_COLUMNS,
  type FilterMode,
  filterField,
} from '@/lib/packet-analysis'
import { useWiregasm } from '@/lib/wiregasm-client'

// Named explicitly: the bundled URLs carry a content hash
const EXAMPLE_CAPTURES = [
  { name: 'http.cap', url: new URL('../examples/captures/http.cap', import.meta.url) },
  { name: 'bfd-raw-auth-simple.pcap', url: new URL('../examples/captures/bfd-raw-auth-simple.pcap', import.meta.url) },
  { name: 'dns.cap', url: new URL('../examples/captures/dns.cap', import.meta.url) },
]

const decodeBase64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))

interface SelectedPacket {
  tree: DissectionNode[]
  data_sources: Array<{
    name: string
    data: string
  }>
  /** Streams this frame can be followed in, as [proto, filter] pairs */
  follow?: string[][]
}

interface LoadResult {
  code: number
  error?: string
  summary: PacketSummary
}

interface FramesResult {
  frames: PacketRow[]
  matched: number
}

function PacketDissector() {
  const wiregasm = useWiregasm()
  const initialized = wiregasm.ready
  const status = wiregasm.status

  // Capture view state outlives the component, like the shared worker that holds the capture
  const [version, setVersion] = useToolState<string | null>('pd:version', null)
  const [totalFrames, setTotalFrames] = useToolState('pd:totalFrames', 0)
  const [matchedFrames, setMatchedFrames] = useToolState('pd:matchedFrames', 0)
  const [error, setError] = useState<string | null>(null)
  const [columns, setColumns] = useToolState<string[]>('pd:columns', [])
  const [filter, setFilter] = useToolState('pd:filter', '')
  const [filterError, setFilterError] = useState<string | null>(null)
  const [currentFilter, setCurrentFilter] = useToolState('pd:currentFilter', '')
  const [selectedFrame, setSelectedFrame] = useToolState('pd:selectedFrame', 1)
  const [selectedPacket, setSelectedPacket] = useState<SelectedPacket | null>(null)
  const [preparedPositions, setPreparedPositions] = useState<Map<string, DissectionSelection>>(new Map())
  const [selectedTreeEntry, setSelectedTreeEntry] = useState<DissectionSelection>(NO_SELECTION)
  const [finishedProcessing, setFinishedProcessing] = useState(true)
  const [summary, setSummary] = useToolState<PacketSummary | null>('pd:summary', null)
  const [summaryOpen, setSummaryOpen] = useState(false)
  const [selectedDataSourceIndex, setSelectedDataSourceIndex] = useState(0)
  const [fileName, setFileName] = useToolState('pd:fileName', '')
  const [preferencesOpen, setPreferencesOpen] = useState(false)
  const [dissectionNonce, setDissectionNonce] = useToolState('pd:nonce', 0)
  const [following, setFollowing] = useState<FollowCandidate | null>(null)
  const [followResult, setFollowResult] = useState<FollowResult | null>(null)
  const [followError, setFollowError] = useState<string | null>(null)
  const [analysis, setAnalysis] = useState<
    'conv' | 'endpt' | 'phs' | 'expert' | 'io' | 'eo' | 'protocols' | 'columns' | null
  >(null)
  const [fieldMenu, setFieldMenu] = useState<{ node: DissectionNode; at: { x: number; y: number } } | null>(null)
  const [scrollTarget, setScrollTarget] = useState<{ index: number; nonce: number } | null>(null)
  const [columnConfig, setColumnConfig] = useToolState<ColumnConfig>('pd:columnConfig', DEFAULT_COLUMNS)
  const [goTo, setGoTo] = useState('')
  const goToRef = useRef<HTMLInputElement>(null)

  const { call } = wiregasm.client

  const clear = useMemo(
    () => () => {
      setSelectedFrame(1)
      setSelectedPacket(null)
      setPreparedPositions(new Map())
      setSelectedTreeEntry(NO_SELECTION)
      setSelectedDataSourceIndex(0)
    },
    [setSelectedFrame],
  )

  useEffect(() => {
    setSelectedDataSourceIndex(selectedTreeEntry.idx)
  }, [selectedTreeEntry])

  const handleLoadResult = useCallback(
    (name: string, res: LoadResult | null) => {
      setFinishedProcessing(true)
      if (!res) return
      setFileName(name)
      // -12 is a short read: the capture is truncated but the frames before it are usable
      if (res.code === 0 || res.code === -12) {
        setDissectionNonce((n) => n + 1)
        setError(
          res.code === 0 ? null : 'The capture file appears to be truncated; showing the frames that could be read.',
        )
        setTotalFrames(res.summary.packet_count)
        setSummary(res.summary)
      } else {
        setError(res.error || `Wireshark could not read this file (code ${res.code}).`)
        setTotalFrames(0)
        setMatchedFrames(0)
      }
    },
    [setDissectionNonce, setFileName, setMatchedFrames, setSummary, setTotalFrames],
  )

  const processData = useCallback(
    (name: string, data: ArrayBuffer) => {
      clear()
      setSummary(null)
      setError(null)
      setFinishedProcessing(false)
      call('load', name, data)
        .then((res) => handleLoadResult(name, res as LoadResult))
        .catch((e: unknown) => {
          setFinishedProcessing(true)
          setError(String(e))
        })
    },
    [call, clear, handleLoadResult, setSummary],
  )

  const loadExample = useCallback(
    async (example: (typeof EXAMPLE_CAPTURES)[number]) => {
      const { name, url } = example
      try {
        const res = await fetch(url)
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        processData(name, await res.arrayBuffer())
      } catch (e) {
        setError(`Could not load example capture: ${String(e)}`)
      }
    },
    [processData],
  )

  const preparePositions = useMemo(
    () =>
      (id: string, node: DissectionNode): Map<string, DissectionSelection> => {
        let map = new Map<string, DissectionSelection>()

        if (node.tree && node.tree.length > 0) {
          for (let i = 0; i < node.tree.length; i++) {
            const childNode = node.tree[i]
            if (childNode) {
              map = new Map([...map, ...preparePositions(`${id}-${i}`, childNode)])
            }
          }
        } else if (node.length > 0) {
          map.set(id, {
            id: id,
            idx: node.data_source_idx,
            start: node.start,
            length: node.length,
          })
        }

        return map
      },
    [],
  )

  const findSelection = useMemo(
    () => (src_idx: number, pos: number) => {
      // find the smallest one
      let current: string | null = null

      for (const [k, pp] of preparedPositions) {
        if (pp.idx !== src_idx) continue

        if (pos >= pp.start && pos < pp.start + pp.length) {
          if (current == null || preparedPositions.get(current)!.length > pp.length) current = k
        }
      }

      if (current != null) {
        const selection = preparedPositions.get(current)
        if (selection) {
          setSelectedTreeEntry(selection)
        }
      }
    },
    [preparedPositions],
  )

  useEffect(() => {
    if (!initialized) return
    call('checkFilter', filter).then(
      () => setFilterError(null),
      (e: unknown) => setFilterError(e instanceof Error ? e.message : String(e)),
    )
  }, [call, filter, initialized])

  useEffect(() => {
    if (!initialized) return
    call('columns').then(setColumns, () => {})
    call('version').then(setVersion, () => {})
  }, [call, initialized, setColumns, setVersion])

  // biome-ignore lint/correctness/useExhaustiveDependencies: dissectionNonce re-fetches the frame after a reload
  useEffect(() => {
    if (!finishedProcessing || selectedFrame < 1 || selectedFrame > totalFrames) return
    let cancelled = false
    call('frame', selectedFrame).then(
      (frame) => {
        if (cancelled) return
        const packet = frame as unknown as SelectedPacket
        setSelectedPacket(packet)
        setPreparedPositions(preparePositions('root', packet as unknown as DissectionNode))
        setSelectedTreeEntry(NO_SELECTION)
        setSelectedDataSourceIndex(0)
      },
      (e: unknown) => !cancelled && setError(String(e)),
    )
    return () => {
      cancelled = true
    }
  }, [call, preparePositions, selectedFrame, totalFrames, finishedProcessing, dissectionNonce])

  const dataSources = useMemo(
    () => selectedPacket?.data_sources.map((ds) => ({ name: ds.name, bytes: decodeBase64(ds.data) })) ?? [],
    [selectedPacket],
  )

  const fetchPackets = useCallback(
    async (filter: string, skip: number, limit: number) => {
      if (!initialized || !finishedProcessing) return []
      const res = (await call('frames', filter, skip, limit)) as unknown as FramesResult
      setMatchedFrames(res.matched)
      return res.frames
    },
    [call, initialized, finishedProcessing, setMatchedFrames],
  )

  const loadFile = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const f = e.target.files?.[0]
      if (f) void f.arrayBuffer().then((buf) => processData(f.name, buf))
    },
    [processData],
  )

  const candidates = useMemo(() => followCandidates(selectedPacket?.follow), [selectedPacket])

  const followStream = useCallback(
    (candidate: FollowCandidate) => {
      setFollowing(candidate)
      setFollowResult(null)
      setFollowError(null)
      call('follow', candidate.proto, candidate.filter).then(
        (res) => setFollowResult(res as unknown as FollowResult),
        (e: unknown) => setFollowError(e instanceof Error ? e.message : String(e)),
      )
    },
    [call],
  )

  const showOnlyStream = useCallback(
    (streamFilter: string) => {
      setFilter(streamFilter)
      setCurrentFilter(streamFilter)
      setFollowing(null)
    },
    [setFilter, setCurrentFilter],
  )

  /** Apply as Filter: changes the display filter and applies it */
  const applyFilter = useCallback(
    (selected: string, mode: FilterMode = 'apply') => {
      const next = combineFilter(currentFilter, selected, mode)
      setFilter(next)
      setCurrentFilter(next)
    },
    [currentFilter, setFilter, setCurrentFilter],
  )

  /** Prepare as Filter: only edits the filter box */
  const prepareFilter = useCallback(
    (selected: string, mode: FilterMode = 'apply') => setFilter(combineFilter(filter, selected, mode)),
    [filter, setFilter],
  )

  /** Go to packet: select it and scroll the list to it, if the display filter shows it */
  const goToFrame = useCallback(
    async (frame: number) => {
      if (!Number.isInteger(frame) || frame < 1 || frame > totalFrames) {
        setError(`There is no packet ${frame}; this capture has ${totalFrames.toLocaleString()}.`)
        return
      }
      try {
        const res = (await call('locate', frame, currentFilter)) as { shown: boolean; index: number }
        setSelectedFrame(frame)
        if (res.shown) {
          setError(null)
          setScrollTarget({ index: res.index, nonce: Date.now() })
        } else {
          setError(`Packet ${frame} is hidden by the display filter (${currentFilter}). Clear the filter to see it.`)
        }
      } catch (e) {
        setError(String(e))
      }
    },
    [call, currentFilter, setSelectedFrame, totalFrames],
  )

  // Ctrl/Cmd+G focuses Go to packet, as in Wireshark
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'g' && summary) {
        e.preventDefault()
        goToRef.current?.focus()
        goToRef.current?.select()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [summary])

  const complete = useCallback(
    async (prefix: string) => (await call('complete', prefix)) as { field: string; name: string }[],
    [call],
  )

  // Analysis windows act on the packet list and then get out of the way
  const analysisCtx = useMemo(
    (): AnalysisContext => ({
      call,
      filter: currentFilter,
      nonce: dissectionNonce,
      applyFilter: (f, mode) => {
        applyFilter(f, mode)
        setAnalysis(null)
      },
      goToFrame: (frame) => {
        setAnalysis(null)
        void goToFrame(frame)
      },
      follow: (candidate) => {
        setAnalysis(null)
        followStream(candidate)
      },
    }),
    [call, currentFilter, dissectionNonce, applyFilter, goToFrame, followStream],
  )

  const applyColumns = useCallback(
    async (config: ColumnConfig) => {
      setFinishedProcessing(false)
      try {
        const res = (await call('setColumns', columnFormat(config))) as {
          columns: string[]
          load: LoadResult | null
        }
        setColumnConfig(config)
        setColumns(res.columns)
        if (res.load) handleLoadResult(fileName, res.load)
        else setDissectionNonce((n) => n + 1)
      } finally {
        setFinishedProcessing(true)
      }
    },
    [call, fileName, handleLoadResult, setColumnConfig, setColumns, setDissectionNonce],
  )

  const applyEnabled = useCallback(
    async (protocols: [number, boolean][], heuristics: [string, boolean][]) => {
      setFinishedProcessing(false)
      try {
        const res = (await call('setEnabled', protocols, heuristics)) as {
          failed: string[]
          load: LoadResult | null
        }
        if (res.load) handleLoadResult(fileName, res.load)
        if (res.failed.length) setError(`Could not change: ${res.failed.join(', ')}`)
      } finally {
        setFinishedProcessing(true)
      }
    },
    [call, fileName, handleLoadResult],
  )

  const fieldMenuItems = useMemo((): (MenuItem | 'separator')[] => {
    const node = fieldMenu?.node
    if (!node) return []
    const f = node.filter ?? ''
    const field = filterField(f)
    const none = !f
    const copy = (text: string) => void navigator.clipboard.writeText(text)
    const value = node.label.includes(': ') ? node.label.slice(node.label.indexOf(': ') + 2) : node.label
    return [
      { label: 'Apply as Filter: Selected', onSelect: () => applyFilter(f), disabled: none },
      { label: 'Apply as Filter: Not Selected', onSelect: () => applyFilter(f, 'not'), disabled: none },
      { label: 'Apply as Filter: …and Selected', onSelect: () => applyFilter(f, 'and'), disabled: none },
      { label: 'Apply as Filter: …or Selected', onSelect: () => applyFilter(f, 'or'), disabled: none },
      { label: 'Apply as Filter: …and not Selected', onSelect: () => applyFilter(f, 'andNot'), disabled: none },
      { label: 'Apply as Filter: …or not Selected', onSelect: () => applyFilter(f, 'orNot'), disabled: none },
      'separator',
      { label: 'Prepare as Filter: Selected', onSelect: () => prepareFilter(f), disabled: none },
      { label: 'Prepare as Filter: …and Selected', onSelect: () => prepareFilter(f, 'and'), disabled: none },
      'separator',
      {
        label: 'Apply as Column',
        disabled: !field || columnConfig.custom.some((c) => c.field === field),
        onSelect: () =>
          field &&
          void applyColumns({
            ...columnConfig,
            custom: [...columnConfig.custom, { title: field, field }],
          }).catch((e: unknown) => setError(String(e))),
      },
      ...(node.type === 'framenum' && node.fnum
        ? [{ label: `Go to packet ${node.fnum}`, onSelect: () => void goToFrame(node.fnum!) }]
        : []),
      'separator',
      { label: 'Copy as Filter', onSelect: () => copy(f), disabled: none },
      { label: 'Copy Field Name', onSelect: () => field && copy(field), disabled: !field },
      { label: 'Copy Value', onSelect: () => copy(value) },
      { label: 'Copy Line', onSelect: () => copy(node.label) },
    ]
  }, [fieldMenu, applyFilter, prepareFilter, applyColumns, columnConfig, goToFrame])

  const loadModuleTree = useCallback(async () => (await call('listModules')) as unknown as ModuleNode[], [call])
  const loadPreferences = useCallback(
    async (name: string) => (await call('listPrefs', name)) as unknown as Preference[],
    [call],
  )
  const uploadFile = useCallback(async (file: File) => call('uploadFile', file.name, await file.arrayBuffer()), [call])
  const updatePreference = useCallback(
    async (module: string, key: string, value: string) => {
      await call('setPref', module, key, value)
    },
    [call],
  )
  const applyPreferences = useCallback(async () => {
    await call('applyPrefs')
    if (!fileName) return
    setFinishedProcessing(false)
    handleLoadResult(fileName, await call('reload'))
  }, [call, fileName, handleLoadResult])

  return (
    <div className='flex h-tool flex-col gap-2'>
      <PacketSummaryModal open={summaryOpen} setOpen={setSummaryOpen} summary={summary} name={fileName} />
      <ConversationsDialog
        ctx={analysisCtx}
        kind={analysis === 'conv' || analysis === 'endpt' ? analysis : null}
        onClose={() => setAnalysis(null)}
      />
      <ProtocolHierarchyDialog ctx={analysisCtx} open={analysis === 'phs'} onClose={() => setAnalysis(null)} />
      <ExpertInfoDialog ctx={analysisCtx} open={analysis === 'expert'} onClose={() => setAnalysis(null)} />
      <IoGraphDialog ctx={analysisCtx} open={analysis === 'io'} onClose={() => setAnalysis(null)} />
      <ExportObjectsDialog ctx={analysisCtx} open={analysis === 'eo'} onClose={() => setAnalysis(null)} />
      <EnabledProtocolsDialog
        ctx={analysisCtx}
        open={analysis === 'protocols'}
        onClose={() => setAnalysis(null)}
        onApply={applyEnabled}
      />
      <ColumnsDialog
        open={analysis === 'columns'}
        onClose={() => setAnalysis(null)}
        config={columnConfig}
        onApply={applyColumns}
      />
      <ContextMenu at={fieldMenu?.at ?? null} items={fieldMenuItems} onClose={() => setFieldMenu(null)} />
      <FollowStreamModal
        candidate={following}
        result={followResult}
        loading={following != null && followResult == null && followError == null}
        error={followError}
        onClose={() => setFollowing(null)}
        onFilter={showOnlyStream}
        onSelectFrame={(frame) => {
          setFollowing(null)
          void goToFrame(frame)
        }}
      />
      <WiregasmPreferencesModal
        initialized={initialized}
        open={preferencesOpen}
        setOpen={setPreferencesOpen}
        loadModuleTree={loadModuleTree}
        loadPreferences={loadPreferences}
        uploadFile={uploadFile}
        updatePreference={updatePreference}
        applyPreferences={applyPreferences}
      />
      <Toolbar className='shrink-0'>
        <FileButton variant='default' size='sm' onFileSelected={loadFile} disabled={!initialized}>
          <FileUp /> Open capture
        </FileButton>
        <ToolbarMenu
          label='Load example'
          icon={<FlaskConical />}
          disabled={!initialized}
          items={EXAMPLE_CAPTURES.map((ex) => ({ label: ex.name, onSelect: () => void loadExample(ex) }))}
        />
        <Button size='sm' variant='ghost' onClick={() => setPreferencesOpen(true)} disabled={!initialized}>
          <Settings2 /> Preferences
        </Button>
        <Button size='sm' variant='ghost' onClick={() => setAnalysis('columns')} disabled={!initialized}>
          <Columns3 /> Columns
        </Button>
        <Button size='sm' variant='ghost' onClick={() => setAnalysis('protocols')} disabled={!initialized}>
          <ToggleRight /> Protocols
        </Button>
        {summary != null && (
          <>
            <Button size='sm' variant='ghost' onClick={() => setSummaryOpen(true)}>
              <Info /> Summary
            </Button>
            <ToolbarMenu
              label='Statistics'
              icon={<BarChart3 />}
              disabled={!finishedProcessing}
              items={[
                { label: 'Conversations', onSelect: () => setAnalysis('conv') },
                { label: 'Endpoints', onSelect: () => setAnalysis('endpt') },
                { label: 'Protocol Hierarchy', onSelect: () => setAnalysis('phs') },
                { label: 'Expert Information', onSelect: () => setAnalysis('expert') },
                { label: 'I/O Graphs', onSelect: () => setAnalysis('io') },
              ]}
            />
            <Button size='sm' variant='ghost' onClick={() => setAnalysis('eo')} disabled={!finishedProcessing}>
              <FileDown /> Export objects
            </Button>
          </>
        )}
        {candidates.map((c) => (
          <Button
            key={`${c.proto} ${c.filter}`}
            size='sm'
            variant='ghost'
            title={`Follow the ${c.proto} stream of the selected packet (${c.filter})`}
            onClick={() => followStream(c)}
          >
            <ArrowLeftRight /> Follow {c.proto} stream
          </Button>
        ))}
        <div className='ml-auto flex items-center gap-3 text-xs text-muted-foreground'>
          {(!initialized || !finishedProcessing) && (
            <Spinner className='size-3.5' label={initialized ? 'Dissecting…' : status} />
          )}
          {fileName && <span className='font-mono text-foreground'>{fileName}</span>}
          <span>
            <ListTree className='mr-1 inline size-3.5' />
            {matchedFrames.toLocaleString()} / {totalFrames.toLocaleString()} packets
          </span>
          {version != null && <span title='Wireshark version'>Wireshark {version}</span>}
        </div>
      </Toolbar>
      <Alert>{error}</Alert>
      <div className='flex items-center gap-2'>
        <DisplayFilterInput
          value={filter}
          onChange={setFilter}
          onApply={() => filterError == null && setCurrentFilter(filter)}
          complete={complete}
          invalid={filterError != null && filter !== ''}
          describedBy='pd-filter-error'
          placeholder='tcp.port == 443'
        />
        {summary != null && (
          <input
            ref={goToRef}
            type='text'
            inputMode='numeric'
            aria-label='Go to packet (Ctrl+G)'
            title='Go to packet (Ctrl+G)'
            placeholder='Go to #'
            value={goTo}
            onChange={(e) => setGoTo(e.target.value.replace(/\D/g, ''))}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && goTo) void goToFrame(Number(goTo))
            }}
            className='h-8 w-24 shrink-0 rounded-md border border-input bg-background px-2 font-mono text-[13px]'
          />
        )}
        {currentFilter && (
          <Badge variant='success' className='shrink-0 font-mono'>
            {currentFilter}
          </Badge>
        )}
      </div>
      {filterError != null && filter !== '' && (
        <p id='pd-filter-error' className='text-xs text-destructive'>
          {filterError}
        </p>
      )}
      <div className='min-h-0 flex-1'>
        <Allotment vertical>
          <Allotment.Pane minSize={120} preferredSize='45%'>
            <div className='h-full pb-1'>
              <PacketVirtualTable
                columns={columns}
                fileName={fileName}
                filter={currentFilter}
                fetchPackets={fetchPackets}
                total={matchedFrames}
                selectedFrame={selectedFrame}
                setSelectedFrame={setSelectedFrame}
                dissectionNonce={dissectionNonce}
                scrollTarget={scrollTarget}
              />
            </div>
          </Allotment.Pane>
          <Allotment.Pane minSize={120}>
            {selectedPacket != null && (
              <div className='h-full pt-1'>
                <Allotment>
                  <Allotment.Pane minSize={200}>
                    <div className='mr-1 h-full overflow-auto rounded-md border bg-card p-2 font-mono text-xs whitespace-nowrap select-none'>
                      <DissectionTree
                        id='root'
                        select={setSelectedTreeEntry}
                        selected={selectedTreeEntry.id}
                        tree={selectedPacket.tree}
                        root
                        onFieldMenu={(node, at) => setFieldMenu({ node, at })}
                        onGoToFrame={(frame) => void goToFrame(frame)}
                      />
                    </div>
                  </Allotment.Pane>
                  <Allotment.Pane minSize={200}>
                    <div className='ml-1 h-full overflow-auto rounded-md border bg-card p-2'>
                      <TabGroup selectedIndex={selectedDataSourceIndex} onChange={setSelectedDataSourceIndex}>
                        <Tabs className='text-xs'>
                          {dataSources.map((ds, idx) => (
                            <TabButton className='px-2 py-0.5' key={idx}>
                              {ds.name}
                            </TabButton>
                          ))}
                        </Tabs>
                        <TabPanels className='mt-2'>
                          {dataSources.map((ds, idx) => (
                            <TabPanel key={idx}>
                              <DissectionDump
                                buffer={ds.bytes}
                                select={(pos) => findSelection(idx, pos)}
                                selected={
                                  idx === selectedTreeEntry.idx
                                    ? [selectedTreeEntry.start, selectedTreeEntry.length]
                                    : [0, 0]
                                }
                              />
                            </TabPanel>
                          ))}
                        </TabPanels>
                      </TabGroup>
                    </div>
                  </Allotment.Pane>
                </Allotment>
              </div>
            )}
          </Allotment.Pane>
        </Allotment>
      </div>
    </div>
  )
}

export default PacketDissector
