import { History, RefreshCw, Trash2 } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { type ScanReport } from '../../domain/contracts'
import {
  buildProcessHierarchy,
  filterProcesses,
  reviewItems,
  type Capture,
  type EndpointSnapshot,
  type EventLogChannel,
  type IntegrityReport,
  type InvestigationCase,
  type NetworkFlow,
  type OracleCaseView,
  type ProcessRecord,
  type SavedCapture,
  type SentinelPort,
} from '../../domain/sentinel'
import { date } from '../../ui/format'
import { Badge, Banner, Empty, Loading, Modal, PageHeading, PanelTitle, Tabs } from '../../ui/primitives'
import { PersistenceView } from './SentinelExplorerViews'
import { SentinelOverview, type SentinelTab } from './SentinelOverview'
import { CaseView, IntegrityView, NetworkView, ProcessesView, type AccessFilter } from './SentinelViews'

export function SentinelPage({ port, desktop }: { port: SentinelPort; desktop: boolean }) {
  const [tab, setTab] = useState<SentinelTab>('visao')
  const [snapshot, setSnapshot] = useState<EndpointSnapshot>()
  const [integrity, setIntegrity] = useState<IntegrityReport>()
  const [caseBundle, setCaseBundle] = useState<{ caseData: InvestigationCase; oracleView: OracleCaseView }>()
  const [loading, setLoading] = useState(!desktop)
  const [saved, setSaved] = useState<SavedCapture[]>([])
  const [confirmClear, setConfirmClear] = useState(false)
  const selectionRequest = useRef(0)
  const [error, setError] = useState('')
  const [query, setQuery] = useState('')
  const [accessFilter, setAccessFilter] = useState<AccessFilter>('all')
  const [selectedPid, setSelectedPid] = useState<number>()
  const [inspected, setInspected] = useState<{ process: ProcessRecord; flows: NetworkFlow[] }>()
  const [scanResult, setScanResult] = useState<{ pid: number; report: ScanReport }>()
  const [scanningPid, setScanningPid] = useState<number>()

  const [integrityBusy, setIntegrityBusy] = useState(false)
  const [baselineStatus, setBaselineStatus] = useState('')

  async function verify(check: 'sfc' | 'dism') {
    if (!port.verifyComponent) return
    setIntegrityBusy(true)
    setError('')
    try {
      const result = await port.verifyComponent(check)
      setIntegrity(i => i && { ...i, components: [...i.components.filter(c => c.component !== check), result] })
    } catch (e) { setError(String(e)) } finally { setIntegrityBusy(false) }
  }

  async function compareBaseline(select: boolean) {
    if (!port.baseline) return
    setIntegrityBusy(true)
    setError('')
    try {
      const result = await port.baseline(select)
      if (!result) return
      setBaselineStatus(`${result.files} arquivo(s) na base desta sessão · ${result.diffs.length} alteração(ões). ${result.gaps.join(' · ')}`)
      setIntegrity(i => i && { ...i, baseline_diffs: result.diffs })
    } catch (e) { setError(String(e)) } finally { setIntegrityBusy(false) }
  }

  async function refresh() {
    ++selectionRequest.current
    setLoading(true)
    setInspected(undefined)
    setScanResult(undefined)
    setCaseBundle(undefined)
    setError('')
    try {
      const capture = await port.capture()
      const snap = capture.snapshot
      if (port.listSnapshots) setSaved(await port.listSnapshots())
      show(capture)
      setCaseBundle(await port.loadCase(snap.snapshot_id))
      const firstReadable = snap.processes.find(p => p.access === 'complete') ?? snap.processes[0]
      if (firstReadable && firstReadable.key.created_at_unix_ms > 0) {
        const request = ++selectionRequest.current
        setSelectedPid(firstReadable.key.pid)
        const detail = await port.inspectPid(firstReadable.key.pid, firstReadable.key)
        if (request === selectionRequest.current) setInspected(detail)
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }

  function show(capture: Capture) {
    setSnapshot(capture.snapshot)
    setIntegrity(capture.integrity ?? undefined)
    setSelectedPid(undefined)
    setInspected(undefined)
    setScanResult(undefined)
    setBaselineStatus('')
  }

  useEffect(() => {
    if (!desktop) { void refresh(); return }
    // A última captura fica na tela até o usuário fazer outra (ou apagá-la).
    void (async () => {
      try {
        const list = await port.listSnapshots?.() ?? []
        setSaved(list)
        if (list[0]) await openSaved(list[0].snapshot_id)
      } catch (e) { setError(String(e)) }
    })()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  /** Reabre uma captura salva: processos, rede, postura e o caso daquele momento. */
  async function openSaved(id: string) {
    ++selectionRequest.current
    setLoading(true)
    setError('')
    try {
      if (port.openCapture) show(await port.openCapture(id))
      setCaseBundle(await port.loadCase(id))
    } catch (e) { setError(String(e)) } finally { setLoading(false) }
  }

  async function removeCapture(id: string) {
    if (!port.deleteCapture || !port.listSnapshots) return
    setError('')
    try {
      await port.deleteCapture(id)
      const list = await port.listSnapshots()
      setSaved(list)
      if (snapshot?.snapshot_id === id) {
        if (list[0]) await openSaved(list[0].snapshot_id)
        else { setSnapshot(undefined); setIntegrity(undefined); setCaseBundle(undefined) }
      }
    } catch (e) { setError(String(e)) }
  }

  async function clearAll() {
    if (!port.clearCaptures) return
    setConfirmClear(false)
    setError('')
    try {
      await port.clearCaptures()
      setSaved([])
      setSnapshot(undefined)
      setIntegrity(undefined)
      setCaseBundle(undefined)
    } catch (e) { setError(String(e)) }
  }

  async function runReplay() {
    setLoading(true)
    setError('')
    try { const result = await port.replay?.(); if (result) setCaseBundle(result) }
    catch (e) { setError(String(e)) } finally { setLoading(false) }
  }

  async function runEventLog(channel: EventLogChannel) {
    if (!port.queryEventLog) return
    setLoading(true)
    setError('')
    try { const result = await port.queryEventLog(channel); if (result) setCaseBundle(result) }
    catch (e) { setError(String(e)) } finally { setLoading(false) }
  }

  async function pickProcess(pid: number) {
    const request = ++selectionRequest.current
    setSelectedPid(pid)
    setScanResult(undefined)
    try {
      setInspected(undefined)
      const key = snapshot?.processes.find(p => p.key.pid === pid)?.key
      if (!key) return
      const detail = await port.inspectPid(pid, key)
      if (request === selectionRequest.current) setInspected(detail)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    }
  }

  async function runStaticScan(pid: number) {
    const request = selectionRequest.current
    setScanningPid(pid)
    setError('')
    try {
      const key = inspected?.process.key
      if (key?.pid !== pid) return
      const { process, report } = await port.scanPid(pid, key)
      if (request !== selectionRequest.current) return
      setScanResult({ pid, report })
      if (inspected && inspected.process.key.pid === pid) {
        setInspected({ ...inspected, process })
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setScanningPid(undefined)
    }
  }

  if (loading && !snapshot) return <Loading label="Coletando snapshot de processos, conexões e postura…" />

  const processes = snapshot?.processes ?? []
  const flows = snapshot?.flows ?? []
  const review = snapshot ? reviewItems(snapshot, integrity) : []
  const reviewPids = new Set(review.flatMap(item => item.pid === undefined ? [] : [item.pid]))
  const filtered = filterProcesses(processes, query, accessFilter, reviewPids)
  const hierarchy = buildProcessHierarchy(filtered)

  return (
    <>
      <PageHeading
        title="Sentinel · Network & Integrity"
        action={
          <button type="button" className="button secondary compact" disabled={loading || integrityBusy} onClick={() => void refresh()}>
            <RefreshCw size={16} aria-hidden="true" /> {snapshot ? "Atualizar snapshot" : "Capturar e salvar snapshot"}
          </button>
        }
      >
        Observação local e somente leitura de processos, endpoints TCP/UDP, postura do Windows e correlação com o Binary Inspector.
        {snapshot && <> <Badge tone="info">Captura de {date(snapshot.observed_at_unix_ms)}</Badge></>}
      </PageHeading>

      {error && <Banner tone="danger">{error}</Banner>}

      <Banner tone="info">
        <strong>Escopo e cobertura ({desktop ? 'Coleta Win32 local' : 'Simulador determinístico'}):</strong> Sem driver próprio, sem bloqueio automático e sem interceptação TLS. Falhas de permissão e sensores ausentes aparecem como lacunas explícitas.
      </Banner>

      <Tabs
        label="Seções do Sentinel"
        value={tab}
        onChange={id => setTab(id as typeof tab)}
        items={[
          { id: 'visao', label: 'Visão geral' },
          { id: 'processos', label: `Processos (${processes.length})` },
          { id: 'rede', label: `Rede (${flows.length})` },
          {
            id: 'persistencia',
            label: `Persistência (${(integrity?.startup_entries.length ?? 0) + (integrity?.scheduled_tasks?.length ?? 0)})`,
          },
          { id: 'integridade', label: 'Sistema & Integridade' },
          { id: 'timeline', label: 'Timeline e caso' },
          ...(port.listSnapshots ? [{ id: 'historico', label: `Histórico (${saved.length})` }] : []),
        ]}
      />

      {tab === 'visao' && (snapshot ? (
        <SentinelOverview
          snapshot={snapshot}
          integrity={integrity}
          caseData={caseBundle?.caseData}
          open={setTab}
          inspect={pid => { setTab('processos'); void pickProcess(pid) }}
        />
      ) : (
        <div id="visao-panel" role="tabpanel" aria-labelledby="visao-tab">
          <Empty title="Nenhum snapshot capturado">Use “Capturar e salvar snapshot” para ver processos, rede e postura deste computador.</Empty>
        </div>
      ))}

      {tab === 'processos' && (
        <ProcessesView
          processes={processes}
          tree={hierarchy}
          flows={flows}
          query={query}
          setQuery={setQuery}
          filter={accessFilter}
          setFilter={setAccessFilter}
          selectedPid={selectedPid}
          pick={pid => void pickProcess(pid)}
          inspected={inspected}
          scanResult={scanResult}
          scanningPid={scanningPid}
          scan={pid => void runStaticScan(pid)}
          reviewCount={reviewPids.size}
        />
      )}

      {tab === 'rede' && <NetworkView processes={processes} flows={flows} dnsCache={snapshot?.dns_cache} />}

      {tab === 'persistencia' && (integrity ? (
        <PersistenceView integrity={integrity} />
      ) : (
        <div id="persistencia-panel" role="tabpanel" aria-labelledby="persistencia-tab">
          <Empty title="Persistência ainda não coletada">Capture um snapshot para listar Registro, Startup, Tarefas Agendadas e WMI.</Empty>
        </div>
      ))}

      {tab === 'integridade' && (integrity ? (
        <IntegrityView
          integrity={integrity}
          drivers={snapshot?.drivers}
          busy={integrityBusy}
          status={baselineStatus}
          verify={port.verifyComponent ? check => void verify(check) : undefined}
          baseline={port.baseline ? select => void compareBaseline(select) : undefined}
          openPersistence={() => setTab('persistencia')}
        />
      ) : (
        <div id="integridade-panel" role="tabpanel" aria-labelledby="integridade-tab">
          <Empty title="Postura ainda não coletada">Capture um snapshot para ler firewall, Defender, drivers e baseline.</Empty>
        </div>
      ))}

      {tab === 'timeline' && (
        <CaseView
          bundle={caseBundle}
          saved={saved.map(s => s.snapshot_id)}
          loading={loading}
          openSaved={id => void openSaved(id)}
          replay={port.replay ? () => void runReplay() : undefined}
          queryEventLog={port.queryEventLog ? channel => void runEventLog(channel) : undefined}
        />
      )}

      {tab === 'historico' && (
        <div id="historico-panel" role="tabpanel" aria-labelledby="historico-tab">
          <section className="panel">
            <PanelTitle icon={<History size={18} aria-hidden="true" />} title="Capturas salvas"
              action={saved.length > 0 && port.clearCaptures
                ? <button type="button" className="button danger compact" disabled={loading} onClick={() => setConfirmClear(true)}><Trash2 size={16} aria-hidden="true" /> Excluir todo o histórico</button>
                : undefined} />
            {saved.length === 0 ? (
              <Empty title="Nenhuma captura salva">Cada “Capturar e salvar snapshot” entra aqui, com data e hora.</Empty>
            ) : (
              <ul className="sn-history">
                {saved.map(item => (
                  <li key={item.snapshot_id}>
                    <span><strong>{date(item.observed_at_unix_ms)}</strong><small className="mono">{item.snapshot_id}</small></span>
                    {snapshot?.snapshot_id === item.snapshot_id
                      ? <Badge tone="success">Na tela</Badge>
                      : <button type="button" className="button secondary compact" disabled={loading} onClick={() => void openSaved(item.snapshot_id)}>Abrir</button>}
                    {port.deleteCapture && <button type="button" className="button ghost compact" disabled={loading}
                      aria-label={`Excluir a captura de ${date(item.observed_at_unix_ms)}`} onClick={() => void removeCapture(item.snapshot_id)}><Trash2 size={16} aria-hidden="true" /> Excluir</button>}
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}

      {confirmClear && (
        <Modal title="Excluir todo o histórico do Sentinel?" cancelLabel="Cancelar" confirmLabel="Excluir tudo"
          close={() => setConfirmClear(false)} confirm={() => void clearAll()}>
          <p>Apaga as {saved.length} captura(s), a postura salva com elas e a timeline importada. A baseline de integridade de arquivos fica. Não dá para desfazer.</p>
        </Modal>
      )}
    </>
  )
}
