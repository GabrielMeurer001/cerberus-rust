import { Activity, BarChart3, FileCheck2, ListFilter, ScanLine, Search } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { adaptReport, assessmentLabels, coverageLabels, fileName, stateLabels, summarize, type Assessment, type ReadStatus, type ScanReport, type ScanResult, type Session } from '../../domain/contracts'
import type { ScanPort } from '../../domain/port'
import { date, duration, number } from '../../ui/format'
import { AssessmentBarChart, CoverageWaffleChart } from '../../ui/PixelCharts'
import { Banner, Empty, FileIcon, Loading, Metric, PageHeading, Pager, PanelTitle, Tabs } from '../../ui/primitives'
import { AssessmentBadge, CoverageBadge, StateBadge } from '../../ui/status-badges'
import { Graph, type Inspection } from '../graph/GraphPanel'
import type { Inspected } from './InspectorDialog'

interface ResultData extends Omit<ScanResult, 'report'> {
  report: ScanReport
  session: Session
}
const assessmentOrder: Record<Assessment, number> = { threat_identified: 0, suspicious: 1, inconclusive: 2, no_evidence_detected: 3 }
const pageSize = 20

export function ResultPage({ id, port, inspect, desktop = false }: {
  id: string; port: Pick<ScanPort, 'result' | 'snapshot'>; inspect: Inspected; desktop?: boolean
}) {
  const [entry, setEntry] = useState<ResultData>()
  const [error, setError] = useState('')
  const [request, setRequest] = useState(0)
  const [tab, setTab] = useState('result-files')
  const [search, setSearch] = useState('')
  const [assessment, setAssessment] = useState<Assessment | ''>('')
  const [coverage, setCoverage] = useState<ReadStatus | 'gaps' | ''>('')
  const [page, setPage] = useState(0)
  const [focusSubject, setFocusSubject] = useState<string>()
  const [selected, setSelected] = useState<string>()
  const resultPanel = useRef<HTMLDivElement>(null)
  useEffect(() => {
    let disposed = false
    Promise.all([port.result(id), port.snapshot(id)]).then(([result, snapshot]) => {
      if (disposed) return
      const report = adaptReport(result.report)
      if (report.scan_id !== id) throw new Error('O relatório pertence a outra sessão.')
      setEntry({ ...result, report, session: snapshot.session })
    }).catch((error: unknown) => {
      if (!disposed) setError(error instanceof Error ? error.message : 'Não foi possível abrir o relatório.')
    })
    return () => { disposed = true }
  }, [id, port, request])

  const findings = useMemo(() => new Map(entry?.report.findings.map(item => [item.subject_id, item])), [entry])
  const rows = useMemo(() => {
    const text = search.trim().toLocaleLowerCase('pt-BR')
    return (entry?.report.subjects ?? []).filter(item =>
      (!text || item.locator.toLocaleLowerCase('pt-BR').includes(text)) &&
      (!assessment || findings.get(item.subject_id)?.assessment === assessment) &&
      (!coverage || (coverage === 'gaps' ? item.read_status !== 'complete' : item.read_status === coverage)),
    ).sort((a, b) => {
      const left = findings.get(a.subject_id)?.assessment
      const right = findings.get(b.subject_id)?.assessment
      const score = (value?: Assessment) => value === undefined ? 2 : assessmentOrder[value]
      return score(left) - score(right) || Number(a.read_status === 'complete') - Number(b.read_status === 'complete')
    })
  }, [entry, findings, search, assessment, coverage])

  function clear() { setSearch(''); setAssessment(''); setCoverage(''); setPage(0) }
  function open(item: Inspection) {
    setSelected(item.subjectId)
    if (entry) inspect(item, { ...entry.report, reviews: entry.reviews }, entry.graph.nodes.some(node => node.subjectId === item.subjectId) ? id => {
      setFocusSubject(id)
      setTab('result-graph')
      requestAnimationFrame(() => resultPanel.current?.focus())
    } : undefined, entry.session.id)
  }

  if (!entry) return <>
    <PageHeading title="Resultado da análise" />
    <section className="panel">{error ? <Empty title="Relatório indisponível" action={<div className="empty-actions">
      <button className="button secondary compact" type="button" onClick={() => { setError(''); setRequest(request + 1) }}>Recarregar relatório</button>
      <a className="button ghost compact" href="#/inicio">Voltar ao Dashboard</a></div>}>{error}</Empty> : <Loading label="Carregando relatório…" />}</section>
  </>

  const { session, report, graph } = entry
  const stats = summarize(session, report)
  const pages = Math.ceil(rows.length / pageSize)
  const effectivePage = Math.min(page, Math.max(0, pages - 1))
  const limited = stats.count - stats.complete
  const threatCount = report.findings.filter(item => item.assessment === 'threat_identified').length
  return <>
    <PageHeading title="Resultado da análise" action={<StateBadge value={session.state} />}>
      {session.title} · {date(report.started_unix_ms)} · {duration(report.duration_ms)}
    </PageHeading>
    <div className="metrics">
      <Metric icon={<ScanLine />} tone="info" label="Estado da execução" value={stateLabels[session.state]} detail={session.reason ?? (desktop ? 'Análise estática no worker isolado' : 'Análise estática simulada')} />
      <Metric icon={<Activity />} tone="warning" label="Achados para investigar" value={number(stats.attention)}
        detail={number(threatCount) + ' ameaças identificadas · ' + number(stats.attention - threatCount) + ' suspeitos'} />
      <Metric icon={<FileCheck2 />} tone="purple" label="Objetos com leitura completa" value={number(stats.complete) + ' / ' + number(stats.count)}
        detail={number(limited) + ' objetos com lacunas'} />
    </div>
    <div className="result-charts-grid">
      <section className="panel">
        <PanelTitle title="Distribuição de avaliações" icon={<BarChart3 size={20} aria-hidden="true" />} />
        <div className="coverage-content">
          <AssessmentBarChart findings={report.findings} totalObjects={report.subjects.length} />
        </div>
      </section>
      <section className="panel">
        <PanelTitle title="Mapa de cobertura" icon={<Activity size={20} aria-hidden="true" />} />
        <div className="coverage-content">
          <CoverageWaffleChart subjects={report.subjects} />
        </div>
      </section>
    </div>
    {limited > 0 && <Banner tone="warning">A cobertura foi limitada em {limited} {limited === 1 ? 'objeto' : 'objetos'}. Abra os detalhes para consultar os motivos.</Banner>}
    <Tabs label="Conteúdo do relatório" value={tab} onChange={setTab} items={[{ id: 'result-files', label: 'Arquivos' }, { id: 'result-graph', label: 'Grafo' }]} />
    <div id="result-graph-panel" role="tabpanel" aria-labelledby="result-graph-tab" ref={resultPanel} tabIndex={-1} hidden={tab !== 'result-graph'}>
      {tab === 'result-graph' && <Graph nodes={graph.nodes} relations={graph.relations} focusSubject={focusSubject} inspect={open} />}
    </div>
    <section className="panel files-panel" id="result-files-panel" role="tabpanel" aria-labelledby="result-files-tab" hidden={tab !== 'result-files'}>
      <PanelTitle title="Arquivos e objetos" icon={<ListFilter size={20} aria-hidden="true" />} action={<span className="mono muted">{number(rows.length)} de {number(stats.count)}</span>} />
      <div className="filters">
        <label className="search"><span>Buscar arquivo</span><div><Search size={18} aria-hidden="true" /><input placeholder="Nome ou caminho" value={search} onChange={event => { setSearch(event.target.value); setPage(0) }} /></div></label>
        <label><span>Avaliação</span><select value={assessment} onChange={event => { setAssessment(event.target.value as Assessment | ''); setPage(0) }}>
          <option value="">Todas as avaliações</option>{Object.entries(assessmentLabels).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
        </select></label>
        <label><span>Cobertura</span><select value={coverage} onChange={event => { setCoverage(event.target.value as ReadStatus | 'gaps' | ''); setPage(0) }}>
          <option value="">Todas as coberturas</option><option value="gaps">Com lacunas</option>
          {Object.entries(coverageLabels).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
        </select></label>
      </div>
      {rows.length ? <div className="table-wrap"><table>
        <thead><tr><th scope="col">Arquivo</th><th scope="col">Avaliação</th><th scope="col">Cobertura</th><th scope="col">Motivo</th></tr></thead>
        <tbody>{rows.slice(effectivePage * pageSize, (effectivePage + 1) * pageSize).map(item => {
          const finding = findings.get(item.subject_id)
          // A linha toda abre o Inspetor; o botão do nome continua sendo o alvo de teclado. Arrastar para selecionar texto não abre.
          return <tr key={item.subject_id} className="row-open" data-selected={selected === item.subject_id || undefined}
            onClick={event => { if (!(event.target as HTMLElement).closest('button') && !String(getSelection())) open({ subjectId: item.subject_id }) }}>
            <td><button type="button" className="text-button file-button" onClick={() => open({ subjectId: item.subject_id })}>
              <FileIcon format={item.format} />{fileName(item.locator)}</button>
              {item.parent_id && <small>Objeto interno</small>}</td>
            <td>{finding ? <AssessmentBadge value={finding.assessment} /> : 'Avaliação indisponível'}</td>
            <td><CoverageBadge value={item.read_status} /></td>
            <td>{finding?.reason ?? 'Motivo indisponível'}</td>
          </tr>
        })}</tbody>
      </table></div> : stats.count === 0 ? <Empty title="Nenhum objeto no relatório">{session.reason ?? 'A sessão encerrou sem objetos examinados.'}</Empty> :
        <Empty title="Nenhum arquivo corresponde aos filtros" action={<button type="button" className="button secondary compact" onClick={clear}>Limpar filtros</button>} />}
      <Pager page={effectivePage} pages={pages} change={setPage} />
    </section>
    <details className="panel studio-history"><summary>Configuração usada na análise</summary>
      <p>Scanner {report.tool_version} · Política v{report.policy_version} · Relatório v{report.schema_version}.</p>
      <p>Snapshot de perfil indisponível neste relatório. Sem benchmark vinculado à execução.</p>
      <p>Consulte os estágios registrados por objeto no inspetor de arquivos.</p>
      <a className="text-button" href="#/studio">Abrir Cerberus Studio →</a>
    </details>
    <p className="report-meta">Relatório v{report.schema_version} · Scanner {report.tool_version} · Política v{report.policy_version}</p>
  </>
}
