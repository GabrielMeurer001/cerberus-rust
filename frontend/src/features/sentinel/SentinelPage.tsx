import { Activity, Cpu, FileSearch, Globe, RefreshCw, ShieldCheck } from 'lucide-react'
import { useEffect, useState } from 'react'
import { assessmentLabels, type ScanReport } from '../../domain/contracts'
import {
  accessLabels,
  buildProcessHierarchy,
  confidenceLabels,
  filterProcesses,
  protectionLabels,
  protocolLabels,
  verdictLabels,
  type CollectionAccess,
  type EndpointSnapshot,
  type IntegrityReport,
  type InvestigationCase,
  type NetworkFlow,
  type OracleCaseView,
  type ProcessRecord,
  type ProtectionState,
  type SentinelPort,
} from '../../domain/sentinel'
import { Badge, Banner, Empty, Loading, Metric, PageHeading, PanelTitle, Tabs } from '../../ui/primitives'

function accessTone(access: CollectionAccess) {
  if (access === 'complete') return 'success'
  if (access === 'access_denied' || access === 'protected_process') return 'warning'
  return 'danger'
}

function protectionTone(state: ProtectionState) {
  if (state === 'active') return 'success'
  if (state === 'disabled') return 'danger'
  return 'warning'
}

function formatBytes(bytes?: number | null) {
  if (bytes === undefined || bytes === null) return 'Desconhecido'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`
}

export function SentinelPage({ port, desktop }: { port: SentinelPort; desktop: boolean }) {
  const [tab, setTab] = useState<'processos' | 'rede' | 'integridade' | 'timeline'>('processos')
  const [snapshot, setSnapshot] = useState<EndpointSnapshot>()
  const [integrity, setIntegrity] = useState<IntegrityReport>()
  const [caseBundle, setCaseBundle] = useState<{ caseData: InvestigationCase; oracleView: OracleCaseView }>()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [query, setQuery] = useState('')
  const [accessFilter, setAccessFilter] = useState<'all' | 'complete' | 'restricted'>('all')
  const [selectedPid, setSelectedPid] = useState<number>()
  const [inspected, setInspected] = useState<{ process: ProcessRecord; flows: NetworkFlow[] }>()
  const [scanResult, setScanResult] = useState<{ pid: number; report: ScanReport }>()
  const [scanningPid, setScanningPid] = useState<number>()

  async function refresh() {
    setLoading(true)
    setError('')
    try {
      const [snap, intRep, sample] = await Promise.all([
        port.captureSnapshot(),
        port.collectIntegrity(),
        port.sampleCase(),
      ])
      setSnapshot(snap)
      setIntegrity(intRep)
      setCaseBundle(sample)
      const firstReadable = snap.processes.find(p => p.access === 'complete') ?? snap.processes[0]
      if (firstReadable) {
        setSelectedPid(firstReadable.key.pid)
        const detail = await port.inspectPid(firstReadable.key.pid)
        setInspected(detail)
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void refresh()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  async function pickProcess(pid: number) {
    setSelectedPid(pid)
    setScanResult(undefined)
    try {
      const detail = await port.inspectPid(pid)
      setInspected(detail)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    }
  }

  async function runStaticScan(pid: number) {
    setScanningPid(pid)
    setError('')
    try {
      const { process, report } = await port.scanPid(pid)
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
  const filtered = filterProcesses(processes, query, accessFilter)
  const hierarchy = buildProcessHierarchy(filtered)
  const restrictedCount = processes.filter(p => p.access !== 'complete').length

  return (
    <>
      <PageHeading
        title="Sentinel · Network & Integrity"
        action={
          <button type="button" className="button secondary compact" onClick={() => void refresh()}>
            <RefreshCw size={16} aria-hidden="true" /> Atualizar snapshot
          </button>
        }
      >
        Observação local e somente leitura de processos, endpoints TCP/UDP, postura do Windows e correlação com o Binary Inspector.
      </PageHeading>

      {error && <Banner tone="danger">{error}</Banner>}

      <Banner tone="info">
        <strong>Escopo e cobertura ({desktop ? 'Coleta Win32 local' : 'Simulador determinístico'}):</strong> Sem driver próprio, sem bloqueio automático e sem interceptação TLS. Falhas de permissão e sensores ausentes aparecem como lacunas explícitas.
      </Banner>

      <section className="metrics" aria-label="Resumo do endpoint">
        <Metric
          icon={<Cpu size={20} />}
          tone="info"
          label="Processos observados"
          value={processes.length}
          detail={`${processes.length - restrictedCount} com leitura completa · ${restrictedCount} restritos/protegidos`}
        />
        <Metric
          icon={<Globe size={20} />}
          tone="neutral"
          label="Endpoints TCP/UDP"
          value={flows.length}
          detail="Atribuídos por instância de processo (IP Helper)"
        />
        <Metric
          icon={<ShieldCheck size={20} />}
          tone={integrity ? protectionTone(integrity.defender_status) : 'warning'}
          label="Postura de proteção"
          value={integrity ? protectionLabels[integrity.defender_status] : 'Desconhecido'}
          detail={`Firewall: ${integrity ? protectionLabels[integrity.firewall_public] : 'Desconhecido'}`}
        />
        <Metric
          icon={<Activity size={20} />}
          tone="info"
          label="Cobertura e lacunas"
          value={(snapshot?.gaps?.length ?? 0) + (integrity?.gaps.length ?? 0)}
          detail="Limitações registradas no snapshot atual"
        />
      </section>

      <Tabs
        label="Seções do Sentinel"
        value={tab}
        onChange={id => setTab(id as typeof tab)}
        items={[
          { id: 'processos', label: 'Processos (Sentinel)' },
          { id: 'rede', label: 'Rede (Network)' },
          { id: 'integridade', label: 'Integridade (Integrity)' },
          { id: 'timeline', label: 'Timeline & Casos' },
        ]}
      />

      {tab === 'processos' && (
        <div className="split" id="processos-panel" role="tabpanel" aria-labelledby="processos-tab">
          <section className="panel">
            <PanelTitle icon={<Cpu size={18} />} title="Inventário e árvore de processos" />
            <div className="toolbar">
              <label className="field">
                <span>Buscar processo ou caminho</span>
                <input
                  type="search"
                  aria-label="Buscar processo ou caminho"
                  placeholder="Ex.: orbit-launcher.exe, 4120…"
                  value={query}
                  onChange={e => setQuery(e.target.value)}
                />
              </label>
              <label className="field">
                <span>Filtrar por cobertura</span>
                <select
                  aria-label="Filtrar por cobertura"
                  value={accessFilter}
                  onChange={e => setAccessFilter(e.target.value as typeof accessFilter)}
                >
                  <option value="all">Todos os estados</option>
                  <option value="complete">Leitura completa</option>
                  <option value="restricted">Acesso negado / Protegido</option>
                </select>
              </label>
            </div>

            {hierarchy.length === 0 ? (
              <Empty title="Nenhum processo corresponde ao filtro">Ajuste a busca ou limpe o filtro de cobertura.</Empty>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Processo (Árvore pai/filho)</th>
                      <th scope="col">PID</th>
                      <th scope="col">PPID</th>
                      <th scope="col">Memória</th>
                      <th scope="col">Cobertura</th>
                    </tr>
                  </thead>
                  <tbody>
                    {hierarchy.map(({ record, depth }) => {
                      const activeRow = record.key.pid === selectedPid
                      return (
                        <tr key={`${record.key.pid}-${record.key.created_at_unix_ms}`} data-selected={activeRow}>
                          <td>
                            <button
                              type="button"
                              className="link-button"
                              style={{ paddingLeft: `${depth * 14}px` }}
                              onClick={() => void pickProcess(record.key.pid)}
                            >
                              {depth > 0 ? '↳ ' : ''}
                              {record.name}
                            </button>
                          </td>
                          <td><code>{record.key.pid}</code></td>
                          <td><code>{record.parent_pid ?? '—'}</code></td>
                          <td>{formatBytes(record.working_set_bytes)}</td>
                          <td>
                            <Badge tone={accessTone(record.access)}>{accessLabels[record.access]}</Badge>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <aside className="panel" aria-label="Inspetor de processo">
            <PanelTitle icon={<FileSearch size={18} />} title="Propriedades e Binary Inspector" />
            {!inspected ? (
              <Empty title="Selecione um processo">Escolha uma linha na tabela para inspecionar assinatura, hash e conexões.</Empty>
            ) : (
              <div className="stack">
                <div>
                  <h3>{inspected.process.name} (PID {inspected.process.key.pid})</h3>
                  <p>
                    <Badge tone={accessTone(inspected.process.access)}>
                      {accessLabels[inspected.process.access]}
                    </Badge>
                  </p>
                </div>

                <dl className="kv-list">
                  <div>
                    <dt>Chave de instância (ProcessKey)</dt>
                    <dd><code>{inspected.process.key.host_id}:{inspected.process.key.boot_id}:{inspected.process.key.pid}:{inspected.process.key.created_at_unix_ms}</code></dd>
                  </div>
                  <div>
                    <dt>Caminho do executável</dt>
                    <dd><code>{inspected.process.image_path ?? 'Indisponível (sem permissão ou processo de kernel)'}</code></dd>
                  </div>
                  {inspected.process.command_line_redacted && (
                    <div>
                      <dt>Linha de comando (redigida)</dt>
                      <dd><code>{inspected.process.command_line_redacted}</code></dd>
                    </div>
                  )}
                  {inspected.process.artifact && (
                    <>
                      <div>
                        <dt>SHA-256 em disco</dt>
                        <dd><code>{inspected.process.artifact.sha256 ?? 'Não calculado'}</code></dd>
                      </div>
                      <div>
                        <dt>Assinatura Authenticode (offline)</dt>
                        <dd>
                          <code>{inspected.process.artifact.signature_status ?? 'Desconhecida'}</code>
                          {inspected.process.artifact.signer ? ` (${inspected.process.artifact.signer})` : ''}
                        </dd>
                      </div>
                    </>
                  )}
                </dl>

                {inspected.process.artifact?.disk_modified_after_start && (
                  <Banner tone="warning">
                    <strong>Atenção de proveniência:</strong> O arquivo executável em disco foi modificado após o horário de criação deste processo. A versão em disco pode divergir da imagem carregada em memória.
                  </Banner>
                )}

                {(inspected.process.gaps?.length ?? 0) > 0 && (
                  <div>
                    <h4>Lacunas de cobertura deste processo</h4>
                    <ul>
                      {inspected.process.gaps?.map((gap, i) => <li key={i}>{gap}</li>)}
                    </ul>
                  </div>
                )}

                <div>
                  <h4>Conexões associadas ({inspected.flows.length})</h4>
                  {inspected.flows.length === 0 ? (
                    <p>Nenhum endpoint TCP/UDP ativo para este PID no snapshot.</p>
                  ) : (
                    <ul>
                      {inspected.flows.map(f => (
                        <li key={f.flow_id}>
                          <code>{protocolLabels[f.protocol]}</code> {f.local_addr}:{f.local_port}
                          {f.remote_addr ? ` → ${f.remote_addr}:${f.remote_port}` : ''}
                          {f.tcp_state ? ` (${f.tcp_state})` : ''}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                {inspected.process.image_path && (
                  <div>
                    <button
                      type="button"
                      className="button primary"
                      disabled={scanningPid === inspected.process.key.pid}
                      onClick={() => void runStaticScan(inspected.process.key.pid)}
                    >
                      <FileSearch size={16} aria-hidden="true" />{' '}
                      {scanningPid === inspected.process.key.pid
                        ? 'Analisando no Binary Inspector…'
                        : 'Analisar no Binary Inspector'}
                    </button>
                  </div>
                )}

                {scanResult && scanResult.pid === inspected.process.key.pid && (
                  <div className="panel" aria-live="polite">
                    <h4>Relatório do Binary Inspector ({scanResult.report.scan_id})</h4>
                    {scanResult.report.findings.map(f => (
                      <div key={f.finding_id}>
                        <p>
                          <Badge tone={f.assessment === 'threat_identified' ? 'danger' : f.assessment === 'suspicious' ? 'warning' : 'success'}>
                            {assessmentLabels[f.assessment]}
                          </Badge>{' '}
                          <span>Política v{f.policy_version}</span>
                        </p>
                        <p>{f.reason}</p>
                        <p><small>Motores aplicados: {f.engines_applied.join(', ')}</small></p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </aside>
        </div>
      )}

      {tab === 'rede' && (
        <section className="panel" id="rede-panel" role="tabpanel" aria-labelledby="rede-tab">
          <PanelTitle icon={<Globe size={18} />} title="Quem está falando com a internet? (Endpoints TCP/UDP)" />
          <Banner tone="info">
            Uma conexão de rede não equivale a uma requisição HTTP em texto claro. Volume por fluxo exibe <strong>Desconhecido</strong> quando não há contadores ETW validados (nunca zero falso).
          </Banner>
          {flows.length === 0 ? (
            <Empty title="Nenhuma conexão observada">Nenhum endpoint TCP/UDP retornado no snapshot atual.</Empty>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">PID / Instância</th>
                    <th scope="col">Protocolo</th>
                    <th scope="col">Endpoint local</th>
                    <th scope="col">Endpoint remoto</th>
                    <th scope="col">Estado</th>
                    <th scope="col">Volume</th>
                    <th scope="col">Fonte da evidência</th>
                  </tr>
                </thead>
                <tbody>
                  {flows.map(f => {
                    const procName = processes.find(p => p.key.pid === f.pid)?.name ?? 'Processo não listado'
                    return (
                      <tr key={f.flow_id}>
                        <td>
                          <strong>{procName}</strong> (PID <code>{f.pid}</code>)
                        </td>
                        <td><Badge tone="info">{protocolLabels[f.protocol]}</Badge></td>
                        <td><code>{f.local_addr}:{f.local_port}</code></td>
                        <td><code>{f.remote_addr ? `${f.remote_addr}:${f.remote_port}` : '—'}</code></td>
                        <td><code>{f.tcp_state ?? 'stateless'}</code></td>
                        <td>{f.bytes_sent !== undefined ? formatBytes(f.bytes_sent) : 'Desconhecido'}</td>
                        <td><code>{f.source}</code></td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {tab === 'integridade' && integrity && (
        <div className="stack" id="integridade-panel" role="tabpanel" aria-labelledby="integridade-tab">
          <section className="panel">
            <PanelTitle icon={<ShieldCheck size={18} />} title="Postura e verificações de componentes (Somente leitura)" />
            <Banner tone="warning">
              <strong>Reparação não é detecção:</strong> SFC (<code>/verifyonly</code>) e DISM (<code>/ScanHealth</code>) verificam integridade de componentes do Windows sem alterar o sistema. Resultado desconhecido nunca é tratado como sucesso.
            </Banner>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Componente</th>
                    <th scope="col">Comando / Fonte</th>
                    <th scope="col">Veredito</th>
                    <th scope="col">Resumo e evidência bruta</th>
                  </tr>
                </thead>
                <tbody>
                  {integrity.components.length === 0 ? (
                    <tr>
                      <td colSpan={4}>Verificações pesadas (SFC/DISM) aguardam solicitação explícita para preservar orçamento computacional.</td>
                    </tr>
                  ) : (
                    integrity.components.map(c => (
                      <tr key={c.component}>
                        <td><strong>{c.component.toUpperCase()}</strong></td>
                        <td><code>{c.command}</code></td>
                        <td>
                          <Badge tone={c.verdict === 'intact' ? 'success' : c.verdict === 'violation_detected' ? 'danger' : 'warning'}>
                            {verdictLabels[c.verdict]}
                          </Badge>
                        </td>
                        <td>
                          <p>{c.summary}</p>
                          <small><code>{c.raw_excerpt}</code></small>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel">
            <PanelTitle title={`Inicialização automática e baseline de arquivos (${integrity.startup_entries.length} entradas)`} />
            {integrity.startup_entries.length === 0 ? (
              <p>Nenhum item encontrado nas pastas de inicialização automática do usuário atual.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Local</th>
                      <th scope="col">Nome</th>
                      <th scope="col">Caminho</th>
                      <th scope="col">Assinatura</th>
                    </tr>
                  </thead>
                  <tbody>
                    {integrity.startup_entries.map((entry, idx) => (
                      <tr key={idx}>
                        <td><code>{entry.location}</code></td>
                        <td><strong>{entry.name}</strong></td>
                        <td><code>{entry.target_path}</code></td>
                        <td><code>{entry.signature_status ?? 'Não verificada'}</code></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      {tab === 'timeline' && caseBundle && (
        <div className="stack" id="timeline-panel" role="tabpanel" aria-labelledby="timeline-tab">
          <section className="panel">
            <PanelTitle icon={<Activity size={18} />} title={`Grafo de investigação e timeline (${caseBundle.caseData.case_id})`} />
            <p>{caseBundle.caseData.summary}</p>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Origem</th>
                    <th scope="col">Relação</th>
                    <th scope="col">Destino</th>
                    <th scope="col">Confiança</th>
                    <th scope="col">Evidência e observação</th>
                  </tr>
                </thead>
                <tbody>
                  {caseBundle.caseData.edges.map(edge => (
                    <tr key={edge.edge_id}>
                      <td><code>{edge.from_node}</code></td>
                      <td><code>{edge.relation}</code></td>
                      <td><code>{edge.to_node}</code></td>
                      <td>
                        <Badge tone={edge.confidence === 'observed' ? 'success' : 'warning'}>
                          {confidenceLabels[edge.confidence]}
                        </Badge>
                      </td>
                      <td>
                        <code>{edge.evidence_id}</code> · {edge.note}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel">
            <PanelTitle title="Projeção somente leitura para o Oracle (Proteção contra Prompt Injection)" />
            <p>IDs verificáveis citados: <code>{caseBundle.oracleView.verified_evidence_ids.join(', ')}</code></p>
            <ul>
              {caseBundle.oracleView.inert_facts.map((fact, idx) => (
                <li key={idx}><code>{fact}</code></li>
              ))}
            </ul>
            {caseBundle.oracleView.uncollected_scope.length > 0 && (
              <div>
                <h4>Limitações e escopo não coletado</h4>
                <ul>
                  {caseBundle.oracleView.uncollected_scope.map((lim, idx) => <li key={idx}>{lim}</li>)}
                </ul>
              </div>
            )}
          </section>
        </div>
      )}
    </>
  )
}
