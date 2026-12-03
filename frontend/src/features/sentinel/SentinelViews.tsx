import { Activity, Cpu, FileSearch, Globe, Search, ShieldCheck } from 'lucide-react'
import { assessmentLabels, stageStatusLabels, type ScanReport } from '../../domain/contracts'
import {
  accessLabels,
  baselineChangeLabels,
  confidenceLabels,
  protectionLabels,
  protocolLabels,
  relationLabels,
  sentinelStageLabels,
  verdictLabels,
  type CollectionAccess,
  type DnsCacheEntry,
  type DriverRecord,
  type EventLogChannel,
  type IntegrityReport,
  type IntegrityVerdict,
  type InvestigationCase,
  type NetworkFlow,
  type OracleCaseView,
  type ProcessRecord,
  type ProtectionState,
  type TransportProtocol,
} from '../../domain/sentinel'
import { useState } from 'react'
import { clock, number } from '../../ui/format'
import { Badge, Banner, Empty, PanelTitle } from '../../ui/primitives'
import { DriversPanel } from './SentinelExplorerViews'
import { accessCoverage, endpoint, flowKind, flowState, groupFlows } from './SentinelOverview'

export type AccessFilter = 'all' | 'complete' | 'restricted' | 'review'

export function formatBytes(bytes?: number | null) {
  if (bytes === undefined || bytes === null) return 'Desconhecido'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`
}

function accessTone(access: CollectionAccess) {
  if (access === 'complete') return 'success'
  if (access === 'access_denied' || access === 'protected_process') return 'warning'
  return 'danger'
}

const protectionTone = (state: ProtectionState) => state === 'active' ? 'success' : state === 'disabled' ? 'danger' : 'warning'
const verdictTone = (verdict: IntegrityVerdict) => verdict === 'intact' ? 'success' : verdict === 'violation_detected' ? 'danger' : 'warning'
const signatureText = (status?: string | null) => status === 'valid' ? 'Válida' : status === 'unsigned' ? 'Sem assinatura' : status ?? 'Não verificada'
const shortHash = (hash?: string | null) => hash ? `${hash.slice(0, 8)}…${hash.slice(-8)}` : '—'
const seconds = (ms: number) => `${(ms / 1000).toLocaleString('pt-BR', { maximumFractionDigits: 2 })} s`

function CountRow({ label, count, block }: { label: string; count: number; block: string }) {
  return <li data-zero={count === 0}>
    <span className="sn-count-label">{label}</span>
    <span className="sn-blocks" aria-hidden="true">
      {Array.from({ length: Math.min(count, 12) }, (_, i) => <span key={i} className={block} />)}
      {count > 12 && <span className="sn-more">+{count - 12}</span>}
    </span>
    <strong className="mono">{number(count)}</strong>
  </li>
}

export function ProcessesView({ processes, tree, flows, query, setQuery, filter, setFilter, selectedPid, pick, inspected, scanResult, scanningPid, scan, reviewCount }: {
  processes: ProcessRecord[]
  /** Processos com sinal para revisar (sem assinatura válida ou alterados no disco). */
  reviewCount: number
  tree: { record: ProcessRecord; depth: number }[]
  flows: NetworkFlow[]
  query: string
  setQuery: (query: string) => void
  filter: AccessFilter
  setFilter: (filter: AccessFilter) => void
  selectedPid?: number
  pick: (pid: number) => void
  inspected?: { process: ProcessRecord; flows: NetworkFlow[] }
  scanResult?: { pid: number; report: ScanReport }
  scanningPid?: number
  scan: (pid: number) => void
}) {
  const restricted = processes.filter(p => p.access !== 'complete').length
  const maxMemory = Math.max(1, ...processes.map(p => p.working_set_bytes ?? 0))
  const filters: [AccessFilter, string, number][] = [
    ['all', 'Todos', processes.length],
    ['complete', 'Leitura completa', processes.length - restricted],
    ['restricted', 'Restritos', restricted],
    ['review', 'Para revisar', reviewCount],
  ]
  return (
    <div className="sn-split" id="processos-panel" role="tabpanel" aria-labelledby="processos-tab">
      <section className="panel">
        <PanelTitle icon={<Cpu size={18} />} title="Árvore de processos" />
        <div className="sn-toolbar">
          <label className="sn-field">
            <span>Buscar processo</span>
            <span className="sn-search">
              <Search size={16} aria-hidden="true" />
              <input type="search" placeholder="Nome, PID ou caminho" value={query} onChange={e => setQuery(e.target.value)} />
            </span>
          </label>
          <div className="sn-segmented" role="group" aria-label="Filtrar processos">
            {filters.map(([id, label, count]) => (
              <button type="button" key={id} aria-pressed={filter === id} onClick={() => setFilter(id)}>
                {label} <span className="mono">{count}</span>
              </button>
            ))}
          </div>
        </div>
        {tree.length === 0 ? (
          <Empty title="Nenhum processo corresponde ao filtro">{filter === 'review' && !query ? 'Nada para revisar: todo executável tem assinatura válida e não mudou no disco desde que o processo iniciou.' : 'Ajuste a busca ou limpe o filtro.'}</Empty>
        ) : (
          <div className="table-wrap">
            <table className="sn-table">
              <thead>
                <tr>
                  <th scope="col">Processo</th>
                  <th scope="col" className="sn-num">PID</th>
                  <th scope="col">Memória</th>
                  <th scope="col" className="sn-num">Rede</th>
                  <th scope="col">Assinatura</th>
                  <th scope="col">Cobertura</th>
                </tr>
              </thead>
              <tbody>
                {tree.map(({ record, depth }) => {
                  const pid = record.key.pid
                  const art = record.artifact
                  const ws = record.working_set_bytes
                  return (
                    <tr key={`${pid}-${record.key.created_at_unix_ms}`} data-selected={pid === selectedPid}>
                      <td>
                        <span className="sn-tree" style={{ paddingLeft: `${depth * 18}px` }}>
                          {depth > 0 && <span className="sn-guide" aria-hidden="true">└</span>}
                          <button type="button" className="sn-row-button" aria-pressed={pid === selectedPid} onClick={() => pick(pid)}>{record.name}</button>
                        </span>
                      </td>
                      <td className="sn-num mono">{pid}</td>
                      <td>
                        {ws === undefined ? <span className="muted">Desconhecido</span> : (
                          <span className="sn-mem">
                            <span className="sn-bar" aria-hidden="true"><span style={{ width: `${Math.max(4, Math.round(ws / maxMemory * 100))}%` }} /></span>
                            <span className="mono">{formatBytes(ws)}</span>
                          </span>
                        )}
                      </td>
                      <td className="sn-num mono">{flows.filter(f => f.pid === pid).length}</td>
                      <td>
                        {art ? <>
                          <span className={art.signature_status === 'valid' ? 'sn-sig-valid' : 'sn-sig'}>{signatureText(art.signature_status)}</span>
                          {art.signer && <span className="muted"> · {art.signer}</span>}
                          {art.disk_modified_after_start && <span className="sn-sig-warn"> · disco alterado</span>}
                        </> : <span className="muted">—</span>}
                      </td>
                      <td><span className="sn-coverage"><span className={'cv ' + accessCoverage[record.access]} aria-hidden="true" />{accessLabels[record.access]}</span></td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
        <p className="sn-foot">Memória desconhecida não vira zero: sem permissão de leitura o valor fica em branco e a lacuna vai para a cobertura.</p>
      </section>

      <aside className="panel sn-inspector" aria-label="Inspetor de processo">
        {!inspected ? <>
          <PanelTitle icon={<FileSearch size={18} />} title="Inspetor" />
          <Empty title="Selecione um processo">Escolha uma linha da árvore para ver assinatura, hash e conexões.</Empty>
        </> : <ProcessInspector inspected={inspected} scanResult={scanResult} scanningPid={scanningPid} scan={scan} />}
      </aside>
    </div>
  )
}

function ProcessInspector({ inspected, scanResult, scanningPid, scan }: {
  inspected: { process: ProcessRecord; flows: NetworkFlow[] }
  scanResult?: { pid: number; report: ScanReport }
  scanningPid?: number
  scan: (pid: number) => void
}) {
  const p = inspected.process
  const art = p.artifact
  const user = p.user_time_ms ?? 0
  const kernel = p.kernel_time_ms ?? 0
  return <>
    <header className="sn-inspector-head">
      <span className="sn-label">Inspetor</span>
      <h2>{p.name}</h2>
      <code>{p.image_path ?? 'Caminho indisponível (sem permissão ou processo de kernel)'}</code>
      <Badge tone={accessTone(p.access)}>{accessLabels[p.access]}</Badge>
    </header>
    <div className="sn-inspector-body">
      {art?.disk_modified_after_start && (
        <Banner tone="warning"><strong>Disco alterado após o início.</strong> O arquivo foi modificado depois que o processo começou; o que está rodando pode não ser o que está no disco.</Banner>
      )}
      <dl className="sn-facts">
        <div><dt>PID</dt><dd className="mono">{p.key.pid}</dd></div>
        <div><dt>Pai</dt><dd className="mono">{p.parent_pid ?? '—'}</dd></div>
        <div><dt>Criado</dt><dd className="mono">{p.key.created_at_unix_ms > 0 ? clock(p.key.created_at_unix_ms) : 'Desconhecido'}</dd></div>
        <div><dt>Memória</dt><dd className="mono">{formatBytes(p.working_set_bytes)}</dd></div>
        {p.unbacked_exec_regions !== undefined && (
          <div><dt>Regiões exec. privadas</dt><dd className="mono">{p.unbacked_exec_regions}</dd></div>
        )}
        {p.rwx_regions !== undefined && (
          <div><dt>Regiões RWX</dt><dd className="mono">{p.rwx_regions}</dd></div>
        )}
      </dl>
      {user + kernel > 0 && (
        <div className="sn-block">
          <h3 className="sn-label">Tempo de CPU · {number(user + kernel)} ms</h3>
          <span className="sn-cpu" role="img" aria-label={`CPU: ${user} ms em modo usuário e ${kernel} ms em modo kernel`}>
            <span className="sn-cpu-user" style={{ flexGrow: user }} />
            <span className="sn-cpu-kernel" style={{ flexGrow: kernel }} />
          </span>
          <p className="sn-cpu-legend"><span>Usuário <b className="mono">{number(user)} ms</b></span><span>Kernel <b className="mono">{number(kernel)} ms</b></span></p>
        </div>
      )}
      {p.command_line_redacted && (
        <div className="sn-block">
          <h3 className="sn-label">Linha de comando (redigida)</h3>
          <code className="sn-code">{p.command_line_redacted}</code>
        </div>
      )}
      {art && (
        <div className="sn-block">
          <h3 className="sn-label">Arquivo em disco</h3>
          <dl className="sn-rows">
            <div><dt>Tamanho</dt><dd className="mono">{formatBytes(art.size)}</dd></div>
            <div><dt>Assinatura</dt><dd>{signatureText(art.signature_status)}{art.signer ? ` · ${art.signer}` : ''}</dd></div>
            <div><dt>SHA-256</dt><dd><code className="sn-hash">{art.sha256 ?? 'Não calculado'}</code></dd></div>
          </dl>
        </div>
      )}
      <div className="sn-block">
        <h3 className="sn-label">Chave de instância (ProcessKey)</h3>
        <code className="sn-code">{p.key.host_id}:{p.key.boot_id}:{p.key.pid}:{p.key.created_at_unix_ms}</code>
      </div>
      {(p.gaps?.length ?? 0) > 0 && (
        <div className="sn-block">
          <h3 className="sn-label">Lacunas deste processo</h3>
          <ul className="sn-gaps">{p.gaps?.map((gap, i) => <li key={i}>{gap}</li>)}</ul>
        </div>
      )}
      <div className="sn-block">
        <h3 className="sn-label">Módulos / DLLs carregadas · {(p.modules ?? []).length}</h3>
        {(p.modules ?? []).length === 0 ? (
          <p className="muted">Nenhum módulo listado (pode exigir elevação ou processo protegido).</p>
        ) : (
          <ul className="sn-conns">
            {(p.modules ?? []).slice(0, 30).map((m, idx) => (
              <li key={`${m.name}-${m.base_addr ?? idx}`}>
                <strong>{m.name}</strong>
                {m.signature_status && (
                  <Badge tone={m.signature_status === 'valid' ? 'success' : 'warning'}>{signatureText(m.signature_status)}</Badge>
                )}
                <span className="mono muted">{m.size_bytes !== undefined ? formatBytes(m.size_bytes) : '—'}</span>
                <code className="sn-path">{m.path}</code>
              </li>
            ))}
          </ul>
        )}
        {(p.modules ?? []).length > 30 && (
          <p className="muted sn-small">Exibindo 30 de {(p.modules ?? []).length} módulos carregados neste processo.</p>
        )}
      </div>
      <div className="sn-block">
        <h3 className="sn-label">Conexões · {inspected.flows.length}</h3>
        {inspected.flows.length === 0 ? <p className="muted">Nenhum endpoint TCP/UDP ativo para este PID no snapshot.</p> : (
          <ul className="sn-conns">
            {inspected.flows.map(f => (
              <li key={f.flow_id}>
                <Badge tone={f.protocol.startsWith('tcp') ? 'info' : 'purple'}>{protocolLabels[f.protocol]}</Badge>
                <span className="mono">{f.local_addr}:{f.local_port}{f.remote_addr ? ` → ${f.remote_addr}:${f.remote_port}` : ''}</span>
                <span className="mono" data-kind={flowKind(f)}>{flowState(f)}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
      {p.image_path && <>
        <button type="button" className="button primary" disabled={scanningPid === p.key.pid} onClick={() => scan(p.key.pid)}>
          <FileSearch size={16} aria-hidden="true" /> {scanningPid === p.key.pid ? 'Analisando no Binary Inspector…' : 'Analisar no Binary Inspector'}
        </button>
        <p className="muted sn-small">A análise estática lê o arquivo sem executá-lo.</p>
      </>}
      {scanResult && scanResult.pid === p.key.pid && (
        <div className="sn-result" aria-live="polite">
          <h3 className="sn-label">Relatório do Binary Inspector · {scanResult.report.scan_id}</h3>
          {scanResult.report.findings.map(f => (
            <div key={f.finding_id} className="sn-block">
              <p>
                <Badge tone={f.assessment === 'threat_identified' ? 'danger' : f.assessment === 'suspicious' ? 'warning' : 'success'}>{assessmentLabels[f.assessment]}</Badge>{' '}
                <span className="muted">Política v{f.policy_version}</span>
              </p>
              <p>{f.reason}</p>
              <p className="muted sn-small">Motores aplicados: {f.engines_applied.join(', ')}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  </>
}

export function NetworkView({ processes, flows, dnsCache = [] }: {
  processes: ProcessRecord[]
  flows: NetworkFlow[]
  dnsCache?: DnsCacheEntry[]
}) {
  const groups = groupFlows(processes, flows)
  const count = (kind: string) => flows.filter(f => flowKind(f) === kind).length
  const remote = flows.filter(f => f.remote_addr).length
  const volume = (f: NetworkFlow) => f.bytes_sent === undefined && f.bytes_received === undefined
    ? <span className="muted">Desconhecido</span>
    : <span className="mono">↑ {formatBytes(f.bytes_sent)} · ↓ {formatBytes(f.bytes_received)}</span>
  return (
    <div className="sentinel-overview" id="rede-panel" role="tabpanel" aria-labelledby="rede-tab">
      <p className="sn-callout" role="note"><strong>Conexão não é requisição HTTP.</strong> O volume por fluxo só aparece com contadores ETW validados; sem eles fica <strong>Desconhecido</strong>, nunca zero.</p>
      <div className="sn-cards">
        <section className="panel sn-card">
          <h2 className="sn-label">Protocolo</h2>
          <ul className="sn-counts">
            {(Object.keys(protocolLabels) as TransportProtocol[]).map(p => (
              <CountRow key={p} label={protocolLabels[p]} count={flows.filter(f => f.protocol === p).length} block={p.startsWith('tcp') ? 'flow-established' : 'flow-stateless'} />
            ))}
          </ul>
        </section>
        <section className="panel sn-card">
          <h2 className="sn-label">Estado das conexões</h2>
          <ul className="sn-counts">
            <CountRow label="established" count={count('established')} block="flow-established" />
            <CountRow label="Outro estado TCP" count={count('other')} block="flow-other" />
            <CountRow label="UDP sem estado" count={count('stateless')} block="flow-stateless" />
          </ul>
        </section>
        <section className="panel sn-card">
          <h2 className="sn-label">Destino</h2>
          <ul className="sn-counts">
            <CountRow label="Com endpoint remoto" count={remote} block="cv-complete" />
            <CountRow label="Só endpoint local" count={flows.length - remote} block="cv-partial" />
          </ul>
        </section>
      </div>
      <section className="panel">
        <PanelTitle icon={<Globe size={18} />} title="Endpoints por processo" action={<span className="mono muted">{groups.length} processo(s)</span>} />
        {flows.length === 0 ? (
          <Empty title="Nenhuma conexão observada">Nenhum endpoint TCP/UDP retornado no snapshot atual.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="sn-table">
              <thead>
                <tr>
                  <th scope="col">Protocolo</th>
                  <th scope="col">Local</th>
                  <th scope="col">Remoto</th>
                  <th scope="col">Estado</th>
                  <th scope="col">Volume</th>
                  <th scope="col">Fonte</th>
                </tr>
              </thead>
              {groups.map(g => (
                <tbody key={g.pid}>
                  <tr className="sn-group">
                    <th scope="rowgroup" colSpan={6}><strong>{g.name}</strong> <span className="mono muted">PID {g.pid} · {g.flows.length} endpoint(s)</span></th>
                  </tr>
                  {g.flows.map(f => (
                    <tr key={f.flow_id}>
                      <td><Badge tone={f.protocol.startsWith('tcp') ? 'info' : 'purple'}>{protocolLabels[f.protocol]}</Badge></td>
                      <td className="mono">{f.local_addr}:{f.local_port}</td>
                      <td className="mono">{f.remote_addr ? endpoint(f) : '—'}</td>
                      <td className="mono" data-kind={flowKind(f)}>{flowState(f)}</td>
                      <td>{volume(f)}</td>
                      <td className="mono">{f.source}</td>
                    </tr>
                  ))}
                </tbody>
              ))}
            </table>
          </div>
        )}
      </section>

      <section className="panel">
        <PanelTitle icon={<Globe size={18} />} title="Cache DNS local" action={<span className="mono muted">{number(dnsCache.length)} registro(s)</span>} />
        {dnsCache.length === 0 ? (
          <Empty title="Cache DNS vazio ou restrito">Nenhuma entrada retornada por dnsapi (neste build do Windows o cache do sistema pode estar vazio ou restrito sem elevação).</Empty>
        ) : (
          <div className="table-wrap">
            <table className="sn-table">
              <thead>
                <tr>
                  <th scope="col">Domínio</th>
                  <th scope="col" className="sn-num">Tipo</th>
                  <th scope="col" className="sn-num">Flags</th>
                  <th scope="col">Fonte</th>
                </tr>
              </thead>
              <tbody>
                {dnsCache.slice(0, 80).map((entry, idx) => (
                  <tr key={`${entry.name}-${entry.record_type}-${idx}`}>
                    <td className="mono">{entry.name}</td>
                    <td className="sn-num mono">{entry.record_type}</td>
                    <td className="sn-num mono">{entry.flags}</td>
                    <td className="mono">{entry.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}

export function IntegrityView({ integrity, drivers = [], busy, status, verify, baseline, openPersistence }: {
  integrity: IntegrityReport
  drivers?: DriverRecord[]
  busy: boolean
  status: string
  verify?: (check: 'sfc' | 'dism') => void
  baseline?: (select: boolean) => void
  openPersistence?: () => void
}) {
  const posture = [
    ['Firewall · perfil', 'Domínio', integrity.firewall_domain],
    ['Firewall · perfil', 'Privado', integrity.firewall_private],
    ['Firewall · perfil', 'Público', integrity.firewall_public],
    ...(integrity.antivirus_health ? [['Antivírus', 'Central de Segurança', integrity.antivirus_health] as const] : []),
    ['Antivírus', 'Serviço do Defender', integrity.defender_status],
    ...(integrity.firewall_service ? [['Serviço', 'Firewall do Windows', integrity.firewall_service] as const] : []),
  ] as const
  const active = posture.filter(([, , state]) => state === 'active').length
  const checks = (['sfc', 'dism'] as const).map(id => ({ id, result: integrity.components.find(c => c.component === id) }))
  const maxDuration = Math.max(1, ...integrity.components.map(c => c.duration_ms))
  const changes = (['added', 'modified', 'removed'] as const).map(change => ({ change, count: integrity.baseline_diffs.filter(d => d.change === change).length }))
  const changeMark = { added: '+', modified: '~', removed: '−' } as const
  const changeTitle = { added: 'Adicionados', modified: 'Modificados', removed: 'Removidos' } as const

  return (
    <div className="sentinel-overview" id="integridade-panel" role="tabpanel" aria-labelledby="integridade-tab">
      <p className="sn-callout" role="note"><strong>Verificar não é reparar.</strong> SFC <code>/verifyonly</code> e DISM <code>/ScanHealth</code> só leem. Resultado desconhecido nunca conta como sucesso.</p>

      <section className="panel">
        <PanelTitle icon={<ShieldCheck size={18} />} title="Postura de proteção" action={<span className="mono muted">{active} de {posture.length} ativos</span>} />
        <ul className="sn-tiles">
          {posture.map(([kind, name, state]) => (
            <li key={name}>
              <span className="muted sn-small">{kind}</span>
              <strong>{name}</strong>
              <Badge tone={protectionTone(state)}>{protectionLabels[state]}</Badge>
            </li>
          ))}
        </ul>
      </section>

      <section className="panel">
        <PanelTitle title="Componentes do Windows" action={<span className="muted sn-small">Somente leitura · pode pedir elevação</span>} />
        <div className="sn-checks">
          {checks.map(({ id, result }) => (
            <article key={id} className="sn-check">
              <header>
                <h3>{id.toUpperCase()}</h3>
                {result ? <Badge tone={verdictTone(result.verdict)}>{verdictLabels[result.verdict]}</Badge> : <Badge>Não verificado</Badge>}
                {result && <code className="sn-check-cmd">{result.command}</code>}
              </header>
              {result ? <>
                <p>{result.summary}</p>
                <div className="sn-duration">
                  <span className="muted">Duração</span>
                  <span className="mono">{seconds(result.duration_ms)} · saída {result.exit_code ?? '—'}</span>
                </div>
                <span className="sn-bar" aria-hidden="true"><span style={{ width: `${Math.max(4, Math.round(result.duration_ms / maxDuration * 100))}%` }} /></span>
                <pre className="sn-code">{result.raw_excerpt}</pre>
              </> : <p className="muted">Verificação pesada: roda só quando pedida, para preservar o orçamento do computador.</p>}
              {verify && (
                <button type="button" className="button secondary compact" disabled={busy} onClick={() => verify(id)}>
                  {result ? 'Verificar de novo' : `Verificar com ${id.toUpperCase()}`}
                </button>
              )}
            </article>
          ))}
        </div>
      </section>

      <div className="sentinel-row even">
        <section className="panel">
          <PanelTitle
            title="Persistência detectada"
            action={openPersistence && <button type="button" className="button secondary compact" onClick={openPersistence}>Abrir Persistência</button>}
          />
          <dl className="sn-diff-counts">
            <div><dt>Startup / Registro</dt><dd className="mono">{integrity.startup_entries.length}</dd></div>
            <div><dt>Tarefas agendadas</dt><dd className="mono">{(integrity.scheduled_tasks ?? []).length}</dd></div>
            <div><dt>Assinaturas WMI</dt><dd className="mono">{(integrity.wmi_subscriptions ?? []).length}</dd></div>
          </dl>
          <p className="sn-foot">Pastas Startup, chaves Run/RunOnce/Winlogon/IFEO, Agendador de Tarefas e WMI ficam detalhados na aba Persistência.</p>
        </section>

        <section className="panel">
          <PanelTitle title="Baseline de arquivos" />
          <div className="sentinel-body">
            <dl className="sn-diff-counts">
              {changes.map(({ change, count }) => (
                <div key={change} data-change={change} data-zero={count === 0}><dt>{changeTitle[change]}</dt><dd className="mono">{count}</dd></div>
              ))}
            </dl>
            {integrity.baseline_diffs.length > 0 && (
              <ul className="sn-diffs">
                {integrity.baseline_diffs.map(d => (
                  <li key={d.locator} data-change={d.change}>
                    <span className="sn-diff-mark" aria-hidden="true">{changeMark[d.change]}</span>
                    <div>
                      <p><strong>{d.locator.split(/[\\/]/).pop() || d.locator}</strong> <span className="sn-small">{baselineChangeLabels[d.change]}</span></p>
                      <code className="sn-path">{d.locator}</code>
                      {(d.before_sha256 || d.after_sha256) && (
                        <p className="mono sn-small"><span className="muted">antes</span> <span title={d.before_sha256}>{shortHash(d.before_sha256)}</span> · <span className="muted">depois</span> <span title={d.after_sha256}>{shortHash(d.after_sha256)}</span></p>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
            {baseline && (
              <div className="sn-actions">
                <button type="button" className="button secondary compact" disabled={busy} onClick={() => baseline(true)}>Selecionar arquivos</button>
                <button type="button" className="button secondary compact" disabled={busy || !status} onClick={() => baseline(false)}>Comparar com baseline</button>
              </div>
            )}
            <p role="status" className="muted sn-small">{busy ? 'Verificação em andamento…' : status}</p>
          </div>
        </section>
      </div>

      <DriversPanel drivers={drivers} />

      {integrity.gaps.length > 0 && (
        <section className="sn-gap-box" aria-label="Lacunas da integridade">
          <h2 className="sn-label">Lacunas · {integrity.gaps.length}</h2>
          <ul className="sn-gaps">{integrity.gaps.map((gap, i) => <li key={i}>{gap}</li>)}</ul>
        </section>
      )}
    </div>
  )
}

export function CaseView({ bundle, saved, loading, openSaved, replay, queryEventLog }: {
  bundle?: { caseData: InvestigationCase; oracleView: OracleCaseView }
  saved: string[]
  loading: boolean
  openSaved: (id: string) => void
  replay?: () => void
  queryEventLog?: (channel: EventLogChannel) => void
}) {
  const [channel, setChannel] = useState<EventLogChannel>('System')
  const current = bundle?.caseData.case_id ?? ''
  return (
    <div className="sentinel-overview" id="timeline-panel" role="tabpanel" aria-labelledby="timeline-tab">
      {(saved.length > 0 || replay || queryEventLog) && (
        <div className="sn-toolbar sn-toolbar-flat">
          {saved.length > 0 && (
            <label className="sn-field">
              <span>Reabrir caso de uma captura</span>
              <select value={saved.includes(current) ? current : ''} disabled={loading} onChange={e => e.target.value && openSaved(e.target.value)}>
                <option value="">Escolher captura</option>
                {saved.map(id => <option key={id}>{id}</option>)}
              </select>
            </label>
          )}
          {queryEventLog && (
            <div className="sn-actions">
              <label className="sn-field">
                <span>Canal do Windows Event Log</span>
                <select value={channel} disabled={loading} onChange={e => setChannel(e.target.value as EventLogChannel)}>
                  <option value="System">System</option>
                  <option value="Application">Application</option>
                  <option value="Microsoft-Windows-Sysmon/Operational">Sysmon/Operational</option>
                  <option value="Security">Security (exige elevação)</option>
                </select>
              </label>
              <button type="button" className="button secondary compact" disabled={loading} onClick={() => queryEventLog(channel)}>
                Consultar canal
              </button>
            </div>
          )}
          {replay && <button type="button" className="button secondary compact" disabled={loading} onClick={replay}>Abrir exportação XML / EVTX</button>}
        </div>
      )}
      {!bundle ? (
        <section className="panel"><Empty title="Nenhum caso aberto">Capture um snapshot, abra uma captura salva ou importe eventos para investigar.</Empty></section>
      ) : <CaseDetail caseData={bundle.caseData} oracleView={bundle.oracleView} />}
    </div>
  )
}

function CaseDetail({ caseData, oracleView }: { caseData: InvestigationCase; oracleView: OracleCaseView }) {
  const edges = [...caseData.edges].sort((a, b) => a.observed_at_unix_ms - b.observed_at_unix_ms)
  const label = (id: string) => caseData.nodes.find(n => n.node_id === id)?.label ?? id
  const observed = edges.filter(e => e.confidence === 'observed').length
  const span = Math.max(1, caseData.window_end_unix_ms - caseData.window_start_unix_ms)
  const t0 = edges.length ? edges[0].observed_at_unix_ms : caseData.window_start_unix_ms
  const t1 = edges.length ? edges[edges.length - 1].observed_at_unix_ms : caseData.window_end_unix_ms
  const zoom = Math.max(1, t1 - t0)
  const lanes: { node: string; edges: typeof edges }[] = []
  for (const edge of edges) {
    const lane = lanes.find(l => l.node === edge.to_node)
    if (lane) lane.edges.push(edge)
    else lanes.push({ node: edge.to_node, edges: [edge] })
  }
  const at = (ms: number, from: number, width: number) => Math.min(100, Math.max(0, (ms - from) / width * 100))

  return <>
    <section className="panel sn-case-head">
      <div>
        <h2>{caseData.case_id}</h2>
        <p className="mono muted">{clock(caseData.window_start_unix_ms)} → {clock(caseData.window_end_unix_ms)} · janela de {Math.round(span / 60000)} min</p>
      </div>
      <dl className="sn-diff-counts">
        <div><dt>Entidades</dt><dd className="mono">{caseData.nodes.length}</dd></div>
        <div><dt>Observadas</dt><dd className="mono">{observed}</dd></div>
        <div data-change="modified" data-zero={edges.length - observed === 0}><dt>Temporais</dt><dd className="mono">{edges.length - observed}</dd></div>
        <div><dt>Evidências</dt><dd className="mono">{caseData.evidence.length}</dd></div>
      </dl>
    </section>

    <section className="panel">
      <PanelTitle icon={<Activity size={18} />} title="Linha do tempo" action={<span className="muted sn-small">Janela inteira em cima, trecho com eventos ampliado embaixo</span>} />
      {edges.length === 0 ? <Empty title="Sem relações no caso">O caso não tem eventos com horário para mostrar.</Empty> : (
        <div className="sentinel-body">
          <div className="case-rail" role="img" aria-label={`Janela de ${clock(caseData.window_start_unix_ms)} a ${clock(caseData.window_end_unix_ms)}; eventos entre ${clock(t0)} e ${clock(t1)}`}>
            {edges.map(e => <span key={e.edge_id} data-confidence={e.confidence} style={{ left: `${at(e.observed_at_unix_ms, caseData.window_start_unix_ms, span)}%` }} />)}
          </div>
          <div className="case-axis mono" aria-hidden="true"><span>{clock(caseData.window_start_unix_ms)}</span><span>{clock(caseData.window_end_unix_ms)}</span></div>
          <h3 className="sn-label">Ampliado: {clock(t0)} → {clock(t1)}</h3>
          <div className="table-wrap">
            <ol className="sn-lanes" aria-label="Eventos por entidade">
              {lanes.map(lane => (
                <li key={lane.node}>
                  <span className="sn-lane-name">{label(lane.node)}</span>
                  <span className="sn-lane-track">
                    {lane.edges.map(e => {
                      const pos = at(e.observed_at_unix_ms, t0, zoom)
                      return <span key={e.edge_id} className="sn-lane-event" data-confidence={e.confidence} data-end={pos > 60 || undefined}
                        style={pos > 60 ? { right: `${100 - pos}%` } : { left: `${pos}%` }}>
                        <span className="sn-lane-mark" aria-hidden="true" />
                        <span>{relationLabels[e.relation]} · {clock(e.observed_at_unix_ms)}<span className="sr-only">, {confidenceLabels[e.confidence]}</span></span>
                      </span>
                    })}
                  </span>
                </li>
              ))}
            </ol>
          </div>
          <ul className="chart-legend chart-legend-inline">
            <li><span className="sn-lane-mark" aria-hidden="true" /><span>Causalidade observada</span></li>
            <li><span className="sn-lane-mark" data-confidence="temporal_association" aria-hidden="true" /><span>Associação temporal (pode ser cache ou CDN)</span></li>
          </ul>
        </div>
      )}
    </section>

    <section className="panel">
      <PanelTitle title="Relações" action={<span className="mono muted">{edges.length}</span>} />
      <div className="table-wrap">
        <table className="sn-table">
          <thead>
            <tr><th scope="col">Origem</th><th scope="col">Relação</th><th scope="col">Destino</th><th scope="col">Confiança</th><th scope="col">Evidência</th></tr>
          </thead>
          <tbody>
            {edges.map(edge => (
              <tr key={edge.edge_id}>
                <td>{label(edge.from_node)}</td>
                <td className="sn-relation">{relationLabels[edge.relation]}</td>
                <td>{label(edge.to_node)}</td>
                <td><Badge tone={edge.confidence === 'observed' ? 'success' : 'warning'}>{confidenceLabels[edge.confidence]}</Badge></td>
                <td><code>{edge.evidence_id}</code> · {edge.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>

    <div className="sentinel-row">
      <section className="panel">
        <PanelTitle title={`Evidências · ${caseData.evidence.length}`} />
        <ul className="review-list">
          {caseData.evidence.map(ev => (
            <li key={ev.evidence_id} data-observed={ev.observed}>
              <div className="review-main">
                <p><code>{ev.evidence_id}</code> <span className="muted sn-small">{ev.rule_or_model_version} · confiança {ev.confidence}</span></p>
                <p>{ev.description}</p>
                {ev.limitations.map((lim, i) => <p key={i} className="muted sn-small">Limitação: {lim}</p>)}
              </div>
            </li>
          ))}
        </ul>
      </section>
      <section className="sn-gap-box" aria-label="Fora do alcance do caso">
        <h2 className="sn-label">Fora do alcance</h2>
        <ul className="stage-list">
          {caseData.limitations.map((lim, i) => <li key={i} data-status="unavailable"><span className="stage-pip" aria-hidden="true" /><span>{lim}</span></li>)}
          {caseData.coverage_stages.map(s => (
            <li key={s.stage} data-status={s.status}>
              <span className="stage-pip" aria-hidden="true" />
              <span><strong>{sentinelStageLabels[s.stage] ?? s.stage}</strong> · {stageStatusLabels[s.status]}{s.detail && <><br /><span className="muted">{s.detail}</span></>}</span>
            </li>
          ))}
        </ul>
      </section>
    </div>

    <details className="panel sn-details">
      <summary>Projeção para o Oracle · somente leitura</summary>
      <div className="sentinel-body">
        <p className="muted">O Oracle recebe só fatos inertes com referência à evidência, sem texto livre do sistema observado.</p>
        <p>IDs verificáveis citados: <code>{oracleView.verified_evidence_ids.join(', ')}</code></p>
        <ul className="sn-oracle">{oracleView.inert_facts.map((fact, i) => <li key={i}><code>{fact}</code></li>)}</ul>
        {oracleView.uncollected_scope.length > 0 && <>
          <h3 className="sn-label">Escopo não coletado</h3>
          <ul className="sn-gaps">{oracleView.uncollected_scope.map((lim, i) => <li key={i}>{lim}</li>)}</ul>
        </>}
      </div>
    </details>
  </>
}
