import { Activity, AlertTriangle, Cpu, Globe, ShieldCheck } from 'lucide-react'
import { stageStatusLabels } from '../../domain/contracts'
import {
  accessLabels,
  baselineChangeLabels,
  confidenceLabels,
  protectionLabels,
  protocolLabels,
  relationLabels,
  reviewItems,
  sentinelStageLabels,
  verdictLabels,
  type CollectionAccess,
  type EndpointSnapshot,
  type IntegrityReport,
  type InvestigationCase,
  type NetworkFlow,
  type ProcessRecord,
  type ReviewFact,
} from '../../domain/sentinel'
import { clock, number } from '../../ui/format'
import { Badge, Empty, Metric, PanelTitle } from '../../ui/primitives'

export type SentinelTab = 'visao' | 'processos' | 'rede' | 'persistencia' | 'integridade' | 'timeline' | 'historico'

/** Cobertura de coleta usa a mesma textura da cobertura de leitura (cv-*), nunca cor de avaliação. */
export const accessCoverage: Record<CollectionAccess, string> = {
  complete: 'cv-complete',
  protected_process: 'cv-partial',
  access_denied: 'cv-encrypted',
  exited_during_collection: 'cv-error',
  sensor_unavailable: 'cv-error',
  failed: 'cv-error',
}

export const flowKind = (f: NetworkFlow) => f.tcp_state === 'established' ? 'established' : f.tcp_state ? 'other' : 'stateless'
export const flowState = (f: NetworkFlow) => f.tcp_state ?? 'sem estado'
export const endpoint = (f: NetworkFlow) => f.remote_addr ? `${f.remote_addr}:${f.remote_port}` : `${f.local_addr}:${f.local_port}`

export function groupFlows(processes: ProcessRecord[], flows: NetworkFlow[]) {
  const groups: { pid: number; name: string; flows: NetworkFlow[] }[] = []
  for (const flow of flows) {
    const group = groups.find(g => g.pid === flow.pid)
    if (group) group.flows.push(flow)
    else groups.push({ pid: flow.pid, name: processes.find(p => p.key.pid === flow.pid)?.name ?? 'Processo não listado', flows: [flow] })
  }
  return groups
}

function FactBadge({ fact }: { fact: ReviewFact }) {
  switch (fact.kind) {
    case 'disk_modified': return <Badge tone="warning">Disco alterado após o início</Badge>
    case 'signature': return <Badge>{fact.status === 'unsigned' ? 'Sem assinatura' : `Assinatura: ${fact.status}`}</Badge>
    case 'flow': return <Badge tone="info">{protocolLabels[fact.flow.protocol]} {flowState(fact.flow)} → {endpoint(fact.flow)}</Badge>
    case 'startup': return <Badge tone="purple">Inicia com o Windows</Badge>
    case 'task': return <Badge tone={fact.hidden ? 'warning' : 'purple'}>{fact.hidden ? 'Tarefa oculta' : 'Tarefa agendada'}</Badge>
    case 'wmi': return <Badge tone="warning">WMI · {fact.consumerKind}</Badge>
    case 'driver': return <Badge tone="warning">Driver fora de System32</Badge>
    case 'baseline': return <Badge tone="warning">{baselineChangeLabels[fact.change]}</Badge>
  }
}

export function SentinelOverview({ snapshot, integrity, caseData, open, inspect }: {
  snapshot: EndpointSnapshot
  integrity?: IntegrityReport
  caseData?: InvestigationCase
  open: (tab: SentinelTab) => void
  inspect: (pid: number) => void
}) {
  const { processes, flows } = snapshot
  const access = (Object.keys(accessLabels) as CollectionAccess[])
    .map(key => ({ key, count: processes.filter(p => p.access === key).length }))
  const accessText = access.filter(a => a.count > 0).map(a => `${a.count} ${accessLabels[a.key].toLowerCase()}`).join(' · ')
  const tcp = flows.filter(f => f.protocol.startsWith('tcp')).length
  const posture = integrity ? ([
    ['Domínio', integrity.firewall_domain],
    ['Privado', integrity.firewall_private],
    ['Público', integrity.firewall_public],
    // Antivírus pela Central de Segurança quando disponível: cobre outro fornecedor ativo.
    ['Antivírus', integrity.antivirus_health ?? integrity.defender_status],
  ] as const) : []
  const active = posture.filter(([, state]) => state === 'active').length
  const gaps = (snapshot.gaps?.length ?? 0) + (integrity?.gaps.length ?? 0)
  const restricted = processes.filter(p => p.access !== 'complete')
  const review = reviewItems(snapshot, integrity)
  const volumeKnown = flows.some(f => f.bytes_sent !== undefined || f.bytes_received !== undefined)
  const groups = groupFlows(processes, flows)

  const span = caseData ? Math.max(1, caseData.window_end_unix_ms - caseData.window_start_unix_ms) : 1
  const edges = caseData ? [...caseData.edges].sort((a, b) => a.observed_at_unix_ms - b.observed_at_unix_ms) : []
  const nodeLabel = (id: string) => caseData?.nodes.find(n => n.node_id === id)?.label ?? id

  return (
    <div className="sentinel-overview" id="visao-panel" role="tabpanel" aria-labelledby="visao-tab">
      <section className="metrics metrics-4" aria-label="Resumo do endpoint">
        <Metric icon={<Cpu size={20} />} tone="info" label="Processos" value={number(processes.length)} detail={accessText || 'Nenhum processo no snapshot'}>
          <span className="coverage-stack metric-chart" role="img" aria-label={`Cobertura da coleta: ${accessText}`}>
            {access.map(a => <span key={a.key} className={accessCoverage[a.key]} style={{ flexGrow: a.count }} />)}
          </span>
        </Metric>
        <Metric icon={<Globe size={20} />} tone="neutral" label="Endpoints TCP/UDP" value={number(flows.length)}
          detail={`${tcp} TCP · ${flows.length - tcp} UDP · ${groups.length} processo(s)`}>
          <span className="flow-strip metric-chart" aria-hidden="true">
            {flows.map(f => <span key={f.flow_id} className={'flow-' + flowKind(f)} />)}
          </span>
        </Metric>
        <Metric icon={<ShieldCheck size={20} />} tone={!integrity ? 'warning' : active === posture.length ? 'success' : 'warning'}
          label="Postura de proteção" value={integrity ? `${active}/${posture.length}` : 'Desconhecido'}
          detail={integrity?.components.length
            ? integrity.components.map(c => `${c.component.toUpperCase()}: ${verdictLabels[c.verdict]}`).join(' · ')
            : 'SFC e DISM aguardam pedido explícito'}>
          {integrity && <ul className="posture-pips metric-chart">
            {posture.map(([label, state]) => <li key={label} data-state={state}>{label}<span className="sr-only">: {protectionLabels[state]}</span></li>)}
          </ul>}
        </Metric>
        <Metric icon={<Activity size={20} />} tone="info" label="Lacunas" value={number(gaps)}
          detail={restricted.length ? restricted.slice(0, 3).map(p => `${accessLabels[p.access]}: ${p.name}`).join(' · ') + (restricted.length > 3 ? ` · +${restricted.length - 3}` : '') : 'Limitações registradas no snapshot atual'} />
      </section>

      <div className="sentinel-row">
        <section className="panel">
          <PanelTitle icon={<AlertTriangle size={18} />} title="Fatos para revisão" action={<span className="mono muted">{number(review.length)} itens</span>} />
          <p className="sentinel-note" id="review-note">Fatos observados que pedem um olhar humano. O Sentinel não dá veredito: quem avalia o binário é a análise estática.</p>
          {review.length === 0 ? (
            <Empty title="Nada a destacar">Nenhum executável sem assinatura válida, arquivo alterado após o início ou mudança de baseline neste snapshot.</Empty>
          ) : (
            <ol className="review-list" aria-describedby="review-note">
              {review.map(item => {
                const pid = item.pid
                return <li key={item.subject + item.context}>
                  <div className="review-main">
                    <p>
                      <strong>{item.subject}</strong>{' '}
                      <span className="mono muted">{pid !== undefined ? `PID ${pid}` : item.context}{item.parentName ? ` · filho de ${item.parentName}` : ''}</span>
                    </p>
                    <div className="review-facts">{item.facts.map((fact, i) => <FactBadge key={i} fact={fact} />)}</div>
                  </div>
                  {pid !== undefined
                    ? <button type="button" className="button secondary compact" onClick={() => inspect(pid)}>Inspecionar</button>
                    : item.facts.some(f => f.kind === 'startup' || f.kind === 'task' || f.kind === 'wmi')
                      ? <button type="button" className="button secondary compact" onClick={() => open('persistencia')}>Ver em Persistência</button>
                      : <button type="button" className="button secondary compact" onClick={() => open('integridade')}>Ver em Sistema</button>}
                </li>
              })}
            </ol>
          )}
        </section>

        <section className="panel">
          <PanelTitle icon={<Activity size={18} />} title="Cobertura da coleta" />
          <div className="sentinel-body">
            <span className="coverage-stack sentinel-stack" aria-hidden="true">
              {access.map(a => <span key={a.key} className={accessCoverage[a.key]} style={{ flexGrow: a.count }} />)}
            </span>
            <ul className="chart-legend">
              {access.filter(a => a.count > 0 || a.key === 'complete').map(a => (
                <li key={a.key}><span className={'cv ' + accessCoverage[a.key]} aria-hidden="true" /><span>{accessLabels[a.key]}</span><strong className="mono">{number(a.count)}</strong></li>
              ))}
            </ul>
            <h3 className="sentinel-subtitle">Etapas do snapshot</h3>
            <ul className="stage-list">
              {(snapshot.stages ?? []).map(s => (
                <li key={s.stage} data-status={s.status}>
                  <span className="stage-pip" aria-hidden="true" />
                  <span><strong>{sentinelStageLabels[s.stage] ?? s.stage}</strong> · {stageStatusLabels[s.status]}{s.detail && <><br /><span className="muted">{s.detail}</span></>}</span>
                </li>
              ))}
              {flows.length > 0 && !volumeKnown && (
                <li data-status="unavailable">
                  <span className="stage-pip" aria-hidden="true" />
                  <span><strong>Volume por fluxo</strong> · não coletado<br /><span className="muted">Sem contadores ETW validados, o volume fica Desconhecido.</span></span>
                </li>
              )}
            </ul>
          </div>
        </section>
      </div>

      <div className="sentinel-row even">
        <section className="panel">
          <PanelTitle icon={<Globe size={18} />} title="Rede por processo"
            action={<button type="button" className="button secondary compact" onClick={() => open('rede')}>Abrir rede</button>} />
          {groups.length === 0 ? (
            <Empty title="Nenhuma conexão observada">Nenhum endpoint TCP/UDP retornado no snapshot atual.</Empty>
          ) : (
            <>
              <ul className="net-rows">
                {groups.slice(0, 6).map(g => (
                  <li key={g.pid}>
                    <span className="net-name"><strong>{g.name}</strong> <span className="mono muted">{g.pid}</span></span>
                    <span className="flow-strip" role="img" aria-label={`${g.flows.length} endpoint(s): ${g.flows.map(flowState).join(', ')}`}>
                      {g.flows.map(f => <span key={f.flow_id} className={'flow-' + flowKind(f)} />)}
                    </span>
                    <span className="mono net-dest">{g.flows.map(endpoint).join(' · ')}</span>
                  </li>
                ))}
              </ul>
              {groups.length > 6 && <p className="sentinel-note">Mais {groups.length - 6} processo(s) na aba Rede.</p>}
              <ul className="chart-legend chart-legend-inline sentinel-legend">
                <li><span className="flow-key flow-established" aria-hidden="true" /><span>TCP established</span></li>
                <li><span className="flow-key flow-other" aria-hidden="true" /><span>TCP em outro estado</span></li>
                <li><span className="flow-key flow-stateless" aria-hidden="true" /><span>UDP sem estado</span></li>
              </ul>
            </>
          )}
        </section>

        <section className="panel">
          <PanelTitle icon={<Activity size={18} />} title={caseData ? `Caso ${caseData.case_id}` : 'Caso'}
            action={<button type="button" className="button secondary compact" onClick={() => open('timeline')}>Abrir caso</button>} />
          {!caseData ? (
            <Empty title="Nenhum caso aberto">Abra uma captura salva ou importe eventos Sysmon na aba do caso.</Empty>
          ) : (
            <div className="sentinel-body">
              <p className="muted">{caseData.summary}</p>
              <div className="case-rail" role="img"
                aria-label={`Janela de ${clock(caseData.window_start_unix_ms)} a ${clock(caseData.window_end_unix_ms)} com ${edges.length} relação(ões)`}>
                {edges.map(e => (
                  <span key={e.edge_id} data-confidence={e.confidence}
                    style={{ left: `${Math.min(100, Math.max(0, (e.observed_at_unix_ms - caseData.window_start_unix_ms) / span * 100))}%` }} />
                ))}
              </div>
              <div className="case-axis mono" aria-hidden="true"><span>{clock(caseData.window_start_unix_ms)}</span><span>{clock(caseData.window_end_unix_ms)}</span></div>
              <ol className="case-events">
                {edges.slice(0, 5).map(e => (
                  <li key={e.edge_id}>
                    <span className="mono muted">{clock(e.observed_at_unix_ms)}</span>
                    <span>{nodeLabel(e.from_node)} <em>{relationLabels[e.relation]}</em> {nodeLabel(e.to_node)}</span>
                    <Badge tone={e.confidence === 'observed' ? 'success' : 'warning'}>{confidenceLabels[e.confidence]}</Badge>
                  </li>
                ))}
              </ol>
            </div>
          )}
        </section>
      </div>
    </div>
  )
}
