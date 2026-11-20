import { GitBranch, MessageSquare, X } from 'lucide-react'
import { useEffect, useRef } from 'react'
import {
  anomalyLabels, fileName, formatLabels, stageNames, stageStatusLabels,
  type Evidence, type Finding, type PeInfo, type Review, type StageRecord, type Subject,
} from '../../domain/contracts'
import type { AskScope } from '../../domain/knowledge'
import { number } from '../../ui/format'
import { Badge, Empty } from '../../ui/primitives'
import { AssessmentBadge, CoverageBadge } from '../../ui/status-badges'
import type { Inspection } from '../graph/GraphPanel'

export interface InspectorData {
  selection: Inspection
  data: { subjects: Subject[]; findings: Finding[]; evidence: Evidence[]; reviews?: Record<string, Review> }
  showGraph?: (id: string) => void
  sessionId?: string
}

export type Inspected = (
  item: Inspection,
  data: InspectorData['data'],
  showGraph?: (id: string) => void,
  sessionId?: string,
) => void

export function Inspector({
  value,
  close,
  askInKnowledge,
}: {
  value: InspectorData
  close: (restore?: boolean) => void
  askInKnowledge?: (sessionId: string, scope: AskScope) => void
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const heading = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    const node = ref.current
    node?.showModal()
    heading.current?.focus()
    return () => { if (node?.open) node.close() }
  }, [])
  const { selection, data, showGraph, sessionId } = value
  const subject = data.subjects.find(item => item.subject_id === selection.subjectId)
  const parent = subject?.parent_id && data.subjects.find(item => item.subject_id === subject.parent_id)
  const finding = data.findings.find(item => item.subject_id === selection.subjectId)
  const review = data.reviews?.[selection.subjectId]
  const evidence = data.evidence.filter(item => item.subject_id === selection.subjectId)
  return <dialog ref={ref} className="inspector" aria-labelledby="inspector-title"
    onCancel={event => { event.preventDefault(); close() }}>
    <header className="inspector-head"><div><span className="eyebrow">DETALHE DO ARQUIVO</span>
      <h2 ref={heading} tabIndex={-1} id="inspector-title">{subject ? fileName(subject.locator) : 'Detalhe indisponível'}</h2></div>
      <button className="icon-button" type="button" onClick={() => close()} aria-label="Fechar detalhes"><X /></button></header>
    {subject ? <div className="inspector-body">
      <p className="mono object-path">{subject.locator}</p>
      {parent && <p className="muted">Contêiner · {parent.locator}</p>}
      <div className="detail-badges">{finding && <AssessmentBadge value={finding.assessment} />}<CoverageBadge value={subject.read_status} />
        {review && <Badge tone="warning">Possível falso positivo</Badge>}</div>
      <section><h3>{finding && (finding.assessment === 'suspicious' || finding.assessment === 'threat_identified') ? 'Por que sinalizou' : 'Motivo da avaliação'}</h3>
        <p>{finding?.reason ?? 'Avaliação ainda indisponível.'}</p>
        {finding && <small>Política v{finding.policy_version} · {finding.finding_id}</small>}</section>
      {review && <section><h3>O que sugere uma explicação legítima</h3><p>{review.explanation}</p><small>Referência · {review.reference}</small></section>}
      <section><h3>O que ficou sem análise</h3>
        {subject.gaps.length ? <ul>{subject.gaps.map(gap => <li key={gap}>{gap}</li>)}</ul> :
          <p>{subject.read_status === 'complete' ? 'Nenhuma lacuna de leitura registrada para este objeto.' : 'O relatório não detalha a lacuna.'}</p>}</section>
      {review && <section><h3>Como verificar</h3><p>{review.guidance}</p></section>}
      <section><h3>Evidências registradas</h3>
        {evidence.length === 0 ? <p>Nenhuma evidência disponível para este objeto.</p> : evidence.map(item =>
          <details key={item.evidence_id} className="evidence" open={selection.evidenceId === item.evidence_id || undefined}>
            <summary>{item.origin}</summary><p>{item.description}</p>
            <small>{item.category === 'observation' ? 'Observação' : 'Inferência'} · v{item.origin_version} · {item.evidence_id}</small>
          </details>)}
      </section>
      {subject.pe && <PeStructure pe={subject.pe} />}
      {subject.stages && subject.stages.length > 0 && <Stages stages={subject.stages} />}
      <section><h3>Identidade e cobertura</h3><dl>
        <div><dt>ID do objeto</dt><dd>{subject.subject_id}</dd></div>
        <div><dt>Formato</dt><dd>{formatLabels[subject.format]}</dd></div>
        <div><dt>Bytes examinados</dt><dd>{number(subject.bytes_read)}{subject.size === null ? ' · total indisponível' : ' / ' + number(subject.size)}</dd></div>
        <div><dt>SHA-256</dt><dd>{subject.sha256 ?? 'Indisponível'}</dd></div>
        <div><dt>Motores aplicados</dt><dd>{finding?.engines_applied.join(', ') || 'Nenhum registrado'}</dd></div>
      </dl></section>
      <div className="inspector-actions">
        {showGraph && <button className="button secondary" type="button" onClick={() => { close(false); showGraph(subject.subject_id) }}><GitBranch /> Ver no grafo</button>}
        {sessionId && askInKnowledge && (
          <button
            className="button primary"
            type="button"
            onClick={() => {
              close(false)
              askInKnowledge(sessionId, { subject, finding, evidence, review })
            }}
          >
            <MessageSquare /> Perguntar na Biblioteca
          </button>
        )}
      </div>
    </div> : <Empty title="Referência indisponível">Volte à lista ou ao grafo para escolher outro item.</Empty>}
  </dialog>
}

const entropy = (milli?: number) => milli === undefined ? 'sem dados no arquivo' : (milli / 1000).toFixed(2) + ' bits/byte'

/** Estrutura lida do PE (desde 0.9.0). Anomalias são contexto: jogos legítimos também as têm. */
function PeStructure({ pe }: { pe: PeInfo }) {
  const kind = [pe.is_64 ? 'PE de 64 bits' : 'PE de 32 bits', pe.is_dll ? 'DLL' : 'executável', pe.is_dotnet ? '.NET' : '']
    .filter(Boolean).join(' · ')
  const exports = pe.exports ?? []
  const total = pe.exports_total ?? exports.length
  return <section><h3>Estrutura do executável</h3>
    <p>{kind}</p>
    {pe.anomalies && pe.anomalies.length > 0 ? <>
      <p>Características incomuns, que também aparecem em software legítimo protegido ou compactado:</p>
      <ul>{pe.anomalies.map(item => <li key={item}>{anomalyLabels[item]}</li>)}</ul>
    </> : <p>Nenhuma anomalia estrutural registrada.</p>}
    <table className="pe-sections"><caption>Seções</caption>
      <thead><tr><th scope="col">Nome</th><th scope="col">Tamanho no arquivo</th><th scope="col">Entropia</th></tr></thead>
      <tbody>{pe.sections.map((section, index) => <tr key={index}>
        <td className="mono">{section.name}</td><td>{number(section.raw_size)} bytes</td><td>{entropy(section.entropy_milli)}</td>
      </tr>)}</tbody>
    </table>
    <dl>
      <div><dt>Bibliotecas importadas</dt><dd>{pe.imports.length ? pe.imports.map(item => item.dll).join(', ') : 'Nenhuma listada'}</dd></div>
      {exports.length > 0 && <div><dt>Exports</dt><dd>{exports.join(', ')}{total > exports.length ? ` · ${number(exports.length)} de ${number(total)}` : ''}</dd></div>}
      {pe.overlay && <div><dt>Dados após as seções</dt><dd>{number(pe.overlay.size)} bytes{pe.overlay.only_certificate ? ' · só a assinatura' : ''}</dd></div>}
      <div><dt>Tabela de certificados</dt><dd>{pe.has_certificate_table ? 'Presente; a validação aparece na evidência de assinatura, quando feita' : 'Ausente'}</dd></div>
      {pe.resource_types !== undefined && <div><dt>Tipos de recurso</dt><dd>{number(pe.resource_types)}</dd></div>}
      <div><dt>Leitor</dt><dd>{pe.parser}</dd></div>
    </dl>
  </section>
}

/** Etapas opcionais e seus estados (desde 0.9.0, ADR-017). Etapa omitida não é resultado negativo. */
function Stages({ stages }: { stages: StageRecord[] }) {
  return <section><h3>Etapas da análise</h3><dl>
    {stages.map(item => <div key={item.stage}><dt>{stageNames[item.stage] ?? item.stage}</dt>
      <dd>{stageStatusLabels[item.status]}{item.detail ? ` · ${item.detail}` : ''}</dd></div>)}
  </dl></section>
}
