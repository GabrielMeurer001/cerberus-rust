import { useState } from 'react'
import { assessmentLabels, type Assessment, type Finding, type HistoryEntry, type Subject } from '../domain/contracts'
import { date, number } from './format'

/** Cobertura usa textura/forma (não as cores de avaliação): cheio, meio, xadrez, tracejado. */
type CoverageKind = 'complete' | 'partial' | 'encrypted' | 'error'
interface CoverageBucket { key: CoverageKind; label: string; count: number }
const blockCap = 40

export function CoverageWaffleChart({
  subjects,
  summary,
}: {
  subjects?: Pick<Subject, 'read_status'>[]
  summary?: { complete: number; count: number }
}) {
  const total = subjects ? subjects.length : (summary?.count ?? 0)
  const complete = subjects ? subjects.filter(s => s.read_status === 'complete').length : (summary?.complete ?? 0)
  const partial = subjects ? subjects.filter(s => s.read_status === 'partial').length : Math.max(0, total - complete)
  const encrypted = subjects ? subjects.filter(s => s.read_status === 'encrypted').length : 0
  const errors = subjects ? total - complete - partial - encrypted : 0

  const buckets: CoverageBucket[] = subjects
    ? [
        { key: 'complete', label: 'Leitura completa', count: complete },
        { key: 'partial', label: 'Parcial / Limite', count: partial },
        { key: 'encrypted', label: 'Criptografado', count: encrypted },
        { key: 'error', label: 'Erro / Não suportado', count: errors },
      ]
    : [
        { key: 'complete', label: 'Leitura completa', count: complete },
        { key: 'partial', label: 'Com lacunas', count: partial },
      ]

  // Um bloco por objeto até o teto; acima disso cada bloco representa uma fração proporcional.
  const blocks: CoverageKind[] = []
  if (total > 0) {
    const scale = Math.min(1, blockCap / total)
    for (const b of buckets) for (let i = 0; i < Math.round(b.count * scale); i++) blocks.push(b.key)
  }
  const perBlock = total > blockCap

  return (
    <div className="pixel-chart">
      <div
        className="coverage-blocks"
        style={{ '--cols': Math.min(Math.max(blocks.length, 1), 20) } as React.CSSProperties}
        role="img"
        aria-label={`Cobertura da leitura: ${complete} completos, ${partial} parciais, ${encrypted} criptografados e ${errors} com erro ou não suportados em ${total} objetos`}
      >
        {blocks.map((kind, i) => <span key={i} className={'cv cv-' + kind} style={{ '--i': i } as React.CSSProperties} />)}
      </div>
      <div className="coverage-stack" aria-hidden="true">
        {buckets.map(b => <span key={b.key} className={'cv-' + b.key} style={{ flexGrow: b.count }} />)}
      </div>
      <ul className="chart-legend">
        {buckets.map(b => (
          <li key={b.key}>
            <span className={'cv cv-' + b.key} aria-hidden="true" />
            <span>{b.label}</span>
            <strong className="mono">{number(b.count)}</strong>
            <span className="mono legend-pct">{total ? Math.round(b.count / total * 100) : 0}%</span>
          </li>
        ))}
      </ul>
      {perBlock && <p className="chart-note">Cada bloco representa cerca de {number(Math.round(total / blockCap))} objetos.</p>}
    </div>
  )
}

const order: { id: Assessment; tone: 'danger' | 'warning' | 'neutral' | 'success' }[] = [
  { id: 'threat_identified', tone: 'danger' },
  { id: 'suspicious', tone: 'warning' },
  { id: 'inconclusive', tone: 'neutral' },
  { id: 'no_evidence_detected', tone: 'success' },
]

export function AssessmentBarChart({ findings, totalObjects }: { findings: Pick<Finding, 'assessment'>[]; totalObjects: number }) {
  const denom = Math.max(1, findings.length, totalObjects)
  return (
    <div className="pixel-bars" role="group" aria-label="Distribuição das avaliações registradas">
      {order.map(({ id, tone }) => {
        const count = findings.filter(f => f.assessment === id).length
        const pct = Math.round((count / denom) * 100)
        return (
          <div className={'pixel-bar-row tone-' + tone} key={id}>
            <div className="pixel-bar-head">
              <span>{assessmentLabels[id]}</span>
              <strong className="mono">{number(count)} ({pct}%)</strong>
            </div>
            <div className="pixel-bar-track" aria-hidden="true">
              <div className="pixel-bar-fill" style={{ width: `${count > 0 ? Math.max(6, pct) : 0}%` }} />
            </div>
          </div>
        )
      })}
    </div>
  )
}

const weekdays = ['Dom', 'Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb']

const weekdaysLong = ['domingo', 'segunda', 'terça', 'quarta', 'quinta', 'sexta', 'sábado']
const weekOrder = [1, 2, 3, 4, 5, 6, 0]

/**
 * Um bloco por análise em cada dia. Cor = achados (avaliação); meia-trama = leitura com lacunas (cobertura).
 * Contagem sempre visível; escolher um dia lista as análises dele.
 */
export function WeekdayActivityChart({ history }: { history: HistoryEntry[] }) {
  const days = weekdays.map(() => [] as HistoryEntry[])
  for (const item of history) days[new Date(item.session.started).getDay()].push(item)
  const busiest = weekOrder.reduce((best, i) => days[i].length > days[best].length ? i : best, weekOrder[0])
  const [picked, pick] = useState<number>()
  const selected = picked ?? busiest
  const max = Math.max(4, ...days.map(day => day.length))

  function move(event: React.KeyboardEvent<HTMLDivElement>) {
    const step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0
    if (!step) return
    event.preventDefault()
    const next = weekOrder[(weekOrder.indexOf(selected) + step + 7) % 7]
    pick(next)
    event.currentTarget.querySelector<HTMLButtonElement>(`[data-day="${next}"]`)?.focus()
  }

  return (
    <div className="pixel-chart">
      <div className="weekday-chart" role="group" aria-label="Análises por dia da semana" onKeyDown={move}>
        {weekOrder.map(i => (
          <button type="button" className="weekday-col" key={i} data-day={i} aria-pressed={selected === i} tabIndex={selected === i ? 0 : -1}
            aria-label={`${weekdaysLong[i]}: ${days[i].length} ${days[i].length === 1 ? 'análise' : 'análises'}`} onClick={() => pick(i)}>
            <strong className="mono weekday-count" data-zero={days[i].length === 0}>{days[i].length}</strong>
            <span className="weekday-stack" style={{ height: `${(days[i].length / max) * 100}%` }} aria-hidden="true">
              {days[i].map((item, k) => <span key={item.session.id} style={{ '--d': weekOrder.indexOf(i), '--k': k } as React.CSSProperties}
                className={item.attention > 0 ? 'tone-warning' : 'tone-success'} data-gap={item.complete < item.count || undefined} />)}
            </span>
            <small>{weekdays[i]}</small>
          </button>
        ))}
      </div>
      <ul className="chart-legend chart-legend-inline">
        <li className="tone-success"><span className="legend-pip" aria-hidden="true" /><span>Sem achados</span></li>
        <li className="tone-warning"><span className="legend-pip" aria-hidden="true" /><span>Com achados</span></li>
        <li><span className="legend-pip legend-gap" aria-hidden="true" /><span>Leitura com lacunas</span></li>
      </ul>
      <div className="weekday-detail" aria-live="polite">
        <p><strong>{weekdaysLong[selected]}</strong> <span className="muted">· {days[selected].length} {days[selected].length === 1 ? 'análise' : 'análises'}</span></p>
        {days[selected].length ? <ul>{days[selected].map(item => <li key={item.session.id}>
          <a href={'#/resultado/' + item.session.id}>{item.session.title}</a>
          <span className="mono muted">{date(item.session.started)} · {number(item.complete)}/{number(item.count)} lidos{item.attention ? ' · ' + number(item.attention) + ' achados' : ''}</span>
        </li>)}</ul> : <p className="muted">Nenhuma análise neste dia.</p>}
      </div>
    </div>
  )
}

export function SessionHistoryChart({ history }: { history: HistoryEntry[] }) {
  const items = history.slice(0, 6)
  const max = Math.max(1, ...items.map(item => item.count))
  return (
    <div className="session-chart" role="group" aria-label="Comparativo de sessões recentes">
      {items.map(item => {
        const width = Math.max(12, Math.round((item.count / max) * 100))
        const gaps = item.count - item.complete
        const attentionCount = item.attention + gaps
        const attentionPct = item.count ? Math.round((attentionCount / item.count) * 100) : 0
        return (
          <a
            key={item.session.id}
            href={'#/resultado/' + item.session.id}
            className="session-row"
            aria-label={`${item.session.title}: ${item.count} objetos, ${item.attention} achados, ${gaps} lacunas`}
          >
            <div className="session-row-head">
              <span className="session-row-name">{item.session.title}</span>
              <span className="session-row-stats mono">
                <strong>{number(item.count)} obj</strong>
                {attentionCount > 0 ? (
                  <span className="session-row-warn"> · {number(attentionCount)} aten./lac.</span>
                ) : (
                  <span className="session-row-ok"> · completo</span>
                )}
              </span>
            </div>
            <div className="session-bar-track" aria-hidden="true">
              <div className="session-bar-fill" style={{ width: `${width}%` }}>
                {attentionPct > 0 && (
                  <span
                    className="session-bar-alert"
                    style={{ width: `${Math.min(100, Math.max(12, attentionPct))}%` }}
                  />
                )}
              </div>
            </div>
          </a>
        )
      })}
    </div>
  )
}
