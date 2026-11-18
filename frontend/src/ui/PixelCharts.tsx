import { assessmentLabels, type Assessment, type Finding, type HistoryEntry, type Subject } from '../domain/contracts'
import { number } from './format'

interface CoverageBucket {
  key: string
  label: string
  count: number
  tone: 'success' | 'warning' | 'purple' | 'danger'
}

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
        { key: 'complete', label: 'Completa', count: complete, tone: 'success' },
        { key: 'partial', label: 'Parcial / Limite', count: partial, tone: 'warning' },
        { key: 'encrypted', label: 'Criptografado', count: encrypted, tone: 'purple' },
        { key: 'errors', label: 'Erro / Não suportado', count: errors, tone: 'danger' },
      ]
    : [
        { key: 'complete', label: 'Leitura completa', count: complete, tone: 'success' },
        { key: 'partial', label: 'Com lacunas', count: partial, tone: 'warning' },
      ]

  const cells = 20
  const filled: CoverageBucket['tone'][] = []
  if (total > 0) {
    for (const b of buckets) {
      const n = Math.round((b.count / total) * cells)
      for (let i = 0; i < n && filled.length < cells; i++) filled.push(b.tone)
    }
    while (filled.length < cells) filled.push('success')
  }

  return (
    <div className="pixel-chart">
      <div
        className="pixel-waffle"
        role="img"
        aria-label={`Distribuição de cobertura: ${complete} completos, ${partial} parciais, ${encrypted} criptografados e ${errors} com erro ou não suportados em ${total} objetos`}
      >
        {Array.from({ length: cells }, (_, i) => (
          <span key={i} className={'waffle-cell tone-' + (total ? filled[i] : 'neutral')} />
        ))}
      </div>
      <ul className="chart-legend">
        {buckets.map(b => (
          <li key={b.key} className={'tone-' + b.tone}>
            <span className="legend-pip" aria-hidden="true" />
            <span>{b.label}</span>
            <strong className="mono">{number(b.count)}</strong>
          </li>
        ))}
      </ul>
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

/** Uma pilha de blocos por dia da semana: cada bloco é uma análise, âmbar quando deixou achados ou lacunas. */
export function WeekdayActivityChart({ history }: { history: HistoryEntry[] }) {
  const days = weekdays.map(() => ({ clean: 0, attention: 0 }))
  for (const item of history) {
    const day = days[new Date(item.session.started).getDay()]
    if (item.attention > 0 || item.complete < item.count) day.attention++
    else day.clean++
  }
  const max = Math.max(4, ...days.map(day => day.clean + day.attention))
  const order = [1, 2, 3, 4, 5, 6, 0]
  return (
    <div className="pixel-chart">
      <div className="weekday-chart" role="img"
        aria-label={'Análises por dia da semana: ' + order.map(i => `${weekdays[i]} ${days[i].clean + days[i].attention}`).join(', ')}>
        {order.map(i => (
          <div className="weekday-col" key={i}>
            <div className="weekday-stack" style={{ height: `${((days[i].clean + days[i].attention) / max) * 100}%` }} aria-hidden="true">
              {Array.from({ length: days[i].attention }, (_, k) => <span key={'a' + k} className="tone-warning" />)}
              {Array.from({ length: days[i].clean }, (_, k) => <span key={'c' + k} className="tone-success" />)}
            </div>
            <small>{weekdays[i]}</small>
          </div>
        ))}
      </div>
      <ul className="chart-legend chart-legend-inline">
        <li className="tone-success"><span className="legend-pip" aria-hidden="true" /><span>Sem pendências</span></li>
        <li className="tone-warning"><span className="legend-pip" aria-hidden="true" /><span>Com achados ou lacunas</span></li>
      </ul>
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
