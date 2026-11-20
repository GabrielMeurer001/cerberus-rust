import { useState } from 'react'
import registry from '../../../../lab/configs/external_models.json'
import { g1 } from '../../adapters/studio-demo'
import { Badge } from '../../ui/primitives'

export function ModelRegistry() {
  return (
    <section className="panel studio-card">
      <h2>Modelos externos do Lab</h2>
      {registry.modelos.map((m) => (
        <details key={m.id}>
          <summary>
            {m.id} · {m.approved_status}
          </summary>
          <dl className="studio-facts">
            {Object.entries({
              Procedência: m.repositorio,
              Revisão: m.revisao,
              Licença: m.licenca,
              Features: m.feature_schema,
              Compatibilidade: m.runtime,
              Treino: m.training_scope,
              'SHA-256': m.sha256,
            }).map(([k, v]) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd>{v}</dd>
              </div>
            ))}
          </dl>
        </details>
      ))}
      <p>O comparador externo requer população sem sobreposição com seu treino.</p>
    </section>
  )
}

const benchmarks = [
  {
    name: 'Perfil rápido',
    p95: 82,
    throughput: 16,
    ram: 204,
    fp: [1, 2, 0],
    roc: [0, 0.7, 0.84, 0.92, 1],
    precision: [1, 0.96, 0.92, 0.82, 0.5],
  },
  {
    name: 'Perfil completo',
    p95: 145,
    throughput: 9,
    ram: 410,
    fp: [0, 1, 0],
    roc: [0, 0.75, 0.9, 0.95, 1],
    precision: [1, 0.98, 0.94, 0.89, 0.5],
  },
]
export function BenchmarkCompare() {
  const [view, setView] = useState<'roc' | 'precision'>('roc')
  return (
    <section className="panel studio-card">
      <header>
        <Badge tone="purple">Dados sintéticos</Badge>
        <h2>Comparação de pipelines</h2>
      </header>
      <p>
        Mesmo lote simulado de 200 itens, metade benignos. Medições reais por categoria, tempo e hardware aguardam o
        ledger.
      </p>
      <table>
        <thead>
          <tr>
            <th>Métrica</th>
            {benchmarks.map((b) => (
              <th key={b.name}>{b.name}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {(['p95', 'throughput', 'ram'] as const).map((k, i) => (
            <tr key={k}>
              <th>{['Latência p95 (ms)', 'Objetos/s', 'Pico de RAM (MiB)'][i]}</th>
              {benchmarks.map((b) => (
                <td key={b.name}>{b[k]}</td>
              ))}
            </tr>
          ))}
          {['Mods', 'Instaladores', 'Outros'].map((v, i) => (
            <tr key={v}>
              <th>FP · {v}</th>
              {benchmarks.map((b) => (
                <td key={b.name}>{b.fp[i]}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      <label>
        Curva demonstrativa
        <select value={view} onChange={(e) => setView(e.target.value as typeof view)}>
          <option value="roc">ROC</option>
          <option value="precision">Precision–Recall</option>
        </select>
      </label>
      <svg
        viewBox="0 0 320 110"
        role="img"
        aria-label={'Comparação sintética: ' + (view === 'roc' ? 'TPR por FPR' : 'precisão por recall')}
        className="studio-plot"
      >
        <path d="M8 4 V102 H310" fill="none" stroke="currentColor" />
        {benchmarks.map((b, i) => (
          <polyline
            key={b.name}
            fill="none"
            stroke={i ? 'var(--green)' : 'var(--accent)'}
            strokeDasharray={i ? '6 3' : undefined}
            strokeWidth="2"
            points={b[view].map((v, j) => 8 + 75 * j + ',' + (102 - 96 * v)).join(' ')}
          />
        ))}
      </svg>
      <small>Linha contínua: rápido. Tracejada: completo. Eixos de 0 a 1.</small>
      <details>
        <summary>Pontos das curvas</summary>
        <table>
          <thead>
            <tr>
              <th>{view === 'roc' ? 'FPR' : 'Recall'}</th>
              <th>Rápido</th>
              <th>Completo</th>
            </tr>
          </thead>
          <tbody>
            {[0, 0.25, 0.5, 0.75, 1].map((v, i) => (
              <tr key={v}>
                <td>{v}</td>
                {benchmarks.map((b) => (
                  <td key={b.name}>{b[view][i]}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </section>
  )
}

export function ResourcePreview() {
  const [scenario, setScenario] = useState('idle')
  const values =
    scenario === 'idle' ? ['8%', '204 MiB', '0 MiB', '42 °C', '45 ms'] : ['35%', '410 MiB', '128 MiB', '62 °C', '82 ms']
  return (
    <div className="studio-sub">
      <h3>Monitor de recursos · simulado</h3>
      <label>
        Cenário
        <select value={scenario} onChange={(e) => setScenario(e.target.value)}>
          <option value="idle">Em repouso</option>
          <option value="game">Durante jogo</option>
        </select>
      </label>
      <div className="studio-numbers">
        {['CPU', 'RAM', 'VRAM', 'Temperatura', 'Latência p95'].map((name, i) => (
          <div key={name}>
            <small>{name}</small>
            <strong>{values[i]}</strong>
          </div>
        ))}
      </div>
      <p>Sensores e limites efetivos aguardam telemetria do Windows.</p>
    </div>
  )
}

export function RiskPreview({ low, high, calibrated }: { low: number; high: number; calibrated: boolean }) {
  const benign = [0.02, 0.04, 0.08, 0.18, 0.27, 0.55, 0.75, 0.93]
  const malicious = [0.06, 0.23, 0.37, 0.56, 0.67, 0.85, 0.91, 0.99]
  const review = [...benign, ...malicious].filter((score) => score >= low && score < high).length
  return (
    <section className="studio-sub">
      <h3>Impacto da edição</h3>
      {low >= 0 && low < high && high <= 1 && (
        <p>
          <strong>Simulação sintética · 16 scores rotulados.</strong> No limiar superior:{' '}
          {benign.filter((score) => score >= high).length}/8 falsos positivos e{' '}
          {malicious.filter((score) => score >= high).length}/8 detecções. Na faixa de revisão: {review}/16. Esta
          amostra ilustra os controles.
        </p>
      )}
      <p>
        Faixa de revisão proposta: {low} a {high}. Risco, confiança e cobertura de uma análise dependem das evidências
        do núcleo.
      </p>
      {calibrated &&
      high === g1.two_thresholds_calibrated.threshold_high &&
      low === g1.two_thresholds_calibrated.threshold_low ? (
        <p>
          Mesmos limiares publicados no G1: taxa de revisão de{' '}
          {(100 * g1.two_thresholds_calibrated.review_band_rate).toFixed(3)}% naquele split. O perfil editado continua
          sem benchmark vinculado.
        </p>
      ) : (
        <p>Sem medição compatível para essa faixa. Os pontos publicados do Lab continuam identificados acima.</p>
      )}
    </section>
  )
}
