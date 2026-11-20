import { useState } from 'react'
import type Sample from '../../../../docs/09-Experimentos/baselines/EXP-01/sintetico/run-1794971713088-78b2f76.json'
import { Badge } from '../../ui/primitives'

type Run = Pick<
  typeof Sample,
  'summary' | 'run_id' | 'budget' | 'host' | 'git_commit' | 'schema_version' | 'manifest_sha256'
>
const baselines = import.meta.glob<Run>('../../../../docs/09-Experimentos/baselines/EXP-01/*/*.json', {
  eager: true,
  import: 'default',
})
export function LedgerPanel() {
  const groups = ['sintetico', 'windows-system']
  const [corpus, setCorpus] = useState(groups[0])
  const runs = Object.entries(baselines)
    .filter(([path]) => path.includes('/' + corpus + '/'))
    .map(([, run]) => run)
  return (
    <section className="panel studio-card">
      <header>
        <Badge tone="success">Ledger de engenharia</Badge>
        <h2>Baseline do scanner · EXP-01</h2>
      </header>
      <label>
        Corpus medido
        <select value={corpus} onChange={(e) => setCorpus(e.target.value)}>
          {groups.map((g) => (
            <option key={g}>{g}</option>
          ))}
        </select>
      </label>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              {['Execução', 'Casos', 'p50 (ms)', 'p95 (ms)', 'Pico (MiB)', 'Objetos/s'].map((k) => (
                <th key={k}>{k}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {runs.map((r) => (
              <tr key={r.run_id}>
                <th>{r.run_id}</th>
                <td>{r.summary.cases}</td>
                <td>{r.summary.p50_us / 1000}</td>
                <td>{r.summary.p95_us / 1000}</td>
                <td>{(r.summary.peak_memory_bytes / 1048576).toFixed(2)}</td>
                <td>{((r.summary.objects * 1000000) / r.summary.total_us).toFixed(1)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="muted">
        Rodadas versionadas em EXP-01 · commit {runs[0]?.git_commit} · {runs[0]?.host.os} {runs[0]?.host.arch}. A
        medição histórica é independente dos perfis do Studio.
      </p>
    </section>
  )
}
