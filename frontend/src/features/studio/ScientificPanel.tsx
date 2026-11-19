import { useState } from 'react'
import { g1, manifest, sourceFile } from '../../adapters/studio-demo'
import { Badge } from '../../ui/primitives'

const splits = {
  val_metrics: 'Validação · score cru',
  threshold_split_raw: 'Ajuste de limiar · score cru',
  threshold_split_calibrated: 'Ajuste de limiar · calibrado',
}
const display = (v: number) => v.toLocaleString('pt-BR', { maximumFractionDigits: 6 })
export function ScientificPanel({ model = false }: { model?: boolean }) {
  const [split, setSplit] = useState<keyof typeof splits>('val_metrics')
  const [strict, setStrict] = useState(false)
  const metrics = g1[split]
  const threshold = strict ? metrics.threshold_at_fpr_0_01pct : metrics.threshold_at_fpr_0_1pct
  const tpr = strict ? metrics.tpr_at_fpr_0_01pct : metrics.tpr_at_fpr_0_1pct
  const fpr = strict ? metrics.observed_fpr_at_0_01pct : metrics.observed_fpr_at_0_1pct
  const fp = Math.round(fpr * metrics.n_benign),
    tp = Math.round(tpr * metrics.n_malicious)
  return (
    <section className="studio-card panel">
      <header>
        <Badge tone="success">Medição do Lab</Badge>
        <h2>LightGBM · EMBER2024 Win64</h2>
      </header>
      {model && (
        <dl className="studio-facts">
          <dt>Manifesto</dt>
          <dd>{manifest.format}</dd>
          <dt>Features</dt>
          <dd>{manifest.feature_schema_version}</dd>
          <dt>SHA-256 declarado do booster</dt>
          <dd>{manifest.booster_sha256}</dd>
          <dt>Treino</dt>
          <dd>
            {g1.best_iteration} iterações · {display(g1.train_seconds)} s
          </dd>
          <dt>Arquitetura do baseline</dt>
          <dd>
            Boosting de árvores para classificação binária. Parâmetros de referência do G1: 63 folhas, taxa de
            aprendizado 0,05 e mínimo de 50 exemplos por folha.
          </dd>
        </dl>
      )}
      <div className="studio-fields">
        <label>
          Conjunto de avaliação
          <select value={split} onChange={(e) => setSplit(e.target.value as keyof typeof splits)}>
            {Object.entries(splits).map(([id, text]) => (
              <option key={id} value={id}>
                {text}
              </option>
            ))}
          </select>
        </label>
        <label>
          Ponto publicado
          <select value={String(strict)} onChange={(e) => setStrict(e.target.value === 'true')}>
            <option value="false">FPR alvo 0,1%</option>
            <option value="true">FPR alvo 0,01%</option>
          </select>
        </label>
      </div>
      <div className="studio-numbers">
        {[
          ['Recall', display(tpr * 100) + '%'],
          ['FPR observado', display(fpr * 100) + '%'],
          ['Limiar', display(threshold)],
          ['PR-AUC', display(metrics.pr_auc)],
        ].map(([label, value]) => (
          <div key={label}>
            <small>{label}</small>
            <strong>{value}</strong>
          </div>
        ))}
      </div>
      <table>
        <caption>Matriz derivada do ponto publicado · {display(metrics.n_samples)} exemplos</caption>
        <thead>
          <tr>
            <th>Classe real</th>
            <th>Abaixo do limiar</th>
            <th>No limiar ou acima</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <th>Benigno</th>
            <td>{display(metrics.n_benign - fp)}</td>
            <td>{display(fp)}</td>
          </tr>
          <tr>
            <th>Malicioso</th>
            <td>{display(metrics.n_malicious - tp)}</td>
            <td>{display(tp)}</td>
          </tr>
        </tbody>
      </table>
      <details>
        <summary>Calibração, desempenho e procedência</summary>
        <dl className="studio-facts">
          <dt>Brier</dt>
          <dd>{display(metrics.brier)}</dd>
          <dt>Latência do Lab</dt>
          <dd>{display(g1.predict_ms_per_1k)} ms por mil exemplos</dd>
          <dt>Agregado histórico de benignos (EXP-06)</dt>
          <dd>
            {g1.local_benign_exp06.flagged_above_threshold} acima do limiar entre{' '}
            {display(g1.local_benign_exp06.n_benign_local)} objetos. Este agregado antecede a remoção de sobreposições e
            o recorte PE64 do EXP-07.
          </dd>
          <dt>Fonte versionada</dt>
          <dd>{sourceFile}</dd>
        </dl>
      </details>
      <p className="muted">
        Medição do modelo isolado. Curvas ROC/PR completas, importância de características, divergências por arquivo e
        novos limiares aguardam exportações do Lab.
      </p>
    </section>
  )
}
