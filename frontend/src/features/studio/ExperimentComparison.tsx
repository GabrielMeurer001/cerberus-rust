import { useState } from 'react'
import { Badge } from '../../ui/primitives'

// Transcrição de EXP-07, tabelas E01 e A3/A4 de 19/11/2026.
const points = [
  { threshold: '0,5', officialBenign: 13, g1Benign: 10, officialChallenge: 510, g1Challenge: 463 },
  { threshold: '0,9', officialBenign: 1, g1Benign: 2, officialChallenge: 298, g1Challenge: 260 },
  { threshold: '0,99', officialBenign: 0, g1Benign: 1, officialChallenge: 69, g1Challenge: 68 },
  { threshold: '0,999', officialBenign: 0, g1Benign: 0, officialChallenge: 17, g1Challenge: 16 },
]
export function ExperimentComparison() {
  const [idx, setIdx] = useState(2)
  const point = points[idx]
  return (
    <section className="panel studio-card">
      <header>
        <Badge tone="success">EXP-07 · medido</Badge>
        <h2>G1 e classificador oficial</h2>
      </header>
      <label>
        Limiar comum
        <select value={idx} onChange={(e) => setIdx(Number(e.target.value))}>
          {points.map((p, i) => (
            <option key={p.threshold} value={i}>
              {p.threshold}
            </option>
          ))}
        </select>
      </label>
      <table>
        <thead>
          <tr>
            <th>População</th>
            <th>G1</th>
            <th>Oficial</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <th>Benignos acima do limiar / 1.033 PE64</th>
            <td>{point.g1Benign}</td>
            <td>{point.officialBenign}</td>
          </tr>
          <tr>
            <th>Detectados / 814 Win64 do challenge</th>
            <td>{point.g1Challenge}</td>
            <td>{point.officialChallenge}</td>
          </tr>
        </tbody>
      </table>
      <p>
        O EXP-07 removeu sobreposições com o treino. O challenge contém somente maliciosos, portanto mede recall. No
        limiar operacional do G1, 57 de 814 foram detectados.
      </p>
      <details>
        <summary>Histórico de variantes e ablação de features</summary>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Validação (80 mil)</th>
                <th>Árvores</th>
                <th>Treino</th>
                <th>Recall a FPR 0,1%</th>
              </tr>
            </thead>
            <tbody>
              {[
                ['Base mascarada', 1053, '372 s', '92,42%'],
                ['A3 · 174 colunas adicionais', 993, '366 s', '93,64%'],
                ['A4 · parâmetros oficiais', 485, '250 s', '92,20%'],
              ].map((row) => (
                <tr key={row[0]}>
                  {row.map((v, i) => (
                    <td key={i}>{v}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p>
          Seed 42. A3: ganho de 1,21 ponto percentual (IC 95% de +0,08 a +2,03). Importância individual por feature
          aguarda exportação.
        </p>
      </details>
      <small>Fonte: docs/09-Experimentos/Modelos-Externos.md · E01, A3 e A4 · 19/11/2026.</small>
    </section>
  )
}
