import { useState } from 'react'
import type { Pipeline } from '../../domain/studio'

export function PipelineSimulation({ order, pipeline }: { order: string[]; pipeline: Pipeline }) {
  const [index, setIndex] = useState(0)
  const [events, setEvents] = useState<string[]>([])
  const [stopped, setStopped] = useState(false)
  const [scenario, setScenario] = useState('normal')
  const node = pipeline.nodes.find((n) => n.id === order[index])
  function advance() {
    if (!node) return
    const messages: Record<string, string> = {
      normal: 'concluída',
      timeout: 'prazo excedido',
      failed: 'falha na ferramenta',
      cache: 'resultado em cache',
      skip: 'condição não satisfeita',
    }
    setEvents([...events, node.id + ' · ' + messages[scenario] + ' · limite ' + node.timeout_ms + ' ms'])
    setIndex(index + 1)
    if (['timeout', 'failed'].includes(scenario) && node.on_failure === 'stop') setStopped(true)
  }
  return (
    <section className="studio-sub">
      <h3>Execução passo a passo · simulação</h3>
      <p>Ordem possível: {order.join(' → ')}. Etapas sem dependência podem compartilhar o orçamento.</p>
      <label>
        Ocorrência simulada
        <select value={scenario} onChange={(e) => setScenario(e.target.value)}>
          {Object.entries({
            normal: 'Conclusão normal',
            skip: 'Condição não satisfeita',
            cache: 'Acerto de cache',
            timeout: 'Timeout',
            failed: 'Falha de ferramenta',
          }).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
      </label>
      <div className="studio-row">
        <button disabled={!node || stopped} onClick={advance}>
          Avançar etapa
        </button>
        <button
          disabled={!node || stopped}
          onClick={() => {
            setStopped(true)
            setEvents([...events, 'Cancelamento solicitado · cobertura parcial'])
          }}
        >
          Cancelar simulação
        </button>
        <button
          onClick={() => {
            setIndex(0)
            setEvents([])
            setStopped(false)
          }}
        >
          Reiniciar simulação
        </button>
      </div>
      <ol aria-label="Eventos simulados">
        {events.map((v, i) => (
          <li key={i}>{v}</li>
        ))}
      </ol>
      <p role="status">
        {stopped ? 'Simulação interrompida' : node ? 'Próxima etapa: ' + node.id : 'Simulação concluída'}
      </p>
    </section>
  )
}
