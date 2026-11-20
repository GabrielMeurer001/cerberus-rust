import { useState } from 'react'
import type { Pipeline, PipelineNode, Revision } from '../../domain/studio'
import { inspectPipeline } from '../../domain/studio'
import { PipelineMap } from './PipelineMap'
import { PipelineSimulation } from './PipelineSimulation'

export function PipelineEditor({
  pipeline,
  items,
  change,
}: {
  pipeline: Pipeline
  items: Revision[]
  change: (p: Pipeline) => void
}) {
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  const [sim, setSim] = useState(false)
  const options = items.filter((r) => ['tool', 'plugin', 'model'].includes(r.doc.kind))
  const result = inspectPipeline(pipeline)
  const update = (id: string, patch: Partial<PipelineNode>) =>
    change({ ...pipeline, nodes: pipeline.nodes.map((n) => (n.id === id ? { ...n, ...patch } : n)) })
  function add() {
    let idx = pipeline.nodes.length + 1
    while (pipeline.nodes.some((n) => n.id === 'etapa-' + idx)) idx++
    change({
      ...pipeline,
      nodes: [
        ...pipeline.nodes,
        {
          id: 'etapa-' + idx,
          component: options[0].pin,
          input: 'bytes',
          output: 'evidence',
          when: 'always',
          on_failure: 'record_gap',
          timeout_ms: 500,
        },
      ],
    })
  }
  return (
    <div className="studio-stack">
      <PipelineMap
        pipeline={pipeline}
        select={(a, b) => {
          setFrom(a)
          setTo(b)
        }}
      />
      {pipeline.nodes.map((n) => (
        <details key={n.id}>
          <summary>
            {n.id} · {n.when}
          </summary>
          <div className="studio-fields">
            <label>
              Componente
              <select
                value={n.component.sha256}
                onChange={(e) => update(n.id, { component: options.find((r) => r.pin.sha256 === e.target.value)!.pin })}
              >
                {!options.some((r) => r.pin.sha256 === n.component.sha256) && (
                  <option value={n.component.sha256}>Revisão ausente</option>
                )}
                {options.map((r) => (
                  <option key={r.pin.sha256} value={r.pin.sha256}>
                    {r.doc.presentation.name} · r{r.doc.revision}
                  </option>
                ))}
              </select>
            </label>
            {(['input', 'output', 'when', 'on_failure'] as const).map((field) => (
              <label key={field}>
                {{ input: 'Entrada', output: 'Saída', when: 'Condição', on_failure: 'Em caso de falha' }[field]}
                <select value={n[field]} onChange={(e) => update(n.id, { [field]: e.target.value })}>
                  {{
                    input: ['bytes', 'features', 'evidence'],
                    output: ['features', 'evidence'],
                    when: ['always', 'applicable', 'needs_review'],
                    on_failure: ['stop', 'record_gap'],
                  }[field].map((v) => (
                    <option key={v}>{v}</option>
                  ))}
                </select>
              </label>
            ))}
            <label>
              Prazo (ms)
              <input
                type="number"
                min="1"
                value={n.timeout_ms}
                onChange={(e) => update(n.id, { timeout_ms: e.target.valueAsNumber || 0 })}
              />
            </label>
            <button
              onClick={() =>
                change({
                  nodes: pipeline.nodes.filter((node) => node.id !== n.id),
                  edges: pipeline.edges.filter((edge) => edge.from !== n.id && edge.to !== n.id),
                })
              }
            >
              Remover etapa
            </button>
          </div>
        </details>
      ))}
      <button disabled={!options.length || pipeline.nodes.length >= 64} onClick={add}>
        Adicionar etapa
      </button>
      <div className="studio-fields">
        {['Origem', 'Destino'].map((label, i) => (
          <label key={label}>
            {label}
            <select value={i ? to : from} onChange={(e) => (i ? setTo : setFrom)(e.target.value)}>
              <option value="">Escolha uma etapa</option>
              {pipeline.nodes.map((n) => (
                <option key={n.id}>{n.id}</option>
              ))}
            </select>
          </label>
        ))}
        <button
          disabled={!from || !to || pipeline.edges.some((e) => e.from === from && e.to === to)}
          onClick={() => change({ ...pipeline, edges: [...pipeline.edges, { from, to }] })}
        >
          Conectar
        </button>
      </div>
      {pipeline.edges.map((e, i) => (
        <div className="studio-row" key={i}>
          <span>
            {e.from} → {e.to}
          </span>
          <button
            aria-label={'Desconectar ' + e.from + ' de ' + e.to}
            onClick={() => change({ ...pipeline, edges: pipeline.edges.filter((_, j) => i !== j) })}
          >
            Desconectar
          </button>
        </div>
      ))}
      <button onClick={() => setSim(true)}>Simular percurso</button>
      {sim &&
        (typeof result === 'string' ? (
          <p role="status">{result}</p>
        ) : (
          <PipelineSimulation key={JSON.stringify(pipeline)} order={result} pipeline={pipeline} />
        ))}
    </div>
  )
}
