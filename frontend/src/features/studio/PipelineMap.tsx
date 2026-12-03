import { useState } from 'react'
import type { Pipeline } from '../../domain/studio'

/** A mesma seleção de origem e destino serve ao mapa e à lista por teclado. */
export function PipelineMap({ pipeline, select }: { pipeline: Pipeline; select: (a: string, b: string) => void }) {
  const [start, setStart] = useState('')
  const visible = pipeline.nodes.slice(0, 64)
  const positions = new Map(visible.map((n, i) => [n.id, { x: 20 + (i % 3) * 192, y: 20 + Math.floor(i / 3) * 92 }]))
  function choose(id: string) {
    if (start && positions.has(start)) {
      select(start, id)
      setStart('')
    } else setStart(id)
  }
  return (
    <section className="studio-sub">
      <h3>Mapa de conexões</h3>
      <p>
        {start
          ? 'Escolha o destino da conexão de ' + start + '.'
          : 'Selecione a origem e o destino no mapa. Confirme em Conectar.'}
      </p>
      <div className="studio-map-scroll">
        <div
          className="studio-map"
          style={{ width: 600, height: Math.max(110, Math.ceil(visible.length / 3) * 92 + 20) }}
        >
          <svg width="100%" height="100%" aria-hidden="true">
            <defs>
              <marker
                id="studio-arrow"
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M0 0 L10 5 L0 10 Z" fill="var(--accent)" />
              </marker>
            </defs>
            {pipeline.edges.map((edge, i) => {
              const a = positions.get(edge.from),
                b = positions.get(edge.to)
              if (!a || !b) return null
              const x = a.x + 75,
                y = a.y + 48,
                tx = b.x + 75,
                ty = b.y,
                via = y + 12 + (i % 3) * 4
              return (
                <path
                  key={i}
                  d={`M${x} ${y} V${via} H${tx + 84} V${ty - 8} H${tx} V${ty}`}
                  fill="none"
                  stroke="var(--accent)"
                  strokeWidth="2"
                  markerEnd="url(#studio-arrow)"
                />
              )
            })}
          </svg>
          {visible.map((n) => {
            const pos = positions.get(n.id)!
            return (
              <button
                key={n.id}
                aria-pressed={start === n.id}
                style={{ left: pos.x, top: pos.y }}
                onClick={() => choose(n.id)}
              >
                {n.id}
                <small>
                  {n.input} → {n.output}
                </small>
              </button>
            )
          })}
        </div>
      </div>
      {pipeline.nodes.length > 64 && <small>Mapa limitado a 64 nós. Todas as etapas estão disponíveis na lista.</small>}
    </section>
  )
}
