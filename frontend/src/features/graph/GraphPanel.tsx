import { Focus, GitBranch, List, Maximize2, Minimize2, Minus, Plus, RotateCcw } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { nodeLabels, type GraphNode, type NodeKind, type Relation } from '../../domain/contracts'
import { Empty, Pager, PanelTitle } from '../../ui/primitives'

const kinds = Object.keys(nodeLabels) as NodeKind[]
const kindBadges: Record<NodeKind, string> = {
  file: 'ARQ',
  object: 'OBJ',
  evidence: 'EVD',
  finding: 'ACH',
}
const limit = 80
const perPage = 12
const column = 228
const row = 72
const width = 186
const height = 48

export interface Inspection {
  subjectId: string
  evidenceId?: string
}

function edgePath(
  from: { x: number; y: number },
  to: { x: number; y: number },
  offsetIndex: number,
) {
  const vertical = from.x === to.x
  if (vertical) {
    const x = from.x + width / 2
    const y1 = from.y + height
    const y2 = to.y
    const lane = from.x + width + 14 + (offsetIndex % 3) * 6
    return `M ${x} ${y1} L ${lane} ${y1} L ${lane} ${y2} L ${x} ${y2}`
  }
  const x1 = from.x + width
  const y1 = from.y + height / 2
  const x2 = to.x
  const y2 = to.y + height / 2
  const midX = Math.round((x1 + x2) / 2) + ((offsetIndex % 3) - 1) * 8
  return `M ${x1} ${y1} L ${midX} ${y1} L ${midX} ${y2} L ${x2} ${y2}`
}

export function Graph({ nodes, relations, focusSubject, inspect, animate = false }: {
  nodes: GraphNode[]; relations: Relation[]; focusSubject?: string; inspect: (item: Inspection) => void; animate?: boolean
}) {
  const [kind, setKind] = useState<NodeKind | ''>('')
  const [subject, setSubject] = useState<{ value: string; focus?: string }>()
  const [selection, select] = useState('')
  const [mode, setMode] = useState<'map' | 'list'>('map')
  const [expanded, setExpanded] = useState(false)
  const [manualZoom, setZoom] = useState<number>()
  const [defaultZoom, setDefaultZoom] = useState(1)
  const [page, setPage] = useState(0)
  const viewport = useRef<HTMLDivElement>(null)
  const drag = useRef<{ x: number; y: number; left: number; top: number } | null>(null)
  const nodeIndex = useMemo(() => new Map(nodes.map(node => [node.id, node])), [nodes])
  const subjectFilter = (subject && subject.focus === focusSubject ? subject.value : focusSubject) ?? ''

  const candidates = useMemo(() => {
    if (!subjectFilter) return nodes
    const ids = new Set(nodes.filter(node => node.subjectId === subjectFilter).map(node => node.id))
    if (!ids.size) return nodes
    const neighbors = new Set(ids)
    for (const edge of relations) {
      if (ids.has(edge.from) || ids.has(edge.to)) {
        neighbors.add(edge.from)
        neighbors.add(edge.to)
      }
    }
    return nodes.filter(node => neighbors.has(node.id))
  }, [nodes, relations, subjectFilter])

  const visible = candidates.filter(node => !kind || node.kind === kind).slice(0, limit)
  const columns = kinds.map(key => visible.filter(node => node.kind === key))
  const positions = new Map(columns.flatMap((group, x) => group.map((node, y) => [
    node.id, { x: x * column + 20, y: y * row + 46 },
  ] as const)))
  const drawingWidth = column * kinds.length + 24
  const drawingHeight = Math.max(340, Math.max(1, ...columns.map(items => items.length)) * row + 58)
  const edges = relations.filter(edge => positions.has(edge.from) && positions.has(edge.to))
  const ids = new Set(candidates.filter(node => !kind || node.kind === kind).map(node => node.id))
  const list = relations.filter(edge => kind ? ids.has(edge.from) || ids.has(edge.to) : ids.has(edge.from) && ids.has(edge.to))
  const pages = Math.ceil(list.length / perPage)
  const effectivePage = Math.min(page, Math.max(0, pages - 1))
  const zoom = manualZoom ?? defaultZoom
  const showViewport = mode === 'map' && nodes.length > 0

  const activeNodeId = selection || (focusSubject && positions.has(focusSubject) ? focusSubject : '')
  const activeNeighborhood = useMemo(() => {
    if (!activeNodeId) return null
    const related = new Set<string>([activeNodeId])
    for (const edge of edges) {
      if (edge.from === activeNodeId || edge.to === activeNodeId) {
        related.add(edge.from)
        related.add(edge.to)
      }
    }
    return related
  }, [activeNodeId, edges])

  useEffect(() => {
    if (!showViewport) return
    const element = viewport.current
    if (!element) return
    const resize = () => setDefaultZoom(Math.max(.65, Math.min(1, (element.clientWidth - 8) / drawingWidth)))
    const observer = new ResizeObserver(resize)
    observer.observe(element)
    return () => observer.disconnect()
  }, [drawingWidth, showViewport, expanded])

  useEffect(() => {
    if (!expanded) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setExpanded(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [expanded])

  function choose(node: GraphNode) {
    select(node.id)
    inspect({ subjectId: node.subjectId, evidenceId: node.evidenceId })
  }

  function fit() {
    const bounds = viewport.current
    if (!bounds) return
    setZoom(Math.max(.45, Math.min(1.1, (bounds.clientWidth - 8) / drawingWidth, (bounds.clientHeight - 8) / drawingHeight)))
    bounds.scrollTo(0, 0)
  }

  function startPan(event: React.PointerEvent<HTMLDivElement>) {
    if (event.button !== 0 || (event.target as HTMLElement).closest('button')) return
    const box = viewport.current
    if (!box) return
    drag.current = { x: event.clientX, y: event.clientY, left: box.scrollLeft, top: box.scrollTop }
    event.currentTarget.setPointerCapture(event.pointerId)
  }

  function movePan(event: React.PointerEvent<HTMLDivElement>) {
    const current = drag.current
    const box = viewport.current
    if (!current || !box) return
    box.scrollLeft = current.left - (event.clientX - current.x)
    box.scrollTop = current.top - (event.clientY - current.y)
  }

  function endPan() {
    drag.current = null
  }

  return <section className={'panel graph' + (expanded ? ' is-expanded' : '')} aria-label="Grafo de evidências">
    <PanelTitle title="Mapa de evidências" icon={<GitBranch size={20} aria-hidden="true" />} action={
      <div className="graph-actions">
        {nodes.length > 0 && mode === 'map' && (
          <button
            className="button ghost compact"
            type="button"
            onClick={() => setExpanded(prev => !prev)}
            aria-label={expanded ? 'Recolher mapa' : 'Expandir mapa'}
          >
            {expanded ? <Minimize2 /> : <Maximize2 />}
            {expanded ? 'Recolher' : 'Expandir mapa'}
          </button>
        )}
        <button className="button ghost compact" type="button" onClick={() => { setExpanded(false); setMode(mode === 'map' ? 'list' : 'map') }}>
          {mode === 'map' ? <List /> : <GitBranch />}{mode === 'map' ? 'Lista de relações' : 'Ver grafo'}
        </button>
      </div>} />
    {nodes.length === 0 ? <Empty icon={<GitBranch />} title="Nenhuma relação disponível">As relações aparecem conforme as evidências são registradas.</Empty> : <>
      <div className="graph-filters">
        <label><span>Arquivo ou objeto</span><select value={subjectFilter}
          onChange={event => { setSubject({ value: event.target.value, focus: focusSubject }); select(''); setPage(0) }}>
          <option value="">Todos</option>
          {nodes.filter(node => node.kind === 'file' || node.kind === 'object').map(node => <option key={node.id} value={node.id}>{node.label}</option>)}
        </select></label>
        <label><span>Tipo de nó</span><select value={kind} onChange={event => { setKind(event.target.value as NodeKind | ''); select(''); setPage(0) }}>
          <option value="">Todos</option>{kinds.map(item => <option key={item} value={item}>{nodeLabels[item]}</option>)}
        </select></label>
      </div>
      {mode === 'map' ? <>
        <div className="graph-meta">
          <div className="graph-meta-info">
            <span>{visible.length} de {nodes.length} nós visíveis</span>
            {candidates.length > limit && <span className="muted">(recorte de {limit}; filtre ou abra a Lista de relações)</span>}
            {activeNodeId && (
              <button type="button" className="button ghost compact" onClick={() => select('')}>
                <RotateCcw /> Limpar destaque
              </button>
            )}
          </div>
          <div>
            <button aria-label="Reduzir zoom" className="icon-button" type="button" disabled={zoom <= .45} onClick={() => setZoom(Math.max(.45, zoom - .15))}><Minus /></button>
            <button aria-label="Enquadrar grafo" className="icon-button" type="button" onClick={fit}><Focus /></button>
            <button aria-label="Aumentar zoom" className="icon-button" type="button" disabled={zoom >= 1.6} onClick={() => setZoom(Math.min(1.6, zoom + .15))}><Plus /></button>
          </div>
        </div>
        {!visible.length && <p className="graph-no-results">Nenhum nó corresponde aos filtros.</p>}
        <div
          ref={viewport}
          className="graph-viewport"
          data-animate={animate}
          onPointerDown={startPan}
          onPointerMove={movePan}
          onPointerUp={endPan}
          onPointerCancel={endPan}
        >
          <div style={{ width: drawingWidth * zoom, height: drawingHeight * zoom }}>
            <div className="graph-drawing" style={{ width: drawingWidth, height: drawingHeight, transform: 'scale(' + zoom + ')' }}>
              {kinds.map((key, index) => <span className="graph-column" key={key} style={{ left: 20 + index * column }}>{nodeLabels[key]}</span>)}
              <svg className="graph-edges-svg" width={drawingWidth} height={drawingHeight} aria-hidden="true">
                <defs>
                  <marker id="arrow-contain" viewBox="0 0 6 6" refX="5" refY="3" markerWidth="6" markerHeight="6" orient="auto">
                    <path d="M0 0 L6 3 L0 6 Z" fill="#b796da" />
                  </marker>
                  <marker id="arrow-observed" viewBox="0 0 6 6" refX="5" refY="3" markerWidth="6" markerHeight="6" orient="auto">
                    <path d="M0 0 L6 3 L0 6 Z" fill="#67e4ee" />
                  </marker>
                  <marker id="arrow-supports" viewBox="0 0 6 6" refX="5" refY="3" markerWidth="6" markerHeight="6" orient="auto">
                    <path d="M0 0 L6 3 L0 6 Z" fill="#f4c466" />
                  </marker>
                </defs>
                {edges.map((edge, idx) => {
                  const from = positions.get(edge.from)!
                  const to = positions.get(edge.to)!
                  const highlighted = !activeNeighborhood || edge.from === activeNodeId || edge.to === activeNodeId
                  const marker = edge.label === 'observado em' ? 'url(#arrow-observed)' : edge.label === 'sustenta' ? 'url(#arrow-supports)' : 'url(#arrow-contain)'
                  return (
                    <path
                      key={edge.id}
                      className="graph-edge-path"
                      data-relation={edge.label}
                      data-dimmed={!highlighted}
                      markerEnd={marker}
                      d={edgePath(from, to, idx)}
                    />
                  )
                })}
              </svg>
              {visible.map(node => {
                const point = positions.get(node.id)!
                const highlighted = !activeNeighborhood || activeNeighborhood.has(node.id)
                return <button type="button" key={node.id} className={'graph-node node-' + node.kind}
                  data-dimmed={!highlighted}
                  aria-pressed={selection === node.id || focusSubject === node.id}
                  title={nodeLabels[node.kind] + ' · ' + node.label}
                  onClick={() => choose(node)} style={{ left: point.x, top: point.y, width, height }}>
                  <span className="node-tag" aria-hidden="true">{kindBadges[node.kind]}</span>
                  <span className="node-label">{node.label}</span>
                </button>
              })}
            </div>
          </div>
        </div>
        <p className="graph-legend">
          <span>Arraste o fundo para mover</span>
          <span data-relation="contém">contém</span>
          <span data-relation="observado em">observado em</span>
          <span data-relation="sustenta">sustenta</span>
        </p>
      </> : <div className="relation-list">
        <p>{list.length} relações na seleção</p>
        {list.length === 0 ? <Empty title="Nenhuma relação para esta seleção">Escolha outro objeto ou tipo de nó.</Empty> : <ul>
          {list.slice(effectivePage * perPage, (effectivePage + 1) * perPage).map(edge => {
            const from = nodeIndex.get(edge.from)
            const to = nodeIndex.get(edge.to)
            if (!from || !to) return null
            return <li key={edge.id}>
              <div><button type="button" className="text-button" onClick={() => choose(from)}>{from.label}</button>
                <span className="relation-label">{edge.label}</span>
                <button type="button" className="text-button" onClick={() => choose(to)}>{to.label}</button></div>
              <small>Origem · {edge.origin}</small>
            </li>
          })}
        </ul>}
        <Pager page={effectivePage} pages={pages} change={setPage} />
      </div>}
    </>}
  </section>
}
