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
const maxFilterOptions = 200
const perPage = 12
const column = 228
const row = 72
const width = 186
const height = 48

export interface Inspection {
  subjectId: string
  evidenceId?: string
}

type Point = [number, number]

function edgePoints(
  from: { x: number; y: number },
  to: { x: number; y: number },
  offsetIndex: number,
): Point[] {
  const vertical = from.x === to.x
  if (vertical) {
    const x = from.x + width / 2
    const y1 = from.y + height
    const y2 = to.y
    const lane = from.x + width + 14 + (offsetIndex % 3) * 6
    return [[x, y1], [lane, y1], [lane, y2], [x, y2]]
  }
  const x1 = from.x + width
  const y1 = from.y + height / 2
  const x2 = to.x
  const y2 = to.y + height / 2
  const midX = Math.round((x1 + x2) / 2) + ((offsetIndex % 3) - 1) * 8
  return [[x1, y1], [midX, y1], [midX, y2], [x2, y2]]
}

const toPath = (points: Point[]) => 'M ' + points.map(point => point.join(' ')).join(' L ')

/** Ancestrais e descendentes do nó, para acender a linhagem inteira. */
export function lineage(id: string, edges: (Pick<Relation, 'from' | 'to'> & Partial<Pick<Relation, 'label'>>)[]) {
  const lit = new Set([id])
  for (const forward of [true, false]) {
    const reached = new Set([id])
    let grew = true
    while (grew) {
      grew = false
      for (const edge of edges) {
        const subjectToFinding = edge.label === 'observado em' ? !forward : forward
        const [from, to] = subjectToFinding ? [edge.from, edge.to] : [edge.to, edge.from]
        if (reached.has(from) && !reached.has(to)) { reached.add(to); grew = true }
      }
    }
    reached.forEach(node => lit.add(node))
  }
  return lit
}

/** Limita as opções do filtro de arquivo para evitar milhares de `<option>` no DOM. */
export function cappedSubjectOptions(nodes: GraphNode[], activeSubject: string, max = maxFilterOptions) {
  const all = nodes.filter(node => node.kind === 'file' || node.kind === 'object')
  const items = all.slice(0, max)
  if (activeSubject && !items.some(node => node.subjectId === activeSubject)) {
    const active = all.find(node => node.subjectId === activeSubject)
    if (active) items.push(active)
  }
  return { items, total: all.length, truncated: all.length > max }
}

const arrowSteps: Record<string, [number, number]> = { ArrowRight: [1, 0], ArrowLeft: [-1, 0], ArrowDown: [0, 1], ArrowUp: [0, -1] }

export function Graph({ nodes, relations, focusSubject, inspect, animate = false }: {
  nodes: GraphNode[]; relations: Relation[]; focusSubject?: string; inspect: (item: Inspection) => void; animate?: boolean
}) {
  const [kind, setKind] = useState<NodeKind | ''>('')
  const [subject, setSubject] = useState<{ value: string; focus?: string }>()
  const [selection, select] = useState('')
  const [hovered, setHovered] = useState('')
  const [mode, setMode] = useState<'map' | 'list'>('map')
  const [expanded, setExpanded] = useState(false)
  const [manualZoom, setZoom] = useState<number>()
  const [defaultZoom, setDefaultZoom] = useState(1)
  const [page, setPage] = useState(0)
  const viewport = useRef<HTMLDivElement>(null)
  const drawing = useRef<HTMLDivElement>(null)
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

  const subjectOptions = useMemo(() => cappedSubjectOptions(nodes, subjectFilter), [nodes, subjectFilter])
  const visible = useMemo(() => candidates.filter(node => !kind || node.kind === kind).slice(0, limit), [candidates, kind])
  const columns = useMemo(() => kinds.map(key => visible.filter(node => node.kind === key)), [visible])
  const positions = useMemo(() => new Map(columns.flatMap((group, x) => group.map((node, y) => [
    node.id, { x: x * column + 20, y: y * row + 46 },
  ] as const))), [columns])
  const drawingWidth = column * kinds.length + 24
  const drawingHeight = Math.max(340, Math.max(1, ...columns.map(items => items.length)) * row + 58)
  const edges = useMemo(() => relations.filter(edge => positions.has(edge.from) && positions.has(edge.to)), [relations, positions])
  const list = useMemo(() => {
    const ids = new Set(candidates.filter(node => !kind || node.kind === kind).map(node => node.id))
    return relations.filter(edge => kind ? ids.has(edge.from) || ids.has(edge.to) : ids.has(edge.from) && ids.has(edge.to))
  }, [candidates, kind, relations])
  const pages = Math.ceil(list.length / perPage)
  const effectivePage = Math.min(page, Math.max(0, pages - 1))
  const zoom = manualZoom ?? defaultZoom
  const showViewport = mode === 'map' && nodes.length > 0

  const focused = visible.find(node => node.subjectId === focusSubject && (node.kind === 'file' || node.kind === 'object'))
  const pinnedNodeId = selection || focused?.id || ''
  const activeNodeId = pinnedNodeId || (positions.has(hovered) ? hovered : '')
  // shortcut: recalcula a cada render; barato até o teto de 80 nós visíveis.
  const activeNeighborhood = activeNodeId ? lineage(activeNodeId, edges) : null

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
    pulse(node.id)
    inspect({ subjectId: node.subjectId, evidenceId: node.evidenceId })
  }

  /** Pacote pixel percorre as relações do nó; só transform, só com movimento completo. */
  function pulse(nodeId: string) {
    const box = drawing.current
    const app = box?.closest<HTMLElement>('.app')
    if (!box || !app || app.dataset.motion !== 'full' || app.dataset.hidden === 'true') return
    edges.forEach((edge, index) => {
      if (edge.from !== nodeId && edge.to !== nodeId) return
      const points = edgePoints(positions.get(edge.from)!, positions.get(edge.to)!, index)
      const lengths = points.slice(1).map((point, i) => Math.abs(point[0] - points[i][0]) + Math.abs(point[1] - points[i][1]))
      const total = lengths.reduce((sum, value) => sum + value, 0) || 1
      let walked = 0
      const frames = points.map(([x, y], i) => {
        if (i) walked += lengths[i - 1]
        return { transform: `translate(${x - 3}px, ${y - 3}px)`, offset: walked / total }
      })
      const dot = document.createElement('span')
      dot.className = 'graph-packet'
      dot.dataset.relation = edge.label
      box.appendChild(dot)
      if (typeof dot.animate !== 'function') { dot.remove(); return }
      dot.animate(frames, { duration: 160, easing: 'steps(8, end)' }).onfinish = () => dot.remove()
    })
  }

  function moveFocus(node: GraphNode, key: string) {
    const step = arrowSteps[key]
    const from = positions.get(node.id)
    if (!step || !from) return false
    const [dx, dy] = step
    let best: GraphNode | undefined
    let bestScore = Infinity
    for (const other of visible) {
      const to = positions.get(other.id)!
      if (other.id === node.id) continue
      if (dx && Math.sign(to.x - from.x) !== dx) continue
      if (dy && (to.x !== from.x || Math.sign(to.y - from.y) !== dy)) continue
      const score = Math.abs(to.x - from.x) * 10 + Math.abs(to.y - from.y)
      if (score < bestScore) { best = other; bestScore = score }
    }
    if (best) viewport.current?.querySelector<HTMLButtonElement>(`[data-node-id="${CSS.escape(best.id)}"]`)?.focus()
    return true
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
        <label><span>Arquivo ou objeto{subjectOptions.truncated ? ` (primeiros ${maxFilterOptions} de ${subjectOptions.total})` : ''}</span><select value={subjectFilter}
          onChange={event => { setSubject({ value: event.target.value, focus: focusSubject }); select(''); setPage(0) }}>
          <option value="">Todos</option>
          {subjectOptions.items.map(node => <option key={node.id} value={node.subjectId}>{node.label}</option>)}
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
            <div ref={drawing} className="graph-drawing" style={{ width: drawingWidth, height: drawingHeight, transform: 'scale(' + zoom + ')' }}>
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
                  const highlighted = !activeNeighborhood || (activeNeighborhood.has(edge.from) && activeNeighborhood.has(edge.to))
                  const marker = edge.label === 'observado em' ? 'url(#arrow-observed)' : edge.label === 'sustenta' ? 'url(#arrow-supports)' : 'url(#arrow-contain)'
                  return (
                    <path
                      key={edge.id}
                      className="graph-edge-path"
                      data-relation={edge.label}
                      data-dimmed={!highlighted}
                      data-lit={!!activeNeighborhood && highlighted}
                      markerEnd={marker}
                      d={toPath(edgePoints(from, to, idx))}
                    />
                  )
                })}
              </svg>
              {visible.map(node => {
                const point = positions.get(node.id)!
                const highlighted = !activeNeighborhood || activeNeighborhood.has(node.id)
                return <button type="button" key={node.id} className={'graph-node node-' + node.kind}
                  data-dimmed={!highlighted}
                  data-node-id={node.id}
                  aria-pressed={selection === node.id || focused?.id === node.id}
                  title={nodeLabels[node.kind] + ' · ' + node.label}
                  onMouseEnter={() => setHovered(node.id)}
                  onMouseLeave={() => setHovered(current => current === node.id ? '' : current)}
                  onFocus={() => setHovered(node.id)}
                  onBlur={() => setHovered(current => current === node.id ? '' : current)}
                  onKeyDown={event => { if (moveFocus(node, event.key)) event.preventDefault() }}
                  onClick={() => choose(node)} style={{ left: point.x, top: point.y, width, height }}>
                  <span className="node-tag" aria-hidden="true">{kindBadges[node.kind]}</span>
                  <span className="node-label">{node.label}</span>
                </button>
              })}
            </div>
          </div>
        </div>
        <p className="graph-legend">
          <span>Arraste o fundo para mover · setas andam entre nós</span>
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
