import { Archive, FileBox, RotateCcw, Search, ShieldCheck } from 'lucide-react'
import { useMemo, useState } from 'react'
import { QuarantineSimulator } from '../../adapters/quarantine-simulator'
import type { QuarantineItem, QuarantinePort, QuarantineStatus } from '../../domain/quarantine'
import { date } from '../../ui/format'
import { Badge, Banner, Empty, Modal, PageHeading, PanelTitle } from '../../ui/primitives'

const defaultPort = new QuarantineSimulator()

export function QuarantinePage({ port = defaultPort }: { port?: QuarantinePort }) {
  const [items, setItems] = useState<QuarantineItem[]>(() => port.list())
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState<QuarantineStatus | ''>('')
  const [selectedId, setSelectedId] = useState<string>(() => items[0]?.id ?? '')
  const [pendingAction, setPendingAction] = useState<{ item: QuarantineItem; kind: 'restore' | 'reisolate' }>()

  const filtered = useMemo(() => {
    const q = search.trim().toLocaleLowerCase('pt-BR')
    return items.filter(item =>
      (!q || item.fileName.toLocaleLowerCase('pt-BR').includes(q) || item.originalPath.toLocaleLowerCase('pt-BR').includes(q) || item.sha256.includes(q)) &&
      (!statusFilter || item.status === statusFilter),
    )
  }, [items, search, statusFilter])

  const selected = filtered.find(item => item.id === selectedId) ?? filtered[0]

  function confirmAction() {
    if (!pendingAction) return
    const next = pendingAction.kind === 'restore'
      ? port.restore(pendingAction.item.id)
      : port.reisolate(pendingAction.item.id)
    setItems(next)
    setPendingAction(undefined)
  }

  return <>
    <PageHeading title="Quarentena" action={<Badge tone="purple">Simulação em memória</Badge>}>
      Consulte itens isolados, verifique SHA-256 e simule restaurações com confirmação explícita.
    </PageHeading>
    <Banner tone="warning">
      <strong>Fluxo simulado sem acesso ao disco.</strong> A quarentena real no Windows exige autorização explícita, reconciliação durável e camada privilegiada em etapa futura.
    </Banner>
    <div className="quarantine-grid">
      <section className="panel">
        <PanelTitle title="Itens no cofre simulado" icon={<Archive size={20} aria-hidden="true" />} action={<span className="mono muted">{filtered.length} itens</span>} />
        <div className="filters">
          <label className="search">
            <span>Buscar item ou SHA-256</span>
            <div><Search size={18} aria-hidden="true" /><input placeholder="Nome, caminho ou hash" value={search} onChange={event => setSearch(event.target.value)} /></div>
          </label>
          <label>
            <span>Estado</span>
            <select value={statusFilter} onChange={event => setStatusFilter(event.target.value as QuarantineStatus | '')}>
              <option value="">Todos</option>
              <option value="isolated">Isolado (simulado)</option>
              <option value="restored">Restaurado (simulado)</option>
            </select>
          </label>
        </div>
        {filtered.length === 0 ? (
          <Empty title="Nenhum item corresponde ao filtro" action={<button type="button" className="button secondary compact" onClick={() => { setSearch(''); setStatusFilter('') }}>Limpar filtros</button>} />
        ) : (
          <ul className="quarantine-list">
            {filtered.map(item => (
              <li key={item.id}>
                <button
                  type="button"
                  className="quarantine-row"
                  aria-current={selected?.id === item.id ? 'true' : undefined}
                  onClick={() => setSelectedId(item.id)}
                >
                  <span className="icon-tile tone-purple"><FileBox /></span>
                  <span className="history-text">
                    <strong>{item.fileName}</strong>
                    <small className="mono">{item.originalPath}</small>
                  </span>
                  <Badge tone={item.status === 'isolated' ? 'warning' : 'success'}>
                    {item.status === 'isolated' ? 'Isolado' : 'Restaurado'}
                  </Badge>
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="panel">
        <PanelTitle title="Detalhes e trilha de intenções" icon={<ShieldCheck size={20} aria-hidden="true" />} />
        {selected ? (
          <div className="preview-body">
            <div className="preview-item">
              <span className="icon-tile tone-purple"><FileBox /></span>
              <div>
                <h3>{selected.fileName}</h3>
                <p className="mono">{selected.originalPath}</p>
              </div>
              <Badge tone={selected.status === 'isolated' ? 'warning' : 'success'}>
                {selected.status === 'isolated' ? 'Isolado (simulado)' : 'Restaurado (simulado)'}
              </Badge>
            </div>
            <p>{selected.reason}</p>
            <dl>
              <div><dt>Sessão</dt><dd>{selected.sessionTitle}</dd></div>
              <div><dt>Data</dt><dd>{date(selected.quarantinedAt)}</dd></div>
              <div><dt>SHA-256</dt><dd className="mono">{selected.sha256}</dd></div>
            </dl>
            {selected.conflictAtDestination && selected.status === 'isolated' && (
              <Banner tone="warning">
                Conflito detectado no destino original: {selected.conflictAtDestination}
              </Banner>
            )}
            <div className="quarantine-actions">
              {selected.status === 'isolated' ? (
                <button type="button" className="button primary" onClick={() => setPendingAction({ item: selected, kind: 'restore' })}>
                  <RotateCcw /> Simular restauração
                </button>
              ) : (
                <button type="button" className="button secondary" onClick={() => setPendingAction({ item: selected, kind: 'reisolate' })}>
                  <Archive /> Simular re-isolamento
                </button>
              )}
            </div>
            <h3>Histórico auditável</h3>
            <ol className="preview-timeline">
              {selected.trail.map((step, i) => (
                <li key={i}>
                  <strong>{step.action}</strong>
                  <span>{date(step.timestamp)} · {step.detail}</span>
                </li>
              ))}
            </ol>
          </div>
        ) : (
          <Empty title="Selecione um item">Escolha um item da lista para inspecionar a trilha de quarentena.</Empty>
        )}
      </section>
    </div>

    {pendingAction && (
      <Modal
        title={pendingAction.kind === 'restore' ? 'Confirmar restauração simulada?' : 'Confirmar re-isolamento simulado?'}
        cancelLabel="Cancelar"
        confirmLabel={pendingAction.kind === 'restore' ? 'Restaurar (simulado)' : 'Isolar (simulado)'}
        confirmTone="primary"
        close={() => setPendingAction(undefined)}
        confirm={confirmAction}
      >
        <p>
          Arquivo: <strong className="mono">{pendingAction.item.fileName}</strong>
        </p>
        <p>
          Destino: <span className="mono">{pendingAction.item.originalPath}</span>
        </p>
        {pendingAction.kind === 'restore' && pendingAction.item.conflictAtDestination && (
          <p><strong>Aviso:</strong> {pendingAction.item.conflictAtDestination}</p>
        )}
      </Modal>
    )}
  </>
}
