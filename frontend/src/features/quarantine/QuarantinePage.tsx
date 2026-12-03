import { Archive, FileBox, RotateCcw, Search, ShieldCheck, Trash2 } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import type { QuarantineItem, QuarantinePort, QuarantineStatus } from '../../domain/quarantine'
import { date } from '../../ui/format'
import { PixelMascot } from '../../ui/PixelMascot'
import { Badge, Banner, Empty, Modal, PageHeading, PanelTitle } from '../../ui/primitives'

const statusLabel: Record<QuarantineStatus, string> = { isolated: 'No cofre', restored: 'Restaurado', deleted: 'Excluído' }
const statusTone: Record<QuarantineStatus, string> = { isolated: 'warning', restored: 'success', deleted: 'neutral' }

/** Quarentena real (ADR-022). Sem porta (navegador), a tela explica que só funciona no app. */
export function QuarantinePage({ port, autoEnabled }: { port?: QuarantinePort; autoEnabled?: boolean }) {
  const [items, setItems] = useState<QuarantineItem[]>([])
  const [loading, setLoading] = useState(Boolean(port))
  const [error, setError] = useState('')
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState<QuarantineStatus | ''>('')
  const [selectedId, setSelectedId] = useState('')
  const [pending, setPending] = useState<{ item: QuarantineItem; kind: 'restore' | 'remove' }>()
  const [checked, setChecked] = useState(false)
  const [busy, setBusy] = useState(false)
  const [copied, setCopied] = useState('')

  useEffect(() => {
    if (!port) return
    let live = true
    port.list().then(list => { if (live) setItems(list) }, e => { if (live) setError(String(e)) })
      .finally(() => { if (live) setLoading(false) })
    return () => { live = false }
  }, [port])

  const filtered = useMemo(() => {
    const q = search.trim().toLocaleLowerCase('pt-BR')
    return items.filter(item =>
      (!q || item.fileName.toLocaleLowerCase('pt-BR').includes(q) || item.originalPath.toLocaleLowerCase('pt-BR').includes(q) || item.sha256.includes(q)) &&
      (!statusFilter || item.status === statusFilter),
    )
  }, [items, search, statusFilter])
  const selected = filtered.find(item => item.id === selectedId) ?? filtered[0]

  async function confirmAction() {
    if (!pending || !port) return
    setBusy(true)
    setError('')
    try {
      setItems(await (pending.kind === 'restore' ? port.restore(pending.item.id) : port.remove(pending.item.id)))
      setSelectedId(pending.item.id)
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setBusy(false); setPending(undefined) }
  }

  function ask(item: QuarantineItem, kind: 'restore' | 'remove') {
    setChecked(false)
    setPending({ item, kind })
  }

  if (!port) return <>
    <PageHeading title="Quarentena" />
    <section className="panel"><Empty title="Disponível no app desktop">
      A quarentena move arquivos de verdade e só funciona no aplicativo do Cerberus para Windows.
    </Empty></section>
  </>

  return <>
    <PageHeading title="Quarentena" action={<Badge tone={autoEnabled ? 'warning' : 'neutral'}>{autoEnabled ? 'Automática ligada' : 'Automática desligada'}</Badge>}>
      Arquivos com ameaça identificada movidos para o cofre do Cerberus. Restaurar e excluir conferem o SHA-256.
    </PageHeading>
    {!autoEnabled && <Banner tone="info">A quarentena automática está desligada. Ligue em Configurações para mover arquivos com ameaça identificada ao fim de cada análise.</Banner>}
    {error && <Banner tone="danger">{error}</Banner>}
    <div className="quarantine-grid">
      <section className="panel">
        <PanelTitle title="Itens no cofre" icon={<Archive size={20} aria-hidden="true" />} action={<span className="mono muted">{filtered.length} itens</span>} />
        <div className="filters">
          <label className="search">
            <span>Buscar item ou SHA-256</span>
            <div><Search size={18} aria-hidden="true" /><input placeholder="Nome, caminho ou hash" value={search} onChange={event => setSearch(event.target.value)} /></div>
          </label>
          <label>
            <span>Estado</span>
            <select value={statusFilter} onChange={event => setStatusFilter(event.target.value as QuarantineStatus | '')}>
              <option value="">Todos</option>
              <option value="isolated">No cofre</option>
              <option value="restored">Restaurado</option>
              <option value="deleted">Excluído</option>
            </select>
          </label>
        </div>
        {loading ? <p className="muted">Abrindo o cofre…</p> : filtered.length === 0 ? (
          <Empty title={items.length ? 'Nenhum item corresponde ao filtro' : 'Cofre vazio'}
            action={items.length ? <button type="button" className="button secondary compact" onClick={() => { setSearch(''); setStatusFilter('') }}>Limpar filtros</button> : undefined}>
            {items.length ? undefined : 'Nenhum arquivo foi movido para a quarentena.'}
          </Empty>
        ) : (
          <ul className="quarantine-list">
            {filtered.map(item => (
              <li key={item.id}>
                <button type="button" className="quarantine-row" aria-current={selected?.id === item.id ? 'true' : undefined} onClick={() => setSelectedId(item.id)}>
                  <span className="icon-tile tone-purple"><FileBox /></span>
                  <span className="history-text"><strong>{item.fileName}</strong><small className="mono">{item.originalPath}</small></span>
                  <Badge tone={statusTone[item.status]}>{statusLabel[item.status]}</Badge>
                </button>
              </li>
            ))}
          </ul>
        )}
        <p className="vault-guard"><PixelMascot catId="kuro" mood="guide" size={48} decorative />
          <span><strong>Kuro</strong> guarda o cofre. Nada sai daqui sem a sua confirmação.</span></p>
      </section>

      <section className="panel">
        <PanelTitle title="Detalhes e trilha" icon={<ShieldCheck size={20} aria-hidden="true" />} />
        {selected ? (
          <div className="preview-body">
            <div className="preview-item">
              <span className="icon-tile tone-purple"><FileBox /></span>
              <div><h3>{selected.fileName}</h3><p className="mono">{selected.originalPath}</p></div>
              <Badge tone={statusTone[selected.status]}>{statusLabel[selected.status]}</Badge>
            </div>
            <p>{selected.reason}</p>
            <dl>
              <div><dt>Análise</dt><dd>{selected.sessionTitle}</dd></div>
              <div><dt>Data</dt><dd>{date(selected.quarantinedAt)}</dd></div>
              <div><dt>SHA-256</dt><dd>
                <span className="sha-groups mono">{selected.sha256.match(/.{1,8}/g)?.map((group, i) => <span key={i}>{group}</span>)}</span>
                <button type="button" className="button ghost compact" onClick={() => navigator.clipboard?.writeText(selected.sha256).then(() => setCopied(selected.sha256), () => setCopied(''))}>
                  {copied === selected.sha256 ? 'Copiado' : 'Copiar'}</button>
              </dd></div>
            </dl>
            {selected.status === 'isolated' && <div className="quarantine-actions">
              <button type="button" className="button primary" disabled={busy} onClick={() => ask(selected, 'restore')}><RotateCcw /> Restaurar</button>
              <button type="button" className="button danger" disabled={busy} onClick={() => ask(selected, 'remove')}><Trash2 /> Excluir definitivamente</button>
            </div>}
            <h3>Histórico</h3>
            <ol className="preview-timeline">
              {selected.trail.map((step, i) => (
                <li key={i} data-restored={/restaur/i.test(step.action) || undefined}>
                  <strong>{step.action}</strong><span>{date(step.timestamp)} · {step.detail}</span>
                </li>
              ))}
            </ol>
          </div>
        ) : <Empty title="Selecione um item">Escolha um item da lista para ver os detalhes.</Empty>}
      </section>
    </div>

    {pending && (
      <Modal
        title={pending.kind === 'restore' ? 'Restaurar arquivo?' : 'Excluir definitivamente?'}
        cancelLabel="Cancelar"
        confirmLabel={pending.kind === 'restore' ? 'Restaurar' : 'Excluir definitivamente'}
        confirmTone={pending.kind === 'restore' ? 'primary' : 'danger'}
        close={() => setPending(undefined)}
        confirm={() => void confirmAction()}
        confirmDisabled={!checked || busy}
      >
        <p>Arquivo: <strong className="mono">{pending.item.fileName}</strong></p>
        {pending.kind === 'restore'
          ? <p>Ele volta para <span className="mono">{pending.item.originalPath}</span>. Se já houver um arquivo lá, a restauração é recusada.</p>
          : <p><strong>Não dá para desfazer.</strong> O arquivo é apagado do cofre e não pode ser restaurado.</p>}
        <label className="confirm-check">
          <input type="checkbox" checked={checked} onChange={event => setChecked(event.target.checked)} />
          <span>{pending.kind === 'restore' ? 'Conferi o SHA-256 e o destino.' : 'Entendo que esta exclusão é definitiva.'}</span>
        </label>
      </Modal>
    )}
  </>
}
