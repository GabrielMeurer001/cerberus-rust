import { Trash2, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { chatLimits, type ConversationSummary } from '../../domain/chat'
import { Modal, Pager } from '../../ui/primitives'

const date = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' })

export function ChatHistory({ history, activeId, temporary, error, busy, close, select, remove }: {
  history: ConversationSummary[]
  activeId?: string
  temporary: boolean
  error?: string
  busy: boolean
  close: () => void
  select: (id: string) => Promise<void>
  remove: (id: string) => Promise<boolean>
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const closeButton = useRef<HTMLButtonElement>(null)
  const origin = useRef<HTMLButtonElement>(null)
  const [page, setPage] = useState(0)
  const [pending, setPending] = useState<ConversationSummary>()
  const pages = Math.max(1, Math.ceil(history.length / chatLimits.page))
  const displayedPage = Math.min(page, pages - 1)
  const first = displayedPage * chatLimits.page

  useEffect(() => {
    const node = dialog.current
    node?.showModal()
    return () => { if (node?.open) node.close() }
  }, [])

  return <>
    <dialog className="modal chat-history" ref={dialog} aria-labelledby="chat-history-title"
      onCancel={event => { event.preventDefault(); close() }}>
      <header>
        <h2 id="chat-history-title">Histórico de conversas</h2>
        <button type="button" className="icon-button" ref={closeButton} onClick={close} aria-label="Fechar histórico"><X aria-hidden="true" /></button>
      </header>
      <div className="modal-body">
        <p className="muted">{temporary ? 'Mensagens pendentes ficam disponíveis nesta visita.' : 'As conversas salvas ficam neste perfil do navegador.'}</p>
        {error && <p role="status">{error}</p>}
        {!history.length ? <p>Nenhuma conversa ainda. Envie uma pergunta para começar.</p> : <ul className="chat-history-list">
          {history.slice(first, first + chatLimits.page).map(item => <li key={item.id}>
            <button type="button" className="library-item" aria-current={item.id === activeId ? 'true' : undefined}
              onClick={() => void select(item.id)}>
              <strong>{item.title}</strong>
              <small><time dateTime={new Date(item.updatedAt).toISOString()}>{date.format(item.updatedAt)}</time>
                {item.id === activeId && ' · Conversa atual'}</small>
            </button>
            <button type="button" className="icon-button" disabled={item.id === activeId && busy}
              aria-label={'Remover conversa: ' + item.title} onClick={event => { origin.current = event.currentTarget; setPending(item) }}>
              <Trash2 aria-hidden="true" />
            </button>
          </li>)}
        </ul>}
        <Pager page={displayedPage} pages={pages} change={setPage} />
      </div>
    </dialog>
    {pending && <Modal title="Remover conversa?" cancelLabel="Manter conversa" confirmLabel="Remover conversa"
      close={() => {
        setPending(undefined)
        requestAnimationFrame(() => origin.current?.focus())
      }}
      confirm={() => {
        setPending(undefined)
        void remove(pending.id).then(() => closeButton.current?.focus())
      }}>
      <p>“{pending.title}” será removida do histórico deste navegador.</p>
    </Modal>}
  </>
}
