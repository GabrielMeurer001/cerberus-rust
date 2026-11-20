import { AlertTriangle, Check, ChevronLeft, ChevronRight, CircleAlert, FileText, FolderArchive, X } from 'lucide-react'
import { useEffect, useId, useRef, type ReactNode } from 'react'
import { isArchive, type Format } from '../domain/contracts'

export function PageHeading({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return <header className="page-heading">
    <div><h1 tabIndex={-1}>{title}</h1>{children && <p>{children}</p>}</div>
    {action}
  </header>
}

export function PanelTitle({ icon, title, action }: { icon?: ReactNode; title: string; action?: ReactNode }) {
  return <header className="panel-heading"><h2>{icon}{title}</h2>{action}</header>
}

export function Badge({ tone = 'neutral', children }: { tone?: string; children: ReactNode }) {
  return <span className={'badge tone-' + tone}><span className="badge-dot" aria-hidden="true" />{children}</span>
}

export function Banner({ children, tone = 'info', action }: { children: ReactNode; tone?: 'info' | 'success' | 'warning' | 'danger'; action?: ReactNode }) {
  const Icon = tone === 'success' ? Check : tone === 'warning' ? AlertTriangle : CircleAlert
  return <div className={'banner tone-' + tone} role={tone === 'danger' ? 'alert' : 'status'}>
    <Icon size={20} aria-hidden="true" /><div>{children}</div>{action}
  </div>
}

export function Empty({ icon, title, children, action }: { icon?: ReactNode; title: string; children?: ReactNode; action?: ReactNode }) {
  return <div className="empty">{icon ?? <FileText aria-hidden="true" size={28} />}<h3>{title}</h3>{children && <p>{children}</p>}{action}</div>
}

export function Loading({ label }: { label: string }) {
  return <div className="loading" role="status"><p>{label}</p><span /><span /><span /></div>
}

export function Metric({ icon, tone, label, value, detail, decor, children }: {
  icon: ReactNode; tone: string; label: string; value: ReactNode; detail: string; decor?: ReactNode; children?: ReactNode
}) {
  return <article className={'metric panel tone-' + tone}><div className="metric-head"><span className="icon-tile">{icon}</span><h2>{label}</h2></div>
    <strong>{value}</strong>{children}<p>{detail}</p>{decor && <span className="metric-decor" aria-hidden="true">{decor}</span>}</article>
}

export function Pager({ page, pages, change }: { page: number; pages: number; change: (page: number) => void }) {
  if (pages < 2) return null
  return <div className="pager">
    <span>Página {page + 1} de {pages}</span>
    <button type="button" className="icon-button" aria-label="Página anterior" disabled={page === 0} onClick={() => change(page - 1)}><ChevronLeft /></button>
    <button type="button" className="icon-button" aria-label="Próxima página" disabled={page >= pages - 1} onClick={() => change(page + 1)}><ChevronRight /></button>
  </div>
}

export function Tabs({ label, items, value, onChange }: {
  label: string; items: { id: string; label: string }[]; value: string; onChange: (id: string) => void
}) {
  const ref = useRef<HTMLDivElement>(null)
  return <div className="tabs" role="tablist" aria-label={label} ref={ref}>
    {items.map((item, index) => <button type="button" role="tab" aria-selected={value === item.id}
      aria-controls={item.id + '-panel'} id={item.id + '-tab'} tabIndex={value === item.id ? 0 : -1} key={item.id}
      onClick={() => onChange(item.id)} onKeyDown={event => {
        const positions: Record<string, number> = {
          ArrowRight: (index + 1) % items.length, ArrowLeft: (index + items.length - 1) % items.length,
          Home: 0, End: items.length - 1,
        }
        if (!Object.hasOwn(positions, event.key)) return
        event.preventDefault()
        const position = positions[event.key]
        onChange(items[position].id)
        ref.current?.querySelectorAll('button')[position]?.focus()
      }}>{item.label}</button>)}
  </div>
}

export function Modal({
  title,
  children,
  close,
  confirm,
  cancelLabel = 'Continuar análise',
  confirmLabel = 'Confirmar cancelamento',
  confirmTone = 'danger',
  confirmDisabled = false,
}: {
  title: string
  children: ReactNode
  close: () => void
  confirm: () => void
  cancelLabel?: string
  confirmLabel?: string
  confirmTone?: 'danger' | 'primary'
  confirmDisabled?: boolean
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const node = dialog.current
    node?.showModal()
    return () => { if (node?.open) node.close() }
  }, [])
  return <dialog className="modal" ref={dialog} aria-labelledby={id}
    onCancel={event => { event.preventDefault(); close() }}>
    <header><h2 id={id}>{title}</h2><button className="icon-button" type="button" onClick={close} aria-label="Fechar"><X /></button></header>
    <div className="modal-body">{children}</div>
    <div className="modal-actions">
      <button type="button" className="button secondary" onClick={close} autoFocus>{cancelLabel}</button>
      <button type="button" className={'button ' + confirmTone} onClick={confirm} disabled={confirmDisabled}>{confirmLabel}</button>
    </div>
  </dialog>
}

export function FileIcon({ format }: { format: Format }) {
  const Icon = isArchive(format) ? FolderArchive : FileText
  return <Icon size={22} aria-hidden="true" />
}
