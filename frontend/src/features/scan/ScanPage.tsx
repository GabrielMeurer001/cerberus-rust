import { Activity, ArrowRight, ScanLine, Terminal } from 'lucide-react'
import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { isActive, profileLabels, stateLabels, type Packet, type Session } from '../../domain/contracts'
import { duration, number } from '../../ui/format'
import { Banner, Empty, Loading, Modal, PageHeading, PanelTitle, Tabs } from '../../ui/primitives'
import { StateBadge } from '../../ui/status-badges'
import { Graph, type Inspection } from '../graph/GraphPanel'
import type { Inspected } from './InspectorDialog'

export function ScanPage({ session, data, sync, syncError, retry, cancel, inspect, animateBatch }: {
  session: Session; data?: Packet; sync: 'live' | 'syncing' | 'stale'; syncError?: string;
  retry: () => void; cancel: () => Promise<void>; inspect: Inspected; animateBatch: boolean
}) {
  const [paused, setPaused] = useState<{ data?: Packet }>()
  const [tab, setTab] = useState('scan-graph')
  const [confirm, setConfirm] = useState(false)
  const [cancelling, setCancelling] = useState(false)
  const [cancelError, setCancelError] = useState('')
  const [focusSubject, setFocusSubject] = useState<string>()
  const [resumeCursor, setResumeCursor] = useState(-1)
  const [, updateTime] = useState(0)
  const active = isActive(session)
  useEffect(() => {
    if (!active) return
    const timer = setInterval(() => {
      if (!document.hidden) updateTime(Date.now())
    }, 1000)
    return () => clearInterval(timer)
  }, [active])
  const elapsed = active ? Math.max(session.elapsedMs, Date.now() - session.started) : session.elapsedMs
  const shown = paused ? paused.data : data
  const burst = session.total !== null && session.total >= 1000
  const animate = active && !paused && !burst && sync === 'live' && animateBatch && (data?.seq ?? -1) > resumeCursor
  const percent = session.total ? Math.min(100, Math.floor(session.examined / session.total * 100)) : undefined
  // Ativa sem total = poça (desconhecido); encerrada = estado final congelado no nível real.
  const liquidState = active ? session.total === null ? 'unknown' : 'running' : session.state
  const fill = liquidState === 'unknown' || session.state === 'completed' ? 100 : percent ?? 0
  const terminalMessage = session.reason ?? (session.state === 'completed_with_errors' ?
    'A análise encerrou com erros de análise. Consulte as lacunas no relatório.' : 'O relatório está pronto para consulta.')
  const availableReport = !active && (session.state !== 'failed' && session.state !== 'cancelled' || session.examined > 0)
  const lastButton = useRef<HTMLButtonElement>(null)
  const graphPanel = useRef<HTMLDivElement>(null)

  function open(item: Inspection) {
    if (!shown) return
    inspect(item, shown, id => {
      setFocusSubject(id)
      setTab('scan-graph')
      requestAnimationFrame(() => graphPanel.current?.focus())
    }, session.id)
  }

  async function stop() {
    setConfirm(false)
    setCancelling(true)
    setCancelError('')
    try { await cancel() }
    catch (error) { setCancelError(error instanceof Error ? error.message : 'Falha ao cancelar.') }
    finally { setCancelling(false) }
  }

  return <>
    <PageHeading title={active ? 'Análise em andamento' : 'Análise encerrada'} action={<StateBadge value={session.state} />}>
      {session.title}
    </PageHeading>
    <section className="panel scan-overview">
      <div className="scan-main">
        <div className="scan-caption"><span className="icon-tile tone-info"><ScanLine /></span><div>
          <span className="muted">Fase atual</span><h2 role="status">{cancelling ? 'Cancelando…' : session.phase}</h2></div></div>
        <div className="scan-controls">
          <div><span className="muted">Tempo decorrido</span><strong className="mono">{duration(elapsed)}</strong></div>
          {active && <button type="button" className="button secondary compact" ref={lastButton}
            onClick={() => setConfirm(true)} disabled={cancelling}>Cancelar análise</button>}
        </div>
      </div>
      {active && (session.step || session.profile) && <div className="scan-now" aria-live="polite">
        {session.step && <p><span className="muted">{session.step}</span>
          {session.current && <strong className="mono" title={session.current}> · {session.current}</strong>}</p>}
        {session.profile && <p className="muted">Perfil {profileLabels[session.profile]} ·{' '}
          {session.models?.length ? 'modelos: ' + session.models.join(', ') : 'sem modelos instalados'}</p>}
      </div>}
      <div className="progress-meta"><span>{number(session.examined)}{session.total === null ? '' : ' de ' + number(session.total)} {active && session.step ? 'arquivos lidos' : 'objetos examinados'}</span>
        <strong className="mono">{percent === undefined ? 'Total em definição' : percent + '%'}</strong></div>
      <div className="liquid-track" data-state={liquidState} role="progressbar" aria-label="Objetos examinados" aria-valuemin={0} aria-valuemax={session.total ?? 100}
        aria-valuenow={session.total === null ? undefined : session.examined}
        aria-valuetext={(session.total === null ? 'Total em definição' : session.examined + ' de ' + session.total + ' objetos') +
          (active ? '' : ' · ' + stateLabels[session.state])}>
        <div className="liquid" style={{ transform: 'translateX(' + (fill - 100) + '%)' }} aria-hidden="true">
          <span className="liquid-wave back" /><span className="liquid-wave" /><span className="liquid-body" /><i className="liquid-edge" />
        </div>
        <span className="liquid-hatch" aria-hidden="true" /><span className="liquid-shine" aria-hidden="true" />
      </div>
    </section>
    {sync === 'syncing' && <Banner>{data ? 'Ressincronizando…' : 'Preparando análise…'}</Banner>}
    {sync === 'stale' && <Banner tone="danger" action={<button className="button secondary compact" type="button" onClick={retry}>Tentar novamente</button>}>Dados desatualizados. {syncError}</Banner>}
    {cancelError && <Banner tone="danger">{cancelError}</Banner>}
    {!active && <Banner tone={session.state === 'failed' ? 'danger' : session.state === 'completed' ? 'success' : 'warning'}
      action={availableReport ? <a className="button primary compact" href={'#/resultado/' + session.id}>Ver relatório <ArrowRight /></a> :
        <a className="button secondary compact" href="#/varreduras">Nova análise</a>}>
      <strong>{stateLabels[session.state]}.</strong> {terminalMessage}
    </Banner>}
    <div className="live-controls">
      <span className={'live-label ' + (paused ? 'is-paused' : '')}><i /> {paused ? 'Vista pausada' : active ? 'Vista ao vivo' : 'Vista final'}</span>
      {(active || paused) && <button type="button" className="button ghost compact" onClick={() => {
        if (paused) { setResumeCursor(data?.seq ?? -1); setPaused(undefined) }
        else setPaused({ data })
      }}>{paused ? 'Voltar ao vivo' : 'Pausar atualizações da vista'}</button>}
    </div>
    <div className="scan-tabs"><Tabs label="Visualização da análise" value={tab} onChange={setTab}
      items={[{ id: 'scan-graph', label: 'Grafo' }, { id: 'scan-events', label: 'Eventos' }]} /></div>
    <div className="scan-panels">
      <div id="scan-graph-panel" role="tabpanel" aria-labelledby="scan-graph-tab" data-visible={tab === 'scan-graph'} ref={graphPanel} tabIndex={-1}>
        {shown || sync !== 'syncing' ?
          <Graph nodes={shown?.nodes ?? []} relations={shown?.relations ?? []} focusSubject={focusSubject}
            animate={animate}
            inspect={open} /> :
          <section className="panel"><Loading label="Sincronizando o grafo…" /></section>}
      </div>
      <div id="scan-events-panel" role="tabpanel" aria-labelledby="scan-events-tab" data-visible={tab === 'scan-events'}>
        <EventPanel data={shown} paused={Boolean(paused)} animate={animate} inspect={open} />
      </div>
    </div>
    <details className="panel log">
      <summary><Terminal size={19} aria-hidden="true" /> Log da sessão <span>{shown?.events.length ?? 0} eventos</span></summary>
      {shown?.events.length ? <ol>{shown.events.map(item => <li key={item.seq}><time>{duration(item.elapsedMs)}</time> #{item.seq} {item.title} · {item.detail}</li>)}</ol> :
        <p>Nenhum evento registrado.</p>}
    </details>
    {confirm && <Modal title="Cancelar análise?" close={() => { setConfirm(false); requestAnimationFrame(() => lastButton.current?.focus()) }}
      confirm={() => void stop()}>A análise será interrompida. Os objetos examinados ficam disponíveis no relatório parcial.</Modal>}
  </>
}

function EventPanel({ data, paused, animate, inspect }: { data?: Packet; paused: boolean; animate: boolean; inspect: (item: Inspection) => void }) {
  const scroll = useRef<HTMLDivElement>(null)
  const following = useRef(true)
  const events = data?.events
  useLayoutEffect(() => {
    if (scroll.current && following.current && !paused) scroll.current.scrollTop = scroll.current.scrollHeight
  }, [events, paused])
  return <section className="panel events">
    <PanelTitle title="Eventos" icon={<Activity size={20} aria-hidden="true" />} action={<span className="mono new-event-count" data-animate={animate} key={events?.length}>{events?.length ?? 0}</span>} />
    {events?.length ? <div className="event-scroll" ref={scroll} onScroll={event => {
      const node = event.currentTarget
      following.current = node.scrollHeight - node.clientHeight - node.scrollTop < 10
    }}><ol>{events.map(event => <li key={event.seq} className={'tone-' + event.tone}>
      <i aria-hidden="true" /><div><time>{duration(event.elapsedMs)}</time>
        {event.subjectId ? <button type="button" className="text-button" onClick={() => inspect({ subjectId: event.subjectId!, evidenceId: event.evidenceId })}>{event.title}</button> :
          <strong>{event.title}</strong>}
        <p>{event.detail}</p></div>
    </li>)}</ol></div> : <Empty icon={<Activity />} title="Aguardando eventos">Os eventos da sessão aparecem aqui.</Empty>}
  </section>
}
