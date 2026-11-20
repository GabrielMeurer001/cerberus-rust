import { BookOpen, History, PanelRightClose, PanelRightOpen, Plus, Search, Send } from 'lucide-react'
import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react'
import { chatLimits, type ChatFont } from '../../domain/chat'
import { fileName, type HistoryEntry, type Packet } from '../../domain/contracts'
import { layerLabels, topicLabels, type Citation, type KnowledgeArticle, type KnowledgeTopic } from '../../domain/knowledge'
import type { ChatController } from '../../state/chat-controller'
import { Empty, PageHeading, PanelTitle, Tabs, Badge } from '../../ui/primitives'
import { getCatProfile, PixelMascot, type CatId } from '../../ui/PixelMascot'
import { ChatHistory } from './ChatHistory'
import { ChatMessages } from './ChatMessages'

const quickPrompts = [
  'O que é um Trojan ou Infostealer?',
  'Por que mods dão falso positivo?',
  'O que significa análise Inconclusiva?',
]

export function KnowledgePage({ history, currentPacket, chat, font, catId = 'momo' }: {
  history: HistoryEntry[]
  currentPacket?: Packet
  chat: ChatController
  font: ChatFont
  catId?: CatId
}) {
  const cat = getCatProfile(catId)
  const view = useSyncExternalStore(chat.subscribe, chat.getView)
  const [mobileTab, setMobileTab] = useState('kn-chat')
  const [libraryOpen, setLibraryOpen] = useState(true)
  const [historyOpen, setHistoryOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [topic, setTopic] = useState<KnowledgeTopic | ''>('')
  const [articles, setArticles] = useState<KnowledgeArticle[]>([])
  const [library, setLibrary] = useState<KnowledgeArticle[]>([])
  useEffect(() => {
    let live = true
    void chat.knowledge.listArticles(query, topic).then(found => { if (live) setArticles(found) }).catch(() => { if (live) setArticles([]) })
    return () => { live = false }
  }, [chat, query, topic])
  useEffect(() => { void chat.knowledge.listArticles().then(setLibrary).catch(() => setLibrary([])) }, [chat])
  const [selectedArticle, setSelectedArticle] = useState<{ id: string; version: string }>()
  const activeArticle = articles.find(article => article.id === selectedArticle?.id && article.version === selectedArticle.version) ?? articles[0]
  const inputRef = useRef<HTMLInputElement>(null)
  const historyButton = useRef<HTMLButtonElement>(null)
  const chatLog = useRef<HTMLDivElement>(null)
  const libraryRef = useRef<HTMLElement>(null)
  const scope = view.context
  const canSend = !view.loading && !view.busy && (!scope || scope.status === 'ready')
  const suggestions = view.suggestions?.length ? view.suggestions : quickPrompts

  useEffect(() => { void chat.initialize() }, [chat])
  useEffect(() => {
    const log = chatLog.current
    if (log) log.scrollTop = log.scrollHeight
  }, [view.activeId, view.exchanges.length, view.loading])

  const sessionOptions = useMemo(() => {
    const sessions = new Map(history.map(item => [item.session.id, item.session.title]))
    if (currentPacket) sessions.set(currentPacket.scanId, currentPacket.session.title)
    return sessions
  }, [history, currentPacket])

  function focusInput() {
    requestAnimationFrame(() => {
      const target = inputRef.current
      if (target && !target.disabled) target.focus({ preventScroll: true })
    })
  }

  function openCitation(citation: Citation) {
    setQuery('')
    setTopic('')
    setSelectedArticle({ id: citation.articleId, version: citation.version })
    setLibraryOpen(true)
    setMobileTab('kn-library')
    requestAnimationFrame(() => libraryRef.current?.focus())
  }

  return <>
    <PageHeading title="Biblioteca & Chat" action={<>
      <Badge tone="purple">Prévia: busca local na coleção oficial, sem IA</Badge>
      <button type="button" className="button secondary compact knowledge-library-toggle"
        onClick={() => { setLibraryOpen(!libraryOpen); if (libraryOpen) setMobileTab('kn-chat') }}
        aria-expanded={libraryOpen}>
        {libraryOpen ? <PanelRightClose aria-hidden="true" /> : <PanelRightOpen aria-hidden="true" />}
        {libraryOpen ? 'Focar só no chat' : 'Mostrar biblioteca'}
      </button>
    </>} />
    <div className="knowledge-mobile-tabs">
      <Tabs label="Seções da Biblioteca" value={mobileTab}
        onChange={value => { setMobileTab(value); if (value === 'kn-library') setLibraryOpen(true) }}
        items={[{ id: 'kn-chat', label: 'Chat com ' + cat.name }, { id: 'kn-library', label: 'Biblioteca offline' }]} />
    </div>
    <div className="knowledge-grid" data-library-open={libraryOpen}>
      <section className="panel chat-panel" id="kn-chat-panel" role="tabpanel" aria-labelledby="kn-chat-tab"
        data-visible={mobileTab === 'kn-chat'}>
        <PanelTitle title={'Chat defensivo com ' + cat.name} icon={<PixelMascot catId={cat.id} mood="guide" size={32} />}
          action={<div className="chat-actions">
            <button type="button" ref={historyButton} className="button secondary compact" aria-haspopup="dialog"
              onClick={() => { setHistoryOpen(true); void chat.refreshHistory() }}>
              <History aria-hidden="true" /> Histórico
            </button>
            <button type="button" className="button primary compact" onClick={() => { chat.start(); focusInput() }}>
              <Plus aria-hidden="true" /> Nova conversa
            </button>
          </div>} />
        <details className="chat-scope" name="knowledge-chat-tools">
          <summary className="chat-disclosure">
            <span>Contexto da análise</span>
            <Badge tone={scope?.status === 'ready' ? 'info' : 'neutral'}>
              {scope?.status === 'ready' ? 'Contexto autorizado' : scope ? 'Vínculo pendente' : 'Somente base'}
            </Badge>
          </summary>
          <div className="chat-scope-controls">
            <label><span>Análise autorizada no contexto</span>
              <select value={scope?.sessionId ?? ''} onChange={event => void chat.setContext(event.target.value)}>
                <option value="">Nenhuma análise vinculada</option>
                {scope && !sessionOptions.has(scope.sessionId) && <option value={scope.sessionId}>{scope.packet?.session.title ?? 'Análise selecionada'}</option>}
                {[...sessionOptions].map(([id, title]) => <option key={id} value={id}>{title}</option>)}
              </select>
            </label>
            {scope?.packet && <label><span>Arquivo ou objeto</span>
              <select value={scope.subjectId} onChange={event => chat.selectSubject(event.target.value)}>
                {!scope.scope && <option value={scope.subjectId} disabled>Selecione um objeto disponível</option>}
                {scope.packet.subjects.map(subject => <option key={subject.subject_id} value={subject.subject_id}>{fileName(subject.locator)}</option>)}
              </select>
            </label>}
          </div>
          <p>Protótipo local determinístico (sem LLM ativa): o chat explica resultados em modo somente leitura.</p>
        </details>
        {scope && <div className="chat-notice" role="status">
          {scope.status === 'loading' && 'Carregando análise…'}
          {scope.status === 'ready' && 'Perguntas e respostas vinculadas à análise ficam disponíveis durante esta visita.'}
          {scope.status === 'error' && <>
            Análise ou objeto indisponível.
            <button type="button" className="text-button" onClick={() => void chat.setContext(scope.sessionId, scope.subjectId)}>Tentar novamente</button>
            <button type="button" className="text-button" onClick={() => void chat.setContext('')}>Desvincular análise</button>
          </>}
        </div>}
        {(view.error || view.historyError) && <div className="chat-notice" role="status">
          {view.error ?? view.historyError}
          {view.error && view.temporary && <button type="button" className="text-button" disabled={view.busy} onClick={() => void chat.retry()}>Tentar salvar</button>}
        </div>}
        <div className="chat-log" ref={chatLog} role="log" aria-label="Mensagens do chat de segurança" aria-busy={view.busy} tabIndex={0}>
          {view.loading
            ? <p className="muted">Carregando conversa…</p>
            : <ChatMessages exchanges={view.exchanges} catName={cat.name} catId={cat.id}
                articles={library} onCitation={openCitation} />}
        </div>
        <form className="chat-composer" onSubmit={event => { event.preventDefault(); void chat.send(view.draft) }}>
          <label className="sr-only" htmlFor="knowledge-chat-input">Pergunte sobre vírus, arquivos ou resultados</label>
          <input id="knowledge-chat-input" ref={inputRef} type="text" data-font={font}
            placeholder="Digite sua pergunta…" value={view.draft} maxLength={chatLimits.question} disabled={view.loading}
            onChange={event => chat.setDraft(event.target.value)} />
          <button type="submit" className="button primary" disabled={!canSend || !view.draft.trim()}>
            <Send aria-hidden="true" /> Perguntar
          </button>
        </form>
        <details className="chat-suggestions" name="knowledge-chat-tools">
          <summary className="chat-disclosure">Sugestões de perguntas</summary>
          <div>
            {[...suggestions, ...(scope?.status === 'ready' ? ['Explique o objeto selecionado'] : [])].map(prompt =>
              <button type="button" key={prompt} className="button secondary compact" disabled={!canSend}
                onClick={() => void chat.send(prompt)}>{prompt}</button>)}
          </div>
        </details>
      </section>

      <section ref={libraryRef} tabIndex={-1} className="panel library-panel" id="kn-library-panel"
        role="tabpanel" aria-labelledby="kn-library-tab" data-visible={mobileTab === 'kn-library'} hidden={!libraryOpen}>
        <PanelTitle title="Biblioteca offline curada" icon={<BookOpen size={20} aria-hidden="true" />} />
        <div className="filters">
          <label className="search">
            <span>Buscar na base</span>
            <div><Search size={18} aria-hidden="true" /><input placeholder="Ex.: trojan, dll, zip, sha256" value={query} onChange={event => setQuery(event.target.value)} /></div>
          </label>
          <label>
            <span>Tema</span>
            <select value={topic} onChange={event => setTopic(event.target.value as KnowledgeTopic | '')}>
              <option value="">Todos os temas</option>
              {Object.entries(topicLabels).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
            </select>
          </label>
        </div>
        {!articles.length ? (
          <Empty title="Nenhum guia encontrado" action={<button type="button" className="button secondary compact" onClick={() => { setQuery(''); setTopic('') }}>Limpar busca</button>}>
            Tente outro termo técnico ou limpe o filtro de tema.
          </Empty>
        ) : (
          <div className="library-split">
            <ul className="library-list">
              {articles.map(article => (
                <li key={article.id + ':' + article.version}>
                  <button type="button" className="library-item" aria-current={activeArticle === article ? 'true' : undefined}
                    onClick={() => setSelectedArticle(article)}>
                    <strong>{article.title}</strong>
                    <small>{topicLabels[article.topic]} · {layerLabels[article.layer]}</small>
                  </button>
                </li>
              ))}
            </ul>
            {activeArticle && (
              <article className="library-reader" tabIndex={0} key={activeArticle.id}>
                <div className="eyebrow">{topicLabels[activeArticle.topic].toUpperCase()}</div>
                <h3>{activeArticle.title}</h3>
                <p className="muted">{activeArticle.summary}</p>
                {activeArticle.paragraphs.map((paragraph, i) => <p key={i}>{paragraph}</p>)}
                <dl>
                  <div><dt>Camada</dt><dd>{layerLabels[activeArticle.layer]}</dd></div>
                  <div><dt>Fonte</dt><dd>{activeArticle.source} · v{activeArticle.version}</dd></div>
                  <div><dt>Licença</dt><dd>{activeArticle.license}</dd></div>
                  <div><dt>Revisão</dt><dd>{activeArticle.updated}</dd></div>
                </dl>
              </article>
            )}
          </div>
        )}
      </section>
    </div>
    {historyOpen && <ChatHistory history={view.history} activeId={view.activeId} temporary={view.temporary}
      error={view.historyError} busy={view.busy}
      close={() => { setHistoryOpen(false); requestAnimationFrame(() => historyButton.current?.focus()) }}
      select={async id => { setHistoryOpen(false); await chat.select(id); focusInput() }}
      remove={id => chat.remove(id)} />}
  </>
}
