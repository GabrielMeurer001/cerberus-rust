import { BookOpen, MessageSquare, PanelRightClose, PanelRightOpen, Search, Send, ShieldAlert } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { KnowledgeSimulator } from '../../adapters/knowledge-simulator'
import { fileName, type HistoryEntry, type Packet, type Review } from '../../domain/contracts'
import {
  layerLabels,
  topicLabels,
  type AskResponse,
  type AskScope,
  type KnowledgeTopic,
} from '../../domain/knowledge'
import type { ScanPort } from '../../domain/port'
import { Banner, Empty, PageHeading, PanelTitle, Tabs, Badge } from '../../ui/primitives'
import { getCatProfile, PixelMascot, type CatId } from '../../ui/PixelMascot'
import { AssessmentBadge, CoverageBadge } from '../../ui/status-badges'

interface ChatTurn {
  id: string
  role: 'user' | 'assistant'
  text: string
  response?: AskResponse
}

const defaultPort = new KnowledgeSimulator()

const quickPrompts = [
  'O que é um Trojan ou Infostealer?',
  'Por que mods dão falso positivo?',
  'O que significa análise Inconclusiva?',
  'Explique o objeto selecionado',
]

interface LoadedSession {
  id: string
  title: string
  packet: Packet
  reviews?: Record<string, Review>
}

export function KnowledgePage({
  history,
  currentPacket,
  port,
  initialContext,
  onConsumeContext,
  catId = 'momo',
}: {
  history: HistoryEntry[]
  currentPacket?: Packet
  port: Pick<ScanPort, 'snapshot' | 'result'>
  initialContext?: { sessionId: string; scope: AskScope }
  onConsumeContext?: () => void
  catId?: CatId
}) {
  const cat = getCatProfile(catId)
  const [mobileTab, setMobileTab] = useState('kn-chat')
  const [libraryOpen, setLibraryOpen] = useState(true)
  const [query, setQuery] = useState('')
  const [topic, setTopic] = useState<KnowledgeTopic | ''>('')
  const articles = useMemo(() => defaultPort.listArticles(query, topic), [query, topic])
  const [selectedArticleId, setSelectedArticleId] = useState(articles[0]?.id ?? 'kn-mods-fp')

  const [selectedSessionId, setSelectedSessionId] = useState(initialContext?.sessionId ?? '')
  const [selectedSubjectId, setSelectedSubjectId] = useState(initialContext?.scope.subject.subject_id ?? '')
  const [preloadedScope, setPreloadedScope] = useState<AskScope | undefined>(initialContext?.scope)
  const [loadedSession, setLoadedSession] = useState<LoadedSession>()
  const [question, setQuestion] = useState('')
  const [turns, setTurns] = useState<ChatTurn[]>([
    {
      id: 'welcome',
      role: 'assistant',
      text: `Olá! Sou ${cat.name}. Posso tirar dúvidas sobre vírus, falsos positivos em mods, formatos PE/ZIP ou explicar um arquivo autorizado da sua análise.`,
    },
  ])
  const chatEndRef = useRef<HTMLDivElement>(null)
  const libraryRef = useRef<HTMLElement>(null)

  const sessionOptions = useMemo(() => {
    const map = new Map<string, string>()
    if (currentPacket) map.set(currentPacket.scanId, currentPacket.session.title)
    for (const item of history) {
      if (!map.has(item.session.id)) map.set(item.session.id, item.session.title)
    }
    return Array.from(map.entries()).map(([id, title]) => ({ id, title }))
  }, [history, currentPacket])

  useEffect(() => {
    if (!initialContext) return
    setSelectedSessionId(initialContext.sessionId)
    setSelectedSubjectId(initialContext.scope.subject.subject_id)
    setPreloadedScope(initialContext.scope)
    onConsumeContext?.()
  }, [initialContext, onConsumeContext])

  useEffect(() => {
    if (!selectedSessionId) {
      setLoadedSession(undefined)
      setSelectedSubjectId('')
      return
    }
    if (currentPacket && currentPacket.scanId === selectedSessionId) {
      setLoadedSession({ id: currentPacket.scanId, title: currentPacket.session.title, packet: currentPacket })
      setSelectedSubjectId(prev =>
        currentPacket.subjects.some(s => s.subject_id === prev) ? prev : (currentPacket.subjects[0]?.subject_id ?? ''),
      )
      return
    }
    let cancelled = false
    Promise.all([
      port.snapshot(selectedSessionId),
      port.result(selectedSessionId).catch(() => undefined),
    ])
      .then(([snapshot, result]) => {
        if (cancelled) return
        setLoadedSession({
          id: selectedSessionId,
          title: snapshot.session.title,
          packet: snapshot,
          reviews: result?.reviews,
        })
        setSelectedSubjectId(prev =>
          snapshot.subjects.some(s => s.subject_id === prev) ? prev : (snapshot.subjects[0]?.subject_id ?? ''),
        )
      })
      .catch(() => {
        if (!cancelled) setLoadedSession(undefined)
      })
    return () => { cancelled = true }
  }, [selectedSessionId, currentPacket, port])

  const activeScope = useMemo<AskScope | undefined>(() => {
    if (!loadedSession || !selectedSubjectId) {
      return preloadedScope && preloadedScope.subject.subject_id === selectedSubjectId ? preloadedScope : undefined
    }
    const subject = loadedSession.packet.subjects.find(s => s.subject_id === selectedSubjectId)
    if (!subject) return undefined
    const finding = loadedSession.packet.findings.find(f => f.subject_id === subject.subject_id)
    const evidence = loadedSession.packet.evidence.filter(e => e.subject_id === subject.subject_id)
    const review = loadedSession.reviews?.[subject.subject_id]
    return {
      sessionTitle: loadedSession.title,
      subject,
      finding,
      evidence,
      review,
    }
  }, [loadedSession, selectedSubjectId, preloadedScope])

  const activeArticle = articles.find(a => a.id === selectedArticleId) ?? defaultPort.listArticles().find(a => a.id === selectedArticleId) ?? articles[0]

  function send(textToAsk: string) {
    const clean = textToAsk.trim()
    if (!clean) return
    const response = defaultPort.ask(clean, activeScope)
    const stamp = String(Date.now()) + '-' + turns.length
    setTurns(prev => [
      ...prev,
      { id: 'u-' + stamp, role: 'user', text: clean },
      { id: 'a-' + stamp, role: 'assistant', text: response.answer, response },
    ])
    setQuestion('')
    requestAnimationFrame(() => chatEndRef.current?.scrollIntoView({ block: 'nearest' }))
  }

  function openCitation(articleId: string) {
    setSelectedArticleId(articleId)
    setLibraryOpen(true)
    setMobileTab('kn-library')
    requestAnimationFrame(() => libraryRef.current?.focus())
  }

  return <>
    <PageHeading
      title="Biblioteca & Chat"
      action={
        <div className="knowledge-toolbar">
          <button
            type="button"
            className="button secondary compact"
            onClick={() => setLibraryOpen(prev => !prev)}
            aria-expanded={libraryOpen}
          >
            {libraryOpen ? <PanelRightClose aria-hidden="true" /> : <PanelRightOpen aria-hidden="true" />}
            {libraryOpen ? 'Focar só no chat' : 'Mostrar biblioteca'}
          </button>
          <Badge tone="purple">Offline · Simulado</Badge>
        </div>
      }
    >
      Tire dúvidas sobre ameaças, falsos positivos e cobertura de leitura com citações da base local.
    </PageHeading>
    <Banner tone="info">
      <strong>Camada explicativa somente leitura.</strong> O chat consulta apenas a base curada e o objeto que você autorizar abaixo — nunca executa, exclui ou altera arquivos.
    </Banner>
    <div className="knowledge-mobile-tabs">
      <Tabs
        label="Seções da Biblioteca"
        value={mobileTab}
        onChange={value => {
          setMobileTab(value)
          if (value === 'kn-library') setLibraryOpen(true)
        }}
        items={[
          { id: 'kn-chat', label: 'Chat com ' + cat.name },
          { id: 'kn-library', label: 'Biblioteca offline' },
        ]}
      />
    </div>
    <div className="knowledge-grid" data-library-open={libraryOpen}>
      <section
        className="panel chat-panel"
        id="kn-chat-panel"
        role="tabpanel"
        aria-labelledby="kn-chat-tab"
        data-visible={mobileTab === 'kn-chat'}
      >
        <PanelTitle
          title={'Chat defensivo com ' + cat.name}
          icon={<MessageSquare size={20} aria-hidden="true" />}
          action={<Badge tone={activeScope ? 'info' : 'neutral'}>{activeScope ? 'Contexto autorizado' : 'Somente base'}</Badge>}
        />
        <div className="chat-scope-bar">
          <div className="chat-mascot-chip">
            <PixelMascot catId={cat.id} mood="guide" size={64} />
            <div>
              <strong>{cat.name} · Guia Local</strong>
              <small>Responde com fontes versionadas e distingue teoria de fatos do scanner.</small>
            </div>
          </div>
          <div className="chat-scope-controls">
            <label>
              <span>Análise autorizada no contexto</span>
              <select
                value={selectedSessionId}
                onChange={event => {
                  setSelectedSessionId(event.target.value)
                  setSelectedSubjectId('')
                  setPreloadedScope(undefined)
                }}
              >
                <option value="">Nenhuma análise vinculada (só base curada)</option>
                {sessionOptions.map(opt => <option key={opt.id} value={opt.id}>{opt.title}</option>)}
              </select>
            </label>
            {loadedSession && (
              <label>
                <span>Arquivo ou objeto</span>
                <select value={selectedSubjectId} onChange={event => setSelectedSubjectId(event.target.value)}>
                  {loadedSession.packet.subjects.map(sub => (
                    <option key={sub.subject_id} value={sub.subject_id}>{fileName(sub.locator)}</option>
                  ))}
                </select>
              </label>
            )}
          </div>
        </div>

        <div className="chat-log" role="log" aria-label="Mensagens do chat de segurança" tabIndex={0}>
          {turns.map(turn => (
            <article key={turn.id} className={'chat-bubble role-' + turn.role}>
              <header className="chat-bubble-head">
                <strong>{turn.role === 'user' ? 'Você' : cat.name}</strong>
                {turn.response?.abstained && <Badge tone="warning">Abstenção</Badge>}
              </header>
              <p className="chat-bubble-text">{turn.id === 'welcome' ? `Olá! Sou ${cat.name}. Posso tirar dúvidas sobre vírus, falsos positivos em mods, formatos PE/ZIP ou explicar um arquivo autorizado da sua análise.` : turn.text}</p>
              {turn.response && turn.response.evidenceNotes.length > 0 && (
                <div className="chat-evidence-box">
                  <div className="chat-subhead"><ShieldAlert size={16} aria-hidden="true" /> Fatos observados na análise selecionada</div>
                  {turn.response.evidenceNotes.map(note => (
                    <div key={note.subjectId} className="chat-evidence-item">
                      <div className="detail-badges">
                        {note.assessment !== 'unavailable' && <AssessmentBadge value={note.assessment} />}
                        <CoverageBadge value={note.readStatus} />
                      </div>
                      <p>{note.summary}</p>
                    </div>
                  ))}
                </div>
              )}
              {turn.response && turn.response.citations.length > 0 && (
                <div className="chat-citations">
                  <span>Fontes da base:</span>
                  {turn.response.citations.map(cit => (
                    <button
                      type="button"
                      key={cit.articleId}
                      className="button ghost compact"
                      onClick={() => openCitation(cit.articleId)}
                    >
                      <BookOpen /> {cit.title} (v{cit.version})
                    </button>
                  ))}
                </div>
              )}
            </article>
          ))}
          <div ref={chatEndRef} />
        </div>

        <div className="chat-suggestions" aria-label="Perguntas sugeridas">
          {(turns.at(-1)?.response?.suggestions.length ? turns.at(-1)!.response!.suggestions : quickPrompts).map(prompt => (
            <button
              type="button"
              key={prompt}
              className="button secondary compact"
              onClick={() => send(prompt)}
            >
              {prompt}
            </button>
          ))}
        </div>

        <form
          className="chat-composer"
          onSubmit={event => {
            event.preventDefault()
            send(question)
          }}
        >
          <label className="sr-only" htmlFor="knowledge-chat-input">Pergunte sobre vírus, arquivos ou resultados</label>
          <input
            id="knowledge-chat-input"
            type="text"
            placeholder="Pergunte sobre vírus, mods, falsos positivos, PE/ZIP ou cobertura…"
            value={question}
            onChange={event => setQuestion(event.target.value)}
          />
          <button type="submit" className="button primary" disabled={!question.trim()}>
            <Send /> Perguntar
          </button>
        </form>
      </section>

      {libraryOpen && <section
        ref={libraryRef}
        tabIndex={-1}
        className="panel library-panel"
        id="kn-library-panel"
        role="tabpanel"
        aria-labelledby="kn-library-tab"
        data-visible={mobileTab === 'kn-library'}
      >
        <PanelTitle title="Biblioteca offline curada" icon={<BookOpen size={20} aria-hidden="true" />} action={<span className="mono muted">{articles.length} guias</span>} />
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
        {articles.length === 0 ? (
          <Empty title="Nenhum guia encontrado" action={<button type="button" className="button secondary compact" onClick={() => { setQuery(''); setTopic('') }}>Limpar busca</button>}>
            Tente outro termo técnico ou limpe o filtro de tema.
          </Empty>
        ) : (
          <div className="library-split">
            <ul className="library-list">
              {articles.map(article => (
                <li key={article.id}>
                  <button
                    type="button"
                    className="library-item"
                    aria-current={activeArticle?.id === article.id ? 'true' : undefined}
                    onClick={() => setSelectedArticleId(article.id)}
                  >
                    <strong>{article.title}</strong>
                    <small>{topicLabels[article.topic]} · {layerLabels[article.layer]}</small>
                  </button>
                </li>
              ))}
            </ul>
            {activeArticle && (
              <article className="library-reader" tabIndex={0}>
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
      </section>}
    </div>
  </>
}
