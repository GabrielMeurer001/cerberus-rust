import { STREAM_VERSION, type Packet, type Review } from '../domain/contracts'
import {
  appendExchanges, chatLimits, fitsHistory, summarizeConversation,
  type ChatStore, type Conversation, type ConversationSummary, type StoredExchange,
} from '../domain/chat'
import type { AskResponse, AskScope, KnowledgePort } from '../domain/knowledge'
import type { ScanPort } from '../domain/port'

interface ContextSelection {
  sessionId: string
  subjectId: string
}

interface ChatContext extends ContextSelection {
  status: 'loading' | 'ready' | 'error'
  packet?: Packet
  reviews?: Record<string, Review>
  scope?: AskScope
}

export type ChatExchange = StoredExchange | {
  kind: 'authorized'
  id: string
  question: string
  response: AskResponse
  context: ContextSelection
}

interface VisitConversation {
  conversation: Conversation
  draft: string
  pending: StoredExchange[]
  contextual: Map<string, Extract<ChatExchange, { kind: 'authorized' }>>
  lastActivity: number
  suggestions?: { id: string; prompts: string[] }
  busy?: boolean
  error?: string
}

interface ChatView {
  activeId?: string
  draft: string
  exchanges: ChatExchange[]
  suggestions?: string[]
  history: ConversationSummary[]
  context?: ChatContext
  loading: boolean
  busy: boolean
  temporary: boolean
  historyError?: string
  error?: string
}

function emptyConversation(id: string): VisitConversation {
  const now = Date.now()
  return {
    conversation: { version: 1, id, title: 'Nova conversa', createdAt: now, updatedAt: now, revision: 0, exchanges: [] },
    draft: '',
    pending: [],
    contextual: new Map(),
    lastActivity: now,
  }
}

export class ChatController {
  private view: ChatView = { draft: '', exchanges: [], history: [], loading: true, busy: false, temporary: false }
  private readonly listeners = new Set<() => void>()
  private readonly visits = new Map<string, VisitConversation>()
  private summaries: ConversationSummary[] = []
  private activeId?: string
  private context?: ChatContext
  private selecting = false
  private temporary = false
  private historyError?: string
  private ready?: Promise<void>
  private historyRequest = 0
  private selectionRequest = 0
  private contextRequest = 0

  /** Uma pergunta por vez: a resposta agora vem do núcleo, de forma assíncrona. */
  private asking = false

  constructor(
    readonly knowledge: KnowledgePort,
    private readonly scanner: Pick<ScanPort, 'snapshot' | 'result'>,
    private store: ChatStore,
    private readonly fallback: ChatStore,
  ) {}

  getView = () => this.view
  subscribe = (listener: () => void) => {
    this.listeners.add(listener)
    return () => { this.listeners.delete(listener) }
  }

  private publish() {
    const visit = this.activeId ? this.visits.get(this.activeId) : undefined
    const staged = visit && appendExchanges(visit.conversation, visit.pending, visit.lastActivity)
    const exchanges = (staged?.exchanges ?? []).map(exchange => {
      const contextual = visit?.contextual.get(exchange.id)
      if (exchange.kind === 'context' && contextual && this.context?.scope &&
        contextual.context.sessionId === this.context.sessionId && contextual.context.subjectId === this.context.subjectId) {
        return contextual
      }
      return exchange
    })
    const history = new Map(this.summaries.map(item => [item.id, item]))
    for (const [id, item] of this.visits) {
      if (item.pending.length) history.set(id, summarizeConversation(appendExchanges(item.conversation, item.pending, item.lastActivity)))
    }
    const last = exchanges.at(-1)
    this.view = {
      activeId: this.activeId,
      draft: visit?.draft ?? '',
      exchanges,
      suggestions: last?.kind === 'authorized' ? last.response.suggestions :
        last?.kind === 'general' && visit?.suggestions?.id === last.id ? visit.suggestions.prompts : undefined,
      history: [...history.values()].sort((left, right) => right.updatedAt - left.updatedAt || left.id.localeCompare(right.id)),
      context: this.context,
      loading: this.selecting || !visit,
      busy: Boolean(visit?.busy),
      temporary: this.temporary || Boolean(visit?.pending.length),
      historyError: this.historyError,
      error: visit?.error,
    }
    for (const listener of this.listeners) listener()
  }

  initialize() {
    this.ready ??= this.restore()
    return this.ready
  }

  private async restore() {
    try {
      this.summaries = await this.store.list()
    } catch {
      this.store = this.fallback
      this.temporary = true
      this.historyError = 'O histórico local está indisponível. As conversas ficam disponíveis nesta visita.'
    }
    if (this.activeId) {
      this.publish()
      return
    }
    const latest = [...this.summaries].sort((left, right) => right.updatedAt - left.updatedAt || left.id.localeCompare(right.id))[0]
    if (latest) await this.select(latest.id)
    else this.start()
  }

  private activate(id: string) {
    const previous = this.activeId ? this.visits.get(this.activeId) : undefined
    if (previous && !previous.draft && !previous.pending.length && !previous.conversation.revision) {
      this.visits.delete(previous.conversation.id)
    }
    ++this.selectionRequest
    ++this.contextRequest
    this.context = undefined
    this.selecting = false
    this.activeId = id
  }

  start(selection?: ContextSelection) {
    const id = crypto.randomUUID()
    this.activate(id)
    this.visits.set(id, emptyConversation(id))
    if (selection) void this.setContext(selection.sessionId, selection.subjectId)
    else this.publish()
  }

  async select(id: string) {
    this.activate(id)
    const selection = this.selectionRequest
    const visit = this.visits.get(id) ?? emptyConversation(id)
    this.visits.set(id, visit)
    this.selecting = true
    this.publish()
    try {
      const loaded = await this.store.load(id)
      if (selection !== this.selectionRequest) return
      if (loaded && loaded.revision >= visit.conversation.revision) visit.conversation = loaded
      else if (!loaded && !visit.pending.length && !visit.busy) {
        this.summaries = this.summaries.filter(item => item.id !== id)
        this.historyError = 'Esta conversa já foi removida.'
        this.visits.delete(id)
        this.start()
      }
    } catch {
      if (selection === this.selectionRequest) visit.error = 'Não foi possível abrir esta conversa. Você pode iniciar outra.'
    } finally {
      if (selection === this.selectionRequest) {
        this.selecting = false
        this.publish()
      }
    }
  }

  async refreshHistory() {
    await this.initialize()
    if (this.store === this.fallback) return
    const token = ++this.historyRequest
    try {
      const list = await this.store.list()
      if (token !== this.historyRequest) return
      this.summaries = list
      this.historyError = undefined
    } catch {
      if (token === this.historyRequest) this.historyError = 'Não foi possível atualizar o histórico local.'
    }
    this.publish()
  }

  setDraft(draft: string) {
    const visit = this.activeId ? this.visits.get(this.activeId) : undefined
    if (!visit) return
    visit.draft = draft
    this.publish()
  }

  async setContext(sessionId: string, subjectId = '') {
    const token = ++this.contextRequest
    if (!sessionId) {
      this.context = undefined
      this.publish()
      return
    }
    this.context = { sessionId, subjectId, status: 'loading' }
    this.publish()
    try {
      const [packet, result] = await Promise.all([
        this.scanner.snapshot(sessionId),
        this.scanner.result(sessionId).catch(() => undefined),
      ])
      if (token !== this.contextRequest) return
      if (packet.version !== STREAM_VERSION || packet.scanId !== sessionId || packet.session.id !== sessionId) {
        throw new Error('Contexto incompatível.')
      }
      this.context = { sessionId, subjectId, status: 'loading', packet, reviews: result?.reviews }
      this.selectSubject(subjectId || packet.subjects[0]?.subject_id || '')
    } catch {
      if (token !== this.contextRequest) return
      this.context = { sessionId, subjectId, status: 'error' }
      this.publish()
    }
  }

  selectSubject(subjectId: string) {
    const context = this.context
    const packet = context?.packet
    if (!context || !packet) return
    const subject = packet.subjects.find(item => item.subject_id === subjectId)
    const scope = subject ? {
      subject,
      sessionTitle: packet.session.title,
      finding: packet.findings.find(item => item.subject_id === subjectId),
      evidence: packet.evidence.filter(item => item.subject_id === subjectId),
      review: context.reviews?.[subjectId],
    } : undefined
    this.context = { ...context, subjectId, status: scope ? 'ready' : 'error', scope }
    this.publish()
  }

  async send(rawQuestion: string) {
    const visit = this.activeId ? this.visits.get(this.activeId) : undefined
    const question = rawQuestion.trim()
    if (!visit || this.selecting || visit.busy || !question || question.length > chatLimits.question ||
      (this.context && this.context.status !== 'ready')) return
    if (this.asking) return
    this.asking = true
    let response
    try {
      response = await this.knowledge.ask(question, this.context?.scope)
    } catch (error) {
      visit.error = error instanceof Error ? error.message : 'A biblioteca não respondeu.'
      this.publish()
      return
    } finally {
      this.asking = false
    }
    const id = crypto.randomUUID()
    visit.lastActivity = Date.now()
    if (this.context?.scope) {
      const { sessionId, subjectId } = this.context
      visit.contextual.set(id, { kind: 'authorized', id, question, response, context: { sessionId, subjectId } })
      visit.pending.push({ kind: 'context', id })
    } else {
      const { answer, abstained } = response
      const citations = response.citations.map(({ articleId, title, source, version, layer }) => ({ articleId, title, source, version, layer }))
      visit.pending.push({ kind: 'general', id, question, answer, abstained, citations })
      visit.suggestions = { id, prompts: response.suggestions }
    }
    if (visit.draft.trim() === question) visit.draft = ''
    await this.persist(visit)
  }

  retry() {
    const visit = this.activeId ? this.visits.get(this.activeId) : undefined
    if (visit) return this.persist(visit)
  }

  private async persist(visit: VisitConversation) {
    if (!visit.pending.length || visit.busy) return
    visit.busy = true
    visit.error = undefined
    this.publish()
    try {
      await this.initialize()
      const id = visit.conversation.id
      for (let attempt = 0; attempt < 4; attempt++) {
        const stored = await this.store.load(id)
        if (!stored && visit.conversation.revision) {
          visit.error = 'A conversa foi removida em outra aba. As novas mensagens ficam nesta visita.'
          break
        }
        const base = stored ?? visit.conversation
        const next = appendExchanges(base, visit.pending, visit.lastActivity)
        const count = stored ? undefined : await this.store.count()
        if ((count !== undefined && count >= chatLimits.conversations) || !fitsHistory(next)) {
          visit.error = 'Limite do histórico atingido. Você pode continuar nesta visita ou liberar espaço no histórico.'
          break
        }
        if (next !== base && !await this.store.save(next, base.revision, count)) continue
        visit.conversation = next
        visit.pending = []
        ++this.historyRequest
        this.summaries = [...this.summaries.filter(item => item.id !== id), summarizeConversation(next)]
        return
      }
      visit.error ??= 'O histórico mudou em outra aba. Tente salvar novamente.'
    } catch {
      visit.error = 'Não foi possível salvar. As novas mensagens ficam nesta visita.'
    } finally {
      visit.busy = false
      this.publish()
    }
  }

  async remove(id: string) {
    const visit = this.visits.get(id)
    if (visit?.busy) return false
    const revision = this.summaries.find(item => item.id === id)?.revision ?? 0
    try {
      if (!await this.store.remove(id, revision)) {
        await this.refreshHistory()
        this.historyError = 'A conversa mudou. Confira o histórico antes de tentar remover novamente.'
        this.publish()
        return false
      }
      ++this.historyRequest
      this.summaries = this.summaries.filter(item => item.id !== id)
      this.visits.delete(id)
      if (this.activeId === id) {
        const next = this.view.history.find(item => item.id !== id)
        if (next) await this.select(next.id)
        else this.start()
      }
      this.publish()
      return true
    } catch {
      this.historyError = 'Não foi possível remover a conversa.'
      this.publish()
      return false
    }
  }
}
