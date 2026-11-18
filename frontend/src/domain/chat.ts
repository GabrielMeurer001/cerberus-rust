import { layerLabels, type Citation } from './knowledge'

export const chatLimits = { conversations: 50, exchanges: 100, question: 2_000, bytes: 256 * 1024, page: 20 }
export type ChatFont = 'normal' | 'pixel'

export type StoredExchange =
  | { kind: 'context'; id: string }
  | { kind: 'general'; id: string; question: string; answer: string; abstained: boolean; citations: Citation[] }

export interface ConversationSummary {
  version: 1
  id: string
  title: string
  revision: number
  createdAt: number
  updatedAt: number
}

export interface Conversation extends ConversationSummary {
  exchanges: StoredExchange[]
}

export interface ChatStore {
  list(): Promise<ConversationSummary[]>
  count(): Promise<number>
  load(id: string): Promise<Conversation | undefined>
  save(conversation: Conversation, expectedRevision: number, expectedCount?: number): Promise<boolean>
  remove(id: string, expectedRevision: number): Promise<boolean>
}

export function summarizeConversation({ version, id, title, revision, createdAt, updatedAt }: Conversation): ConversationSummary {
  return { version, id, title, revision, createdAt, updatedAt }
}

export function appendExchanges(conversation: Conversation, pending: StoredExchange[], now: number): Conversation {
  if (!pending.length) return conversation
  const existing = new Set(conversation.exchanges.map(exchange => exchange.id))
  const additions = pending.filter(exchange => !existing.has(exchange.id))
  if (!additions.length) return conversation
  const firstQuestion = [...conversation.exchanges, ...additions].find(exchange => exchange.kind === 'general')?.question
  return {
    ...conversation,
    title: firstQuestion ? Array.from(firstQuestion).slice(0, 60).join('') : 'Conversa sobre uma análise',
    revision: conversation.revision + 1,
    updatedAt: Math.max(now, conversation.updatedAt),
    exchanges: [...conversation.exchanges, ...additions],
  }
}

export function fitsHistory(conversation: Conversation) {
  return conversation.exchanges.length <= chatLimits.exchanges &&
    new TextEncoder().encode(JSON.stringify(conversation)).length <= chatLimits.bytes
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isString(value: unknown, max = chatLimits.bytes): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max
}

function isTimestamp(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 8.64e15
}

function isCitation(value: unknown): value is Citation {
  return isRecord(value) && isString(value.articleId, 128) && isString(value.version, 128) &&
    isString(value.title) && isString(value.source) && typeof value.layer === 'string' &&
    Object.hasOwn(layerLabels, value.layer) && Object.keys(value).length === 5
}

function isExchange(value: unknown): value is StoredExchange {
  if (!isRecord(value) || !isString(value.id, 128)) return false
  if (value.kind === 'context') return Object.keys(value).length === 2
  return value.kind === 'general' && isString(value.question, chatLimits.question) && isString(value.answer) &&
    typeof value.abstained === 'boolean' && Array.isArray(value.citations) && value.citations.length <= 16 &&
    value.citations.every(isCitation) && Object.keys(value).length === 6
}

export function isConversationSummary(value: unknown): value is ConversationSummary {
  return isRecord(value) && value.version === 1 && isString(value.id, 128) && isString(value.title, 120) &&
    typeof value.revision === 'number' && Number.isSafeInteger(value.revision) && value.revision > 0 &&
    isTimestamp(value.createdAt) && isTimestamp(value.updatedAt) && value.updatedAt >= value.createdAt
}

export function isConversation(value: unknown): value is Conversation {
  if (!isConversationSummary(value) || !('exchanges' in value)) return false
  const { exchanges } = value
  return Array.isArray(exchanges) && exchanges.length > 0 && exchanges.length <= chatLimits.exchanges &&
    exchanges.every(isExchange) && new Set(exchanges.map(exchange => exchange.id)).size === exchanges.length &&
    Object.keys(value).length === 7 && fitsHistory(value as Conversation)
}
