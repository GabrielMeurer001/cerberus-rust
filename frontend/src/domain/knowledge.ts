import type { Evidence, Finding, Review, Subject } from './contracts'

export type KnowledgeLayer = 'official' | 'community' | 'personal'
export type KnowledgeTopic = 'malware' | 'formats' | 'false-positives' | 'coverage' | 'verification'

export const topicLabels: Record<KnowledgeTopic, string> = {
  malware: 'Ameaças e técnicas',
  formats: 'Formatos PE e ZIP',
  'false-positives': 'Falsos positivos',
  coverage: 'Cobertura e lacunas',
  verification: 'Verificação e hashes',
}

export const layerLabels: Record<KnowledgeLayer, string> = {
  official: 'Base oficial',
  community: 'Comunitária',
  personal: 'Pessoal',
}

export interface KnowledgeArticle {
  id: string
  title: string
  topic: KnowledgeTopic
  layer: KnowledgeLayer
  source: string
  version: string
  license: string
  updated: string
  summary: string
  paragraphs: string[]
  keywords: string[]
}

export interface Citation {
  articleId: string
  title: string
  source: string
  version: string
  layer: KnowledgeLayer
}

export interface EvidenceNote {
  subjectId: string
  locator: string
  assessment: Finding['assessment'] | 'unavailable'
  readStatus: Subject['read_status']
  gaps: string[]
  summary: string
}

export interface AskScope {
  sessionTitle?: string
  subject: Subject
  finding?: Finding
  evidence: Evidence[]
  review?: Review
}

export interface AskResponse {
  answer: string
  abstained: boolean
  citations: Citation[]
  evidenceNotes: EvidenceNote[]
  suggestions: string[]
}

/** Decisão sobre uma pergunta. No desktop vem do núcleo Rust (ADR-001). */
export type Decision = { kind: 'refused' } | { kind: 'abstained' } | { kind: 'answered'; article_ids: string[] }

/** Fatos do objeto autorizado que a decisão usa (ADR-007). */
export interface AskContext {
  pe: boolean
  archive: boolean
  incomplete: boolean
  suspicious: boolean
}

export interface KnowledgePort {
  listArticles(query?: string, topic?: KnowledgeTopic | ''): Promise<KnowledgeArticle[]>
  ask(question: string, scope?: AskScope): Promise<AskResponse>
}
