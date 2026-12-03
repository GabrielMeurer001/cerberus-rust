import type { AskResponse, AskScope, Decision, KnowledgeArticle, KnowledgePort, KnowledgeTopic } from '../domain/knowledge'
import { askContext, composeResponse } from './knowledge-answer'
import { curatedArticles } from './knowledge-base'

// Simulador do navegador (protótipo, ADR-010). No desktop quem decide é o núcleo Rust
// (`domain::knowledge::decide_with`); aqui fica a mesma regra só para a demonstração.

function normalize(text: string) {
  return text
    .toLocaleLowerCase('pt-BR')
    .normalize('NFD')
    .replace(/\p{Diacritic}/gu, '')
}

const STOPWORDS = new Set([
  'a', 'ao', 'aos', 'as', 'com', 'como', 'da', 'das', 'de', 'do', 'dos', 'e', 'em',
  'esse', 'essa', 'este', 'esta', 'eu', 'foi', 'na', 'nas', 'no', 'nos', 'o', 'os',
  'ou', 'para', 'por', 'qual', 'quais', 'que', 'se', 'sem', 'ser', 'sobre', 'um', 'uma',
])

function tokenize(text: string) {
  return normalize(text)
    .split(/[^a-z0-9]+/)
    .filter(token => !STOPWORDS.has(token) && (token.length >= 3 || token === 'pe'))
}

function scoreArticle(article: KnowledgeArticle, tokens: string[], normalizedQuery: string) {
  if (!tokens.length) return 0
  const haystack = normalize([article.title, article.summary, ...article.paragraphs].join(' '))
  let score = 0
  for (const kw of article.keywords) if (normalizedQuery.includes(normalize(kw))) score += 6
  for (const token of tokens) {
    if (article.keywords.some(kw => normalize(kw).includes(token))) score += 3
    if (normalize(article.title).includes(token)) score += 3
    if (haystack.includes(token)) score += 1
  }
  return score
}

/** Mesmo piso do núcleo (`domain::knowledge::covers`): o artigo cobre ao menos 1/4 dos termos. */
function covers(article: KnowledgeArticle, tokens: string[]) {
  if (!tokens.length) return false
  const text = normalize([article.title, article.keywords.join(' '), article.summary, ...article.paragraphs].join(' '))
  return tokens.filter(t => text.includes(t)).length * 4 >= tokens.length
}

export class KnowledgeSimulator implements KnowledgePort {
  constructor(private readonly articles: KnowledgeArticle[] = curatedArticles) {}

  async listArticles(query = '', topic: KnowledgeTopic | '' = '') {
    const tokens = tokenize(query)
    const normalizedQuery = normalize(query.trim())
    return this.articles.filter(article => {
      if (topic && article.topic !== topic) return false
      if (!normalizedQuery) return true
      return scoreArticle(article, tokens, normalizedQuery) > 0
    })
  }

  private decide(question: string, scope?: AskScope): Decision {
    const normalizedQuery = normalize(question.trim())
    const actionRequested = /\b(apague|apagar|delete|deletar|exclua|excluir|execute|executar|rode|rodar|remova|remover|quarentena agora)\b/.test(normalizedQuery)
    if (actionRequested && /\b(arquivo|virus|ameaca|agora|automaticamente|disco)\b/.test(normalizedQuery)) return { kind: 'refused' }
    const tokens = tokenize(question)
    const ranked = this.articles
      .map(article => ({ article, score: scoreArticle(article, tokens, normalizedQuery) }))
      .filter(entry => entry.score >= 3 && covers(entry.article, tokens))
      .sort((a, b) => b.score - a.score)
    const ctx = scope ? askContext(scope) : undefined
    const contextual = ctx ? [
      ...(ctx.suspicious ? ['kn-mods-fp'] : []),
      ...(ctx.incomplete ? ['kn-coverage-inconclusive'] : []),
      ...(ctx.pe ? ['kn-pe-imports'] : []),
      ...(ctx.archive ? ['kn-zip-containers'] : []),
    ] : []
    const aboutSelected = Boolean(scope) && /\b(este|esse|arquivo|objeto|analise|varredura|achado|suspeito|ameaca|lacuna|explica|explique|por que)\b/.test(normalizedQuery)
    if (!ranked.length && !aboutSelected) return { kind: 'abstained' }
    const chosen: string[] = []
    const push = (id: string) => {
      if (chosen.length < 2 && !chosen.includes(id) && this.articles.some(a => a.id === id)) chosen.push(id)
    }
    if (aboutSelected) contextual.forEach(push)
    ranked.forEach(({ article }) => push(article.id))
    contextual.forEach(push)
    return chosen.length ? { kind: 'answered', article_ids: chosen } : { kind: 'abstained' }
  }

  async ask(question: string, scope?: AskScope): Promise<AskResponse> {
    const decision = this.decide(question, scope)
    const cited = decision.kind === 'answered'
      ? decision.article_ids.map(id => this.articles.find(a => a.id === id)!).filter(Boolean)
      : []
    return composeResponse(decision, cited, this.articles, question, scope)
  }
}
