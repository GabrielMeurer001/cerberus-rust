import { assessmentLabels, coverageLabels, fileName, formatLabels, isArchive } from '../domain/contracts'
import type {
  AskResponse,
  AskScope,
  Citation,
  EvidenceNote,
  KnowledgeArticle,
  KnowledgePort,
  KnowledgeTopic,
} from '../domain/knowledge'
import { curatedArticles } from './knowledge-base'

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

function toCitation(article: KnowledgeArticle): Citation {
  return {
    articleId: article.id,
    title: article.title,
    source: article.source,
    version: article.version,
    layer: article.layer,
  }
}

function scoreArticle(article: KnowledgeArticle, tokens: string[], normalizedQuery: string) {
  if (!tokens.length) return 0
  const haystack = normalize([article.title, article.summary, ...article.paragraphs].join(' '))
  let score = 0
  for (const kw of article.keywords) {
    const nkw = normalize(kw)
    if (normalizedQuery.includes(nkw)) score += 6
  }
  for (const token of tokens) {
    if (article.keywords.some(kw => normalize(kw).includes(token))) score += 3
    if (normalize(article.title).includes(token)) score += 3
    if (haystack.includes(token)) score += 1
  }
  return score
}

function buildEvidenceNote(scope: AskScope): EvidenceNote {
  const { subject, finding, evidence, review } = scope
  const name = fileName(subject.locator)
  const parts: string[] = [
    `Objeto "${name}" (${formatLabels[subject.format]}) está com cobertura "${coverageLabels[subject.read_status]}".`,
  ]
  if (finding) {
    parts.push(`Avaliação registrada: "${assessmentLabels[finding.assessment]}" — ${finding.reason}`)
  }
  if (subject.gaps.length) {
    parts.push(`Lacunas observadas: ${subject.gaps.join(' ')}`)
  }
  if (evidence.length) {
    parts.push(`Evidências (${evidence.length}): ${evidence.map(item => `${item.origin}: ${item.description}`).join(' | ')}`)
  }
  if (review) {
    parts.push(`Contexto de revisão: ${review.explanation} (${review.guidance})`)
  }
  return {
    subjectId: subject.subject_id,
    locator: subject.locator,
    assessment: finding?.assessment ?? 'unavailable',
    readStatus: subject.read_status,
    gaps: subject.gaps,
    summary: parts.join(' '),
  }
}

const defaultSuggestions = [
  'O que é um Trojan ou Infostealer?',
  'Por que mods dão falso positivo?',
  'O que significa análise Inconclusiva?',
  'Como verificar um arquivo antes de executar?',
]

export class KnowledgeSimulator implements KnowledgePort {
  constructor(private readonly articles: KnowledgeArticle[] = curatedArticles) {}

  listArticles(query = '', topic: KnowledgeTopic | '' = '') {
    const tokens = tokenize(query)
    const normalizedQuery = normalize(query.trim())
    return this.articles.filter(article => {
      if (topic && article.topic !== topic) return false
      if (!normalizedQuery) return true
      return scoreArticle(article, tokens, normalizedQuery) > 0
    })
  }

  ask(question: string, scope?: AskScope): AskResponse {
    const trimmed = question.trim()
    const normalizedQuery = normalize(trimmed)
    const tokens = tokenize(trimmed)

    const actionRequested = /\b(apague|apagar|delete|deletar|exclua|excluir|execute|executar|rode|rodar|remova|remover|quarentena agora)\b/.test(normalizedQuery)
    if (actionRequested && /\b(arquivo|virus|ameaca|agora|automaticamente|disco)\b/.test(normalizedQuery)) {
      return {
        answer: 'Não posso executar, apagar ou isolar arquivos pelo chat. O Knowledge é somente informativo: decisões de quarentena ou revisão acontecem nas telas responsáveis após confirmação explícita do usuário.',
        abstained: true,
        citations: this.articles.filter(a => a.id === 'kn-verify-hash').map(toCitation),
        evidenceNotes: scope ? [buildEvidenceNote(scope)] : [],
        suggestions: ['Como verificar SHA-256 antes de executar?', 'O que significa análise Inconclusiva?'],
      }
    }

    const ranked = this.articles
      .map(article => ({ article, score: scoreArticle(article, tokens, normalizedQuery) }))
      .filter(entry => entry.score >= 3)
      .sort((a, b) => b.score - a.score)

    // Se há contexto autorizado e a pergunta menciona o arquivo/análise, adiciona artigos ligados ao formato/status.
    const contextualIds = new Set<string>()
    if (scope) {
      if (scope.review || scope.finding?.assessment === 'suspicious') {
        contextualIds.add('kn-mods-fp')
      }
      if (scope.subject.read_status !== 'complete' || scope.finding?.assessment === 'inconclusive') {
        contextualIds.add('kn-coverage-inconclusive')
      }
      if (scope.subject.format === 'pe') contextualIds.add('kn-pe-imports')
      if (isArchive(scope.subject.format)) contextualIds.add('kn-zip-containers')
    }

    const asksAboutSelected = scope && /\b(este|esse|arquivo|objeto|analise|varredura|achado|suspeito|ameaca|lacuna|explica|explique|por que)\b/.test(normalizedQuery)
    if (!ranked.length && !asksAboutSelected) {
      return {
        answer: 'Não encontrei suporte suficiente na base local curada para responder a essa pergunta com segurança. Você pode consultar os guias de ameaças, formatos PE/ZIP, falsos positivos ou cobertura ao lado.',
        abstained: true,
        citations: [],
        evidenceNotes: scope ? [buildEvidenceNote(scope)] : [],
        suggestions: defaultSuggestions,
      }
    }

    const chosenArticles: KnowledgeArticle[] = []
    if (scope && asksAboutSelected) {
      for (const id of contextualIds) {
        if (chosenArticles.length >= 2) break
        const match = this.articles.find(a => a.id === id)
        if (match) chosenArticles.push(match)
      }
    }
    for (const { article } of ranked) {
      if (chosenArticles.length >= 2) break
      if (!chosenArticles.some(c => c.id === article.id)) {
        chosenArticles.push(article)
      }
    }
    if (scope && chosenArticles.length < 2) {
      for (const id of contextualIds) {
        if (chosenArticles.length >= 2) break
        const match = this.articles.find(a => a.id === id)
        if (match && !chosenArticles.some(c => c.id === match.id)) {
          chosenArticles.push(match)
        }
      }
    }

    const parts: string[] = []
    if (scope) {
      const name = fileName(scope.subject.locator)
      const statusText = coverageLabels[scope.subject.read_status]
      const assessText = scope.finding ? assessmentLabels[scope.finding.assessment] : 'sem avaliação registrada'
      parts.push(
        `Sobre o objeto autorizado "${name}": ele apresenta avaliação "${assessText}" com cobertura "${statusText}". ` +
        (scope.subject.read_status !== 'complete'
          ? 'Como a leitura não foi completa, lacunas impedem afirmar ausência de risco.'
          : 'A leitura foi concluída dentro do escopo examinado.'),
      )
    }

    for (const article of chosenArticles) {
      parts.push(`${article.title}: ${article.paragraphs[0]} ${article.paragraphs[1]}`)
    }

    return {
      answer: parts.join('\n\n'),
      abstained: false,
      citations: chosenArticles.map(toCitation),
      evidenceNotes: scope ? [buildEvidenceNote(scope)] : [],
      suggestions: defaultSuggestions.filter(s => normalize(s) !== normalizedQuery).slice(0, 3),
    }
  }
}
