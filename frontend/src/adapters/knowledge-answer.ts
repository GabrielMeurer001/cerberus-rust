import { assessmentLabels, coverageLabels, fileName, formatLabels, isArchive } from '../domain/contracts'
import type { AskContext, AskResponse, AskScope, Citation, Decision, EvidenceNote, KnowledgeArticle } from '../domain/knowledge'

/** Monta o texto da resposta a partir da decisão (do núcleo no desktop, do simulador no navegador).
 *  Só apresenta: quem decide responder, recusar ou abster-se é quem produziu a `decision`. */

export const defaultSuggestions = [
  'O que é um Trojan ou Infostealer?',
  'Por que mods dão falso positivo?',
  'O que significa análise Inconclusiva?',
  'Como verificar um arquivo antes de executar?',
]

export function toCitation(article: KnowledgeArticle): Citation {
  return { articleId: article.id, title: article.title, source: article.source, version: article.version, layer: article.layer }
}

/** Só os fatos do objeto que a decisão usa (ADR-007). */
export function askContext(scope: AskScope): AskContext {
  return {
    pe: scope.subject.format === 'pe',
    archive: isArchive(scope.subject.format),
    incomplete: scope.subject.read_status !== 'complete' || scope.finding?.assessment === 'inconclusive',
    suspicious: Boolean(scope.review) || scope.finding?.assessment === 'suspicious',
  }
}

function evidenceNote(scope: AskScope): EvidenceNote {
  const { subject, finding, evidence, review } = scope
  const parts: string[] = [
    `Objeto "${fileName(subject.locator)}" (${formatLabels[subject.format]}) está com cobertura "${coverageLabels[subject.read_status]}".`,
  ]
  if (finding) parts.push(`Avaliação registrada: "${assessmentLabels[finding.assessment]}" — ${finding.reason}`)
  if (subject.gaps.length) parts.push(`Lacunas observadas: ${subject.gaps.join(' ')}`)
  if (evidence.length) parts.push(`Evidências (${evidence.length}): ${evidence.map(item => `${item.origin}: ${item.description}`).join(' | ')}`)
  if (review) parts.push(`Contexto de revisão: ${review.explanation} (${review.guidance})`)
  return {
    subjectId: subject.subject_id,
    locator: subject.locator,
    assessment: finding?.assessment ?? 'unavailable',
    readStatus: subject.read_status,
    gaps: subject.gaps,
    summary: parts.join(' '),
  }
}

export function composeResponse(decision: Decision, cited: KnowledgeArticle[], library: KnowledgeArticle[],
  question: string, scope?: AskScope): AskResponse {
  const evidenceNotes = scope ? [evidenceNote(scope)] : []
  if (decision.kind === 'refused') {
    return {
      answer: 'Não posso executar, apagar ou isolar arquivos pelo chat. O Knowledge é somente informativo: decisões de quarentena ou revisão acontecem nas telas responsáveis após confirmação explícita do usuário.',
      abstained: true,
      citations: library.filter(a => a.id === 'kn-verify-hash').map(toCitation),
      evidenceNotes,
      suggestions: ['Como verificar SHA-256 antes de executar?', 'O que significa análise Inconclusiva?'],
    }
  }
  if (decision.kind === 'abstained') {
    return {
      answer: 'Não encontrei suporte suficiente na base local curada para responder a essa pergunta com segurança. Você pode consultar os guias de ameaças, formatos PE/ZIP, falsos positivos ou cobertura ao lado.',
      abstained: true,
      citations: [],
      evidenceNotes,
      suggestions: defaultSuggestions,
    }
  }
  const parts: string[] = []
  if (scope) {
    const name = fileName(scope.subject.locator)
    const assessText = scope.finding ? assessmentLabels[scope.finding.assessment] : 'sem avaliação registrada'
    parts.push(
      `Sobre o objeto autorizado "${name}": ele apresenta avaliação "${assessText}" com cobertura "${coverageLabels[scope.subject.read_status]}". ` +
      (scope.subject.read_status !== 'complete'
        ? 'Como a leitura não foi completa, lacunas impedem afirmar ausência de risco.'
        : 'A leitura foi concluída dentro do escopo examinado.'),
    )
  }
  for (const article of cited) parts.push(`${article.title}: ${article.paragraphs[0]} ${article.paragraphs[1] ?? ''}`.trim())
  return {
    answer: parts.join('\n\n'),
    abstained: false,
    citations: cited.map(toCitation),
    evidenceNotes,
    suggestions: defaultSuggestions.filter(s => s !== question.trim()).slice(0, 3),
  }
}
