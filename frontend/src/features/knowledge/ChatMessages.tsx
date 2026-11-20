import { BookOpen, ShieldAlert } from 'lucide-react'
import { Fragment } from 'react'
import type { Citation, KnowledgeArticle } from '../../domain/knowledge'
import type { ChatExchange } from '../../state/chat-controller'
import { PixelMascot, type CatId } from '../../ui/PixelMascot'
import { Badge } from '../../ui/primitives'
import { AssessmentBadge, CoverageBadge } from '../../ui/status-badges'

export function ChatMessages({ exchanges, catName, catId, articles, onCitation }: {
  exchanges: ChatExchange[]
  catName: string
  catId?: CatId
  articles: KnowledgeArticle[]
  onCitation: (citation: Citation) => void
}) {
  if (!exchanges.length) return <article className="chat-bubble role-assistant">
    <header className="chat-bubble-head"><span className="chat-voice"><PixelMascot catId={catId} mood="guide" size={32} decorative /><strong>{catName}</strong></span></header>
    <p className="chat-bubble-text">Olá! Posso tirar dúvidas sobre ameaças, falsos positivos em mods, formatos PE/ZIP ou explicar um arquivo autorizado da sua análise.</p>
  </article>

  return exchanges.map(exchange => {
    if (exchange.kind === 'context') return <p key={exchange.id} className="chat-context-marker">
      Trecho vinculado a análise. Disponível apenas com o mesmo contexto, durante a visita original.
    </p>
    const response = exchange.kind === 'authorized' ? exchange.response : exchange
    return <Fragment key={exchange.id}>
      <article className="chat-bubble role-user">
        <header className="chat-bubble-head"><strong>Você</strong></header>
        <p className="chat-bubble-text">{exchange.question}</p>
      </article>
      <article className="chat-bubble role-assistant">
        <header className="chat-bubble-head"><span className="chat-voice"><PixelMascot catId={catId} mood="guide" size={32} decorative /><strong>{catName}</strong></span>
          {response.abstained && <Badge tone="warning">Abstenção</Badge>}
        </header>
        <p className="chat-bubble-text">{response.answer}</p>
        {'evidenceNotes' in response && response.evidenceNotes.length > 0 && <div className="chat-evidence-box">
          <div className="chat-subhead"><ShieldAlert size={16} aria-hidden="true" /> Fatos observados na análise selecionada</div>
          {response.evidenceNotes.map(note => <div key={note.subjectId} className="chat-evidence-item">
            <div className="detail-badges">
              {note.assessment !== 'unavailable' && <AssessmentBadge value={note.assessment} />}
              <CoverageBadge value={note.readStatus} />
            </div>
            <p>{note.summary}</p>
          </div>)}
        </div>}
        {response.citations.length > 0 && <div className="chat-citations">
          <span>Fontes da base</span>
          {response.citations.map(citation => {
            const key = citation.articleId + ':' + citation.version
            const label = citation.title + ' (v' + citation.version + ')'
            return articles.some(article => article.id === citation.articleId && article.version === citation.version)
              ? <button type="button" key={key} className="button ghost compact" onClick={() => onCitation(citation)}>
                  <BookOpen aria-hidden="true" /> {label}
                </button>
              : <span key={key}>{label} · {citation.source} · versão indisponível</span>
          })}
        </div>}
      </article>
    </Fragment>
  })
}
