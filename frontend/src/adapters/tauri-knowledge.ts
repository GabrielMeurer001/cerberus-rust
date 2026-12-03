import { invoke } from '@tauri-apps/api/core'
import type { AskResponse, AskScope, Decision, KnowledgeArticle, KnowledgePort, KnowledgeTopic } from '../domain/knowledge'
import { askContext, composeResponse } from './knowledge-answer'

/** Knowledge real do desktop (K2): coleção oficial embutida, busca FTS5 e decisões do núcleo Rust.
 *  A janela só monta o texto a partir da decisão recebida. */
export class TauriKnowledgePort implements KnowledgePort {
  private library?: Promise<KnowledgeArticle[]>

  listArticles(query = '', topic: KnowledgeTopic | '' = '') {
    if (!query.trim() && !topic) return this.all()
    return invoke<KnowledgeArticle[]>('knowledge_list', { query, topic })
  }

  async ask(question: string, scope?: AskScope): Promise<AskResponse> {
    const { decision, articles } = await invoke<{ decision: Decision; articles: KnowledgeArticle[] }>(
      'knowledge_ask', { question, context: scope ? askContext(scope) : null })
    return composeResponse(decision, articles, await this.all(), question, scope)
  }

  private all() {
    this.library ??= invoke<KnowledgeArticle[]>('knowledge_list', { query: '', topic: '' })
      .catch(error => { this.library = undefined; throw error })
    return this.library
  }
}
