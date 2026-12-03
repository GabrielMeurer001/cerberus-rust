import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { curatedArticles } from '../src/adapters/knowledge-base'

const zip = curatedArticles.find(a => a.id === 'kn-zip-containers')!
vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(async (cmd: string, args: { question?: string; context?: unknown }) => {
    if (cmd === 'knowledge_list') return curatedArticles
    if (cmd === 'knowledge_ask') {
      if (args.question?.startsWith('Apague')) return { decision: { kind: 'refused' }, articles: [] }
      return { decision: { kind: 'answered', article_ids: [zip.id] }, articles: [zip] }
    }
    throw new Error('comando inesperado ' + cmd)
  }),
}))

const { TauriKnowledgePort } = await import('../src/adapters/tauri-knowledge')

describe('Knowledge real do desktop', () => {
  it('decisão vem do núcleo e a janela só monta o texto', async () => {
    const { invoke } = await import('@tauri-apps/api/core')
    const port = new TauriKnowledgePort()
    const res = await port.ask('o que é um zip?')
    expect(res.abstained).toBe(false)
    expect(res.citations.map(c => c.articleId)).toEqual(['kn-zip-containers'])
    const refused = await port.ask('Apague esse vírus')
    expect(refused.abstained).toBe(true)
    expect(refused.citations.map(c => c.articleId)).toEqual(['kn-verify-hash'])
    // contexto: só os fatos do objeto vão ao núcleo, nunca caminho nem evidências.
    const [subject] = [{ subject_id: 's0', parent_id: null, locator: 'C:/x/mod.zip', size: 1, sha256: null,
      format: 'zip' as const, read_status: 'partial' as const, bytes_read: 1, gaps: ['lacuna'] }]
    await port.ask('Explique este arquivo', { sessionTitle: 'mod.zip', subject, evidence: [] })
    const sent = vi.mocked(invoke).mock.calls.filter(([c]) => c === 'knowledge_ask').at(-1)?.[1]
    expect(sent).toEqual({ question: 'Explique este arquivo', context: { pe: false, archive: true, incomplete: true, suspicious: false } })
  })

  it('o simulador do navegador usa o mesmo conteúdo da coleção oficial', () => {
    const dir = join(__dirname, '../../knowledge/oficial')
    const parsed = readdirSync(dir).filter(f => f.endsWith('.md')).map(f => {
      const [, head, body] = readFileSync(join(dir, f), 'utf8').split('---\n')
      const fields: Record<string, string> = Object.fromEntries(head.trim().split('\n').map(l => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 1).trim()]))
      return { ...fields, id: fields.id, keywords: fields.keywords.split(',').map((k: string) => k.trim()),
        paragraphs: body.split('\n\n').map(p => p.trim()).filter(Boolean) }
    })
    const byId = Object.fromEntries(parsed.map(a => [a.id, a]))
    expect(Object.keys(byId).sort()).toEqual(curatedArticles.map(a => a.id).sort())
    for (const a of curatedArticles) expect(byId[a.id], a.id).toEqual(a)
  })
})
