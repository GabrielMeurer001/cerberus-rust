import { expect, test, vi } from 'vitest'
import { MemoryChatStore } from '../src/adapters/chat-store'
import { KnowledgeSimulator } from '../src/adapters/knowledge-simulator'
import { Simulator } from '../src/adapters/simulator'
import { isConversation } from '../src/domain/chat'
import type { Packet } from '../src/domain/contracts'
import { ChatController } from '../src/state/chat-controller'

test('ignora escopo antigo após troca de conversa com sujeito de mesmo ID', async () => {
  const original = await new Simulator().snapshot('exemplo-installer')
  const packet = (id: string): Packet => ({
    ...original,
    scanId: id,
    session: { ...original.session, id },
    subjects: [{ ...original.subjects[0], locator: id + '.txt' }],
  })
  const subjectId = original.subjects[0].subject_id
  let resolveOld!: (value: Packet) => void
  const old = new Promise<Packet>(resolve => { resolveOld = resolve })
  const scanner = {
    snapshot: (id: string) => id === 'anterior' ? old : Promise.resolve(packet(id)),
    result: async () => { throw new Error('Sem relatório no cenário.') },
  }
  const knowledge = new KnowledgeSimulator()
  const ask = vi.spyOn(knowledge, 'ask')
  const store = new MemoryChatStore()
  const chat = new ChatController(knowledge, scanner, store, new MemoryChatStore())
  await chat.initialize()
  const loadingOld = chat.setContext('anterior', subjectId)
  chat.start()
  await chat.setContext('atual', subjectId)
  resolveOld(packet('anterior'))
  await loadingOld
  await chat.send('Explique o objeto selecionado')
  expect(ask).toHaveBeenCalledOnce()
  expect(ask).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({
    subject: expect.objectContaining({ locator: 'atual.txt' }),
  }))
  const id = chat.getView().activeId!
  const stored = await store.load(id)
  expect(stored?.exchanges).toEqual([{ id: expect.any(String), kind: 'context' }])
  expect(isConversation(stored)).toBe(true)
  expect(isConversation({ ...stored, exchanges: [{ ...stored?.exchanges[0], sessionId: 'atual' }] })).toBe(false)
  await chat.select(id)
  expect(chat.getView().exchanges).toEqual(stored?.exchanges)
  expect(chat.getView().context).toBeUndefined()
})

test('mantém o rascunho por conversa e uma gravação tardia não restaura conversa removida', async () => {
  const scanner = new Simulator()
  const knowledge = new KnowledgeSimulator()
  const store = new MemoryChatStore()
  const first = new ChatController(knowledge, scanner, store, new MemoryChatStore())
  await first.initialize()
  await first.send('Por que mods dão falso positivo?')
  const id = first.getView().activeId!
  first.setDraft('Rascunho da primeira aba')
  first.start()
  await first.select(id)
  expect(first.getView().draft).toBe('Rascunho da primeira aba')

  const second = new ChatController(knowledge, scanner, store, new MemoryChatStore())
  await second.initialize()
  expect(await second.remove(id)).toBe(true)
  await first.send('O que é um ZIP?')
  expect(first.getView().temporary).toBe(true)
  expect(await store.count()).toBe(0)
  await first.retry()
  expect(await store.load(id)).toBeUndefined()
})
