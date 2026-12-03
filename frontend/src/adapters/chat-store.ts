import { chatLimits, isConversation, isConversationSummary, summarizeConversation, type ChatStore, type Conversation } from '../domain/chat'

function request<T>(operation: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    operation.onsuccess = () => resolve(operation.result)
    operation.onerror = () => reject(operation.error)
  })
}

export class MemoryChatStore implements ChatStore {
  private records = new Map<string, Conversation>()

  async list() { return [...this.records.values()].map(summarizeConversation) }
  async count() { return this.records.size }
  async load(id: string) { return structuredClone(this.records.get(id)) }

  async save(conversation: Conversation, expectedRevision: number, expectedCount?: number) {
    const previous = this.records.get(conversation.id)
    if ((previous?.revision ?? 0) !== expectedRevision || (expectedCount !== undefined && this.records.size !== expectedCount)) return false
    this.records.set(conversation.id, structuredClone(conversation))
    return true
  }

  async remove(id: string, expectedRevision: number) {
    const previous = this.records.get(id)
    if (!previous) return true
    if (previous.revision !== expectedRevision) return false
    return this.records.delete(id)
  }
}

export class IndexedChatStore implements ChatStore {
  private database?: Promise<IDBDatabase>

  private open() {
    this.database ??= new Promise<IDBDatabase>((resolve, reject) => {
      const opening = indexedDB.open('cerberus.chat', 1)
      let blocked = false
      opening.onblocked = () => {
        blocked = true
        reject(new Error('Armazenamento ocupado.'))
      }
      opening.onerror = () => reject(opening.error)
      opening.onupgradeneeded = () => {
        const database = opening.result
        database.createObjectStore('conversations', { keyPath: 'id' })
        const summaries = database.createObjectStore('summaries', { keyPath: 'id' })
        summaries.createIndex('updatedAt', 'updatedAt')
      }
      opening.onsuccess = () => {
        const database = opening.result
        if (blocked) {
          database.close()
          return
        }
        database.onversionchange = () => database.close()
        resolve(database)
      }
    })
    return this.database
  }

  async list() {
    const database = await this.open()
    const rows: unknown[] = await request(database.transaction('summaries')
      .objectStore('summaries').index('updatedAt').getAll(undefined, chatLimits.conversations))
    return rows.filter(isConversationSummary)
  }

  async count() {
    const database = await this.open()
    return request(database.transaction('summaries').objectStore('summaries').count())
  }

  async load(id: string) {
    const database = await this.open()
    const row: unknown = await request(database.transaction('conversations').objectStore('conversations').get(id))
    if (row === undefined) return undefined
    if (!isConversation(row) || row.id !== id) throw new Error('Conversa inválida ou incompatível.')
    return row
  }

  private async write(mutate: (conversations: IDBObjectStore, summaries: IDBObjectStore) => Promise<boolean>) {
    const database = await this.open()
    const transaction = database.transaction(['conversations', 'summaries'], 'readwrite', { durability: 'strict' })
    const committed = new Promise<void>((resolve, reject) => {
      transaction.oncomplete = () => resolve()
      transaction.onabort = () => reject(transaction.error ?? new Error('Transação interrompida.'))
    })
    const operation = mutate(transaction.objectStore('conversations'), transaction.objectStore('summaries'))
      .catch(error => {
        try { transaction.abort() } catch { /* já encerrada */ }
        throw error
      })
    const [, result] = await Promise.all([committed, operation])
    return result
  }

  save(conversation: Conversation, expectedRevision: number, expectedCount?: number) {
    return this.write(async (conversations, summaries) => {
      const previous: unknown = await request(summaries.get(conversation.id))
      if (previous === undefined) {
        if (expectedRevision !== 0 || await request(conversations.getKey(conversation.id)) !== undefined) return false
      } else if (!isConversationSummary(previous) || previous.revision !== expectedRevision) {
        return false
      }
      if (expectedCount !== undefined && await request(summaries.count()) !== expectedCount) return false
      await request(conversations.put(conversation))
      await request(summaries.put(summarizeConversation(conversation)))
      return true
    })
  }

  remove(id: string, expectedRevision: number) {
    return this.write(async (conversations, summaries) => {
      const previous: unknown = await request(summaries.get(id))
      if (previous === undefined) return await request(conversations.getKey(id)) === undefined
      if (!isConversationSummary(previous) || previous.revision !== expectedRevision) return false
      const record: unknown = await request(conversations.get(id))
      if (!isConversation(record) || record.revision !== expectedRevision) return false
      await request(conversations.delete(id))
      await request(summaries.delete(id))
      return true
    })
  }
}
