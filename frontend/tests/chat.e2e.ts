import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'

function composer(page: Page) {
  return page.getByLabel('Pergunte sobre vírus, arquivos ou resultados')
}

function messages(page: Page) {
  return page.getByRole('log', { name: 'Mensagens do chat de segurança' })
}

async function submit(page: Page, question: string) {
  await composer(page).fill(question)
  await page.getByRole('button', { name: 'Perguntar', exact: true }).click()
  await expect(messages(page).getByText(question, { exact: true })).toBeVisible()
  await expect(messages(page)).toHaveAttribute('aria-busy', 'false')
}

async function history(page: Page) {
  await page.getByRole('button', { name: 'Histórico', exact: true }).click()
  return page.getByRole('dialog', { name: 'Histórico de conversas' })
}

async function checkAxe(page: Page) {
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
}

test('fonte do chat e tamanho da conversa em janelas comum e compacta', async ({ page }) => {
  const external: string[] = []
  page.on('request', request => {
    if (!request.url().startsWith('http://127.0.0.1:4173/')) external.push(request.url())
  })
  await page.goto('/#/knowledge')
  const log = messages(page)
  await expect(composer(page)).toHaveCSS('font-family', /Segoe UI/)
  expect((await log.boundingBox())?.height).toBeGreaterThanOrEqual(500)
  await expect(page.locator('.chat-composer')).toBeInViewport({ ratio: 1 })
  await expect(page.getByText('Sugestões de perguntas', { exact: true })).toBeInViewport({ ratio: 1 })
  await expect(log.locator('.chat-bubble-text')).toHaveCSS('font-size', '16px')
  await composer(page).fill('Análise de mod com acentuação 🐱')

  await page.getByRole('link', { name: 'Configurações', exact: true }).click()
  await expect(page.getByRole('radio', { name: 'Normal', exact: true })).toBeChecked()
  await page.getByRole('radio', { name: 'Pixelada' }).check()
  await checkAxe(page)
  await page.getByRole('link', { name: 'Biblioteca', exact: true }).click()
  await expect(composer(page)).toHaveValue('Análise de mod com acentuação 🐱')
  await expect(composer(page)).toHaveCSS('font-family', /Silkscreen/)
  await submit(page, 'Análise de mod com acentuação 🐱')
  await expect(log.getByText('Análise de mod com acentuação 🐱')).toHaveCSS('font-family', /Segoe UI/)
  await expect(log.locator('.role-assistant .chat-bubble-text')).toHaveCSS('font-family', /Segoe UI/)
  await page.setViewportSize({ width: 720, height: 450 })
  expect((await log.boundingBox())?.height).toBeGreaterThanOrEqual(120)
  await expect(page.locator('.chat-composer')).toBeInViewport({ ratio: 1 })
  await expect(page.getByRole('button', { name: 'Nova conversa' })).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(720)
  await checkAxe(page)
  await page.reload()
  await expect(composer(page)).toHaveCSS('font-family', /Silkscreen/)
  await expect(log.getByText('Análise de mod com acentuação 🐱')).toBeVisible()
  await submit(page, '<strong>Pergunta exibida como texto</strong>')
  await expect(log.locator('.role-user .chat-bubble-text strong')).toHaveCount(0)
  expect(external).toEqual([])
})

test('chat e configurações usam a janela inteira com controles acessíveis', async ({ page }) => {
  await page.setViewportSize({ width: 720, height: 450 })
  await page.goto('/#/knowledge')
  const context = page.locator('.chat-disclosure').filter({ hasText: 'Contexto da análise' })
  const suggestions = page.locator('.chat-disclosure').filter({ hasText: 'Sugestões de perguntas' })
  const composerForm = page.locator('.chat-composer')
  const iconRotation = () => context.evaluate(element => getComputedStyle(element, '::before').transform)
  const pageFits = () => page.evaluate(() => document.documentElement.scrollHeight <= window.innerHeight)

  expect(await iconRotation()).toBe('none')
  await context.focus()
  await page.keyboard.press('Enter')
  await expect(page.getByLabel('Análise autorizada no contexto')).toBeInViewport({ ratio: 1 })
  expect(await iconRotation()).toBe('matrix(0, 1, -1, 0, 0, 0)')
  await suggestions.focus()
  await page.keyboard.press('Space')
  expect(await iconRotation()).toBe('none')
  await expect(page.getByRole('button', { name: 'O que é um Trojan ou Infostealer?' })).toBeInViewport({ ratio: 1 })
  await expect(suggestions).toBeInViewport({ ratio: 1 })
  await expect(composerForm).toBeInViewport({ ratio: 1 })
  expect(await pageFits()).toBe(true)
  await page.getByRole('tab', { name: 'Biblioteca offline' }).click()
  await expect(page.locator('.library-reader')).toBeInViewport({ ratio: 1 })
  expect(await pageFits()).toBe(true)

  await page.getByRole('link', { name: 'Configurações', exact: true }).click()
  await expect(page.getByLabel('Nome na tela inicial')).toBeInViewport({ ratio: 1 })
  await expect(page.getByRole('group', { name: 'Fonte ao digitar' })).toBeInViewport({ ratio: 1 })
  await page.getByRole('radio', { name: /^Reduzido/ }).check()
  await expect(page.getByText('Preferência salva.')).toBeInViewport({ ratio: 1 })
  await expect(page.locator('.settings-panels').getByRole('checkbox', { name: /^Modo lo-fi/ })).toBeInViewport({ ratio: 1 })
  await expect(page.getByText(/Protótipo offline/)).toBeInViewport({ ratio: 1 })
  expect(await pageFits()).toBe(true)

  await page.setViewportSize({ width: 320, height: 480 })
  await page.getByRole('link', { name: 'Biblioteca', exact: true }).click()
  await expect(composerForm).toBeInViewport({ ratio: 1 })
  expect((await messages(page).boundingBox())?.height).toBeGreaterThanOrEqual(90)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320)
})

test('inicia, reabre, continua e remove conversas sem perder o rascunho', async ({ page }) => {
  await page.goto('/#/knowledge')
  const first = 'Por que mods dão falso positivo?'
  const second = 'O que é um Trojan ou Infostealer?'
  const blankHistory = await history(page)
  await expect(blankHistory.getByText('Nenhuma conversa ainda.', { exact: false })).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('button', { name: 'Histórico', exact: true })).toBeFocused()

  await submit(page, first)
  await composer(page).fill('Meu rascunho')
  await page.getByRole('button', { name: 'Nova conversa' }).click()
  await expect(composer(page)).toBeFocused()
  await expect(composer(page)).toHaveValue('')
  await expect(messages(page).getByText(first, { exact: true })).toHaveCount(0)
  const oneHistory = await history(page)
  await expect(oneHistory.getByRole('listitem')).toHaveCount(1)
  await page.keyboard.press('Escape')
  await submit(page, second)

  const twoHistory = await history(page)
  await expect(twoHistory.getByRole('listitem')).toHaveCount(2)
  await expect(twoHistory.getByRole('listitem').first()).toContainText(second)
  await checkAxe(page)
  await twoHistory.getByRole('button', { name: new RegExp('^Por que mods') }).click()
  await expect(messages(page).getByText(first, { exact: true })).toBeVisible()
  await expect(composer(page)).toHaveValue('Meu rascunho')
  await expect(composer(page)).toBeFocused()
  await submit(page, 'Qual o preço do dólar hoje?')
  await expect(messages(page).getByText('Abstenção', { exact: true })).toBeVisible()
  await page.reload()
  await expect(messages(page).getByText(first, { exact: true })).toBeVisible()
  await expect(messages(page).getByText('Abstenção', { exact: true })).toBeVisible()

  await page.getByLabel('Buscar na base').fill('inexistente')
  await messages(page).getByRole('button', { name: /Por que mods e launchers/ }).first().click()
  await expect(page.locator('.library-reader').getByRole('heading', { name: /mods e launchers/ })).toBeVisible()
  const restored = await history(page)
  const remove = restored.getByRole('button', { name: 'Remover conversa: ' + second })
  await remove.click()
  const confirm = page.getByRole('dialog', { name: 'Remover conversa?' })
  await confirm.getByRole('button', { name: 'Manter conversa' }).click()
  await expect(remove).toBeFocused()
  await remove.click()
  await confirm.getByRole('button', { name: 'Remover conversa', exact: true }).click()
  await expect(restored.getByRole('listitem')).toHaveCount(1)
  await page.reload()
  await expect((await history(page)).getByRole('listitem')).toHaveCount(1)
  await page.keyboard.press('Escape')
  await page.evaluate(async () => {
    const database = await new Promise<IDBDatabase>((resolve, reject) => {
      const open = indexedDB.open('cerberus.chat')
      open.onsuccess = () => resolve(open.result)
      open.onerror = () => reject(open.error)
    })
    try {
      await new Promise<void>((resolve, reject) => {
        const transaction = database.transaction('conversations', 'readwrite')
        const records = transaction.objectStore('conversations')
        const read = records.getAll()
        read.onsuccess = () => {
          const record = read.result[0]
          record.exchanges[0].citations[0].version = '99.0'
          records.put(record)
        }
        transaction.oncomplete = () => resolve()
        transaction.onabort = () => reject(transaction.error)
      })
    } finally {
      database.close()
    }
  })
  await page.reload()
  await expect(messages(page).getByText(/v99\.0.*versão indisponível/)).toBeVisible()
  await expect(messages(page).getByRole('button', { name: /v99\.0/ })).toHaveCount(0)
})

test('persiste apenas um marcador para interações vinculadas a análise', async ({ page }) => {
  const sentinel = 'contexto temporário para orbit-launcher.exe 🐱'
  const requests: string[] = []
  const consoleMessages: string[] = []
  page.on('request', request => requests.push(request.url() + (request.postData() ?? '')))
  page.on('console', message => consoleMessages.push(message.text()))
  page.on('pageerror', error => consoleMessages.push(error.message))
  await page.goto('/#/resultado/exemplo-installer')
  await page.getByRole('button', { name: 'orbit-launcher.exe', exact: true }).click()
  await page.getByRole('button', { name: 'Perguntar na Biblioteca' }).click()
  await expect(page.getByText(/Perguntas e respostas vinculadas à análise/)).toBeVisible()
  await submit(page, sentinel)
  await expect(messages(page).getByText('Fatos observados na análise selecionada')).toBeVisible()
  await expect.poll(async () => page.evaluate(async () => {
    const open = indexedDB.open('cerberus.chat')
    const database = await new Promise<IDBDatabase>((resolve, reject) => {
      open.onsuccess = () => resolve(open.result)
      open.onerror = () => reject(open.error)
    })
    try {
      const read = database.transaction('conversations').objectStore('conversations').getAll()
      return await new Promise<unknown[]>((resolve, reject) => {
        read.onsuccess = () => resolve(read.result)
        read.onerror = () => reject(read.error)
      })
    } finally {
      database.close()
    }
  })).toEqual([expect.objectContaining({
    title: 'Conversa sobre uma análise',
    exchanges: [{ id: expect.any(String), kind: 'context' }],
  })])
  await page.reload()
  await expect(messages(page).getByText(/Trecho vinculado a análise/)).toBeVisible()
  await expect(messages(page).getByText(sentinel)).toHaveCount(0)
  await expect(page.getByText('Somente base', { exact: true })).toBeVisible()
  await submit(page, 'O que significa análise Inconclusiva?')
  await expect(messages(page).getByText('Fatos observados na análise selecionada')).toHaveCount(0)
  expect(requests.filter(request => !request.startsWith('http://127.0.0.1:4173/'))).toEqual([])
  expect(requests.join('\n')).not.toContain('orbit-launcher.exe')
  expect(consoleMessages.join('\n')).not.toContain('orbit-launcher.exe')
})

test('duas abas acrescentam interações sem sobrescrever e uma gravação interrompida pode ser repetida', async ({ page, context }) => {
  const errors: string[] = []
  page.on('pageerror', error => errors.push(error.message))
  await page.goto('/#/knowledge')
  await submit(page, 'Por que mods dão falso positivo?')
  await expect(composer(page)).toHaveValue('')
  const secondTab = await context.newPage()
  await secondTab.goto('/#/knowledge')
  await expect(messages(secondTab).getByText('Por que mods dão falso positivo?', { exact: true })).toBeVisible()
  const firstQuestion = 'O que é um Trojan em mods?'
  const secondQuestion = 'O que é um ZIP?'
  await Promise.all([submit(page, firstQuestion), submit(secondTab, secondQuestion)])

  await page.evaluate(() => {
    const write = IDBObjectStore.prototype.put
    IDBObjectStore.prototype.put = function (this: IDBObjectStore, ...args: Parameters<IDBObjectStore['put']>) {
      const operation = write.apply(this, args)
      if (this.name === 'conversations') {
        IDBObjectStore.prototype.put = write
        this.transaction.abort()
      }
      return operation
    }
  })
  const retried = 'Por que a cobertura da varredura é parcial?'
  await submit(page, retried)
  await expect(page.getByText(/As novas mensagens ficam nesta visita/)).toBeVisible()
  await secondTab.reload()
  await expect(messages(secondTab).getByText(retried, { exact: true })).toHaveCount(0)
  await page.getByRole('button', { name: 'Tentar salvar' }).click()
  await expect(page.getByRole('button', { name: 'Tentar salvar' })).toHaveCount(0)
  await expect(messages(page).getByText(retried, { exact: true })).toHaveCount(1)
  await secondTab.reload()
  for (const question of [firstQuestion, secondQuestion, retried]) {
    await expect(messages(secondTab).getByText(question, { exact: true })).toBeVisible()
  }

  await page.evaluate(() => {
    const write = IDBObjectStore.prototype.put
    IDBObjectStore.prototype.put = function (this: IDBObjectStore, ...args: Parameters<IDBObjectStore['put']>) {
      if (this.name === 'summaries') {
        IDBObjectStore.prototype.put = write
        throw new DOMException('Quota simulada', 'QuotaExceededError')
      }
      return write.apply(this, args)
    }
  })
  const quotaQuestion = 'Como verificar um hash SHA-256?'
  await submit(page, quotaQuestion)
  await expect(page.getByText(/As novas mensagens ficam nesta visita/)).toBeVisible()
  await secondTab.reload()
  await expect(messages(secondTab).getByText(retried, { exact: true })).toBeVisible()
  await expect(messages(secondTab).getByText(quotaQuestion, { exact: true })).toHaveCount(0)
  expect(errors).toEqual([])
})

test('usa memória durante a visita quando o banco é de uma versão futura', async ({ page }) => {
  await page.goto('/#/inicio')
  await page.evaluate(async () => {
    const open = indexedDB.open('cerberus.chat', 2)
    open.onupgradeneeded = () => open.result.createObjectStore('sentinel').put('preservar', 'versão futura')
    await new Promise<void>((resolve, reject) => {
      open.onsuccess = () => { open.result.close(); resolve() }
      open.onerror = () => reject(open.error)
    })
  })
  await page.goto('/#/knowledge')
  const question = 'O que é um ZIP?'
  await expect(page.getByText(/O histórico local está indisponível/)).toBeVisible()
  await submit(page, question)
  await expect((await history(page)).getByText(question, { exact: true })).toBeVisible()
  await page.reload()
  await expect(page.getByText(/O histórico local está indisponível/)).toBeVisible()
  await expect(messages(page).getByText(question, { exact: true })).toHaveCount(0)
  const preserved = await page.evaluate(async () => {
    const open = indexedDB.open('cerberus.chat')
    const database = await new Promise<IDBDatabase>((resolve, reject) => {
      open.onsuccess = () => resolve(open.result)
      open.onerror = () => reject(open.error)
    })
    try {
      const read = database.transaction('sentinel').objectStore('sentinel').get('versão futura')
      return await new Promise<unknown>((resolve, reject) => {
        read.onsuccess = () => resolve(read.result)
        read.onerror = () => reject(read.error)
      })
    } finally {
      database.close()
    }
  })
  expect(preserved).toBe('preservar')
})
