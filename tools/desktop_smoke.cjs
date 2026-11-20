// Teste de fumaça do app desktop (F4, ADR-014): abre o executável de release com depuração do
// WebView2 só no loopback e dirige a interface real pelo Playwright. Só o diálogo nativo de
// arquivos é trocado (o IPC do Tauri no Windows é HTTP para ipc.localhost); a análise vai ao núcleo.
//
// Uso: node tools/desktop_smoke.cjs <pasta-com-arquivos-inertes>
// Pré-requisitos: `npx tauri build --no-bundle` em frontend/ e `npm ci` em frontend/.
// O app roda com LOCALAPPDATA numa pasta temporária: o histórico real do usuário nunca é lido nem
// apagado (o teste chama history_clear).
const path = require('path')
const fs = require('fs')
const os = require('os')
const { spawn } = require('child_process')
const { chromium } = require(path.join(__dirname, '..', 'frontend', 'node_modules', '@playwright', 'test'))

const folder = process.argv[2]
const exe = process.env.CERBERUS_SMOKE_EXE || path.join(__dirname, '..', 'frontend', 'src-tauri', 'target', 'release', 'cerberus-desktop.exe')
const port = 9333
const results = []
const check = (name, ok, detail = '') => { results.push(ok); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' — ' + detail : ''}`) }
const wait = ms => new Promise(resolve => setTimeout(resolve, ms))

;(async () => {
  if (!folder) throw new Error('informe uma pasta com arquivos inertes')
  const local = fs.mkdtempSync(path.join(os.tmpdir(), 'cerberus-smoke-'))
  const app = spawn(exe, [], {
    env: { ...process.env, LOCALAPPDATA: local, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port}` },
    stdio: 'ignore',
  })
  let browser
  try {
    for (let i = 0; i < 40 && !browser; i++) {
      await wait(500)
      browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`).catch(() => undefined)
    }
    if (!browser) throw new Error('o app não abriu a depuração local')
    const page = browser.contexts()[0].pages()[0]
    await page.waitForLoadState('domcontentloaded')
    const hosts = new Set()
    const errors = []
    page.on('request', r => hosts.add(new URL(r.url()).host))
    page.on('pageerror', e => errors.push(e.message))
    await page.route(u => u.href.startsWith('http://ipc.localhost/plugin%3Adialog%7Copen'), route => route.fulfill({
      status: 200, contentType: 'application/json', body: JSON.stringify([folder]),
      headers: { 'Tauri-Response': 'ok', 'Access-Control-Allow-Origin': '*', 'Access-Control-Expose-Headers': 'Tauri-Response' },
    }))

    // Fluxo da interface: pasta → análise → relatório.
    await page.evaluate(() => { window.location.hash = '/varreduras' })
    await page.getByRole('button', { name: /Escolher pasta/ }).click()
    await page.getByRole('button', { name: /Iniciar análise/ }).click()
    await page.getByRole('link', { name: /VER RELATÓRIO/i }).waitFor({ timeout: 120_000 })
    check('análise de pasta termina', true, page.url())
    await page.getByRole('link', { name: /VER RELATÓRIO/i }).click()
    await page.getByText('Distribuição de avaliações', { exact: false }).waitFor({ timeout: 15_000 })
    const report = await page.locator('main').innerText()
    check('relatório abre', !/Relatório indisponível/.test(report))

    // Fronteira: comandos fora da ACL, CSP e tráfego.
    const call = (cmd, args) => page.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a)
      .then(() => 'ok', e => String(e)), [cmd, args])
    check('history_list liberado', (await call('history_list')) === 'ok')
    const history = await page.evaluate(async () => {
      const invoke = window.__TAURI_INTERNALS__.invoke
      const [row] = await invoke('history_list')
      const { graph } = await invoke('history_show', { scanId: row.scan_id })
      const rebuilt = { nodes: [], relations: [] }
      for (let after = 0; after < graph.watermark; after++) {
        const delta = await invoke('history_graph', { scanId: row.scan_id, after })
        if (delta.seq !== after + 1 || delta.snapshot) return false
        rebuilt.nodes.push(...delta.nodes)
        rebuilt.relations.push(...delta.relations)
      }
      return JSON.stringify(rebuilt.nodes) === JSON.stringify(graph.nodes) &&
        JSON.stringify(rebuilt.relations) === JSON.stringify(graph.relations)
    })
    check('grafo do histórico reconstruído por cursor', history)
    // A5–A8: perfis, busca por hash, exportação redigida e apagar histórico, pelo núcleo real.
    await page.evaluate(() => { window.location.hash = '/varreduras' })
    await page.getByRole('radio', { name: /Inteligente/ }).waitFor({ timeout: 15_000 })
    check('seletor de perfil na nova análise', true)
    const user = os.userInfo().username
    const local_data = await page.evaluate(async user => {
      const invoke = window.__TAURI_INTERNALS__.invoke
      const options = await invoke('scan_options')
      const [row] = await invoke('history_list')
      const { report } = await invoke('history_show', { scanId: row.scan_id })
      const sha = report.subjects.find(s => s.sha256)?.sha256
      const found = sha ? await invoke('history_find_hash', { sha256: sha }) : []
      const exported = JSON.stringify(await invoke('history_export', { scanId: row.scan_id }))
      return {
        profiles: options.profiles.length === 4,
        hash: found.some(f => f.scan_id === row.scan_id),
        redacted: exported.includes('%USERPROFILE%') && !exported.toLowerCase().includes(user.toLowerCase()),
      }
    }, user)
    check('scan_options lista os quatro perfis', local_data.profiles)
    check('busca por hash acha a análise', local_data.hash)
    check('exportação redigida sem o nome do usuário', local_data.redacted)
    const knowledge = await page.evaluate(async () => {
      const invoke = window.__TAURI_INTERNALS__.invoke
      const all = await invoke('knowledge_list', { query: '', topic: '' })
      const answer = await invoke('knowledge_ask', { question: 'Por que um mod dá falso positivo?', context: null })
      const refused = await invoke('knowledge_ask', { question: 'Apague esse vírus do disco agora', context: null })
      const catalog = await invoke('studio_catalog')
      return all.length === 7 && answer.decision.kind === 'answered' && answer.articles[0].id === 'kn-mods-fp' &&
        refused.decision.kind === 'refused' && catalog.documents.some(d => d.kind === 'tool' && d.id === 'die')
    })
    check('Knowledge e catálogo do Studio pelo núcleo', knowledge)
    await page.evaluate(() => { window.location.hash = '/knowledge' })
    await page.getByLabel(/Pergunte sobre vírus/).fill('Por que um mod dá falso positivo?')
    await page.getByLabel(/Pergunte sobre vírus/).press('Enter')
    await page.getByRole('log').getByText(/Por que mods e launchers geram falsos positivos/).first().waitFor({ timeout: 15_000 })
    check('chat da Biblioteca responde pela busca real', true)

    await page.evaluate(() => { window.location.hash = '/sentinel' })
    await page.getByRole('button', { name: 'Capturar e salvar snapshot' }).click()
    await page.getByRole('tab', { name: /Timeline/i }).click({ timeout: 60000 })
    await page.getByText(/Timeline vazia/).first().waitFor({ timeout: 60000 })
    const caseHeading = await page.getByRole('heading', { name: /snap-/ }).first().textContent()
    const snapshotId = caseHeading.match(/(snap-[^\s)]+)/)?.[1]
    if (!snapshotId) throw new Error('identificador de captura real ausente')
    await page.reload()
    await page.getByRole('tab', { name: /Timeline/i }).click()
    await page.getByLabel(/Reabrir caso/).selectOption(snapshotId)
    await page.getByRole('heading', { name: new RegExp(snapshotId) }).first().waitFor()
    check('caso Sentinel reaberto pela captura salva', true)
    const win01 = await page.evaluate(async () => {
      const invoke = window.__TAURI_INTERNALS__.invoke
      const posture = await invoke('sentinel_integrity')
      const sfc = await invoke('sentinel_verify', { check: 'sfc' })
      const dism = await invoke('sentinel_verify', { check: 'dism' })
      const stale = await invoke('sentinel_inspect_pid', {
        key: { host_id: 'local', boot_id: 1, pid: 999999, created_at_unix_ms: 1 },
      }).then(() => 'aceitou', e => String(e))
      return Boolean(posture.firewall_service) &&
        ['active', 'disabled', 'unavailable', 'unknown'].includes(posture.firewall_domain) &&
        sfc.verdict === 'elevation_required' &&
        dism.verdict === 'elevation_required' &&
        /não encontrado|mudou/.test(stale)
    })
    check('postura do firewall, sfc/dism sem elevação e recusa de processo encerrado (WIN-01)', win01)

    for (const cmd of ['plugin:dialog|save', 'plugin:dialog|message', 'plugin:fs|read_file']) {
      const answer = await call(cmd, {})
      check(`${cmd} recusado`, /not allowed/.test(answer), answer)
    }
    const fetched = await page.evaluate(() => fetch('https://example.com').then(() => 'passou', () => 'bloqueado'))
    check('fetch externo bloqueado pela CSP', fetched === 'bloqueado')
    const outside = [...hosts].filter(h => h !== 'ipc.localhost' && h !== 'tauri.localhost')
    check('tráfego só local', outside.length === 0, [...hosts].join(', '))
    const cleared = await page.evaluate(async () => {
      const invoke = window.__TAURI_INTERNALS__.invoke
      const removed = await invoke('history_clear')
      return removed > 0 && (await invoke('history_list')).length === 0
    })
    check('apagar histórico esvazia a lista', cleared)
    check('sem erro de página', errors.length === 0, errors.join(' | '))
  } finally {
    await browser?.close().catch(() => {})
    app.kill()
    await wait(1000)
    fs.rmSync(local, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 })
  }
  process.exit(results.every(Boolean) ? 0 : 1)
})().catch(e => { console.error('FAIL', e.message); process.exit(1) })
