// Teste de fumaça do app desktop (F4, ADR-014): abre o executável de release com depuração do
// WebView2 só no loopback e dirige a interface real pelo Playwright. Só o diálogo nativo de
// arquivos é trocado (o IPC do Tauri no Windows é HTTP para ipc.localhost); a análise vai ao núcleo.
//
// Uso: node tools/desktop_smoke.cjs <pasta-com-arquivos-inertes>
// SEC-02: durante todo o teste, a CLI do Sentinel (`cerberus sentinel snapshot --profile leve`) amostra
// as conexões da árvore de processos do app (exe e WebView2); só loopback é aceito. A CLI vem de
// CERBERUS_SMOKE_CLI ou fica ao lado do executável do app, como no pacote.
// Pré-requisitos: `npx tauri build --no-bundle` em frontend/ e `npm ci` em frontend/.
// O app roda com LOCALAPPDATA numa pasta temporária: o histórico real do usuário nunca é lido nem
// apagado (o teste chama history_clear).
const path = require('path')
const fs = require('fs')
const os = require('os')
const { spawn, execFile } = require('child_process')
const { chromium } = require(path.join(__dirname, '..', 'frontend', 'node_modules', '@playwright', 'test'))

const folder = process.argv[2]
const exe = process.env.CERBERUS_SMOKE_EXE || path.join(__dirname, '..', 'frontend', 'src-tauri', 'target', 'release', 'cerberus-desktop.exe')
const port = 9333
// A variável de ambiente do WebView2 substitui os argumentos do app: repete os do produto
// (`additionalBrowserArgs` do tauri.conf.json, ou o padrão do Tauri) e só acrescenta a depuração.
const tauriConf = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'frontend', 'src-tauri', 'tauri.conf.json'), 'utf8'))
const browserArgs = tauriConf.app.windows[0].additionalBrowserArgs ??
  '--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection'
const cli = process.env.CERBERUS_SMOKE_CLI || path.join(path.dirname(exe), 'cerberus.exe')
const loopback = a => !a || /^(127\.|0\.0\.0\.0$|::1?$|::ffff:127\.)/.test(a)
const results = []
const check = (name, ok, detail = '') => { results.push(ok); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' — ' + detail : ''}`) }
const wait = ms => new Promise(resolve => setTimeout(resolve, ms))

;(async () => {
  if (!folder) throw new Error('informe uma pasta com arquivos inertes')
  if (!fs.existsSync(cli)) throw new Error(`CLI do Cerberus ausente em ${cli}; defina CERBERUS_SMOKE_CLI`)
  const local = fs.mkdtempSync(path.join(os.tmpdir(), 'cerberus-smoke-'))
  const app = spawn(exe, [], {
    // A pasta do WebView2 não segue LOCALAPPDATA: sem isolar, um Cerberus instalado aberto impede o smoke de abrir.
    env: { ...process.env, LOCALAPPDATA: local, WEBVIEW2_USER_DATA_FOLDER: path.join(local, 'webview'), WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `${browserArgs} --remote-debugging-port=${port}` },
    stdio: 'ignore',
  })
  let browser
  // Amostragem contínua das conexões da árvore do app (rede por processo, SEC-02).
  // `own`: o executável do Cerberus; `webview`: processos do runtime WebView2 (filhos dele).
  const net = { samples: 0, flows: 0, own: new Set(), webview: new Set(), running: true }
  const sample = () => new Promise(resolve => execFile(cli, ['sentinel', 'snapshot', '--profile', 'leve'],
    { maxBuffer: 64 * 1024 * 1024 }, (error, stdout) => {
      if (!error) {
        const snap = JSON.parse(stdout)
        const children = new Map()
        for (const p of snap.processes) children.set(p.parent_pid, [...(children.get(p.parent_pid) ?? []), p.key.pid])
        const tree = new Set([app.pid])
        for (const pid of tree) for (const child of children.get(pid) ?? []) tree.add(child)
        const names = new Map(snap.processes.map(p => [p.key.pid, p.name]))
        for (const f of snap.flows.filter(f => tree.has(f.pid))) {
          net.flows++
          if (loopback(f.remote_addr)) continue
          const where = `${names.get(f.pid)} → ${f.remote_addr}:${f.remote_port}`
          ;(f.pid === app.pid ? net.own : net.webview).add(where)
        }
        net.samples++
      }
      resolve()
    }))
  const sampler = (async () => { while (net.running) { await sample(); await wait(250) } })()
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

    // AR-02: cancelar uma análise de pasta grande volta como cancelada e não grava no histórico.
    const big = path.join(local, 'pasta-grande')
    fs.mkdirSync(big, { recursive: true })
    for (let i = 0; i < 400; i++) fs.writeFileSync(path.join(big, `notas-${i}.txt`), `texto inerte ${i}`)
    const cancelled = await page.evaluate(async folder => {
      const invoke = window.__TAURI_INTERNALS__.invoke
      const before = (await invoke('history_list')).length
      const scan = invoke('scan_files', { paths: [folder], scanId: 'scan-1-9', profile: null,
        onProgress: '__CHANNEL__:' + window.__TAURI_INTERNALS__.transformCallback(() => {}) }).then(() => 'terminou', e => String(e))
      await new Promise(r => setTimeout(r, 400))
      const asked = Date.now()
      await invoke('scan_cancel')
      const outcome = await scan
      return { outcome, waitMs: Date.now() - asked, same: (await invoke('history_list')).length === before }
    }, big)
    check('cancelar análise de pasta grande (AR-02)', /cancelada/.test(cancelled.outcome) && cancelled.same && cancelled.waitMs <= 500,
      `${cancelled.outcome}; ${cancelled.waitMs} ms após o pedido; histórico ${cancelled.same ? 'igual' : 'mudou'}`)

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
    // A última captura continua na tela depois de recarregar, com postura, e o histórico apaga.
    await page.getByText(/Captura de /).first().waitFor({ timeout: 20000 })
    await page.getByRole('tab', { name: /Histórico/ }).click()
    await page.getByText('Na tela').waitFor({ timeout: 10000 })
    const saved = await page.evaluate(async id => {
      const invoke = window.__TAURI_INTERNALS__.invoke
      const loaded = await invoke('sentinel_load', { snapshotId: id })
      const deleted = await invoke('sentinel_delete', { snapshotId: id })
      const left = (await invoke('sentinel_list')).some(c => c.snapshot_id === id)
      return { posture: Boolean(loaded.integrity), deleted, left }
    }, snapshotId)
    check('Sentinel: última captura reaberta com postura e excluída do histórico', saved.posture && saved.deleted && !saved.left,
      JSON.stringify(saved))
    // Andamento: o núcleo manda cada arquivo e cada etapa pelo canal da análise.
    const progress = await page.evaluate(async folder => {
      const internals = window.__TAURI_INTERNALS__
      const seen = []
      const id = internals.transformCallback(m => seen.push(m.message ?? m))
      await internals.invoke('scan_files', { paths: [folder], scanId: 'scan-1-77', profile: null, onProgress: '__CHANNEL__:' + id })
      return seen
    }, folder)
    check('andamento da análise chega pelo canal (arquivo e etapas)',
      progress.some(p => p.stage === 'arquivos' && p.file) && progress.some(p => p.stage === 'politica'),
      `${progress.length} mensagens: ${[...new Set(progress.map(p => p.stage))].join(', ')}`)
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
    // Quarentena real (ADR-022): automática desligada por padrão, nada movido, item desconhecido recusado.
    const vault = await page.evaluate(async () => {
      const invoke = window.__TAURI_INTERNALS__.invoke
      const list = await invoke('quarantine_list')
      const unknown = await invoke('quarantine_restore', { itemId: 'q-0-inexistente' }).then(() => 'passou', e => String(e))
      return { empty: list.length === 0, refused: unknown !== 'passou' }
    })
    check('quarentena: cofre vazio com a automática desligada', vault.empty)
    check('quarentena: restaurar item desconhecido é recusado', vault.refused)
    await page.evaluate(() => { window.location.hash = '/quarentena' })
    await page.getByText('Automática desligada').waitFor({ timeout: 10_000 })
    check('tela de quarentena mostra a automática desligada', true)
    const cleared = await page.evaluate(async () => {
      const invoke = window.__TAURI_INTERNALS__.invoke
      const removed = await invoke('history_clear')
      return removed > 0 && (await invoke('history_list')).length === 0
    })
    check('apagar histórico esvazia a lista', cleared)
    net.running = false
    await sampler
    check('rede por processo: o Cerberus só fala com loopback (SEC-02)', net.samples >= 3 && net.own.size === 0,
      `${net.samples} amostras, ${net.flows} conexões da árvore${net.own.size ? '; fora: ' + [...net.own].join(', ') : ''}`)
    // Informativo: o runtime WebView2 abre conexão com a Microsoft logo ao abrir, sem ação do usuário. O
    // mantenedor decidiu declarar isso nas notas da release (NOTAS-DE-RELEASE.md, ADR-014); continua relatado
    // a cada rodada para que uma mudança de comportamento apareça.
    console.log(`INFO rede do runtime WebView2 — ${net.webview.size ? 'fora do loopback: ' + [...net.webview].join(', ') : 'só loopback nesta rodada'}`)
    check('sem erro de página', errors.length === 0, errors.join(' | '))
  } finally {
    net.running = false
    await browser?.close().catch(() => {})
    app.kill()
    await wait(1000)
    fs.rmSync(local, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 })
  }
  process.exit(results.every(Boolean) ? 0 : 1)
})().catch(e => { console.error('FAIL', e.message); process.exit(1) })
