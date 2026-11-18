// Teste de fumaça do app desktop (F4, ADR-014): abre o executável de release com depuração do
// WebView2 só no loopback e dirige a interface real pelo Playwright. Só o diálogo nativo de
// arquivos é trocado (o IPC do Tauri no Windows é HTTP para ipc.localhost); a análise vai ao núcleo.
//
// Uso: node tools/desktop_smoke.cjs <pasta-com-arquivos-inertes>
// Pré-requisitos: `npx tauri build --no-bundle` em frontend/ e `npm ci` em frontend/.
// Atenção: a análise de teste fica gravada no histórico local do app (%LOCALAPPDATA%\Cerberus).
const path = require('path')
const { spawn } = require('child_process')
const { chromium } = require(path.join(__dirname, '..', 'frontend', 'node_modules', '@playwright', 'test'))

const folder = process.argv[2]
const exe = path.join(__dirname, '..', 'frontend', 'src-tauri', 'target', 'release', 'cerberus-desktop.exe')
const port = 9333
const results = []
const check = (name, ok, detail = '') => { results.push(ok); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' — ' + detail : ''}`) }
const wait = ms => new Promise(resolve => setTimeout(resolve, ms))

;(async () => {
  if (!folder) throw new Error('informe uma pasta com arquivos inertes')
  const app = spawn(exe, [], {
    env: { ...process.env, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port}` },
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
    for (const cmd of ['plugin:dialog|save', 'plugin:dialog|message', 'plugin:fs|read_file']) {
      const answer = await call(cmd, {})
      check(`${cmd} recusado`, /not allowed/.test(answer), answer)
    }
    const fetched = await page.evaluate(() => fetch('https://example.com').then(() => 'passou', () => 'bloqueado'))
    check('fetch externo bloqueado pela CSP', fetched === 'bloqueado')
    const outside = [...hosts].filter(h => h !== 'ipc.localhost' && h !== 'tauri.localhost')
    check('tráfego só local', outside.length === 0, [...hosts].join(', '))
    check('sem erro de página', errors.length === 0, errors.join(' | '))
  } finally {
    await browser?.close().catch(() => {})
    app.kill()
  }
  process.exit(results.every(Boolean) ? 0 : 1)
})().catch(e => { console.error('FAIL', e.message); process.exit(1) })
