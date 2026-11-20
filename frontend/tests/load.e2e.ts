import { writeFile } from 'node:fs/promises'
import { expect, test } from '@playwright/test'

test('rajada de 1.000 arquivos, 400 nós e recorte de 80', async ({ page, browser }, info) => {
  test.setTimeout(100_000)
  const cdp = await page.context().newCDPSession(page)
  const p95 = (values: number[]) => [...values].sort((a, b) => a - b)[Math.ceil(values.length * .95) - 1]
  const runs: { samples: number[]; p95Ms: number; maxHeapMiB: number }[] = []
  for (let run = 0; run < 5; run++) {
    await page.goto('/?historico=vazio')
    await page.getByRole('link', { name: 'Nova análise' }).click()
    await page.getByRole('checkbox', { name: /Aurora Shader Pack/ }).check()
    await page.locator('.scenario summary').click()
    await page.getByRole('combobox', { name: 'Cenário de demonstração', exact: true }).selectOption('burst')
    await page.getByRole('button', { name: 'Iniciar análise' }).click()
    await expect(page.locator('.graph-meta')).toContainText(/80 de \d+ nós visíveis/)
    const samples: number[] = []
    let maxHeap = 0
    for (let i = 0; i < 20; i++) {
      const button = page.getByRole('button', { name: i % 2 === 0 ? 'Aumentar zoom' : 'Reduzir zoom' })
      await button.evaluate(element => {
        document.body.dataset.responseMs = ''
        element.addEventListener('click', () => {
          const start = performance.now()
          requestAnimationFrame(() => requestAnimationFrame(() => {
            document.body.dataset.responseMs = String(performance.now() - start)
          }))
        }, { once: true })
      })
      await expect(page.getByRole('heading', { name: 'Análise em andamento' })).toBeVisible()
      await button.click()
      const value = await page.waitForFunction(() => document.body.dataset.responseMs || false)
      samples.push(Number(await value.jsonValue()))
      const heap = await cdp.send('Runtime.getHeapUsage')
      maxHeap = Math.max(maxHeap, heap.usedSize / 1024 ** 2)
    }
    await expect(page.getByRole('link', { name: 'Ver relatório' })).toBeVisible({ timeout: 12_000 })
    await expect(page.locator('.graph-meta')).toContainText('80 de 400 nós visíveis')
    await expect(page.getByRole('progressbar')).toHaveAttribute('aria-valuenow', '1000')
    runs.push({ samples, p95Ms: p95(samples), maxHeapMiB: maxHeap })
  }
  const result = {
    browser: browser.version(),
    overallP95Ms: p95(runs.flatMap(run => run.samples)),
    maxHeapMiB: Math.max(...runs.map(run => run.maxHeapMiB)),
    runs,
  }
  const output = info.outputPath('rajada.json')
  await writeFile(output, JSON.stringify(result, null, 2) + '\n')
  await info.attach('rajada', { path: output, contentType: 'application/json' })
  console.log('CERBERUS_LOAD', JSON.stringify({ p95Ms: result.overallP95Ms, maxHeapMiB: result.maxHeapMiB }))
  expect(result.overallP95Ms).toBeLessThanOrEqual(150)
})
