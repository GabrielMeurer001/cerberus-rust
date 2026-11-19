import AxeBuilder from '@axe-core/playwright'
import { expect, test } from '@playwright/test'

test('Studio abre pela navegação, salva perfil, confirma ativação e restaura após recarga', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('link', { name: 'Studio', exact: true }).click()
  await page.getByRole('link', { name: 'Gerenciar perfis' }).click()
  await page.getByRole('button', { name: 'Duplicar', exact: true }).click()
  await page.getByLabel('Nome de exibição').fill('Perfil de auditoria')
  await page.getByRole('button', { name: 'Salvar revisão' }).click()
  await page.getByRole('button', { name: 'Ativar na demonstração' }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Ativar perfil' }).click()
  await page.reload()
  await expect(page.getByLabel('Nome de exibição')).toHaveValue('Perfil de auditoria')
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Exportar pacote' }).click()
  expect((await download).suggestedFilename()).toMatch(/\.json$/)
  await page
    .locator('input[type=file]')
    .setInputFiles({ name: 'invalido.json', mimeType: 'application/json', buffer: Buffer.from('{}') })
  await expect(page.getByRole('alert')).toContainText('inválido')
})
test('dez áreas acessíveis, com pendência explícita e dados locais', async ({ page }) => {
  test.setTimeout(100000)
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.message))
  await page.goto('/#/studio')
  await expect(page.locator('.studio-tile')).toHaveCount(10)
  for (const area of [
    'model',
    'pipeline',
    'profile',
    'policy',
    'resources',
    'benchmark',
    'knowledge',
    'tool',
    'report',
    'theme',
  ]) {
    await page.goto('/#/studio/' + area)
    await expect(page.getByText(/Integração pendente/)).toBeVisible()
    expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual(
      [],
    )
  }
  expect(errors).toEqual([])
})
test('pipeline, benchmark, exportação e preferências usam seus controles reais', async ({ page }) => {
  await page.goto('/#/studio/pipeline')
  await page.getByRole('button', { name: 'Adicionar etapa' }).click()
  await page.getByRole('button', { name: 'Simular percurso' }).click()
  await expect(page.getByText(/Ordem possível/)).toContainText('etapa-3')
  await page.goto('/#/studio/benchmark')
  await page.getByLabel('Conjunto de avaliação').selectOption('threshold_split_calibrated')
  await expect(page.getByText('83,86%')).toBeVisible()
  await page.goto('/#/studio/report')
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Exportar relatório demonstrativo' }).click()
  expect((await download).suggestedFilename()).toBe('relatorio-demo.md')
  await page.goto('/#/studio/theme')
  await page.getByLabel('Paleta do aplicativo').selectOption('forest')
  await page.getByRole('button', { name: 'Aplicar preferências visuais' }).click()
  await page.reload()
  await expect(page.locator('.app')).toHaveAttribute('data-palette', 'forest')
})

test('fontes, adaptadores e telemetria distinguem simulação de ingestão local', async ({ page }) => {
  await page.goto('/#/studio/knowledge')
  await page.getByLabel('Tenho autorização').check()
  await page
    .getByLabel('Registrar fonte local')
    .setInputFiles({ name: 'manual.txt', mimeType: 'text/plain', buffer: Buffer.from('manual sintetico') })
  await expect(page.getByLabel('Origem', { exact: true })).toHaveValue('manual.txt')
  await page.getByRole('button', { name: 'Simular indexação' }).click()
  await expect(page.getByText('Índice demonstrativo disponível')).toBeVisible()
  await page.getByLabel('Embedding do experimento').selectOption('large')
  await expect(page.getByText('Índice desatualizado')).toBeVisible()
  await page.goto('/#/studio/tool')
  await page.getByRole('button', { name: 'Simular instalação' }).click()
  await page.getByRole('button', { name: 'Verificar adaptador simulado' }).click()
  await expect(page.getByRole('status').filter({ hasText: 'Contrato de saída' })).toBeVisible()
  await page.goto('/#/studio/resources')
  await page.getByRole('combobox', { name: 'Cenário', exact: true }).selectOption('game')
  await expect(page.getByText('62 °C')).toBeVisible()
})

test('importa manifesto inativo e abre um relatório do histórico com proveniência', async ({ page }) => {
  await page.goto('/#/studio/model')
  await page.getByText('Importar manifesto LightGBM local').click()
  const manifest = {
    format: 'cerberus-lgbm/1',
    name: 'local-test',
    booster_sha256: 'a'.repeat(64),
    booster_file: 'model.txt',
    feature_schema_version: 'outro',
    threshold: 0.9,
  }
  await page.getByLabel('Manifesto JSON').setInputFiles({
    name: 'manifest.json',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify(manifest)),
  })
  await page.getByRole('button', { name: 'Conferir e catalogar' }).click()
  await expect(page.getByRole('status').filter({ hasText: 'Catalogado inativo' })).toContainText('incompatíveis')
  await page.goto('/#/studio/report')
  const source = page.getByLabel('Fonte do relatório')
  await expect(source.locator('option').nth(1)).toBeAttached()
  await source.selectOption({ index: 1 })
  await expect(page.locator('.studio-print')).toContainText('Histórico simulado do navegador')
  await expect(page.locator('.studio-print')).toContainText('snapshot desconhecido')
})

test('um perfil pode desabilitar o modelo preservando o perfil ativo', async ({ page }) => {
  await page.goto('/#/studio/profile')
  await page.getByRole('checkbox', { name: /Classificador de exemplo/ }).uncheck()
  await expect(page.getByText('Seleção atualizada no rascunho.', { exact: false })).toBeVisible()
  await page.getByRole('button', { name: 'Salvar revisão' }).click()
  await expect(page.getByLabel('Revisão do catálogo')).toHaveValue('profile/demo-profile/2')
  await page.reload()
  await expect(page.getByRole('checkbox', { name: /Classificador de exemplo/ })).toBeChecked()
  await page.getByLabel('Revisão do catálogo').selectOption('profile/demo-profile/2')
  await expect(page.getByRole('checkbox', { name: /Classificador de exemplo/ })).not.toBeChecked()
})

test('edição visual conecta e desconecta a mesma aresta da lista e simula interrupção', async ({ page }) => {
  await page.goto('/#/studio/pipeline')
  await page.getByRole('button', { name: 'Desconectar extrair de avaliar' }).click()
  await page
    .locator('.studio-map')
    .getByRole('button', { name: /extrair/ })
    .click()
  await page
    .locator('.studio-map')
    .getByRole('button', { name: /avaliar/ })
    .click()
  await page.getByRole('button', { name: 'Conectar', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Desconectar extrair de avaliar' })).toBeVisible()
  await page.getByRole('button', { name: 'Simular percurso' }).click()
  await page.getByRole('combobox', { name: 'Ocorrência simulada' }).selectOption('timeout')
  await page.getByRole('button', { name: 'Avançar etapa' }).click()
  await expect(page.getByRole('list', { name: 'Eventos simulados' })).toContainText('prazo excedido')
  await page.getByRole('button', { name: 'Cancelar simulação' }).click()
  await expect(page.getByRole('list', { name: 'Eventos simulados' })).toContainText('cobertura parcial')
})

test('backup combina revisões e edição concorrente pede releitura', async ({ page, context }) => {
  await page.goto('/#/studio')
  await page.getByText('Backup e restauração do catálogo').click()
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Exportar catálogo' }).click()
  const path = await (await download).path()
  await page.locator('input[type=file]').setInputFiles(path!)
  await expect(page.getByText('Revisões restauradas. Perfil ativo preservado.')).toBeVisible()
  await page.goto('/#/studio/profile')
  const other = await context.newPage()
  await other.goto('/#/studio/profile')
  await other.getByLabel('Nome de exibição').fill('Outra edição')
  await page.getByLabel('Nome de exibição').fill('Primeira revisão')
  await page.getByRole('button', { name: 'Salvar revisão' }).click()
  await expect(page.getByText('Revisão 2 salva na demonstração.')).toBeVisible()
  await other.getByRole('button', { name: 'Salvar revisão' }).click()
  await expect(other.getByRole('alert')).toContainText('outra aba')
  await other.close()
})

test('métricas de benchmark preservam a população e formatos especializados explicam o mapeamento', async ({
  page,
}) => {
  await page.goto('/#/studio/benchmark')
  await expect(page.getByLabel('População', { exact: true })).toBeDisabled()
  await page.getByRole('combobox', { name: 'Corpus medido' }).selectOption('windows-system')
  await expect(page.getByRole('heading', { name: 'Baseline do scanner · EXP-01' })).toBeVisible()
  await page.goto('/#/studio/report')
  await page.getByRole('combobox', { name: 'Formato', exact: true }).selectOption('sarif')
  await expect(page.getByRole('heading', { name: 'Prévia de mapeamento · SARIF' })).toBeVisible()
  await page.getByRole('combobox', { name: 'Formato', exact: true }).selectOption('stix')
  await expect(page.getByRole('heading', { name: 'Prévia de mapeamento · STIX' })).toBeVisible()
  await page.goto('/#/studio/policy')
  await page.getByLabel('Fim da faixa de revisão').fill('0.95')
  await expect(page.getByText(/Sem medição compatível para essa faixa/)).toBeVisible()
  await expect(page.getByText(/Simulação sintética · 16 scores/)).toBeVisible()
})
