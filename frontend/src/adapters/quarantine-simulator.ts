import type { QuarantineItem, QuarantinePort } from '../domain/quarantine'

const seedItems: QuarantineItem[] = [
  {
    id: 'q-aurora-dll',
    fileName: 'aurora.dll',
    originalPath: 'C:\\Jogos\\Mods\\aurora-shader-pack\\shaders\\aurora.dll',
    sha256: '4b825dc642cb6eb9a060e54bf8d69288fbee4904f8b92c7a1b3e9d221104aa19',
    sessionTitle: 'aurora-shader-pack.zip',
    reason: 'Correspondência específica simulada com entrada do catálogo (leitura parcial).',
    quarantinedAt: Date.UTC(2026, 10, 18, 14, 45),
    status: 'isolated',
    conflictAtDestination: 'Já existe um arquivo com o mesmo nome na pasta de destino.',
    trail: [
      { timestamp: Date.UTC(2026, 10, 18, 14, 44), action: 'Solicitação explícita', detail: 'Isolamento simulado aprovado na revisão do relatório.' },
      { timestamp: Date.UTC(2026, 10, 18, 14, 45), action: 'Identidade verificada', detail: 'SHA-256 conferido antes da movimentação simulada.' },
      { timestamp: Date.UTC(2026, 10, 18, 14, 45), action: 'Isolado (simulado)', detail: 'Item retido no cofre simulado sem ação real no Windows.' },
    ],
  },
  {
    id: 'q-exemplo-bin',
    fileName: 'amostra-exemplo.bin',
    originalPath: 'C:\\Exemplos\\Mods\\amostra-exemplo.bin',
    sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    sessionTitle: 'Exemplo de demonstração',
    reason: 'Amostra inerte mantida para demonstração de restauração e histórico.',
    quarantinedAt: Date.UTC(2026, 10, 17, 20, 10),
    status: 'isolated',
    trail: [
      { timestamp: Date.UTC(2026, 10, 17, 20, 9), action: 'Solicitação explícita', detail: 'Escolha manual do usuário em cenário fictício.' },
      { timestamp: Date.UTC(2026, 10, 17, 20, 10), action: 'Isolado (simulado)', detail: 'Sem alteração no disco do sistema.' },
    ],
  },
  {
    id: 'q-orbit-helper',
    fileName: 'orbit-updater-cache.exe',
    originalPath: 'C:\\Users\\Demo\\Downloads\\orbit-updater-cache.exe',
    sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    sessionTitle: 'orbit-launcher.exe',
    reason: 'Isolado preventivamente para comparação com checksum oficial do distribuidor.',
    quarantinedAt: Date.UTC(2026, 10, 16, 15, 20),
    status: 'restored',
    trail: [
      { timestamp: Date.UTC(2026, 10, 16, 15, 20), action: 'Isolado (simulado)', detail: 'Movido na simulação após alerta heurístico.' },
      { timestamp: Date.UTC(2026, 10, 16, 16, 5), action: 'Restaurado (simulado)', detail: 'Hash conferido com a página oficial do distribuidor.' },
    ],
  },
]

export class QuarantineSimulator implements QuarantinePort {
  private items: QuarantineItem[]

  constructor(initial: QuarantineItem[] = seedItems) {
    this.items = initial.map(item => ({ ...item, trail: [...item.trail] }))
  }

  list() {
    return this.items.map(item => ({ ...item, trail: [...item.trail] }))
  }

  restore(id: string) {
    this.items = this.items.map(item => {
      if (item.id !== id || item.status === 'restored') return item
      return {
        ...item,
        status: 'restored',
        trail: [
          ...item.trail,
          {
            timestamp: Date.now(),
            action: 'Restaurado (simulado)',
            detail: `Destino confirmado: ${item.originalPath}`,
          },
        ],
      }
    })
    return this.list()
  }

  reisolate(id: string) {
    this.items = this.items.map(item => {
      if (item.id !== id || item.status === 'isolated') return item
      return {
        ...item,
        status: 'isolated',
        trail: [
          ...item.trail,
          {
            timestamp: Date.now(),
            action: 'Isolado (simulado)',
            detail: 'Reisolamento simulado registrado com preservação de histórico.',
          },
        ],
      }
    })
    return this.list()
  }
}
