import { Archive, BookOpen, Cat, Crosshair, FolderKanban, LayoutGrid, Settings2 } from 'lucide-react'

export const navigationGroups = [
  {
    label: 'Principal',
    items: [
      { href: '#/inicio', label: 'Dashboard', icon: LayoutGrid, key: 'inicio' },
      { href: '#/projetos', label: 'Projetos', icon: FolderKanban, key: 'projetos' },
      { href: '#/varreduras', label: 'Análises', icon: Crosshair, key: 'varreduras' },
    ],
  },
  {
    label: 'Ferramentas',
    items: [
      { href: '#/knowledge', label: 'Biblioteca', icon: BookOpen, key: 'knowledge' },
      { href: '#/quarentena', label: 'Quarentena', icon: Archive, key: 'quarentena' },
    ],
  },
  {
    label: 'Você',
    items: [
      { href: '#/companheiros', label: 'Companheiros', icon: Cat, key: 'companheiros' },
      { href: '#/configuracoes', label: 'Configurações', icon: Settings2, key: 'configuracoes' },
    ],
  },
]

export const navigation = navigationGroups.flatMap(group => group.items)

export const tips = [
  'Mantenha seus projetos organizados… e não esqueça a pausa para o café!',
  'Leitura parcial não é arquivo limpo: confira a cobertura antes de confiar no resultado.',
  'Analise antes de executar. Nada aqui roda o arquivo, só lê os bytes.',
  'Reanalisar o mesmo alvo agrupa as versões no mesmo projeto.',
  'Na dúvida, pergunte na Biblioteca: as respostas citam as fontes.',
  'Quarentena simulada nunca apaga nada sem sua confirmação.',
]
