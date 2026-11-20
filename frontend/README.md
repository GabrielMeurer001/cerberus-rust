# Protótipo web do Cerberus

Interface desktop navegável em pt-BR com estética game HUD 16-bit (React, TypeScript, Vite e CSS modular offline). As varreduras, os achados, o grafo e o chat do Knowledge operam no navegador com dados sintéticos e simuladores desacoplados por portas tipadas.

## Executar no Windows

```powershell
cd frontend
npm ci
npm run dev
```

Abra [http://127.0.0.1:5173](http://127.0.0.1:5173):

- **Dashboard:** HUD retrô lo-fi com gatinho companheiro em pixel art SVG reativa ao estado (Momo, Sumi, Yuki, Tora ou Kuro), nome configurável da tela inicial, métricas, análises recentes e gráficos pixelados de cobertura e histórico.
- **Nova varredura e Varredura ao vivo:** selecione exemplos (`Aurora Shader Pack`, `Orbit Launcher`, `Atlas Texture Kit`) ou use **Cenários de demonstração** para reproduzir falhas, lacunas de eventos e carga sintética de 1.000 arquivos.
- **Resultado e Mapa de evidências:** tabela filtrável, gráficos de distribuição de avaliações/cobertura e mapa SVG ortogonal ampliável (`Expandir mapa`), com destaque de vizinhança, pan por arraste e alternativa em `Lista de relações`.
- **Knowledge & Chat:** biblioteca offline em pt-BR e área ampla de leitura, com opção de usar a tela toda para a conversa. **Nova conversa** abre um diálogo independente e **Histórico** reabre ou remove conversas salvas no perfil local do navegador. Perguntas vinculadas a análises duram somente a visita. Em **Configurações › Chat**, escolha **Normal** ou **Pixelada** para digitar. O chat pode explicar um objeto autorizado pelo Inspetor, com citações e abstenção explícita.
- **Quarentena:** real no desktop (`TauriQuarantinePort`, [ADR-022](../docs/08-ADRs/ADR-022-Quarentena-Real.md)), com busca, filtro por estado, trilha e confirmação explícita para restaurar e excluir. A automática fica em Configurações, desligada por padrão. No navegador a tela só explica que funciona no app.
- **Configurações:** seleção do gatinho símbolo, nome personalizado na tela inicial, preferência de movimento (`Seguir sistema`, `Reduzido`, `Desativado`) e grade CRT sutil opcional (desligada por padrão), persistidas no navegador.

Use `?historico=vazio` para a primeira visita e `?historico=erro` para a falha recuperável de carregamento.

## Cerberus Studio

Abra **Ferramentas → Studio** ou a rota `#/studio`. Os dez módulos operam offline. Modelos e Benchmarks mostram o G1 exportado pelo Lab, a comparação EXP-07 e rodadas do ledger EXP-01. Os seletores conservam a população e o split de cada medição. O Report Studio pode ler uma sessão pelo adaptador do histórico e exportar a projeção com suas limitações.

Para experimentar um perfil, duplique o rápido, edite as revisões do pipeline, política e recursos e salve. A ativação exige confirmação e vale para a demonstração local. O catálogo pode ser exportado e restaurado. Cada pacote contém metadados declarativos e referências fixadas. A importação preserva a seleção ativa. O editor do DAG oferece o mesmo documento em mapa e lista.

Cada área identifica as integrações pendentes. Instalação de ferramentas, indexação, aplicação de limites e execução de pipelines ainda usam demonstrações. A aparência do aplicativo, a leitura dos dados publicados, as exportações de dados e a edição de revisões funcionam no frontend. Os testes de regressão do Studio ficam em [contratos](tests/studio.test.ts) e [fluxos no Edge](tests/studio.e2e.ts). Consulte o [dossiê de arquitetura](../docs/12-Studio/Studio.md).

## Contratos e evidências

- [ADR do protótipo web](../docs/08-ADRs/ADR-010-Prototipo-Web.md)
- [Validação do protótipo desktop](../docs/06-Qualidade/Validacao-do-Prototipo-Desktop.md)
- Fontes pixeladas locais via `@fontsource/silkscreen` (OFL-1.1) e sprites SVG próprios em `src/ui/PixelMascot.tsx`.

```powershell
npm run lint
npm test
npm run build
npm run test:e2e
```

Os testes de ponta a ponta usam o Microsoft Edge instalado, validam acessibilidade WCAG 2.1 AA com `@axe-core/playwright`, garantem zero requisições externas e executam o teste de carga (`test-results/`).
