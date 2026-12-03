---
id: STUDIO-UI
title: Interface Studio e integrações pendentes
status: vigente
owner: frontend
updated: 2026-11-19
---

# Interface Studio e integrações pendentes

[Dossiê](Studio.md) · [Execução local](../../frontend/README.md) · [Roadmap e gates](Entrega.md)

No menu **Ferramentas → Studio**, cada área identifica a origem dos dados e a integração a concluir. A ativação do perfil é local ao catálogo de demonstração. O scanner continua usando sua configuração efetiva. No resultado histórico, **Configuração usada na análise** identifica scanner, política e ausência de snapshot. O inspetor exibe os estágios disponíveis por objeto.

| Área | Disponível na interface | Concluir quando a dependência estiver pronta |
| --- | --- | --- |
| Perfis | Oito presets, duplicação, revisão, edição de referências, inclusão e remoção de modelo, backup e confirmação de ativação. Revisões antigas permanecem selecionáveis. | Substituir catálogo de navegador por porta Rust, persistir snapshot por análise e expor a resolução com revisão esperada. |
| Modelos | Registro externo, G1, metadados próprios, importação de manifesto e verificação opcional do digest do booster selecionado. Identidade visual editável. | Aceitar o diagnóstico do núcleo sobre árvores, features e licença. Integrar histórico por execução e importância de features exportada. |
| Pipelines | Grafo e lista editáveis, dependências, portas, condição, prazo, erros estruturais e simulação local da ordem. | Consumir o planejador Rust e apresentar execução, cancelamento, cache e motivos por objeto. |
| Risco | Política editável, faixa de revisão e pontos publicados em split e calibração identificados. | Vincular snapshot e política ao benchmark homologado, com abstenções e dados de simulação completos. |
| Recursos | Orçamentos configuráveis e cenários sintéticos de repouso e jogo. | Conectar aplicação de limites, backends disponíveis e telemetria do Windows. |
| Benchmarks | Leitura do G1, resultados E01/A3/A4 e rodadas EXP-01. Comparação de pipelines e curvas sintéticas rotuladas. | Ler exportações futuras por porta, incluindo curvas reais, intervalos, divergências e regressões por categoria e janela. |
| Knowledge | Fonte autorizada com hash local, parâmetros, seleção de modelo e grafo de recuperação demonstrativo. | Conectar índice persistente, recuperação, grafo de fontes, citações e LLM local nos gates K0–K8. |
| Ferramentas | Manifestos, capacidades, versão, instalação e verificação simuladas. | Conectar instalação e diagnósticos do adaptador contido após TOOL-01. |
| Relatórios | Template, seleção de sessão do histórico, prévia demonstrativa, JSON, HTML, Markdown, CSV e impressão via navegador. | Incluir snapshot quando disponível e mapear achados aplicáveis a SARIF e STIX. |
| Aparência | Temas importáveis com prévia, mascotes, paletas locais, densidade, tipografia, gráficos, layout, confirmação sonora e preferências existentes de movimento. | Conectar administração de pacotes visuais e layouts adicionais. |

A suíte [unitária](../../frontend/tests/studio.test.ts) cobre as famílias do schema, conflitos e dependências. A suíte [de interface](../../frontend/tests/studio.e2e.ts) navega pelas dez áreas, aplica axe, exercita ações e verifica persistência no Edge. A comprovação de DB-01, isolamento, execução Rust, RAG e medições de hardware depende dos gates dos componentes correspondentes.

## Evidência de frontend em 19/11/2026

| Verificação | Estado | Evidência |
| --- | --- | --- |
| Build, lint e testes | PASS | Em `frontend/`, `npm run build`, `npm run lint` e `npm test`. TypeScript e Vite concluíram e 39 testes unitários passaram. |
| Fluxos no Edge | PASS | `npm run test:e2e` concluiu 26 cenários, incluindo navegação, fluxos do Studio e axe nas dez áreas. No cenário de carga existente, Edge 157.0.4341.60 apresentou p95 de 31,6 ms, dentro do limite de 150 ms. |
| Visualização e exportação | PASS | No servidor Vite, foram observados dez destinos na página inicial e o editor de pipeline sem overflow horizontal da página a 375 e 720 px. Downloads de JSON, HTML, Markdown e CSV incluíram os seis campos de contexto. A impressão do exemplo pelo Edge gerou PDF de uma página. |
| Shell nativo e gates do núcleo | NOT TESTED | Verificação desta fatia ocorreu no Edge. O processo Tauri, o executor real de perfis e o isolamento de ferramentas exigem verificação própria quando suas integrações estiverem disponíveis. |
