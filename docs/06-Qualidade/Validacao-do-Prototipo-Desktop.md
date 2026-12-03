---
id: UX-DESKTOP-01
title: Validação do protótipo desktop
status: provisorio
owner: qualidade
updated: 2026-11-18
---

# Validação do protótipo desktop

[Critérios](Criterios-de-Aceite.md) · [Decisão](../08-ADRs/ADR-010-Prototipo-Web.md) · [Comandos](../../frontend/README.md)

Escopo R1 de interface com dados sintéticos e R0 de documentação. Os resultados abaixo se aplicam à demonstração web. O aceite do núcleo e o release público têm matrizes próprias.

## Ambiente

Windows build 26200, AMD Ryzen 9 5900X, 64 GiB de RAM, Node.js 24.16.0, npm 11.13.0 e Microsoft Edge 157.0.4341.60. O teste coleta os dados de desktop em 1.440 × 900 CSS px e usa 720 × 450 CSS px para a janela compacta.

Build verificada com `npm run build` e `npm run lint`. Foram aprovados sete testes unitários e oito testes de ponta a ponta, incluindo a carga.

## Matriz

| Critério | Verificação | Status |
| --- | --- | --- |
| `AR-01` · Compatibilidade de apresentação | Captura real da CLI no esquema 0.3, versão anterior compatível, major incompatível e campos inválidos. O Edge apresentou o erro de versão com recarga e retorno disponíveis. | PASS no escopo simulado |
| `DET-01` · Evidência e cobertura | Quatro avaliações, proveniência, achado forte com leitura parcial e suspeita com revisão explicando possível falso positivo. | PASS no escopo simulado |
| `AR-04` · Replay | Duplicata, ordem inválida, lacuna, falha na recuperação e snapshot posterior igual à projeção canônica. A UI preservou o estado anterior e ofereceu retry. | PASS no escopo simulado |
| `PERF-01` · Protótipo | Cinco rodadas por execução, 1.000 arquivos e 400 nós, recorte de 80. Meta p95 de 150 ms. A suíte completa mediu 27,9 ms. A repetição com exportação das amostras mediu 13,7 ms e pico de heap JS observado de 36,4 MiB. | PASS no escopo simulado |
| Telas simuladas no desktop (A9) | `tests/simulated.test.ts`: Biblioteca & Chat no navegador e os painéis de simulação do Studio mostram o selo na própria tela, e uma tela nova que importe simulador falha o teste até entrar na lista. | PASS |
| Acessibilidade automatizada | Axe no Dashboard, Varredura, Resultado, inspetor e Quarentena (estado do navegador). Foco e retorno por teclado, abas, lista de relações e modos de movimento no Edge. | PASS para as páginas e controles testados |
| `SEC-02` · Tráfego do protótipo | Captura de requisições do Dashboard à análise, ao resultado e ao inspetor. Zero requisições fora do endereço de loopback do preview. | PASS no fluxo observado |
| Acessibilidade assistiva | Sessão manual com Narrador no Edge e zoom do navegador em 200%. | NOT TESTED · sessão manual pendente |
| Compreensão dos achados | Avaliação moderada com pessoas do público-alvo. | NOT TESTED · participantes ainda não recrutados |
| `REL-01` · Distribuição | Binário desktop, assinatura e UX integrada. | BLOCKED · depende de F4/F5 |

## Artefatos

- [Captura da CLI em arquivo benigno](../../frontend/tests/fixtures/cli-report.json), gerada na raiz com `cerberus scan frontend/tests/fixtures/cli-input.txt`.
- [Testes de contrato e projeção](../../frontend/tests/contract.test.ts), [cenários no Edge](../../frontend/tests/app.e2e.ts) e [carga com métricas brutas](../../frontend/tests/load.e2e.ts).
- [100 amostras da repetição de carga](evidencias/UX-DESKTOP-01-rajada.json). A latência vai do clique de zoom até o segundo callback de quadro. O heap usado foi amostrado via CDP após cada interação.

## Entrega do chat · 18/11/2026

Escopo R1, dados simulados e revisão local da implementação descrita no [plano do chat](../07-Planejamento/Plano-Chat-do-Prototipo.md). Execução em `frontend/` no Windows build 26200, com Node.js 24.16.0, npm 11.13.0 e Edge 157.0.4341.60. `npm run lint` e `npm run build` passaram. `npm test` passou 18 testes e `npm run test:e2e` passou 16. A rajada de 1.000 arquivos e 400 nós mediu p95 de 13,4 ms e pico de heap JS de 35,7 MiB. A repetição focada em `chat.e2e.ts` passou os cinco cenários, incluindo as asserções de versão de fonte indisponível e de tráfego e console durante o uso do Inspetor.

| Critério | Resultado observado | Status |
| --- | --- | --- |
| Leitura, fonte e acessibilidade automatizada | A área de mensagens atingiu pelo menos 500 px de altura a 1.440 × 900 e 300 px a 720 × 450. O corpo das mensagens ficou em fonte normal de 16 px. A fonte do campo persistiu após recarga, com texto acentuado e emoji preservados. Axe em Chat, Configurações e Histórico sem violações reportadas. | PASS na matriz automatizada |
| Conversas e histórico | Nova conversa preservou a anterior, manteve rascunhos por conversa e recuperou o diálogo após recarga. Seleção e cancelamento devolveram o foco. Remoção confirmada persistiu após reabrir a página. | PASS na matriz executada |
| `DB-01` e `DB-02` do chat | A revisão do adaptador confirmou que os stores recebem a transcrição projetada pelo controlador e comparam identidade, revisão e contagem esperadas. Duas abas gravaram sem sobrescrever. Após interrupção e quota simulada, a reabertura manteve a última gravação confirmada. A repetição não duplicou a interação. Versão futura preservou os dados e ativou o adaptador em memória. O teste em memória confirmou que um envio tardio não recria uma conversa removida. | PASS para a integridade dos casos executados |
| `KN-AC02`, `KN-AC03`, `KN-AC06`, `KN-AC10` e `SEC-02` do chat | Fontes e abstenção sobreviveram à recarga. A versão de fonte indisponível apareceu com o aviso previsto. O Inspetor manteve evidência e cobertura na sessão autorizada. O teste de corrida com IDs de objeto coincidentes conservou o escopo da conversa ativa. A projeção durável continha somente o marcador contextual. Zero requisições externas ou ocorrências do identificador sentinela no tráfego e console da matriz de chat. | PASS no fluxo simulado executado |
| Acessibilidade manual e durabilidade física | Faltam a sessão com Narrador, o zoom manual de 200%, a quota física e o encerramento forçado do navegador. As falhas de escrita foram reproduzidas por injeção controlada. | NOT TESTED para esses cenários |

Evidências reproduzíveis em [chat.e2e.ts](../../frontend/tests/chat.e2e.ts) e [chat.test.ts](../../frontend/tests/chat.test.ts). A validação do contexto operacional real segue a trilha [K6](../11-Knowledge/Roadmap.md).

### Ajuste de layout

Verificação no Edge em 1.440 × 900, 1.366 × 768 e 720 × 450 confirmou que Chat e Configurações cabem sem rolagem da página. A transcrição recolhida mediu 557, 425 e 146 px de altura, respectivamente. As mensagens e a biblioteca usam rolagem interna. Em 720 × 450, os controles de contexto e sugestões abrem por teclado, um de cada vez, com o campo de escrita visível. As quatro seções de Configurações e o feedback de gravação ficam na janela compacta. Em telas estreitas, Configurações passa a uma coluna com rolagem na página para manter os controles legíveis.

O teste de regressão confirma também que, em 320 × 480, o campo de escrita está visível, a área das mensagens mantém pelo menos 90 px e a página não tem rolagem horizontal. Lint, build, 18 testes unitários e 17 testes no Edge passaram. O p95 da carga foi de 13,8 ms. Após o ajuste específico para telas estreitas, a repetição focada passou os seis [cenários do chat](../../frontend/tests/chat.e2e.ts). Zoom manual de 200% e leitor de tela seguem `NOT TESTED`.

## Dependências

`npm audit --omit=dev` encontrou zero avisos. O audit completo apontou um aviso transitivo de alta severidade em `picomatch` no ferramental de desenvolvimento, com múltiplos pacotes dependentes e sem versão corrigida publicada. Os padrões de arquivos usados pelo ferramental são fixos no projeto e ficam fora da interface distribuída. [GHSA-fc5q-39xc-vjpf](https://github.com/advisories/GHSA-fc5q-39xc-vjpf)
