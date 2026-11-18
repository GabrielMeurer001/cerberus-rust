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
| Acessibilidade automatizada | Axe no Dashboard, Varredura, Resultado, inspetor e Quarentena. Foco e retorno por teclado, abas, lista de relações e modos de movimento no Edge. | PASS para as páginas e controles testados |
| `SEC-02` · Tráfego do protótipo | Captura de requisições do Dashboard à análise, ao resultado e ao inspetor. Zero requisições fora do endereço de loopback do preview. | PASS no fluxo observado |
| Acessibilidade assistiva | Sessão manual com Narrador no Edge e zoom do navegador em 200%. | NOT TESTED · sessão manual pendente |
| Compreensão dos achados | Avaliação moderada com pessoas do público-alvo. | NOT TESTED · participantes ainda não recrutados |
| `REL-01` · Distribuição | Binário desktop, assinatura e UX integrada. | BLOCKED · depende de F4/F5 |

## Artefatos

- [Captura da CLI em arquivo benigno](../../frontend/tests/fixtures/cli-report.json), gerada na raiz com `cerberus scan frontend/tests/fixtures/cli-input.txt`.
- [Testes de contrato e projeção](../../frontend/tests/contract.test.ts), [cenários no Edge](../../frontend/tests/app.e2e.ts) e [carga com métricas brutas](../../frontend/tests/load.e2e.ts).
- [100 amostras da repetição de carga](evidencias/UX-DESKTOP-01-rajada.json). A latência vai do clique de zoom até o segundo callback de quadro. O heap usado foi amostrado via CDP após cada interação.

## Dependências

`npm audit --omit=dev` encontrou zero avisos. O audit completo apontou um aviso transitivo de alta severidade em `picomatch` no ferramental de desenvolvimento, com múltiplos pacotes dependentes e sem versão corrigida publicada. Os padrões de arquivos usados pelo ferramental são fixos no projeto e ficam fora da interface distribuída. [GHSA-fc5q-39xc-vjpf](https://github.com/advisories/GHSA-fc5q-39xc-vjpf)
