---
id: EXP-01
title: Primeira fatia de análise estática
status: vigente
owner: engenharia
updated: 2026-11-18
---

# Primeira fatia de análise estática

[Roadmap](../07-Planejamento/Roadmap.md) · [Contratos](../03-Arquitetura/Contratos.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

**Pergunta.** Uma CLI pode produzir evidências verificáveis e explicar lacunas ao ler PE e ZIP benignos com worker restrito, sem extrair toda a árvore?

**Pré-requisitos.** Windows x64 de referência, fixtures autorizadas e manifesto de origem, formato esperado e SHA-256, contrato preliminar e parâmetros explícitos de orçamento. Comece em Windows 11 x64. Windows 10 depende de uma matriz de suporte. Preserve Defender ativo.

| Tarefa | Entregável e verificação |
| --- | --- |
| Definir conjunto mínimo | PE benigno de teste, ZIP simples e aninhado, sufixo incompatível, arquivo truncado e formato desconhecido. Fixar limites e casos esperados antes da execução. |
| Provar fronteira | Comparar custo de um worker serial e, se necessário, dois. Confirmar por teste que o worker só lê o objeto autorizado e que falha fica restrita ao item. |
| Provar relatório | Gerar JSON com versão, relações de contêiner, status por objeto, bytes examinados e tempo. Confirmar `inconclusiva` em lacuna sem evidência forte. |
| Preservar tempo e recuperação | Simular timeout e saturação com esperas inertes. Medir fila, latência e cancelamento. Repetir em cache frio/quente e registrar ambiente e parâmetros. |
| Revisar antes de avançar | Relacionar comandos, artefatos, baseline, limitações e evidência aos gates da F1. Adiar o segundo parser, formato ou worker concorrente se não houver melhoria observada. |

**Critério de encerramento.** Zero execução de entrada, zero acesso fora da fronteira definida, todas as fixtures com status e origem esperados e limites respeitados. Para métricas provisórias de desempenho, estabeleça baseline e registre incerteza. Se a contenção não for demonstrável, encerre o piloto em fixtures benignas e reavalie o mecanismo. O teste comprova o percurso dentro da matriz medida. Eficácia de detecção pertence à F2.

**Status.** Encerrado em 2026-11-18 com restrição de contenção. O percurso CLI → leitura → worker → relatório está comprovado na matriz medida. Entrada desconhecida continua bloqueada até a negação de acesso a disco no worker (AppContainer ou LPAC), conforme o [ADR-002](../08-ADRs/ADR-002-Nucleo-e-fronteiras.md). Evidência no formato do [template](../99-Templates/Engenharia.md).

## Resultado por tarefa

| Tarefa | Resultado | Evidência |
| --- | --- | --- |
| Conjunto mínimo | PE válido e truncado, ZIP simples, aninhado, cifrado, corrompido, com nome repetido e bomba de expansão, sufixo incompatível, formato desconhecido e arquivo inexistente, todos com status e lacuna esperados. | `T-PE-01/02`, `T-ZIP-01/02/03`, `T-CLI-01` no [catálogo](../06-Qualidade/Catalogo-de-Testes.md) |
| Fronteira | Worker serial no mesmo binário, sob Job Object (memória, um processo, encerramento com o job) e prazo do núcleo. Falha, resposta inválida ou forjada fica no item. Um segundo worker não foi necessário: o custo medido é de 15–30 ms por arquivo. Leitura de disco pelo worker **não é negada pelo SO**. | `T-WRK-01/02`; contenção de disco `BLOCKED` |
| Relatório | JSON versionado (esquema 0.3.0) com relações de contêiner, status por objeto, bytes, hash, lacunas, evidências, achado com versão de política e estatística do worker. Sem motor de detecção, todo achado é `inconclusive` com motivo. | `T-CTR-01/02`, `T-POL-01`, `T-CLI-01` |
| Tempo e recuperação | Prazo e limite de memória encerram o worker com `budget_exceeded`. Fila e cancelamento por comando não existem: a execução é sequencial. Só cache quente foi medido. | `T-WRK-01`; fila, cancelamento e cache frio `NOT TESTED` |
| Revisão | Gates abaixo. Segundo parser, formato ou worker concorrente adiados por falta de ganho observado. | esta nota |

## Evidência de aceite

| Campo | Preenchimento |
| --- | --- |
| Critério e revisão | `AR-01`, `AR-02`, `DET-01`, `SEC-01`, `PERF-01`. Código `78b2f76` (árvore com o manifesto de sistema ainda não versionado), esquema 0.3.0, política 0.1.0, ledger 0.2.0. |
| Origem dos dados | `corpus/manifest.json`: 4 arquivos sintéticos e inertes com SHA-256. `corpus/windows-system.json`: 8 PEs do Windows instalado (notepad, kernel32, ntdll, shell32, user32, cmd, msvcrt, explorer), não versionados; hash varia por build. |
| Ambiente | Windows 11 Pro 10.0.26200.9711, AMD Ryzen 9 5900X (24 threads), 64 GB, rustc 1.100.0, build `--release`, Defender ativo. |
| Método | `cerberus eval <manifesto> --out docs/09-Experimentos/baselines/EXP-01/<cenário>`, 5 rodadas seguidas por cenário, cache quente. `cargo test --workspace --locked` para os testes do catálogo. |
| Métrica e unidade | Acertos sobre casos, cobertura (objetos completos sobre objetos), p50/p95/total em µs por arquivo com worker, pico de memória do worker em MiB. |
| Resultado | Sintético: 4/4 casos batem em todas as rodadas, cobertura 40% (só o ZIP de exemplo e seu filho estão completos), mediana de p50 15,1 ms, de p95 28,2 ms (faixa 19,5–39,1), pico 0,7 MiB. Sistema: 8/8 casos batem, cobertura 100%, mediana de p50 18,5 ms, de p95 32,9 ms (faixa 30,2–39,9), pico 13,7 MiB (shell32, 7,7 MiB no disco). |
| Artefatos | Cinco rodadas brutas por cenário em `docs/09-Experimentos/baselines/EXP-01/`, por exemplo [sintético](baselines/EXP-01/sintetico/run-1794971713088-78b2f76.json) e [sistema](baselines/EXP-01/windows-system/run-1794971713357-78b2f76.json). |
| Limitações | p95 com 4–8 casos é quase o caso mais lento e oscila até 2× entre rodadas iguais; por isso `eval compare` só julga latência com 20 casos ou mais. Sem cache frio, fila, cancelamento, fuzzing nem corpus de mods reais. |

## Gates da F1

| Gate | Status | Motivo |
| --- | --- | --- |
| `AR-01` | PASS na matriz da F1 | Round-trip, minor anterior e posterior, major incompatível recusado, entrada limitada e proveniência de achados. |
| `AR-02` | NOT TESTED | Prazo e memória cobertos; não há fila nem comando de cancelamento para medir p95 ≤ 500 ms. |
| `DET-01` | PASS na matriz sintética | Todo objeto incompleto tem lacuna; todo achado tem política e referências de evidência. |
| `SEC-01` | BLOCKED | Recursos, processo único e falha isolada demonstrados; acesso a disco pelo worker ainda não é negado e não houve fuzzing. |
| `PERF-01` | baseline fixada | Valores acima; meta de não piorar mais de 15% passa a valer contra esta baseline com corpus de pelo menos 20 casos. |

**Atualização (2026-11-18).** A contenção de disco e rede foi entregue pelo [ADR-009](../08-ADRs/ADR-009-Contencao-do-Worker.md): worker em AppContainer sem capacidades, comprovado por `T-WRK-03` com controle negativo. `SEC-01` passa de `BLOCKED` para `NOT TESTED` porque falta fuzzing. Custo: p50 de cerca de 34 ms por arquivo no corpus de sistema.

**Atualização (fuzzing).** O [EXP-03](Fuzzing.md) rodou 1,2 milhão de execuções no parser e 3,3 milhões na validação da resposta do worker, sem falhas. `SEC-01` passa na matriz registrada e a análise de arquivos desconhecidos fica liberada para uso local pela CLI.

**Próximo passo.** Montar `corpus/local/` com mods e instaladores próprios, que alimentam `DET-02` na F2.
