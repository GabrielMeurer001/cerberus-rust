---
id: EXP-02
title: Benchmark de persistência operacional
status: vigente
owner: arquitetura
updated: 2026-11-20
---

# Benchmark de persistência operacional

[Roadmap](../07-Planejamento/Roadmap.md) · [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md) · [ADR-003](../08-ADRs/ADR-003-Persistencia-e-Grafo.md)

**Hipótese.** SQLite/WAL atende ao histórico operacional inicial com custo baixo de manutenção. redb ou Fjall podem justificar o custo de índices geridos pela aplicação sob carga maior. A escolha segue o mesmo contrato observável em toda engine.

1. Gere corpus sintético determinístico com seed, distribuição de chaves, tamanhos de payload, fan-out, duplicatas e relações. Comece em 100 mil e 1 milhão de eventos. Use 10 milhões para capacidade quando a previsão de histórico justificar.
2. Execute escrita em lotes, leitura/escrita 90/10 e 50/50, consultas por sessão, lista ordenada de achados, vizinhos, recuperação e exportação do histórico. Controle número de leitores, tamanho de lote, limites de RAM e durabilidade comparável. Registre esquema, índices, checkpoints e parâmetros de compactação.
3. Use as mesmas máquinas e volumes Windows, cache frio/quente e pelo menos cinco repetições por cenário. Guarde latência p50/p95/p99, ops/s, tempo inicial, CPU, memória, I/O, disco, tempo de compactação/checkpoint, restore e migração. Registre variação e tamanho das amostras de latência. Não misture latência de uma consulta com a média de todos os workloads.
4. Simule cancelamento e interrupção do processo em fronteiras de commit usando arquivos inertes. Reabra o banco, compare IDs e checksums esperados. Separe caso de processo interrompido de perda de energia. Teste disco cheio em volume de teste e migração sobre backup.
5. Rode o mesmo caso de uso Rust em memória e em cada adaptador. Confronte saídas, conflitos de revisão, replay e falhas. Catalogue DDL/queries e operações KV à luz do ADR-001.

## Orçamento da F3.5 (fixado antes da primeira medição, 2026-11-18)

Referência: o `scan` custa p50 de 42 ms e p95 de 60 a 125 ms por arquivo no worker contido ([EXP-05](Corpus-de-Mods.md)). O histórico não pode dominar esse custo.

| Métrica | Orçamento | Por quê |
| --- | --- | --- |
| Gravar um relatório (`record_scan`), p95 | ≤ 25 ms | Menos de metade do p50 do `scan`; o `--history` não pode dobrar o tempo por arquivo. |
| `show`, busca por hash e primeira página, p95, com 100 mil análises | ≤ 5 ms | Consulta interativa da CLI e, depois, da GUI. |
| Reabrir o banco com 100 mil análises | ≤ 1 s | Início da CLI. |
| Tamanho em disco | ≤ 4 KiB por objeto gravado | Histórico de anos cabe em poucos GB. |

**Carga.** Gerador determinístico (`cargo run --release --example history_bench`, semente fixa). A distribuição de objetos por relatório vem do corpus de mods: 70% com 1 objeto, 25% com 2 a 50 e 5% com 51 a 500. Os hashes saem de um conjunto de 50 mil, para haver o mesmo conteúdo em análises diferentes. Cenário A: 5 repetições de 10 mil relatórios em banco novo (latência de gravação). Cenário B: 100 mil relatórios, depois 5 rodadas de consultas (latência de leitura, reabertura e tamanho). Só cache quente: esvaziar o cache do Windows exige privilégio de administrador.

## Resultado da F3.5 (SQLite 3.54.1, Windows 11 Pro 26200, release)

Rodada bruta em [history-sqlite-f35.json](baselines/EXP-02/history-sqlite-f35.json); só números e semente, sem caminhos.

| Métrica | Orçamento | Medido | Status |
| --- | --- | --- | --- |
| Gravar relatório, p95 | ≤ 25 ms | 12,5 a 13,3 ms nas 5 repetições de 10 mil; 19,1 ms ao crescer até 100 mil | dentro |
| `show`, p95 | ≤ 5 ms | 0,10 a 0,18 ms | dentro |
| Primeira página, p95 | ≤ 5 ms | 0,16 a 0,22 ms | dentro |
| Busca por hash, p95 | ≤ 5 ms | 25,6 a 33,0 ms na primeira versão; **2,5 a 2,7 ms** com a consulta estrutural (p50 1,6 a 1,9 ms), mesmas 42 ocorrências por hash | dentro após correção |
| Reabrir com 100 mil análises | ≤ 1 s | 1,3 a 1,9 ms | dentro |
| Disco | ≤ 4 KiB por objeto | 572 B por objeto (1,16 GB para 100 mil análises e 2,1 milhões de objetos) | dentro |

Outras observações:
- **Gravação:** p50 de 1,4 ms e vazão de 216 a 238 relatórios/s.
- **Página em deslocamento aleatório** (fora do orçamento): p95 de 9 a 11 ms, porque o `OFFSET` percorre as linhas puladas.
- **Cauda da gravação:** p99 de 58 a 84 ms e picos isolados de 0,8 a 1,8 s. A causa provável é o checkpoint automático do WAL com `synchronous=FULL`; não foi isolada.

**Leitura.**
- **Custo do `--history`.** No caso típico, o histórico acrescenta cerca de 1,4 ms ao `scan`, que custa 42 ms por arquivo (3%). No p95 acrescenta de 12 a 19 ms.
- **A busca por hash estourava o orçamento por desenho, não por engine.** A primeira versão devolvia o relatório inteiro de cada análise onde o hash aparece e decodificava e conferia o JSON de cada uma, a cerca de 0,8 ms por análise. A porta passou a devolver ocorrências (`sightings`), lidas num JOIN estrutural sobre `subjects` e `findings` (permitido pelo ADR-001); a avaliação volta como foi gravada. O caso de uso passou a recusar dois achados para o mesmo objeto, para o JOIN não ser ambíguo. A paridade com a memória continua no T-HIST-01. A nova rodada, só com o cenário B, está em [history-sqlite-f35-busca-estrutural.json](baselines/EXP-02/history-sqlite-f35-busca-estrutural.json). A carga também exagera: com 50 mil hashes para 2,1 milhões de objetos, cada hash aparece 42 vezes, bem mais que num histórico real.
- **Nenhuma métrica aponta para trocar o SQLite.** Com a correção, todo o orçamento é cumprido. redb e Fjall continuam fora.

## Projeção e vizinhança do grafo sobre o JSON canônico (2026-11-20)

Medição adicionada ao `examples/history_bench.rs` (`5` rodadas × `1.000` consultas em `--release`, Windows build `26200.9974`, SQLite `3.54.1`) para decidir se vale materializar tabelas de nós e arestas ([ADR-003](../08-ADRs/ADR-003-Persistencia-e-Grafo.md)):

| Métrica | Orçamento | Medido (5 rodadas × 1.000) | Status |
| --- | --- | --- | --- |
| Abrir análise do SQLite + projetar grafo (`graph_open`), p50 / p95 | ≤ 5 ms (p95) | p50 de **0,018 a 0,022 ms**; p95 de **0,091 a 0,143 ms** | dentro |
| Projetar relatório grande (`500` objetos, `1.500` nós, `1.499` arestas), p50 / p95 | ≤ 5 ms (p95) | p50 de **0,610 a 0,631 ms**; p95 de **0,707 a 1,165 ms** | dentro |
| Consulta de vizinhança 1-hop em relatório grande (`1.500` nós, `1.499` arestas), p50 / p95 | ≤ 5 ms (p95) | p50 de **0,058 a 0,059 ms**; p95 de **0,064 a 0,096 ms** | dentro |
| Working Set do processo durante o benchmark | — | **9,20 MiB** (`9.650.176` B) | dentro |

**Conclusão.** A projeção em memória a partir do `report_json` canônico mais a tabela `graph_cursors` (esquema v2) fica mais de `4×` abaixo do teto interativo de `5 ms` mesmo em relatórios de `500` objetos (`1.500` nós), dispensando tabelas materializadas de nós e arestas nesta fase.

**Não medido.** Cache frio (exige administrador), CPU e I/O por cenário, 1 milhão de análises, `scan --history` ponta a ponta no ledger, queda de energia, disco cheio, restore e migração. O `DB-02` segue parcial.

Antes do benchmark, fixe orçamento de recursos e tempo a partir da fatia F1/F3. Use SQLite como referência. A regra provisória para migrar exige ganho ≥ 20% na métrica de gargalo previamente eleita, com intervalo de confiança do ganho excluindo zero, sem violar orçamento ou gates de integridade. Inclua esforço de migração, manutenção de índices, restore, compactação, licença e distribuição no parecer. Se nenhum mecanismo cumprir o orçamento, reavalie lote, índices, volume e escopo antes de introduzir múltiplos stores. **Baseline e resultados pendentes.**

## `scan --history` de ponta a ponta (PERF-01, 2026-11-20)

`cerberus eval --history` grava cada caso no histórico dentro do tempo medido, como faz `scan --history`. A rodada usou o corpus do EXP-09 (1.886 PEs de jogos), build release, regras base com lista de hashes vazia (a configuração do desktop) e rodadas alternadas, com a máquina sem outras cargas.

| Rodada | p50 | p95 | máximo | total |
| --- | --- | --- | --- | --- |
| sem histórico (fria, descartada) | 44,7 ms | 181,2 ms | 710 ms | 125,9 s |
| sem histórico | 36,1 ms | 95,7 ms | 456 ms | 85,3 s |
| com histórico 1 | 37,2 ms | 103,6 ms | 522 ms | 91,0 s |
| com histórico 2 | 37,2 ms | 102,3 ms | 534 ms | 90,5 s |

O histórico custa de 7% a 8% no p95 e 6% no total, dentro dos 15% do PERF-01. O banco ficou com 38,5 MiB para 1.886 relatórios. Só houve uma rodada quente sem histórico, e o pico de RAM com histórico não foi medido.

