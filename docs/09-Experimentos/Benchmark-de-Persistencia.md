---
id: EXP-02
title: Benchmark de persistência operacional
status: planejado
owner: arquitetura
updated: 2026-11-17
---

# Benchmark de persistência operacional

[Roadmap](../07-Planejamento/Roadmap.md) · [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md) · [ADR-003](../08-ADRs/ADR-003-Persistencia-e-Grafo.md)

**Hipótese.** SQLite/WAL atende ao histórico operacional inicial com custo baixo de manutenção. redb ou Fjall podem justificar o custo de índices geridos pela aplicação sob carga maior. A escolha segue o mesmo contrato observável em toda engine.

1. Gere corpus sintético determinístico com seed, distribuição de chaves, tamanhos de payload, fan-out, duplicatas e relações. Comece em 100 mil e 1 milhão de eventos. Use 10 milhões para capacidade quando a previsão de histórico justificar.
2. Execute escrita em lotes, leitura/escrita 90/10 e 50/50, consultas por sessão, lista ordenada de achados, vizinhos, recuperação e exportação do histórico. Controle número de leitores, tamanho de lote, limites de RAM e durabilidade comparável. Registre esquema, índices, checkpoints e parâmetros de compactação.
3. Use as mesmas máquinas e volumes Windows, cache frio/quente e pelo menos cinco repetições por cenário. Guarde latência p50/p95/p99, ops/s, tempo inicial, CPU, memória, I/O, disco, tempo de compactação/checkpoint, restore e migração. Registre variação e tamanho das amostras de latência. Não misture latência de uma consulta com a média de todos os workloads.
4. Simule cancelamento e interrupção do processo em fronteiras de commit usando arquivos inertes. Reabra o banco, compare IDs e checksums esperados. Separe caso de processo interrompido de perda de energia. Teste disco cheio em volume de teste e migração sobre backup.
5. Rode o mesmo caso de uso Rust em memória e em cada adaptador. Confronte saídas, conflitos de revisão, replay e falhas. Catalogue DDL/queries e operações KV à luz do ADR-001.

Antes do benchmark, fixe orçamento de recursos e tempo a partir da fatia F1/F3. Use SQLite como referência. A regra provisória para migrar exige ganho ≥ 20% na métrica de gargalo previamente eleita, com intervalo de confiança do ganho excluindo zero, sem violar orçamento ou gates de integridade. Inclua esforço de migração, manutenção de índices, restore, compactação, licença e distribuição no parecer. Se nenhum mecanismo cumprir o orçamento, reavalie lote, índices, volume e escopo antes de introduzir múltiplos stores. **Baseline e resultados pendentes.**
