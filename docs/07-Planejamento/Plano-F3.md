---
id: PLANO-F3
title: Plano da F3, histórico em SQLite
status: planejado
owner: arquitetura
updated: 2026-11-20
---

# Plano da F3, histórico em SQLite

[Roadmap](Roadmap.md) · [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md) · [ADR-003](../08-ADRs/ADR-003-Persistencia-e-Grafo.md) · [ADR-008](../08-ADRs/ADR-008-Ledger-de-Avaliacao.md) · [EXP-02](../09-Experimentos/Benchmark-de-Persistencia.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md) · [Catálogo de testes](../06-Qualidade/Catalogo-de-Testes.md)

## Objetivo e escopo

Guardar cada relatório de `cerberus scan` num histórico local durável e consultá-lo depois: por análise, por hash de conteúdo e em lista paginada. A política e todas as decisões continuam em Rust; o SQLite só armazena o que o Rust projetou ([ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md)). SQLite/WAL é o único candidato, como pede o [ADR-003](../08-ADRs/ADR-003-Persistencia-e-Grafo.md); redb ou Fjall só entram se o SQLite falhar numa medida real do `EXP-02`.

**Fora do escopo.** Grafo materializado, reclassificação de achados antigos, retenção automática, stream para a UI, fila e cancelamento (`AR-02`). A F4 continua consumindo o JSON da CLI.

**Entradas e consumidores.** A entrada é o `ScanReport` 0.5.0 ([contrato](../../src/domain/contract.rs)). Consumidores: a CLI agora e, depois, a GUI da F4 e o `EXP-02`. Nenhum dado existente precisa migrar, porque não há histórico anterior.

**Classe de risco.** R4 ([política de PR](../governance/PR_REVIEW_POLICY.md)): é dado durável do núcleo. Exige ADR, testes de falha e revisão humana do mantenedor.

## Desenho

| Camada | Peça | Responsabilidade |
| --- | --- | --- |
| `src/domain/history.rs` | `HistoryStore` (trait), `ScanRecord`, `HistoryError` | Porta sem I/O. `ScanRecord` é o relatório validado, o JSON canônico e o SHA-256 dele, calculados em Rust; o adaptador só copia campos para colunas, sem interpretar. |
| `src/history.rs` | `record_scan`, `find_by_sha256`, `show`, `list` | Casos de uso. Valida o relatório antes de gravar: versão de esquema, IDs únicos, toda evidência e todo achado apontam para sujeito existente, `evidence_refs` existem. Decide a idempotência. |
| `src/store/memory.rs` | `MemoryHistory` | Adaptador de referência para testes de paridade. |
| `src/store/sqlite.rs` | `SqliteHistory` | Adaptador SQLite: migrações versionadas, uma transação por relatório, consultas parametrizadas. |
| `src/main.rs` | `scan --history <db>`, `history list|show|hash` | CLI fina. Histórico só com `--history` explícito na primeira versão. |

**Idempotência e conflito (decididos em Rust).** A chave é o `scan_id`. Gravar de novo o mesmo relatório (mesmo SHA-256 canônico) não faz nada e responde "já registrado". O mesmo `scan_id` com conteúdo diferente é `HistoryError::Conflict`, e nada é gravado. O histórico só recebe inserções: não há atualização de estado, então a gravação condicional por versão esperada fica para quando existir reclassificação.

**Esquema v1 (estrutural).**

- `scans`: identificação, versões, horários, SHA-256 e JSON canônico.
- `subjects`: chave (`scan_id`, `subject_id`), mais `parent_id`, `sha256`, `format`, `read_status` e `size`.
- `findings` e `evidence`: mesma chave composta e FK para `subjects`.
- Versão do esquema em `PRAGMA user_version`, gravada na mesma transação da migração.
- Índice em `subjects.sha256`.

O JSON canônico é a fonte da verdade; as colunas são projeção reconstruível. Sem `CHECK`, `DEFAULT`, trigger, view, coluna gerada, UPSERT nem ação referencial: as FKs só rejeitam. `PRAGMA foreign_keys=ON`, `journal_mode=WAL`, `synchronous=FULL`.

**Dependência.** `rusqlite` com `bundled` (MIT; SQLite em domínio público). Compila C via `cc` com o MSVC que o Rust já exige no Windows. A alternativa sem C (redb) fica para o `EXP-02`, se necessário. O lockfile de `fuzz/` ganha os mesmos pacotes, porque os alvos dependem do crate inteiro; o `rsa` fixado não muda.

**Privacidade.** O `locator` traz caminhos do usuário. O histórico fica em arquivo local escolhido pelo usuário e nunca é transmitido; `SEC-02` revisa isso antes de o histórico virar padrão.

## Fatias em ordem de dependência

| Fatia | Entregável verificável | Testes | Critérios |
| --- | --- | --- | --- |
| F3.1 Porta e casos de uso | `HistoryStore`, `record_scan` com validação, `MemoryHistory`; sem dependência nova | T-HIST-01 (casos em memória): grava e relê, idempotente, conflito, referência quebrada, versão incompatível | DB-01 (parte de domínio) |
| F3.2 Adaptador SQLite | `SqliteHistory`, migração v1, ADR-011 "SQLite como histórico operacional" | T-HIST-01 roda a mesma tabela nos dois adaptadores e compara as saídas (paridade); T-HIST-02 inspeciona o `sqlite_master` efetivo (zero trigger e view, revisão de `CHECK`/`DEFAULT`/`CASE` no DDL) | DB-01 |
| F3.3 CLI | `scan --history`, `history list`, `history show`, `history hash` | Caso novo no T-CLI (procurar antes no catálogo): gravar, consultar, banco inexistente, banco de versão futura recusado | AR-01, DB-01 |
| F3.4 Falha e recuperação | Reabertura após processo interrompido no meio do lote; reconstrução das colunas a partir do JSON | T-HIST-03: processo filho morto antes e depois do commit, banco reaberto com lote inteiro ou nenhum; projeção reconstruída igual à gravada | DB-02 (parcial), AR-04 (parcial) |
| F3.5 Baseline do `EXP-02` | Carga sintética determinística (100 mil relatórios) e custo do `scan --history` | Rodadas do ledger com e sem histórico, `eval compare` | PERF-01, EXP-02 |
| F3.6 Rodadas do ledger | Depende da decisão abaixo | — | DB-01 (legado) |

Cada fatia passa no gate completo (fmt, clippy, testes, validador de documentação) e vira um commit próprio.

## Divergência a resolver antes da F3.6

O roadmap e a passagem pedem "importar as rodadas do histórico de avaliação". O [ADR-008](../08-ADRs/ADR-008-Ledger-de-Avaliacao.md) separa de propósito os dados de engenharia dos dados do usuário, e as rodadas não têm `ScanReport`, só o resultado por caso. Opções:

1. **(Recomendada)** As rodadas viram só carga e fixture do `EXP-02` e do teste de paridade, num banco separado de engenharia (`runs/ledger.sqlite`). O ADR-008 continua valendo.
2. Importar as rodadas para o histórico do produto. Exige ADR sucessor do ADR-008 e uma tabela própria, porque o formato é outro.

As fatias F3.1 a F3.5 não dependem dessa escolha.

## Riscos, reversão e interrupção

| Risco | Mitigação |
| --- | --- |
| Lógica escorregar para o SQL (filtro com significado, UPSERT) | Revisão semântica no PR, T-HIST-02 e paridade obrigatória. |
| `rusqlite` bundled quebrar o build ou conflitar com o `rsa` fixado | Verificar `cargo tree` e o gate na F3.2 antes de qualquer outra coisa. |
| JSON canônico instável (ordem de campos) gerar conflito falso | O SHA-256 é calculado sobre `serde_json::to_vec` do tipo, não sobre o texto de entrada; caso dedicado no T-HIST-01. |
| Banco corrompido ou de versão futura | Abrir recusa versão desconhecida com erro recuperável; o histórico nunca bloqueia o `scan`, que continua emitindo o JSON. |

**Reversão.** O histórico é opcional (`--history`). Remover a flag volta ao comportamento atual, e o banco é um arquivo descartável que nenhum outro fluxo lê.

**Interromper e reavaliar se:** a paridade só fechar com regra no SQL; o `rusqlite` exigir mudança no lockfile do fuzzing ou no `rsa` fixado; ou o `scan --history` piorar o p95 do `PERF-01` em mais de 15%.

## Matriz de aceite

| Critério | Execução esperada | Responsável | Artefato |
| --- | --- | --- | --- |
| DB-01 | T-HIST-01 nos dois adaptadores, T-HIST-02 e revisão manual do DDL | engenharia + mantenedor | `tests/history.rs`, `src/store/sqlite.rs` |
| DB-02 | T-HIST-03, T-HIST-04 (disco cheio emulado) e T-BKP-01 (backup e restore); queda de energia fica `NOT TESTED` | engenharia | log do teste |
| AR-04 | Reconstrução da projeção no T-HIST-03; replay de stream fica fora (sem stream) | engenharia | log do teste |
| PERF-01 | `eval compare` com e sem `--history` | engenharia | `docs/09-Experimentos/baselines/EXP-02/` |
| SEC-02 | Revisão do que vai para o banco antes de tornar o histórico padrão | mantenedor | este plano e ADR-011 |

**Andamento.** F3.1 a F3.6 entregues, junto com a projeção reproduzível do grafo (`src/domain/graph.rs`), a tabela estrutural `graph_cursors` no esquema v2 (`src/store/sqlite.rs`, com migração automática da v1) e o comando `cerberus history graph <db> <scan_id> [--after <seq>]` compartilhado entre CLI e desktop (`history_show` / `history_graph`). Na F3.6 o mantenedor escolheu a opção 1: as rodadas vão para um banco de engenharia separado via `cerberus eval import`, e o [ADR-008](../08-ADRs/ADR-008-Ledger-de-Avaliacao.md) continua valendo, com uma seção nova. O [EXP-02](../09-Experimentos/Benchmark-de-Persistencia.md) cumpre todo o orçamento depois que a busca por hash passou a uma consulta estrutural (p95 de 25 a 33 ms para 2,5 a 2,7 ms). Na F3.4 as colunas e o cursor do grafo são conferidos contra o JSON canônico gravado no `T-HIST-03`. [ADR-011](../08-ADRs/ADR-011-Historico-em-SQLite.md) registrado. A CLI ficou assim: `scan --history` imprime o relatório antes de gravar, e falha do histórico só muda o código de saída para 2; `history show` e `history graph` saem com 1 quando a análise não existe; consultas recusam banco inexistente em vez de criá-lo.
