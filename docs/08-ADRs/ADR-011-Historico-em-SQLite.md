---
id: ADR-011
title: Histórico de análises em SQLite
status: provisorio
owner: arquitetura
updated: 2026-11-18
---

# Histórico de análises em SQLite

[Registro](Registro.md) · [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md) · [ADR-003](ADR-003-Persistencia-e-Grafo.md) · [Plano da F3](../07-Planejamento/Plano-F3.md) · [EXP-02](../09-Experimentos/Benchmark-de-Persistencia.md)

**Contexto.** A F3 precisa guardar relatórios de `cerberus scan` e consultá-los depois, por análise, por hash e em lista. O [ADR-003](ADR-003-Persistencia-e-Grafo.md) nomeia SQLite/WAL como baseline e deixa redb e Fjall só para o caso de o SQLite falhar numa medida real. O [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md) proíbe regra de negócio no banco.

**Decisão provisória.** O histórico é uma porta no domínio (`HistoryStore`) com dois adaptadores: memória, que é a referência, e SQLite via `rusqlite` com `bundled`.

- **Validação e decisão em Rust.** O caso de uso (`crate::history`) valida o relatório, calcula o JSON canônico e o SHA-256 dele e decide a idempotência. O mesmo conteúdo não muda nada; o mesmo `scan_id` com outro conteúdo é conflito; diante de um duplicado na escrita, relê e decide de novo.
- **O banco guarda o JSON canônico como fonte da verdade.** As colunas de `scans`, `subjects`, `evidence` e `findings` são cópias dos campos, para consulta e índice.
- **Esquema permitido.** Só tabelas `STRICT`, chaves primárias, FKs que rejeitam e índices. Sem `CHECK`, `DEFAULT`, trigger, view, coluna gerada, UPSERT nem ação referencial.
- **Versão do esquema** em `PRAGMA user_version`. O adaptador recusa versão futura e arquivo SQLite que não é do Cerberus, em vez de migrar por cima.
- **Integridade na leitura.** Toda leitura de relatório (`show`, `list`) confere o SHA-256 do JSON; corrupção vira erro, nunca relatório adulterado. A busca por hash lê só as colunas de `subjects` e `findings` num JOIN estrutural e devolve a avaliação como foi gravada. Ela não confere o JSON, porque decodificar o relatório inteiro de cada ocorrência estourou o orçamento do `EXP-02`. O caso de uso exige um achado por objeto para essa leitura não ser ambígua.
- **Durabilidade.** `journal_mode=WAL` e `synchronous=FULL`, uma transação por relatório.

**Backup e restauração (adendo de 20/11/2026).** Uma rotina única em `src/store/backup.rs` serve ao histórico, ao `sentinel.sqlite` e ao ledger, e servirá aos bancos futuros. O backup usa `VACUUM INTO` num `.parcial`, confere integridade, renomeia e grava `<backup>.sha256`; nunca sobrescreve. A restauração confere o SHA-256, abre a cópia pelo adaptador do próprio banco (recusa alheio e versão futura, migra versão antiga), roda `integrity_check` e só então troca: o banco atual vira `.anterior`, e um banco em uso é recusado porque o Windows não renomeia arquivo aberto (`T-BKP-01`).

**Alternativas.** redb: Rust puro e sem C, mas índices e consultas mantidos à mão; fica para o `EXP-02`. Arquivos JSON por análise: simples, mas a busca por hash exigiria varrer tudo. Banco com colunas apenas, sem o JSON: perde campos que o esquema não projeta e torna a migração arriscada.

**Consequências.** A dependência `rusqlite` compila o SQLite em C com o MSVC que o Rust já exige no Windows; o lockfile do fuzzing ganha os mesmos pacotes, porque os alvos dependem do crate inteiro, e o `rsa` continua fixado em `0.10.0-rc.19`. O `locator` traz caminhos do usuário para o banco, por isso o histórico é local e, na CLI, opcional. No desktop ele é ligado por padrão desde a revisão do `SEC-02` de 20/11/2026, com apagar em Configurações e exportação redigida (ver o [ADR-014](ADR-014-Shell-Desktop-Tauri.md)).

**Verificação.** `T-HIST-01` roda a mesma tabela de casos nos dois adaptadores e compara o conteúdo final após reabrir o banco. `T-HIST-02` inspeciona o esquema efetivo e as recusas de abertura. Com eles, o `DB-01` passa no escopo da F3.2.

**Reavaliação.** Quando o `EXP-02` medir carga e recuperação (F3.4 e F3.5), quando entrar reclassificação (escrita condicional por versão esperada) ou se o SQLite falhar no orçamento.
