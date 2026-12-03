---
id: STUDIO-STUDIO
title: Cerberus Studio
status: planejado
owner: engenharia
updated: 2026-11-19
---

# Cerberus Studio

[Portal de engenharia](../00-Inicio/Home.md) · [Decisões vigentes](../08-ADRs/Registro.md)

O Studio proposto permite abrir uma análise, recuperar a configuração efetiva, identificar o que rodou por objeto e consultar medições compatíveis. Um relatório antigo pode responder apenas parte dessas perguntas. A interface indica **configuração desconhecida** quando falta o snapshot e **sem medição compatível** quando falta a avaliação.

## Mapa dos entregáveis

A [interface Studio](../../frontend/README.md) já oferece as dez áreas em uma demonstração local, com leitura de resultados versionados do Lab e do ledger. O escopo das integrações pendentes está na [entrega de frontend](Interface.md). A linha de base abaixo registra o estado observado antes dessa implementação.

| Entregáveis | Onde consultar |
| --- | --- |
| 1. Auditoria e 2. Inventário de reúso | Linha de base abaixo |
| 3. Arquitetura, 4. Diagramas, 6. Persistência, 8. Organização e 10. Permissões | [Arquitetura e operação](Arquitetura.md) |
| 5. Contratos e esquemas | [Dicionário, exemplos e rejeições](Contratos.md) |
| 7. Tecnologias e 9. Experiência | [Capacidades e escolha do editor](Experiencia.md) |
| 11. Testes e benchmarks, 12. Migração, 13. Roadmap, 14. Aceite e 15. Riscos, custos e decisões | [Etapas e critérios de promoção](Entrega.md) |

## Linha de base de 19/11/2026

Inspeção estática de `main` em `a002212` e da árvore local com alterações de terceiros. *Observado* indica código ou dados lidos. *Medido* abaixo indica resultado emitido pelo Lab, sem reprodução nesta auditoria. *Simulado* indica uma interface com adaptador de simulação. Todas as capacidades descritas nas demais páginas são **propostas**, até que sua fatia tenha evidência própria.

| Origem e estado | O que se pode reutilizar | Limite observado |
| --- | --- | --- |
| Commit e árvore local, observado | [Domínio e contrato](../../src/domain/contract.rs), [política](../../src/domain/policy.rs), [orçamento](../../src/domain/budget.rs), [scanner](../../src/scan.rs), [contenção](../../src/worker/sandbox.rs) | O commit e o [contrato publicado](../03-Arquitetura/Contratos.md) descrevem 0.8.0. A árvore local declara 0.9.0 e política 0.5.0. Nenhum snapshot Studio pode ser deduzido de uma versão da política. |
| Árvore local, observado | `StageRecord` dispõe de estágio, estado e detalhe. `scanned_by` identifica motores aplicados no worker. | O [ADR-017](../08-ADRs/ADR-017-Risco-Confianca-Cobertura.md) prevê também versão e duração por estágio. Tratar ambos como desconhecidos até sua coleta. Reconciliar contrato, fixtures e consumidores no PR proprietário de 0.9.0 antes da extensão do Studio. |
| Árvore local, observado | [Avaliador Rust](../../src/engines/ml.rs), [extrator](../../src/parsers/pe_features.rs), CLI e [desktop](../../frontend/src-tauri/src/main.rs) | Contrato de features `ember-v3/cerberus-1`, 2.568 colunas. O avaliador rejeita colunas ausentes usadas pelas árvores, hash divergente e árvores incompatíveis. O desktop inicia com `model: None`. |
| Diretórios locais fora do commit, observado e medido | Exportador nativo, registro externo, splits temporais, guarda de leakage e relatório G1 | A leitura de `models/lgbm-ember2024-g1/g1_report.json` mostrou métricas de validação, limiares crus e calibrados e latência por mil exemplos. Não equivale a benchmark do pipeline desktop. O Lab e seus resultados locais não são pré-requisitos para abrir este dossiê. |
| Commit e árvore local, observado | [Histórico](../../src/history.rs), [SQLite](../../src/store/sqlite.rs), [ledger](../../src/store/ledger.rs) e porta em memória | Reutilizar padrão de adaptadores e testes. O histórico é registro de execuções e o ledger registra avaliações de engenharia. Manter o catálogo independente de ambos. |
| Desktop, observado e simulado | [Porta](../../frontend/src/domain/port.ts), [adaptador Tauri](../../frontend/src/adapters/tauri-scan.ts), [simulador Knowledge](../../frontend/src/adapters/knowledge-simulator.ts), [tokens](../../frontend/src/styles/tokens.css), gráficos e mascotes | Uma tela navegável não comprova recuperação RAG, execução de ferramentas nem validade de uma métrica. |
| Documentos, proposto | [Arquitetura híbrida](../03-Arquitetura/Arquitetura-Hibrida.md), [plano híbrido](../07-Planejamento/Plano-Arquitetura-Hibrida.md) e [Knowledge K0–K8](../11-Knowledge/Roadmap.md) | O Studio gerencia essas capacidades conforme sejam aceitas. Os gates dos projetos de origem continuam aplicáveis. |
