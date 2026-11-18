---
id: ADR-005
title: Busca offline do Cerberus Knowledge
status: provisorio
owner: arquitetura
updated: 2026-11-17
---

# Busca offline do Cerberus Knowledge

[Registro](Registro.md) · [Cerberus Knowledge](../11-Knowledge/Visao-e-Requisitos.md) · [Critérios](../11-Knowledge/Criterios-de-Aceite.md)

**Contexto.** A pessoa usuária precisa consultar fontes locais com rapidez e procedência. A primeira resposta útil pode ser um resultado com resumo e referência. O LLM é uma dependência adicional, com custo em hardware, integridade da resposta e manutenção. O volume do corpus e a qualidade de recuperação em pt-BR ainda precisam de baseline.

**Decisão provisória.** Entregar uma busca textual offline que liste fontes verificáveis e funcione sem modelo. Adotar somente o menor adaptador de índice que satisfaça K2. Comparar a mesma relevância julgada, isolamento, latência e recursos antes de avançar para embeddings locais, híbrido ou geração. Runtimes de modelo teriam interface de geração local sem ferramentas, com compatibilidade e licença verificados separadamente. Adaptadores externos exigem revisão de privacidade e consentimento específico.

| Candidato | Vantagem a testar | Custo e condição |
| --- | --- | --- |
| Referência em memória | Controle barato, adequado para medir o ganho em corpus pequeno. | Uso de RAM e latência crescem com volume. Medir antes de persistir outro índice. |
| SQLite FTS5 | FTS embarcado com tokenização, pesquisa e BM25 para recuperar candidatos. | Conveniente quando SQLite já estiver disponível e sua build incluir FTS5. Atualizar índices pela aplicação, sem triggers. Testar pt-BR e custos de reconstrução. [SQLite FTS5](https://sqlite.org/fts5.html) |
| Tantivy | Índice textual em Rust com documentos e campos de pesquisa. | Artefato adicional, sincronização e reconstrução fazem parte do custo. Medir benefício sobre opção simples. [Tantivy](https://github.com/quickwit-oss/tantivy) |
| Vetores em memória ou LanceDB | Alternativas para busca por similaridade com embeddings locais, com API Rust disponível no LanceDB. | Avaliar espaço, permissões, filtragem antes da recuperação, reindexação e carga CPU. Adotar dependência adicional somente com ganho seguro observado. [LanceDB Rust](https://docs.rs/lancedb/latest/lancedb/) |

**Limites e consequências.** O índice busca candidatos técnicos e guarda projeções reconstruíveis. O Rust define acesso, políticas de ranking, versões ativas e vigência. O módulo não antecipa a escolha do store operacional. A biblioteca deve continuar consultável com o adaptador opcional de geração indisponível. [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md) · [ADR-003](ADR-003-Persistencia-e-Grafo.md).

**Fechamento.** Execute K2 no hardware alvo com o protocolo de `KN-AC08` e `KN-AC09`; para K3 compare no recorte cego com a melhor opção de K2. A escolha de engine e runtime permanece aberta. Fontes técnicas consultadas em 17/11/2026.
