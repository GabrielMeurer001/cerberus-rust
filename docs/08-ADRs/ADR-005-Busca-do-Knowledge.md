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

**Adendo de 20/11/2026 (rodada B9).** A coleção K1 (`knowledge/oficial/`, conferida por manifesto SHA-256) e o índice SQLite FTS5 (`unicode61 remove_diacritics 2`, banco próprio `knowledge.sqlite`, consulta sempre como termos entre aspas) estão implementados (`src/knowledge.rs`, `src/store/knowledge.rs`); recusa de ação e abstenção são decididas em Rust (`domain::knowledge::decide`). No recorte cego do [Experimento K0](../11-Knowledge/Experimento-K0.md), o FTS5 atingiu recall@1 0,857, recall@5 1,0, MRR 0,917, p95 de 0,14 ms quente e 1,0 ms frio e índice de 60 KiB, mas só 0,50 de abstenção correta: sem piso de relevância, qualquer termo comum responde. O FTS5 fica como candidato do K2 e o K2 segue aberto até um piso medido no `dev` passar num recorte cego novo. Na janela desktop, a coleção vai embutida no binário e conferida pelo manifesto, o índice é montado em memória no primeiro uso e a decisão (`decide_with`, que também considera os fatos do objeto autorizado, ADR-007) volta pronta; a interface só monta o texto. O simulador do navegador usa o mesmo conteúdo, conferido por teste. Na rodada B9 v2, um piso de 1/4 dos termos da pergunta (calibrado só no `dev`) levou o FTS5 a recall@1 0,929 e MRR 0,964 num cego novo, mas a abstenção fora do escopo ficou em 0,50: uma pergunta com o vocabulário do domínio ("melhor mod de gráficos") ainda recebe resposta. O K2 segue aberto; o próximo passo é reconhecer a intenção da pergunta ou levar a abstenção ao K3.

**Fechamento.** Execute K2 no hardware alvo com o protocolo de `KN-AC08` e `KN-AC09`; para K3 compare no recorte cego com a melhor opção de K2. A escolha de engine e runtime permanece aberta. Fontes técnicas consultadas em 17/11/2026.
