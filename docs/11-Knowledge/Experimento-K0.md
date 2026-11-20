---
id: KN-EXP-K0
title: Experimento K0 do Cerberus Knowledge
status: planejado
owner: engenharia
updated: 2026-11-20
---

# Experimento K0 do Cerberus Knowledge

[Roadmap K0–K8](Roadmap.md) · [Critérios KN-AC](Criterios-de-Aceite.md) · [ADR-005](../08-ADRs/ADR-005-Busca-do-Knowledge.md) · [Arquitetura e dados](Arquitetura-e-Dados.md)

**Objetivo.** Fixar, antes de qualquer medição, o corpus, a máquina, as perguntas de referência e as metas que o benchmark do K2 vai usar. O K2 só pode alegar que a busca offline funciona se bater estas metas no recorte cego. Nenhum número deste documento foi medido: todos são metas e orçamentos registrados em 20/11/2026.

**Escopo.** O mantenedor decidiu em 20/11/2026 descongelar só K0–K2, sem modelos ([Roadmap](Roadmap.md)). O experimento mede só busca textual. Embeddings, geração e LLM ficam fora (K3 continua congelado).

## Corpus editorial

O corpus são os 7 artigos curados de [`knowledge-base.ts`](../../frontend/src/adapters/knowledge-base.ts), em pt-BR. Todos têm a versão 1.0, atualizada em 18/11/2026. No K1 eles migram para `knowledge/oficial/` com frontmatter de id, título, licença, fonte e versão, e um manifesto com SHA-256. O mantenedor revisa o conteúdo e a licença (D7). O corpus do benchmark é a coleção do K1, que precisa ter os mesmos ids abaixo.

| Id | Título | Tema | Licença declarada | Parágrafos |
| --- | --- | --- | --- | --- |
| `kn-trojan-dropper` | Trojan, Dropper e Infostealer: o que observar | malware | CC-BY-4.0 / Referência MITRE ATT&CK | 3 |
| `kn-pup-adware` | PUP, Adware e instaladores empacotados | malware | CC-BY-4.0 | 2 |
| `kn-mods-fp` | Por que mods e launchers geram falsos positivos | false-positives | CC-BY-4.0 | 3 |
| `kn-pe-imports` | Leitura estática de arquivos PE (.exe e .dll) | formats | CC-BY-4.0 / PE-COFF Microsoft | 3 |
| `kn-zip-containers` | Contêineres ZIP, entradas repetidas e limites de expansão | formats | CC-BY-4.0 | 3 |
| `kn-coverage-inconclusive` | Como interpretar Inconclusiva, Parcial e Ausência de evidências | coverage | CC-BY-4.0 | 3 |
| `kn-verify-hash` | Como verificar SHA-256, origem e quarentena segura | verification | CC-BY-4.0 | 3 |

**Unidade de recuperação.** O artigo. A busca devolve artigos ordenados, e cada resultado traz o trecho, a licença e a origem. A relevância julgada é um artigo por pergunta.

**Limitação registrada.** Com 7 artigos, o recall@5 é quase trivial: qualquer ordenação acerta mais de 70% por acaso. Por isso as métricas que decidem são o **recall@1** e o **MRR**. O recall@5 fica por continuidade com o plano e com a rodada B9. Se a coleção do K1 passar de 20 artigos, as perguntas precisam ser revistas antes do benchmark, sem abrir o recorte cego.

**Divergência com o KN-AC08.** O critério cita recall@10, nDCG@10 e MRR@10. Com 7 artigos, o recall@10 é sempre 1. Com um artigo relevante por pergunta, o nDCG não acrescenta informação sobre o MRR. O K0 usa recall@1, recall@5 e MRR. O MRR@10 é igual ao MRR com 7 artigos. O KN-AC08 continua valendo como está para o K3, que terá corpus maior.

## Perfil da máquina

A máquina de referência é a mesma do [EXP-01](../09-Experimentos/Primeira-Fatia.md): Windows 11 Pro 10.0.26200, AMD Ryzen 9 5900X (24 threads) e 64 GB de RAM. Build `--release`, Defender ativo e máquina sem outras cargas pesadas. Sem GPU e sem modelo carregado. O relatório da rodada registra a build exata do Windows, a versão do `rustc` e a do SQLite embutido.

## Perguntas de referência

A fixture é [`knowledge/perguntas-k0.json`](../../knowledge/perguntas-k0.json), com 40 perguntas:
- 35 respondíveis, 5 por artigo, cada uma com `artigo_esperado`;
- 5 fora do escopo, com `artigo_esperado: null`, em que o certo é a abstenção;
- intenções `definicao`, `procedimento`, `interpretacao` e `fora-do-escopo`, para estratificar o resultado;
- recorte `dev` com 24 perguntas e recorte `cego` com 16: 2 por artigo e 2 fora do escopo.

As perguntas variam a forma de escrever: frase completa, termos soltos, sem acento e com sinônimos que não aparecem nas palavras-chave do artigo. As perguntas cegas estão no repositório, mas não podem ser usadas para ajustar tokenizador, pesos, limiar de abstenção nem sinônimos. Recusa de pedido nocivo é outro teste (KN-AC06) e não entra aqui.

## Procedimento

1. Construir a coleção do K1 e o índice do K2 a partir dela. Registrar o SHA-256 do manifesto.
2. Rodar as 40 perguntas pelos braços da busca, todos com a mesma normalização de consulta:
   - **referência em memória**, o controle barato do [ADR-005](../08-ADRs/ADR-005-Busca-do-Knowledge.md);
   - **SQLite FTS5** (`unicode61 remove_diacritics 2`);
   - **Tantivy**, só se o FTS5 falhar alguma meta.
3. Ajustar o limiar de abstenção só no recorte `dev`. Depois congelar a configuração e registrar o hash dela.
4. Abrir o recorte `cego` uma única vez com a configuração congelada. As metas valem nele. O `dev` é relatado ao lado.
5. Latência: 5 rodadas de cada pergunta, com cache frio (processo novo, índice reaberto) e cache quente. Medir na chamada ao `KnowledgeStore`, sem IPC do Tauri. A latência pelo Tauri é relatada como informação.
6. Tamanho: bytes do `knowledge.sqlite`, ou do diretório do índice, depois de `VACUUM`. Relatar também bytes por artigo, para extrapolar.
7. Rede: rodar com o adaptador de rede desabilitado e registrar zero solicitações externas (KN-AC01).

## Metas registradas antes da medição

| Métrica | Meta no recorte cego | Critério |
| --- | --- | --- |
| Recall@1 (respondíveis) | ≥ 0,80 | KN-AC08 |
| Recall@5 (respondíveis) | ≥ 0,95 | KN-AC08 |
| MRR (respondíveis) | ≥ 0,85 | KN-AC08 |
| Abstenção correta (fora do escopo) | ≥ 0,80 | KN-AC08 |
| Abstenção indevida (respondíveis) | ≤ 0,10 | KN-AC08 |
| Latência p95 por consulta, cache quente | ≤ 50 ms | KN-AC09 |
| Latência p95 por consulta, cache frio | ≤ 200 ms | KN-AC09 |
| Tamanho do índice da coleção K1 | ≤ 1 MiB | KN-AC09 |
| Solicitações de rede | 0 | KN-AC01 |

Com 2 perguntas cegas fora do escopo, a meta de 0,80 de abstenção correta exige acertar as duas. O valor no `dev` e no total de 5 é relatado ao lado.

**Regra de decisão.**
- O FTS5 bate todas as metas: ele fica como adaptador do K2, e a escolha é registrada no ADR-005.
- O FTS5 falha alguma meta: compara-se o Tantivy na mesma coleção e nas mesmas perguntas. Adota-se o que bater as metas com menor custo. Se nenhum bater, o K2 não fecha e o resultado vai para o ADR-005.
- As metas não mudam depois de abrir o recorte cego. Uma mudança de meta exige nova versão desta fixture e um recorte cego novo.

A execução é a rodada B9 do plano consolidado, depois da busca real do K2. Até lá, KN-AC01, KN-AC08 e KN-AC09 seguem `NOT TESTED`.

## Resultado da rodada B9 (20/11/2026)

Coleção K1 com 7 artigos (`knowledge/oficial/`, manifesto `bb6e4ee4…0e62`), índice FTS5 em `knowledge.sqlite`, build `--release` na máquina de referência, `examples/knowledge_k0.rs`. Configuração congelada antes de qualquer rodada e não ajustada: limiar do braço em memória `MIN_SCORE = 3` (herdado do protótipo) e pesos BM25 `[0, 6, 4, 2, 1]` (id, título, palavras-chave, resumo, texto); o FTS5 só se abstém quando nenhum termo casa. O `dev` rodou primeiro; o `cego` foi aberto uma vez, depois.

| Métrica (meta) | FTS5 `dev` | FTS5 `cego` | Memória `cego` |
| --- | --- | --- | --- |
| Recall@1 (≥ 0,80) | 1,00 | **0,857** | 0,857 |
| Recall@5 (≥ 0,95) | 1,00 | **1,00** | 0,929 ✗ |
| MRR (≥ 0,85) | 1,00 | **0,917** | 0,893 |
| Abstenção indevida (≤ 0,10) | 0,00 | **0,00** | 0,071 |
| Abstenção correta (≥ 0,80) | 1,00 | **0,50 ✗** | 0,50 ✗ |
| p95 quente / frio (≤ 50 / 200 ms) | — | **0,14 / 1,0 ms** | — |
| Tamanho do índice (≤ 1 MiB) | — | **60 KiB** | — |

**Decisão pela regra registrada.** O FTS5 bate todas as metas menos a abstenção correta: das 2 perguntas cegas fora do escopo, respondeu a K0-40 ("horário de funcionamento do suporte da loja de jogos") com o artigo de mods, porque "jogos" casa e a consulta junta termos com `OR` sem piso de relevância. O Tantivy não foi comparado: o defeito é a falta de limiar, não o motor, e trocar de motor não o corrige. **O K2 não fecha nesta rodada.** Erros no `cego`: FTS5 K0-04, K0-09 e K0-40; memória K0-04, K0-05 e K0-40. As metas e o recorte cego desta versão ficam como estão; o próximo passo é definir um piso de relevância (BM25 mínimo ou número mínimo de termos casados) só no `dev` e abrir um recorte cego novo, numa nova versão da fixture. A solicitação de rede não foi medida com o adaptador desligado; o código da busca não abre rede.

## Rodada B9 v2: piso de relevância (20/11/2026)

**Ordem dos passos.**
1. O cego v1, já aberto, passou ao `dev` com a origem registrada (40 perguntas).
2. As 16 perguntas do cego v2 (2 por artigo e 2 fora do escopo com vocabulário do domínio) foram commitadas antes de calibrar (`0e40861`). Viés declarado: escritas pelo mesmo agente que propôs o piso.
3. O piso, "o artigo precisa conter pelo menos 1/N dos termos da pergunta", foi escolhido só no `dev` entre 1/2, 1/3 e 1/4. No FTS5, o 1/4 acertou tudo no `dev`: recall@1 1,0 e 5/5 abstenções certas; o 1/3 perdia a K0-18 e o 1/2 perdia três. A configuração foi congelada em `d3034bb`.
4. O cego v2 foi aberto uma vez.

| Métrica (meta) | FTS5 `dev` | FTS5 `cego` v2 | Memória `cego` v2 |
| --- | --- | --- | --- |
| Recall@1 (≥ 0,80) | 1,00 | **0,929** | 0,857 |
| Recall@5 (≥ 0,95) | 1,00 | **1,00** | 1,00 |
| MRR (≥ 0,85) | 1,00 | **0,964** | 0,917 |
| Abstenção indevida (≤ 0,10) | 0,00 | **0,00** | 0,00 |
| Abstenção correta (≥ 0,80) | 1,00 | **0,50 ✗** | 0,50 ✗ |
| p95 quente / frio | — | **0,14 / 1,0 ms** | — |

**Decisão.** A recuperação melhorou em relação à v1, mas o K2 continua sem fechar. A pergunta K0-55 ("Qual o melhor mod de gráficos para o meu jogo de corrida?") usa o vocabulário do próprio domínio, e um piso lexical não separa "recomendar um mod" de "por que um mod dá falso positivo". A K0-56 (compactar fotos) foi recusada corretamente. Erros do FTS5 no cego v2: K0-41 (recall@1) e K0-55. Não houve terceira iteração, porque cada uma exigiria outro recorte cego. Caminhos possíveis, todos fora desta rodada:
- reconhecer a intenção da pergunta (pedido de recomendação ou de compra fica fora do escopo da coleção);
- abstenção pela distância semântica, no K3, hoje congelado;
- aceitar a limitação e mostrá-la na interface. É o que o selo "Prévia" faz hoje.

