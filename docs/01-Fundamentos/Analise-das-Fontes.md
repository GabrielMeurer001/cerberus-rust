---
id: FONTES
title: Análise das fontes
status: vigente
owner: pesquisa
updated: 2026-11-17
---

# Análise das fontes

[Portal](../00-Inicio/Home.md) · [Matriz crítica](Matriz-de-Decisoes-Iniciais.md)

## Inventário e autoridade

| Referência | Material | Identificação |
| --- | --- | --- |
| Integrado | CERBERUS_DOCUMENTACAO_INTEGRADA_V02.pdf. Volume I nas pp. 1–28, Volume II nas pp. 29–46. | SHA-256 `6f999493248ef9a9b8bf5dc4eddf523bbb85267ffcb243498219e7b9d0256e06` |
| Adendo | CERBERUS_ADENDO_BINARIOS_ML_STORAGE.pdf. Volume II v0.2, 18 páginas. | SHA-256 `1544933698ff20e685462ec635ad5e60241e638379ff77e95bb8f39edb761635` |
| Repositório | [README](../../README.md), [pesquisa inicial](../research-plan.md) e [aprendizados](../lessons-from-legacy.md), base Git `ce45116`. | Escopo atual e regressões candidatas. As referências privadas do legado foram preservadas como recebidas. |
| Solicitação | Revisão crítica, métricas com evidências, documentação navegável e regra definitiva para persistência. | O [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md) aplica o pedido. O texto mestre colado orientou a estrutura da fundação. |

Foram extraídas 64 páginas e inspecionados os quatro diagramas distintos. As 18 páginas do Adendo têm texto extraído idêntico às pp. 29–46 do Integrado, página a página. O diagrama do Adendo p. 4 também aparece no Integrado p. 32. As referências ao Adendo adotam sua própria paginação. As recomendações e ordens de implementação dos PDFs são material de análise.

## Requisitos de trabalho

| ID | Requisito | Origem e verificação |
| --- | --- | --- |
| R-01 | Análise local, estática, sob demanda de arquivo ou pasta no Windows, começando por PE e ZIP em experimento. | README, Integrado pp. 3–7, Adendo pp. 3–8. `EXP-01`, `SEC-01`. |
| R-02 | Relatório com evidência, identidade, origem, versão, escopo, limitações e justificativa. | Integrado pp. 4, 8–10, 16 e Adendo pp. 9–12. `AR-01`, `DET-01`. |
| R-03 | Preservar disponibilidade, limites, cancelamento e menor privilégio. | Integrado pp. 6–7, 16, 19–23 e Adendo pp. 8, 15–16. `AR-02`, `SEC-01`. |
| R-04 | Preservar histórico e relações reproduzíveis quando persistência entrar. | Integrado pp. 9–10 e Adendo pp. 12–16. `AR-04`, `DB-02`. |
| R-05 | Regras de negócio no domínio e nos casos de uso Rust. Persistência com integridade estrutural, round-trip e migração. | Pedido explícito. `DB-01`. |
| R-06 | Processamento local por padrão, minimização e integridade de releases, regras e futuros modelos. | Integrado pp. 3–5, 20–23 e Adendo pp. 13–16. `SEC-02`, `SEC-03`. |
| R-07 | Qualificar precisão e cobertura em corpus com rótulos independentes. ML depende de ganho verificável. | Integrado pp. 17, 23 e Adendo pp. 9–12. `DET-02`, `DET-03`, `ML-01` a `ML-03`. |
| R-08 | Qualificar componentes divulgados por sistema, formato, volume e limitações observadas. | Integrado pp. 18–25 e Adendo pp. 14–17. `PERF-01`, `WIN-01`, `REL-01`. |
| R-09 | Um agente que chega pelo README encontra decisões, arquitetura, critérios e trilha de evidência. | Pedido explícito. `DOC-01`, `DOC-02`, `SK-01`. |

A CLI é a primeira fatia de engenharia. O primeiro lançamento funcional descrito no README também contempla uma GUI. O [roadmap](../07-Planejamento/Roadmap.md) mantém essa etapa.

## Leitura por bloco e divergências

| Páginas | Propostas e lacunas |
| --- | --- |
| Integrado 1–8 | Plataforma, scanner, autoridade de política, orquestrador, processos e filas. O plano introduz scanner, Health e grafo cedo. A primeira fatia concentra esforço no relatório de arquivos com cobertura verificável. |
| Integrado 8–10 e Adendo 15 | Grafo temporal e deltas numerados. Integrado p. 6 mostra commit antes do grafo. O desenho do Adendo bifurca após a correlação. Para eventos duráveis, o consumidor só observa dados confirmados. Os 5–10 Hz são hipótese de apresentação. |
| Integrado 10–17 e Adendo 5–12 | Taxonomia, sinais estáticos, motores, contratos, formatos e ML. Integrado sugere testar LIEF cedo. Adendo propõe goblin inicial e LIEF adicional. Medir diferença útil antes de adotar dois parsers. Unificar os pseudocontratos e a semântica de cobertura. |
| Integrado 17–21 e Adendo 15–16 | Telemetria, Health, sandbox e quarentena. Job Objects gerenciam recursos. Contenção do parser e virtualização têm papéis distintos. Quarentena exige recuperação entre arquivo e banco. |
| Integrado 22–28 | Workspace amplo, release, M0–M6, ADRs, bibliografia e perguntas de benchmark. Usar a lista como inventário de responsabilidades. Testar fronteiras antes de aceitar entrada desconhecida. |
| Adendo 1–4 e 6–8 | Leitura seletiva, pacotes de jogos, exemplo de 18 GB. O Adendo recomenda priorizar ZIP/7z/PE e cita Unreal no primeiro demonstrador (p. 17). PAK depende de demanda e fixtures autorizadas. Os números do exemplo de 18 GB são ilustrativos. |
| Adendo 9–14 | Modelo tabular, modelos de bytes, composição por pacote, feedback e armazenamento. SQLite no Integrado versus redb provisório no Adendo. A engine precisa de teste comparável. |
| Adendo 15–18 | Streaming, isolamento, casos de teste e fases P0–P7. O Adendo coloca ML antes da escolha de storage. Histórico mínimo e replay entram antes de experimentos que consumam dados operacionais. |

**Fato documentado** registra o que a fonte sustenta. **Evidência experimental** exige observação, método e artefato. **Hipótese** descreve benefício a medir. **Decisão provisória** delimita o teste. **Decisão aprovada** exige autoridade e registro. Os documentos de [tecnologias](../02-Pesquisa/Tecnologias.md) e [ML](../02-Pesquisa/Machine-Learning.md) registram consulta primária. O [relatório de validação](../06-Qualidade/Relatorio-de-Validacao-Inicial.md) registra a evidência produzida nesta entrega.
