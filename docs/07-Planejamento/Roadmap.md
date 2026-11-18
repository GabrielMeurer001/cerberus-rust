---
id: ROADMAP
title: Roadmap de engenharia
status: provisorio
owner: engenharia
updated: 2026-11-18
---

# Roadmap de engenharia

[Portal](../00-Inicio/Home.md) · [Matriz crítica](../01-Fundamentos/Matriz-de-Decisoes-Iniciais.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

Manter a trilha crítica curta. Fases opcionais podem seguir em pesquisa após seus pré-requisitos. Gate `FAIL` ou `BLOCKED` impede a liberação do escopo que dele depende.

| Fase | Objetivo e dependência | Entregável e experimento | Limite, risco e condição de avanço |
| --- | --- | --- | --- |
| F0 Fundação | Estabelecer escopo, ADRs, contratos e navegação. Base Git e estudos. | Vault, ADR-001, matriz de decisões, protocolo e relatório de validação. | Sem scanner. Avançar com `DOC-01`, `DOC-02`, `SK-01` no escopo documentado e pendências explícitas. |
| F1 Fatia de análise | Provar seleção, parser e cobertura em Windows com F0. Dividida em F1a (parser no processo, só fixtures próprias) e F1b (worker separado). | `EXP-01` [encerrado](../09-Experimentos/Primeira-Fatia.md): CLI, PE/ZIP, worker sob Job Object, JSON 0.3.0 e [ledger de avaliação](../08-ADRs/ADR-008-Ledger-de-Avaliacao.md) com baseline. | `AR-01`, `DET-01` PASS e baseline `PERF-01`. Worker em AppContainer sem acesso a disco e rede ([ADR-009](../08-ADRs/ADR-009-Contencao-do-Worker.md)); `SEC-01` PASS após [fuzzing](../09-Experimentos/Fuzzing.md); entrada desconhecida liberada para uso local pela CLI. `AR-02` sem fila nem cancelamento. |
| F2 Detecção estática | Acrescentar hash e regras testáveis após F1. **Em andamento:** lista de hashes, regras YARA-X no worker contido e `cerberus corpus init` entregues; plano mínimo completo ([ADR-004](../08-ADRs/ADR-004-Evidencia-e-Cobertura.md)). Pacote base `cerberus-base` com 0 falso positivo em 4.843 arquivos do Windows ([EXP-04](../09-Experimentos/Pacote-de-Regras.md)) e 0 ameaça em 3.157 mods, locais e do Thunderstore e do Modrinth ([EXP-05](../09-Experimentos/Corpus-de-Mods.md)); `DET-02` passa em caráter provisório. Assinatura Authenticode para PE empacotado ([ADR-012](../08-ADRs/ADR-012-Assinatura-Authenticode.md)); leitura de 7z e RAR planejada, com decisão de dependência pendente ([plano](Plano-7z-RAR.md)). | Interface de motores, pacote YARA-X candidato, corpus benigno e ablação; cada regra entra pelo `cerberus eval compare`. | Sem resposta automática ou segundo scanner obrigatório. Gate `DET-02`, `DET-03` para eficácia alegada, `SEC-02` para privacidade. |
| F3 Histórico e grafo | Reproduzir achados e relações após F1 e contrato estabelecido. [Plano da F3](Plano-F3.md). **Histórico entregue:** porta em Rust, SQLite ([ADR-011](../08-ADRs/ADR-011-Historico-em-SQLite.md)), `scan --history` e `history list/show/hash`, recuperação após queda e `eval import` para um banco de engenharia separado ([ADR-008](../08-ADRs/ADR-008-Ledger-de-Avaliacao.md)). Grafo ainda não materializado. | `EXP-02` só com SQLite: todo o orçamento cumprido ([EXP-02](../09-Experimentos/Benchmark-de-Persistencia.md)); redb/Fjall ficam fora. `DB-01` PASS no escopo da F3; `DB-02` e `AR-04` parciais. | Sem engine extra para grafo ou OLAP. `DB-01`, `DB-02`, `AR-04` e `PERF-01`. Inconsistência após falha bloqueia. |
| F4 Desktop | Tornar relatório e evidências acessíveis após F2 e contrato estável. Grafo interativo depende de F3. [Plano da F4](Plano-F4.md): paridade de contrato 0.7.0 feita; escolha do shell pendente. | GUI candidata consumindo o mesmo JSON da CLI; paridade CLI/GUI comparando os JSONs. | Sem lógica de política na UI. `AR-01`, `DET-01`, `REL-01` para UX/conformidade aplicável. |
| F5 Distribuição pública | Primeiro lançamento só pelo GitHub Releases, para quem quiser baixar, após F2/F4 e F3 se histórico for anunciado. | Binário, `SHA256SUMS`, atestação de proveniência do build, SBOM (com o UnRAR como `LicenseRef-UnRAR`), [avisos de terceiros](../../THIRD_PARTY_NOTICES.md) e notas com o escopo testado; sem instalador, certificado pago nem atualização automática por enquanto. | `SEC-01`, `SEC-02` e `REL-01` por release. `SEC-03` volta quando houver canal de atualização. Cobertura limitada aos Windows e formatos testados. |
| P1 Pesquisa ML | Medir ganho com corpus e baseline após F2; dados operacionais dependem de F3. | Manifestos e avaliação cega, shadow mode apenas após critérios iniciais. | `ML-01` a `ML-03` antes de influência no produto. Sem treino automático. |
| P2 Health e sensores | Entender cobertura real; Health de leitura independente de ML. | Matriz de APIs/builds, estados e simulação de eventos ausentes. | `WIN-01` e `SEC-02`. Sem reparo, driver ou intervenção automática no piloto. |
| P3 Isolamento avançado | Avaliar limites de contenção apenas após threat model e evidência de necessidade. | ADR próprio e demonstração de fronteira com fixtures benignas em ambiente autorizado. | Sem detonação no host. Sem liberação até revisão de risco específica e controles demonstrados. |
| P4 Cerberus Knowledge | Planejamento em F0, **congelado até a F2 entregue**. Acesso a evidências depende do contrato operacional de F3. | [Trilha K0–K8](../11-Knowledge/Roadmap.md), com coleção oficial, pesquisa offline e evolução opcional para RAG, personalização e pacotes. | [Critérios KN-AC01 a KN-AC10](../11-Knowledge/Criterios-de-Aceite.md) por fase. O scanner inicial tem ciclo de entrega próprio. |

A primeira fatia, [EXP-01](../09-Experimentos/Primeira-Fatia.md), está encerrada. A contenção do worker está no [ADR-009](../08-ADRs/ADR-009-Contencao-do-Worker.md); o [fuzzing](../09-Experimentos/Fuzzing.md) fechou `SEC-01`. A próxima frente é o corpus local e a F2. Formatos de jogos, quarentena, comportamento, modelos de bytes e serviço privilegiado exigem decisão própria com benefício e custo observados.

O [plano do chat do protótipo](Plano-Chat-do-Prototipo.md) cobre novas conversas, histórico local e fonte do campo de escrita na interface simulada. A integração com o núcleo segue os pré-requisitos de F4 e K6.
