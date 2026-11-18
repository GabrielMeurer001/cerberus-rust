---
id: ROADMAP
title: Roadmap de engenharia
status: provisorio
owner: engenharia
updated: 2026-11-17
---

# Roadmap de engenharia

[Portal](../00-Inicio/Home.md) · [Matriz crítica](../01-Fundamentos/Matriz-de-Decisoes-Iniciais.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

Manter a trilha crítica curta. Fases opcionais podem seguir em pesquisa após seus pré-requisitos. Gate `FAIL` ou `BLOCKED` impede a liberação do escopo que dele depende.

| Fase | Objetivo e dependência | Entregável e experimento | Limite, risco e condição de avanço |
| --- | --- | --- | --- |
| F0 Fundação | Estabelecer escopo, ADRs, contratos e navegação. Base Git e estudos. | Vault, ADR-001, matriz de decisões, protocolo e relatório de validação. | Sem scanner. Avançar com `DOC-01`, `DOC-02`, `SK-01` no escopo documentado e pendências explícitas. |
| F1 Fatia de análise | Provar seleção, parser e cobertura em Windows com F0. | `EXP-01`: CLI, PE/ZIP, fixtures benignas, JSON e isolamento medido. | Formatos e casos limitados. Travamento silencioso ou escape de escopo bloqueiam entrada desconhecida. Exigir `AR-01`, `AR-02`, `DET-01`, `SEC-01`, baseline `PERF-01`. |
| F2 Detecção estática | Acrescentar hash e regras testáveis após F1. | Interface de motores, pacote YARA-X candidato, corpus benigno e ablação. | Sem resposta automática ou segundo scanner obrigatório. Gate `DET-02`, `DET-03` para eficácia alegada, `SEC-02` para privacidade. |
| F3 Histórico e grafo | Reproduzir achados e relações após F1 e contrato estabelecido. | `EXP-02`, adaptador selecionado, replay, projeção e consulta local. | Sem engine extra para grafo ou OLAP. `DB-01`, `DB-02`, `AR-04` e `PERF-01`. Inconsistência após falha bloqueia. |
| F4 Desktop | Tornar relatório e evidências acessíveis após F2 e contrato estável. Grafo interativo depende de F3. | GUI candidata, paridade CLI/GUI e navegação de achados acessível. | Sem lógica de política na UI. `AR-01`, `DET-01`, `REL-01` para UX/conformidade aplicável. |
| F5 Distribuição pública | Atender ao primeiro lançamento com CLI e GUI após F2/F4 e F3 se histórico for anunciado. | Instalador, cadeia de atualização, SBOM, suporte e testes offline. | `SEC-01` a `SEC-03` e `REL-01` por release. Cobertura limitada aos Windows e formatos testados. |
| P1 Pesquisa ML | Medir ganho com corpus e baseline após F2; dados operacionais dependem de F3. | Manifestos e avaliação cega, shadow mode apenas após critérios iniciais. | `ML-01` a `ML-03` antes de influência no produto. Sem treino automático. |
| P2 Health e sensores | Entender cobertura real; Health de leitura independente de ML. | Matriz de APIs/builds, estados e simulação de eventos ausentes. | `WIN-01` e `SEC-02`. Sem reparo, driver ou intervenção automática no piloto. |
| P3 Isolamento avançado | Avaliar limites de contenção apenas após threat model e evidência de necessidade. | ADR próprio e demonstração de fronteira com fixtures benignas em ambiente autorizado. | Sem detonação no host. Sem liberação até revisão de risco específica e controles demonstrados. |
| P4 Cerberus Knowledge | Planejamento em F0. Implementação após consolidação do núcleo. Acesso a evidências depende do contrato operacional de F3. | [Trilha K0–K8](../11-Knowledge/Roadmap.md), com coleção oficial, pesquisa offline e evolução opcional para RAG, personalização e pacotes. | [Critérios KN-AC01 a KN-AC10](../11-Knowledge/Criterios-de-Aceite.md) por fase. O scanner inicial tem ciclo de entrega próprio. |

A primeira tarefa executável está descrita em [EXP-01](../09-Experimentos/Primeira-Fatia.md). Formatos de jogos, quarentena, comportamento, modelos de bytes e serviço privilegiado exigem decisão própria com benefício e custo observados.
