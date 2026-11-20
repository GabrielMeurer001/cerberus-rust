---
id: MAPA
title: Mapa do conhecimento
status: vigente
owner: engenharia
updated: 2026-11-17
---

# Mapa do conhecimento

[Portal](Home.md) · [Glossário](Glossario.md)

| Pergunta | Fonte principal | Como fechar a questão |
| --- | --- | --- |
| Qual o escopo inicial? | [Fundamentos e requisitos](../01-Fundamentos/Analise-das-Fontes.md) | [Roadmap](../07-Planejamento/Roadmap.md) |
| O que fazer com o legado Python? | [Aprendizados](../lessons-from-legacy.md) e [plano original](../research-plan.md) | Reproduzir regressões com corpus seguro |
| Onde mora uma decisão de produto? | [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md) | `DB-01` nos [critérios](../06-Qualidade/Criterios-de-Aceite.md) |
| Como versões, cobertura e evidências chegam ao relatório? | [Contratos](../03-Arquitetura/Contratos.md) | `AR-01`, `DET-01`, `AR-04` |
| Quais formatos e motores valem experimentar? | [Tecnologias](../02-Pesquisa/Tecnologias.md) e [detecção defensiva](../02-Pesquisa/Deteccao-Defensiva.md) | `EXP-01`, `DET-02`, `DET-03` |
| O que projetos open-source já resolvem e o que vale reaproveitar? | [OSS-01](../02-Pesquisa/OSS-01-Pesquisa-Comparativa.md) | Aprovação das oportunidades propostas |
| Como avaliar um modelo? | [Protocolo de ML](../02-Pesquisa/Machine-Learning.md) | `ML-01` a `ML-03` |
| Como escolher o banco? | [Matriz crítica](../01-Fundamentos/Matriz-de-Decisoes-Iniciais.md) e [benchmark](../09-Experimentos/Benchmark-de-Persistencia.md) | `EXP-02` e `DB-02` |
| Como evoluir a biblioteca offline, os pacotes e o RAG? | [Cerberus Knowledge](../11-Knowledge/Visao-e-Requisitos.md) e [arquitetura](../11-Knowledge/Arquitetura-e-Dados.md) | [Roadmap K0–K8](../11-Knowledge/Roadmap.md) e [critérios](../11-Knowledge/Criterios-de-Aceite.md) |
| Como avaliar uma ideia ou registrar evidências? | [Fluxo de engenharia](../05-Engenharia/Fluxo-e-Skills.md) | [Templates](../99-Templates/Engenharia.md) e [cenários](../06-Qualidade/Cenarios-das-Skills.md) |

As decisões normativas ficam nos ADRs aprovados. Os contratos descrevem o comportamento em revisão. Os critérios dão o procedimento de verificação e o relatório registra somente o que foi observado.
