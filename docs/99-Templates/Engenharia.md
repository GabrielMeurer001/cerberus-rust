---
id: TEMPLATES
title: Templates de engenharia
status: vigente
owner: engenharia
updated: 2026-11-17
---

# Templates de engenharia

[Fluxo](../05-Engenharia/Fluxo-e-Skills.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

## Revisão de ideia

Copie o modelo para uma nota e conecte ao requisito e à matriz.

- Proposta, requisito afetado e problema observável.
- Fonte com localização e data. Status da alegação.
- Alternativas, incluindo manter o comportamento atual. Benefício, complexidade, riscos, dependências e limite de manutenção.
- Experimento mínimo, variável comparada, corpus, métrica e resultado que encerra a hipótese.
- Parecer e condições. APROVAR, APROVAR COM RESTRIÇÕES, EXPERIMENTAR, ADIAR ou REJEITAR.

## Planejamento

- Objetivo e escopo, entradas e consumidores, contratos e ADRs.
- Fatias em ordem de dependência e entregável verificável por fatia.
- Risco, falhas possíveis, reversão e critério de interrupção.
- Matriz de critérios de aceite, execução esperada, responsável e caminhos dos artefatos.

## ADR

- Frontmatter `id`, `title`, `status`, `owner` e `updated`.
- Contexto e problema, origem, alternativas e evidências.
- Decisão e alcance, impactos, riscos, compatibilidade e controles.
- Data e condição de reavaliação. Sucessor ou antecessor quando houver.

## Evidência de aceite

| Campo | Preencher |
| --- | --- |
| Critério e revisão | ID do gate, commit ou diff e versões do contrato, engine e política |
| Origem dos dados | Corpus/seed, manifesto, licenças, SHA-256, autorização quando aplicável |
| Ambiente | Windows/build, hardware, toolchain, configuração, data e executor |
| Método | Comando reproduzível, fixture, pré-condições, hipótese e decisão de parada |
| Métrica e unidade | Contagem ou quantil, denominador, baseline, meta, IC se pertinente |
| Resultado | Observado, status, abrangência e diferença para o esperado |
| Artefatos | Link de log, JSON/CSV, trace, hash e relatório quando disponíveis |
| Limitações | Cenários faltantes, erro de execução ou pré-requisito pendente |

Anonimize dados pessoais antes de anexar logs. Vincule evidência ao gate e mantenha o resultado bruto acessível conforme a política do projeto. Um link de documentação primária sustenta uma hipótese de capacidade. Para `PASS` experimental, anexe as observações do teste.
