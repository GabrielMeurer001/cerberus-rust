---
id: FLUXO
title: Fluxo de engenharia e skills
status: vigente
owner: engenharia
updated: 2026-11-17
---

# Fluxo de engenharia e skills

[Portal](../00-Inicio/Home.md) · [Cenários](../06-Qualidade/Cenarios-das-Skills.md) · [Templates](../99-Templates/Engenharia.md)

Uma mudança nasce como problema observável. Revise alternativas, decida, planeje uma fatia verificável, implemente, teste, revise riscos, sincronize documentação e aplique o gate. Para correções locais use objetivo, teste e evidência no mesmo registro. Para mudanças de contrato, decisão de produto, dados ou confiança, registre uma decisão ou revisão do ADR e identifique áreas dependentes.

| Skill | Acione quando | Entrega |
| --- | --- | --- |
| [cerberus-idea-review](../../.agents/skills/cerberus-idea-review/SKILL.md) | Existir ideia de feature, ferramenta ou reescrita. Inclui pesquisa comparativa. | Veredito, alternativa mínima, fontes e experimento decisivo. |
| [cerberus-planning](../../.agents/skills/cerberus-planning/SKILL.md) | Uma decisão precisar virar tarefas ou tocar arquitetura, storage ou contrato. | Plano com dependências, fronteiras, riscos, evidências e opção de reversão. |
| [cerberus-security-review](../../.agents/skills/cerberus-security-review/SKILL.md) | A mudança tratar bytes não confiáveis, isolamento, sensores, privilégios, atualizações ou privacidade. Inclui análise de binários. | Ameaças, controles e reprodução segura em fixtures. |
| [cerberus-detection-review](../../.agents/skills/cerberus-detection-review/SKILL.md) | A mudança alterar regra, motor, classificação, cobertura, dataset ou modelo. | Comparação baseline, falsos positivos, abstenção e impacto em gates. |
| [cerberus-acceptance-gate](../../.agents/skills/cerberus-acceptance-gate/SKILL.md) | Houver uma entrega para validar ou uma aprovação de fase. | Status por critério e artefatos verificáveis. |
| [cerberus-documentation](../../.agents/skills/cerberus-documentation/SKILL.md) | A mudança alterar conhecimento mantido, contratos ou navegação. | Notas e referências consistentes, trilhas e verificações. |

As dez rotinas candidatas do texto mestre formam seis skills. Pesquisa fica com revisão de ideias. Arquitetura integra planejamento. Análise binária integra segurança. Validação de ML integra detecção. A pasta `.agents/skills` segue a descoberta por repositório do Codex. Qualquer agente pode abrir os arquivos diretamente ou seguir as mesmas rubricas sem carregador nativo. Se o Obsidian ocultar a pasta `.agents`, use os caminhos da tabela no repositório. [Documentação de skills](https://developers.openai.com/codex/skills).

## Fontes e fechamento

A solicitação vigente delimita a ação. Para regras estabelecidas, consulte ADR aprovado. Contratos descrevem a interface e decisões provisórias ficam identificadas. Evidência observada tem escopo, ambiente e saída. PDF, fonte externa e hipótese ajudam a decidir. Se faltar premissa, registre o aspecto pendente, siga com as partes independentes e marque o gate conforme a causa. Nas mudanças em dados, o `DB-01` é obrigatório.
