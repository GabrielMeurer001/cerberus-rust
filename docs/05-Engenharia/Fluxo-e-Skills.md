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
| [cerberus-rust-implementation](../../.agents/skills/cerberus-rust-implementation/SKILL.md) | Uma fatia planejada ou correção local precisar de código Rust. | Diff com testes, fixtures sintéticas, limites de leitura e saída real de fmt, clippy e test. |
| [cerberus-test-design](../../.agents/skills/cerberus-test-design/SKILL.md) | Um teste Rust ou caso de corpus for criado, renomeado ou alterado. | Linha no [catálogo](../06-Qualidade/Catalogo-de-Testes.md), caso novo em teste existente quando o propósito já existe e saída real de `cargo test`. |
| [cerberus-frontend](../../.agents/skills/cerberus-frontend/SKILL.md) | Houver criação ou alteração de código, layout, estilos, animações ou testes no frontend (`frontend/`). | Código modular sem regra de negócio na UI, design tokens, acessibilidade WCAG, movimento reduzido e saída real de lint, test, build e E2E. |
| [cerberus-acceptance-gate](../../.agents/skills/cerberus-acceptance-gate/SKILL.md) | Houver uma entrega para validar ou uma aprovação de fase. | Status por critério e artefatos verificáveis. |
| [cerberus-documentation](../../.agents/skills/cerberus-documentation/SKILL.md) | A mudança alterar conhecimento mantido, contratos ou navegação. | Notas e referências consistentes, trilhas e verificações. |

As dez rotinas candidatas do texto mestre formam seis skills; a implementação Rust ganhou a sétima ao chegar a F1, o desenho de testes a oitava e o frontend a nona ao iniciar o protótipo web. Pesquisa fica com revisão de ideias. Arquitetura integra planejamento. Análise binária integra segurança. Validação de ML integra detecção. A pasta `.agents/skills` segue a descoberta por repositório do Codex. Qualquer agente pode abrir os arquivos diretamente ou seguir as mesmas rubricas sem carregador nativo. Se o Obsidian ocultar a pasta `.agents`, use os caminhos da tabela no repositório. [Documentação de skills](https://developers.openai.com/codex/skills).

O Claude Code descobre skills em `.claude/skills`. Cada pasta ali é um adaptador fino: descrição orientada a gatilho e instrução para seguir o `SKILL.md` canônico em `.agents/skills`. Altere o conteúdo somente na fonte canônica. O `CLAUDE.md` da raiz importa o `AGENTS.md`.

## Fontes e fechamento

A solicitação vigente delimita a ação. Para regras estabelecidas, consulte ADR aprovado. Contratos descrevem a interface e decisões provisórias ficam identificadas. Evidência observada tem escopo, ambiente e saída. PDF, fonte externa e hipótese ajudam a decidir. Se faltar premissa, registre o aspecto pendente, siga com as partes independentes e marque o gate conforme a causa. Nas mudanças em dados, o `DB-01` é obrigatório.
