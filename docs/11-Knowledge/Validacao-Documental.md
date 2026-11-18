---
id: KN-VALIDACAO
title: Validação documental do Cerberus Knowledge
status: vigente
owner: qualidade
updated: 2026-11-17
---

# Validação documental do Cerberus Knowledge

[Visão](Visao-e-Requisitos.md) · [Critérios do Knowledge](Criterios-de-Aceite.md) · [Critérios gerais](../06-Qualidade/Criterios-de-Aceite.md)

Avaliação do escopo K0 de documentação, sobre a integração de fundação no commit `1d12200`. O produto e seus critérios de runtime continuam planejados.

| Verificação | Status | Evidência observada |
| --- | --- | --- |
| DOC-01 · vault | PASS | `python tools/validar_documentacao.py` analisou 37 notas, 6 skills, 41 frontmatters e 231 links locais, com zero erros. Todas as notas e skills ficaram alcançáveis a partir do portal. |
| DOC-01 · diagramas | PASS | Mermaid 11.12.3 e Chromium headless 157.0.8103.78 renderizaram 3/3 diagramas novos em SVG. Dois fluxogramas, ingestão e consulta, e uma sequência, atualização. |
| DOC-02 · navegação e estrutura | PASS | Entradas pelo README, portal e roadmap geral. Seis requisitos funcionais, cinco não funcionais, nove fases, dez critérios previstos e três ADRs provisórios registrados. |
| Runtime · KN-AC01 a KN-AC10 | NOT TESTED | Os métodos, metas e evidências esperadas estão definidos. Baselines de recuperação, recursos e segurança dependem de implementação futura. |
| Abertura no Obsidian nativo | NOT TESTED | A validação foi feita via Markdown, YAML e renderização em Chromium. |

Para repetir a checagem documental, execute o validador a partir da raiz do repositório. Para Mermaid, processe os dois blocos da arquitetura e o bloco de atualização com `mermaid.parse` e `mermaid.render` em navegador Chromium e confira a presença das entidades no SVG.
