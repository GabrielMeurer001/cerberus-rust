---
id: VALIDACAO
title: Relatório de validação inicial
status: vigente
owner: qualidade
updated: 2026-11-17
---

# Relatório de validação inicial

[Portal](../00-Inicio/Home.md) · [Critérios](Criterios-de-Aceite.md) · [Cenários](Cenarios-das-Skills.md)

Avaliação do pacote documental de 17/11/2026 sobre a base Git `ce45116`. As verificações abaixo aplicam-se ao estado dos artefatos da fundação. Consulte a matriz para metas de implementação futura.

## Registro de verificações

| Verificação | Status | Evidência observada e recorte |
| --- | --- | --- |
| Leitura dos anexos | PASS | pypdf extraiu texto de 46/46 páginas do Integrado e 18/18 do Adendo. As 18 páginas do Adendo coincidem com o texto das pp. 29–46 do Integrado. Quatro diagramas distintos foram lidos nas imagens do PDF. [Hashes e páginas](../01-Fundamentos/Analise-das-Fontes.md). |
| DOC-01 · estrutura e links | PASS | Python 3.13.14 e PyYAML 6.0.3. 26/26 notas e 6/6 skills alcançáveis na árvore Markdown. 30/30 frontmatters analisados, 151/151 links locais resolvidos e zero erros. Os 2 arquivos legados foram preservados com o formato original. |
| DOC-01 · controle negativo | PASS | Em cópia descartável da estrutura, o verificador sinalizou 3/3 alterações, cada uma aplicada separadamente. Link para arquivo ausente, YAML malformado e ID repetido. |
| DOC-01 · Mermaid | PASS | Em Chromium headless 157.0.8103.78, Mermaid 11.12.3 analisou e gerou SVG para 6/6 diagramas. Quatro fluxogramas e duas sequências, todos com entidades no SVG. |
| DOC-02 · navegação | PASS | Seis trilhas verificadas a partir de README ou AGENTS, com 14 transições explícitas. Destinos de escopo, regra e aceite de persistência, arquitetura e contratos, riscos, evidências e prontidão da primeira fatia. |
| SK-01 · skills locais | PASS | Validador do Skill Creator aceitou 6/6 skills. Codex CLI 0.169.0, método `skills/list` do app-server com `forceReload`, encontrou as 6/6 no caminho esperado e habilitadas, com zero erros de skill no repositório. |
| Consistência documental | PASS | Revisão de requisitos, matriz, ADRs, contratos, fluxos e roadmap. Confrontadas as divergências sobre engine, publicação de grafo, isolamento e ordem de adoção de ML. ADR-001 é vigente, a escolha de engine é provisória e as lacunas de cobertura são preservadas nos contratos. |
| SK-02 · comportamento em sessões limpas | NOT TESTED | Oito cenários e rubricas estão especificados. Validação estrutural e descoberta foram executadas. As respostas em sessões independentes ainda precisam ser medidas. |
| Obsidian · aplicativo nativo | NOT TESTED | Navegação validada como árvore Markdown e diagramas renderizados em Chromium. A abertura e a renderização no aplicativo nativo do Obsidian ficaram sem ensaio. |
| DB-01 · conformidade de runtime | NOT TESTED | A regra, exemplos, inspeção de schema e teste de paridade estão definidos. O repositório ainda não tem persistência executável. |
| Produto e desempenho | NOT TESTED | Nenhuma medição de scanner, latência, isolamento de processo, detecção, replay ou engine nesta entrega. Os ensaios `EXP-01` e `EXP-02` estabelecerão baselines. |
| Eficácia, ML, sensores e release | BLOCKED | Dependem de corpus, implementação ou artefatos específicos indicados nos gates. As metas e a documentação primária não substituem evidência experimental. |

As fontes públicas selecionadas foram consultadas e vinculadas às alegações correspondentes. Compatibilidade de versões, direitos de distribuição por artefato e referências privadas históricas não foram validados nesta rodada. [Pesquisa técnica](../02-Pesquisa/Tecnologias.md) · [ML](../02-Pesquisa/Machine-Learning.md).

## Reproduzir

A partir da raiz do repositório, com Python 3 e PyYAML instalados, execute `python tools/validar_documentacao.py`. O verificador cobre o formato de links locais sem fragmentos usado no vault, frontmatter, IDs únicos e alcance pelo portal. Renderização Mermaid e descoberta de skills têm verificações próprias.

```text
notas=26
skills=6
frontmatters=30
links_locais=151
notas_alcancaveis=26
skills_alcancaveis=6
blocos_mermaid=6
erros=0
```

Para reproduzir a renderização, extraia os seis blocos Mermaid da página de arquitetura, rode `mermaid.parse` e `mermaid.render` em Chromium e inspecione o SVG de cada bloco. Os tipos observados em ordem foram `flowchart-v2`, `flowchart-v2`, `flowchart-v2`, `sequence`, `sequence` e `flowchart-v2`. Para reproduzir a descoberta da CLI, abra `codex app-server --stdio`, envie `initialize` com dados do cliente, `initialized` e `skills/list` com `cwds` contendo a raiz absoluta e `forceReload: true`. Cada caminho descoberto deve terminar no `SKILL.md` da pasta esperada em `.agents/skills`.
