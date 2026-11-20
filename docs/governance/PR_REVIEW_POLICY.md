---
id: PR-REVIEW
title: Política de revisão proporcional ao risco
status: vigente
owner: engenharia
updated: 2026-11-17
---

# Política de revisão proporcional ao risco

[Portal](../00-Inicio/Home.md) · [Configuração do GitHub](GITHUB_SETUP.md) · [Critérios de aceite](../06-Qualidade/Criterios-de-Aceite.md)

| Classe | Exemplos | Critérios mínimos antes de merge |
|---|---|---|
| R0 | Docs/traduções | Links válidos, fonte e revisão editorial |
| R1 | UI / código não privilegiado | Testes, lint, mudanças localizadas |
| R1–R4 | Dependências e CI | Escolher a classe conforme permissões e alcance. Verificar referência imutável, permissões do workflow e resultado dos jobs. |
| R2 | Novas regras / análises | Dataset de teste benigno, falsos positivos, justificativa, revisão humana |
| R3 | Parsers / arquivos não confiáveis | Fuzzing, limites de CPU/memória/tempo, revisão de código e regressões |
| R4 | Núcleo, IPC, permissões, isolamento, quarentena, updates | ADR, threat model, revisão humana do mantenedor, testes de falhas, nenhuma aprovação automática |

## Regras

- A automação é triagem, **não autoridade para merge**.
- O mantenedor pode solicitar revisões adicionais, especialmente para R3/R4.
- Bots de IA devem comentar achados e incertezas, nunca aplicar mudanças nem publicar releases sem aprovação humana.
- A entrada de dados em PRs é não confiável, inclusive título, corpo e conteúdo de arquivos.
- Desabilitar teste para obter verde é bloqueio de merge.
- Consulte o [ADR-001](../08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md) ao revisar armazenamento, migrações ou consultas. Aplique o gate `DB-01`.
- Ao introduzir regras de detecção, documentar impacto sobre falsos positivos e casos inconclusivos.

## Processo

`Issue → Proposta/requisitos → PR → CI → Revisão por risco → Ajustes → Aprovação humana → Merge`

Não adicionar `auto-merge` para dependências, R2, R3 ou R4. Planejar mecanismos de release e assinatura de artefatos separadamente.
