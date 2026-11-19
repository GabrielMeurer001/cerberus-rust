---
id: ADR-019
title: Catálogo local e snapshots do Studio
status: planejado
owner: arquitetura
updated: 2026-11-19
---

# Catálogo local e snapshots do Studio

[Registro](Registro.md) · [Dossiê Studio](../12-Studio/Studio.md) · [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md)

**Estado.** Proposta para revisão pelo mantenedor antes da fatia de persistência.

**Problema.** Versão da política e lista de motores observados permitem explicar parte de uma análise histórica. Falta identificar o conjunto de regras, ferramentas, modelos e limites resolvidos no início, inclusive quando o usuário já mudou seu perfil.

**Decisão proposta.** O domínio Rust resolve revisões imutáveis, valida compatibilidade e fixa um snapshot por análise. Um catálogo SQLite local registra identidades, referências e auditoria. Políticas e artefatos ficam em arquivos verificados. A ativação usa revisão esperada. O relatório referencia o snapshot e conserva as observações reais por estágio. O Lab fornece resultados concluídos por intercâmbio declarativo.

**Alternativas consideradas.** Um arquivo de preferências mutável perde o estado anterior após edição. Incluir os artefatos completos em cada relatório duplica modelos e dificulta exportação conforme licença. Usar o banco do Lab como catálogo acopla a distribuição do desktop ao ambiente de pesquisa.

**Consequências e verificação.** A resolução passa a ter custo de disco, retenção e recuperação coordenada entre arquivos e SQLite. Medir esse custo e demonstrar paridade memória/SQLite, recuperação após queda, restauração de backup, leitura legada e perfil rápido equivalente. Reavaliar a escolha se o catálogo falhar em DB-01 ou impedir abertura independente dos relatórios. [Migração e critérios de promoção](../12-Studio/Entrega.md).
