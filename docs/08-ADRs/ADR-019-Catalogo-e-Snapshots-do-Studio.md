---
id: ADR-019
title: Catálogo local e snapshots do Studio
status: planejado
owner: arquitetura
updated: 2026-11-20
---

# Catálogo local e snapshots do Studio

[Registro](Registro.md) · [Dossiê Studio](../12-Studio/Studio.md) · [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md)

**Estado.** Proposta para revisão pelo mantenedor antes da fatia de persistência. Revisada em 20/11/2026 com as decisões separadas para aprovação (D3).

**Problema.** Versão da política e lista de motores observados permitem explicar parte de uma análise histórica. Falta identificar o conjunto de regras, ferramentas, modelos e limites resolvidos no início, inclusive quando o usuário já mudou seu perfil.

**Decisão proposta.** O domínio Rust resolve revisões imutáveis, valida compatibilidade e fixa um snapshot por análise. Um catálogo SQLite local registra identidades, referências e auditoria. Políticas e artefatos ficam em arquivos verificados. A ativação usa revisão esperada. O relatório referencia o snapshot e conserva as observações reais por estágio. O Lab fornece resultados concluídos por intercâmbio declarativo.

**Alternativas consideradas.** Um arquivo de preferências mutável perde o estado anterior após edição. Incluir os artefatos completos em cada relatório duplica modelos e dificulta exportação conforme licença. Usar o banco do Lab como catálogo acopla a distribuição do desktop ao ambiente de pesquisa.

## Decisões para aprovação do mantenedor (revisão de 20/11/2026)

Esta revisão separa a proposta em decisões que podem ser aprovadas uma a uma (D3 do plano consolidado). Cada linha remete ao trecho do dossiê que já a descreve. Aprovar não implementa nada. A persistência do Studio só começa depois do D3.

| # | Decisão | O que muda e por quê | Onde já está descrito |
| --- | --- | --- | --- |
| 1 | **`studio.sqlite` separado** do `historico.sqlite`, do `ledger.sqlite` e do `sentinel.sqlite` | Banco próprio com marcador de identidade, como o Sentinel ([ADR-020](ADR-020-Sentinel-Telemetria-e-Fronteiras.md)), recusando mistura com outro banco. Guarda identidades, revisões, referências, ponteiro ativo, snapshots e auditoria. Tabelas `STRICT` e só integridade estrutural; autorização, compatibilidade, retenção e validade ficam em Rust ([ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md), `DB-01`). | [Arquitetura do Studio](../12-Studio/Arquitetura.md) |
| 2 | **Revisões imutáveis** | Editar um perfil, regra ou política cria uma revisão nova; nenhuma é sobrescrita. A mesma identidade e revisão com digest diferente é recusada. Reimportar os mesmos bytes é idempotente. Restaurar padrões também cria revisão nova. | [Arquitetura do Studio](../12-Studio/Arquitetura.md) |
| 3 | **Snapshot por análise no `ScanReport`, contrato 0.12.0** | No início de cada análise, o Rust fixa um snapshot imutável: versões, hashes, regras, orçamentos, política e executor efetivos. O relatório ganha uma referência **opcional** ao snapshot, de forma aditiva. A versão 0.12.0 vem depois da 0.11.0, que a A2 do plano consolidado introduz com `profile` e `duration_ms`. Relatórios antigos continuam abrindo sem snapshot, e nunca se atribui ao passado o perfil ativo hoje. | [Contratos do Studio](../12-Studio/Contratos.md) · [Entrega](../12-Studio/Entrega.md) · [Contratos](../03-Arquitetura/Contratos.md) |
| 4 | **Ativação por revisão esperada** | O usuário ativa um perfil informando a revisão que viu. Se outro escritor mudou o ponteiro antes, a ativação é recusada, o estado é relido e o diff é reapresentado. Duas ativações com a mesma revisão esperada: só uma vence. | [Arquitetura do Studio](../12-Studio/Arquitetura.md) · [Entrega](../12-Studio/Entrega.md) |
| 5 | **Lab só por intercâmbio declarativo** | O desktop recebe do `lab/` apenas exportações concluídas (manifesto e artefatos), validadas na importação. Nenhum Python roda no desktop, e o banco do Lab não vira catálogo. | [Arquitetura do Studio](../12-Studio/Arquitetura.md) · [ADR-015](ADR-015-Classificador-Estatico.md) |
| 6 | **Artefatos em arquivos verificados por SHA-256** | Modelos, pacotes de regras e políticas ficam em arquivos imutáveis, publicados antes do commit das referências. O banco guarda só digest e proveniência. Antes de cada uso, o Rust confere o SHA-256. Uma queda antes do commit deixa órfãos, que são reconciliados. | [Arquitetura do Studio](../12-Studio/Arquitetura.md) · [Modelo de ameaças](../04-Seguranca/Modelo-de-Ameacas.md) |
| 7 | **Backup pelo módulo comum `src/store/backup.rs`** | O backup e o restore do `studio.sqlite` reaproveitam o módulo da A1 do plano consolidado: `VACUUM INTO`, verificação de integridade, SHA-256 ao lado, recusa de banco alheio e troca atômica. O módulo está em criação e ainda não existe neste repositório. | plano consolidado, item A1 |

**Divergência registrada (decisão 7).** A [Arquitetura do Studio](../12-Studio/Arquitetura.md) define o backup consistente como a imagem do catálogo **mais** todos os artefatos alcançáveis da revisão. O módulo da A1 cobre só bancos SQLite. Para fechar o backup do Studio, falta um passo próprio: enumerar os artefatos por digest a partir do catálogo, copiá-los e conferir os hashes na restauração. Resolver antes da fatia de persistência, ampliando a A1 ou com um passo do Studio sobre ela.

**Consequências e verificação.** A resolução passa a ter custo de disco, retenção e recuperação coordenada entre arquivos e SQLite. Medir esse custo e demonstrar paridade memória/SQLite, recuperação após queda, restauração de backup, leitura legada e perfil rápido equivalente. Reavaliar a escolha se o catálogo falhar em DB-01 ou impedir abertura independente dos relatórios. [Migração e critérios de promoção](../12-Studio/Entrega.md).
