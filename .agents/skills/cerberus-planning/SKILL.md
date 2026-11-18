---
name: cerberus-planning
description: Planeja uma mudança verificável no Cerberus, incluindo revisão arquitetural de contratos, persistência, concorrência e componentes.
---

# cerberus-planning

Localize requisito, ADRs e consumidores no [portal](../../../docs/00-Inicio/Home.md). Se a ideia ainda está aberta, parta de uma revisão de ideia.

Inclua a [classe de risco do PR](../../../docs/governance/PR_REVIEW_POLICY.md) ao planejar testes e revisão.

1. Mapeie impactos no domínio, contratos, permissões, storage, consumidores e compatibilidade com dados existentes.
2. Limite a primeira fatia. Ordene dependências, defina fronteiras modulares acíclicas (domínio puro, adaptadores/parsers sem I/O e orquestração) e pontos de reúso antes de criar código novo; defina entregáveis, testes, rollback e condição de interrupção.
3. Associe critérios e evidências conforme [aceite](../../../docs/06-Qualidade/Criterios-de-Aceite.md). Trate índices, migrações e concorrência pelo [ADR-001](../../../docs/08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md).

Entregue o [plano](../../../docs/99-Templates/Engenharia.md) pronto para executar. Se a fronteira ou um requisito estiver indefinido, faça a parte independente e registre o pré-requisito para a etapa afetada.
