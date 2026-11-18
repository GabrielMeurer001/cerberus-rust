---
name: cerberus-acceptance-gate
description: Verifica se uma entrega ou fase do Cerberus cumpre critérios de aceite com evidências reproduzíveis.
---

# cerberus-acceptance-gate

Consulte os [critérios](../../../docs/06-Qualidade/Criterios-de-Aceite.md), escopo e [template](../../../docs/99-Templates/Engenharia.md).

Para PRs, aplique a [política de revisão por risco](../../../docs/governance/PR_REVIEW_POLICY.md). Distinga sucesso do preflight de execução de testes Rust.

1. Identifique revisão, ambiente, unidade, meta, teste e artefato para cada gate aplicável. Execute o que estiver no escopo e confronte a saída com a meta.
2. Para `DB-01`, inspecione migrations, SQL real, consultas e estado do schema. Procure semântica de produto em filtros e escritas, e verifique paridade entre adaptadores.
3. Registre `PASS`, `FAIL`, `BLOCKED` ou `NOT TESTED`, com justificativa e links. Um gate bloqueante que não tem PASS não autoriza liberar o componente.

Interrompa a aprovação quando falha ou pré-requisito impedir comprovação. Continue testes independentes que possam produzir evidência segura.
