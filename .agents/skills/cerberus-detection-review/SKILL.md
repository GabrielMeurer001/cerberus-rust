---
name: cerberus-detection-review
description: Avalia motores, indicadores, falsos positivos, escopo de cobertura, datasets e machine learning no Cerberus.
---

# cerberus-detection-review

Consulte [evidência e cobertura](../../../docs/08-ADRs/ADR-004-Evidencia-e-Cobertura.md) e, para modelos, [protocolo ML](../../../docs/02-Pesquisa/Machine-Learning.md).

1. Registre indicador observado, fonte, versão, escopo, falsos positivos plausíveis e qualidade da corroboração. Trate confiança estatística, severidade e cobertura separadamente.
2. Compare com baseline em corpus autorizado, manifesto versionado e rótulos independentes. Use casos benignos difíceis e critérios `DET-01` a `DET-03`. Sinalize abstenção e limites.
3. Em ML, exija splits temporais/agrupados, auditoria de leakage, calibração, ablação e comparação ao mesmo FPR. Feedback de usuário é contestação.
4. Entregue resultado, evidência e decisão de release. Resultado de ML individual nunca autoriza remoção.

Registre eficácia como pendente quando o corpus ou a avaliação não cobrirem a alegação. Use artefatos inofensivos para testar a semântica e a pipeline.
