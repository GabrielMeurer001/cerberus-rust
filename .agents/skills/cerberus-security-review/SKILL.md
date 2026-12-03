---
name: cerberus-security-review
description: Revisa parsing de binários, entradas não confiáveis, isolamento, IPC, privilégios, privacidade e atualizações do Cerberus.
---

# cerberus-security-review

Use o [modelo de ameaças](../../../docs/04-Seguranca/Modelo-de-Ameacas.md) e os contratos. Identifique entrada, confiança, ativo e efeito da falha antes do teste.

Para PRs de segurança, use a [política de revisão por risco](../../../docs/governance/PR_REVIEW_POLICY.md).

1. Em parsers, verifique identidade da entrada, limites de leitura e expansão, versão e falha parcial. Use fixtures benignas e corrupção sintética.
2. Confirme privilégios, orçamento, rede, armazenamento e autenticação da fronteira. Exija relatórios de acesso e status degradado observáveis. Separe contenção do parser de execução com virtualização.
3. Compare risco residual e eficácia dos controles. Registre reproduções seguras e critérios `SEC-01` a `SEC-03`.

Entregue tabela de risco, controle, unidade de evidência e condições de liberação. Interrompa qualquer procedimento que exija executar conteúdo desconhecido no host. Registre bloqueio quando faltar ambiente seguro ou autorização.
