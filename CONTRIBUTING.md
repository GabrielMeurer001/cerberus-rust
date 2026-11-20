# Contribuindo com o Cerberus

Obrigado por ajudar a criar um projeto de segurança aberto e verificável.

1. Antes de mudanças grandes, abra uma **Proposal** com problema real, alternativas, riscos e critério de aceite.
2. Para mudanças estruturais, faça referência ao ADR e à issue correspondente.
3. Mantenha o PR pequeno e explique testes executados; **não invente resultados**.
4. Regras de detecção devem incluir casos benignos, falsos positivos e justificativa técnica.
5. Parsers exigem limites de recursos, tratamento de entradas inválidas e plano de fuzzing.
6. Mudanças em quarentena, privilégios, IPC e updates exigem revisão humana especializada.
7. Nunca envie malware real, cracks, tokens, senhas, dados de usuários ou amostras protegidas por direitos autorais sem autorização.
8. Não execute código de PR desconhecido na máquina pessoal; use as verificações isoladas do GitHub.
9. PR verde não significa aprovação automática. O maintainer decide se o risco residual é aceitável.
10. Use o `target/` padrão de cada workspace (raiz, `frontend/src-tauri`, `fuzz`). Não crie `--target-dir` extra para verificações pontuais. Quando terminar, apague-o ou rode `cargo clean`. Para liberar espaço, rode `cargo clean` em cada workspace.

Consulte a [política de revisão por risco](docs/governance/PR_REVIEW_POLICY.md) e a [política de segurança](SECURITY.md).
