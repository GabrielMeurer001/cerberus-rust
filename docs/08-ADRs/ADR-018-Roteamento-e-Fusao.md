---
id: ADR-018
title: Roteamento adaptativo e fusão de evidências
status: provisorio
owner: deteccao
updated: 2026-11-19
---

# Roteamento adaptativo e fusão de evidências

[Registro](Registro.md) · [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md) · [ADR-015](ADR-015-Classificador-Estatico.md) · [ADR-017](ADR-017-Risco-Confianca-Cobertura.md) · [EXP-07](../09-Experimentos/Modelos-Externos.md) · [Modelos](../02-Pesquisa/Modelos-Especializados.md)

**Contexto.** Ferramentas profundas custam de segundos a minutos por arquivo. Rodar tudo em toda pasta de jogo é inviável. Com várias fontes de evidência, é preciso decidir como combiná-las sem somar sinais correlacionados.

**Decisão provisória.**

- **Perfis**: rápido (atual, padrão), inteligente, completo e personalizado. O perfil entra no pedido de análise (`ScanRequest`, previsto em [Contratos](../03-Arquitetura/Contratos.md)) e aparece no relatório.
- **Roteador determinístico na política em Rust.** Gatilhos do perfil inteligente: sinais de empacotamento (regra de packing, seção de entropia alta, poucos imports, DiE indicando protetor), score do ML na faixa de revisão ou abstenção, divergência entre detectores, lacuna de cobertura, formato compatível, ferramenta instalada e orçamento. Um modelo "Packed" não é usado para rotear, porque os rótulos disponíveis só cobrem maliciosos.
- **Emulação** só em perfil explícito. **Dinâmica** nunca pelo roteador: exige autorização por execução e laboratório dedicado.
- **Fusão hoje é a política**: efeito fixo por indicador, propagação do pior filho e teto do ML em `Suspicious`.
- **Meta-modelo de fusão** só com: dois ou mais detectores próprios calibrados; previsões fora da amostra na mesma população e com consistência temporal; máscara de ausência por detector; avaliação de dependência entre detectores; faixa inconclusiva. Média de probabilidades e Dempster–Shafer ficam fora, porque supõem independência. Modelos externos que viram os splits de ajuste ficam fora ([EXP-07](../09-Experimentos/Modelos-Externos.md)).
- A saída da fusão é uma `Inference` com o mesmo teto do ML, lista as evidências que a sustentaram e nunca aciona ação automática.

**Alternativas.** Rodar todas as ferramentas sempre tem custo inaceitável em pastas grandes. Um roteador aprendido exigiria rótulos de "precisa de investigação" que não existem. Votação simples conta duas vezes detectores correlacionados.

**Riscos.** Gatilhos mal calibrados escalam demais ou de menos. Mitigação: medir a taxa de escalonamento e o custo por perfil nos corpora antes de tornar o inteligente padrão.

**Verificação.** `COV-01`, `FUS-01` e `GAME-01`.

**Reavaliação.** Após H3 (roteador medido) e H6 (primeiro meta-modelo).
