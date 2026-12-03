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
- **Roteador determinístico na política em Rust.** Gatilhos do perfil inteligente: sinais de empacotamento (regra de packing, seção de entropia alta, poucos imports), score do ML, lacuna de cobertura, formato compatível, ferramenta instalada e orçamento. A lista final, medida, está em **Implementação**; a abstenção do ML saiu e a divergência entre detectores espera um segundo detector além das regras. Um modelo "Packed" não é usado para rotear, porque os rótulos disponíveis só cobrem maliciosos.
- **Emulação** só em perfil explícito. **Dinâmica** nunca pelo roteador: exige autorização por execução e laboratório dedicado.
- **Fusão hoje é a política**: efeito fixo por indicador, propagação do pior filho e teto do ML em `Suspicious`.
- **Meta-modelo de fusão** só com: dois ou mais detectores próprios calibrados; previsões fora da amostra na mesma população e com consistência temporal; máscara de ausência por detector; avaliação de dependência entre detectores; faixa inconclusiva. Média de probabilidades e Dempster–Shafer ficam fora, porque supõem independência. Modelos externos que viram os splits de ajuste ficam fora ([EXP-07](../09-Experimentos/Modelos-Externos.md)).
- A saída da fusão é uma `Inference` com o mesmo teto do ML, lista as evidências que a sustentaram e nunca aciona ação automática.

**Alternativas.** Rodar todas as ferramentas sempre tem custo inaceitável em pastas grandes. Um roteador aprendido exigiria rótulos de "precisa de investigação" que não existem. Votação simples conta duas vezes detectores correlacionados.

**Implementação (H3, 19/11/2026).** `scan --profile rapido|inteligente|completo|personalizado`, com `--tools` no personalizado. O roteador é `deep_analysis_trigger` em `src/domain/policy.rs` (política 0.6.0) e roda depois do ML, para usar o score. Gatilhos finais, nesta ordem: regra de empacotamento no objeto; classificador acima do limiar; classificador na faixa de revisão do manifesto (H4, [ADR-015](ADR-015-Classificador-Estatico.md)); seção executável com entropia acima de 7,2 bits/byte, seção gravável e executável ou entrada fora das seções; até 2 funções importadas em PE nativo (não .NET); leitura incompleta. O perfil inteligente aprofunda no máximo 100 arquivos por análise (`ToolSet::max_routed`); acima disso a etapa fica `budget_exceeded`. Antes de entregar à ferramenta, o núcleo relê o arquivo e confere o SHA-256: conteúdo diferente vira `failed`, arquivo acima do orçamento de leitura vira `budget_exceeded`.

**Medição.** Com o DiE e o G1:

| Conjunto | Aprofundados | Custo |
| --- | --- | --- |
| 60 executáveis do Windows (30 de 64 e 30 de 32 bits), primeira versão dos gatilhos | 32: 28 por abstenção do classificador (todo PE32), 4 por entropia alta em `.rsrc` | 49 s, contra 52 s do completo |
| Os mesmos 60, gatilhos ajustados | 0 | 4 s, igual ao rápido |
| 29 executáveis dos downloads oficiais do EXP-09 | os 5 *stubs* do Heroic que o G1 marca acima do limiar, mais 4 arquivos acima de 64 MiB (`budget_exceeded`) | o DiE identificou PyInstaller em 3 dos 5 |

Com os dois modelos calibrados (H4), o perfil inteligente aprofundou 11 dos 89 arquivos dos downloads do EXP-09 e dos 60 do Windows: 6 acima do limiar e 5 na faixa de revisão. Outros 4 ficaram `budget_exceeded` por tamanho.

Duas mudanças saíram da medição. A abstenção do classificador deixou de ser gatilho, porque no Windows ela significa só "PE de 32 bits" e tornava o perfil inteligente tão caro quanto o completo. A entropia alta passou a contar só em seção executável, porque em `.rsrc` é o normal de ícones comprimidos. A anomalia continua no relatório como contexto. Em nenhum conjunto a avaliação mudou entre perfis.

**Riscos.** Gatilhos mal calibrados escalam demais ou de menos. A medição acima cobre poucos arquivos. Medir a taxa de escalonamento no Gaming Benchmark antes de tornar o inteligente padrão. O desktop ainda roda só o perfil rápido.

**Verificação.** `T-POL-04` (gatilhos), `T-TOOL-04` (perfil inteligente de ponta a ponta, teto e arquivo acima do orçamento), `COV-01`; `FUS-01` e `GAME-01` ficam para a fusão.

**Reavaliação.** Após H3 (roteador medido) e H6 (primeiro meta-modelo).
