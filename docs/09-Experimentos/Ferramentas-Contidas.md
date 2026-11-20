---
id: EXP-08
title: Ferramentas externas contidas (DiE)
status: vigente
owner: seguranca
updated: 2026-11-19
---

# Ferramentas externas contidas (DiE)

[ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md) · [Plano](../07-Planejamento/Plano-Arquitetura-Hibrida.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md) · [ADR-009](../08-ADRs/ADR-009-Contencao-do-Worker.md)

**Pergunta.** O Detect It Easy (`diec`) roda dentro de um AppContainer sem capacidades, com a mesma fronteira do worker? Quanto custa por arquivo, e o que ele acrescenta em software benigno?

**Material.** Pacote oficial `die_win64_4.0.0.zip` (31,4 MB) da release 4.0.0 de `horsicq/DIE-engine`, conferido pelo SHA-256 publicado (`522a649e…58593`) e instalado com `cerberus tools install die`. O executável `diec.exe` tem SHA-256 `60e2383d…ed8eb`, fixado no manifesto `tools/binarios/manifesto.json`. Licença MIT, no `LICENSE.txt` do pacote. O DiE nunca foi executado fora do contêiner nesta máquina.

## Resultado

| Ensaio | Resultado |
| --- | --- |
| DiE em LPAC | **falha ao iniciar** com `0xC0000022` (acesso negado). A ACL da pasta foi conferida: o SID do contêiner tem leitura e execução herdáveis em todos os arquivos. O provável motivo é alguma DLL do sistema carregada pelo Qt que só é legível por "todos os pacotes de aplicativo". |
| DiE em AppContainer comum | funciona: 4 detecções no `notepad.exe` (linker, compilador, ferramenta e dados de depuração) |
| 30 executáveis do System32, binário release | 30 de 30 concluídos; p50 de 1.091 ms e máximo de 1.994 ms por arquivo, contra 1 s para os 30 no perfil rápido |
| Detecções nesses 30 | linker 30, ferramenta 30, compilador 29, dados de depuração 29, ferramenta de assinatura 13, biblioteca 2. Nenhum packer ou protetor |
| Avaliação | idêntica entre perfil rápido e completo nos 30 (DiE em shadow, sem indicador) |

## Contenção verificada

O AppContainer comum é mais fraco que o LPAC só no acesso concedido a "todos os pacotes de aplicativo". O `T-TOOL-01` roda a ferramenta falsa benigna (`examples/ferramenta_falsa.rs`) no mesmo modo do DiE e confirma:

- não lê um arquivo do usuário fora da pasta da ferramenta (controle negativo: fora do contêiner, lê);
- não conecta no loopback (controle negativo: fora do contêiner, conecta);
- não cria processo filho, com limite de um processo no job (controle negativo: fora do contêiner, cria);
- é encerrada no prazo; saída acima do teto vira falha; executável com hash divergente não roda; ferramenta ausente ou desligada vira estágio tipado;
- a cópia da entrada é apagada da pasta privada, inclusive após prazo e falha.

O mesmo eco também roda em LPAC, para ferramentas futuras que aceitem a fronteira mais forte.

## Decisão

- O DiE entra com `lpac: false` no manifesto, registrado como risco aceito no [ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md). Ferramenta nova começa em LPAC e só sai dele com medição deste tipo.
- O custo de cerca de 1 s por arquivo mantém o DiE no perfil `completo`, opcional. O perfil `rapido` continua o padrão.
- O DiE segue em shadow até medir falsos positivos no corpus de mods e no [Gaming Benchmark](Gaming-Benchmark.md).

## Limitações

- Amostra de 30 executáveis assinados da Microsoft: nenhum empacotado. O comportamento em instaladores, jogos protegidos e empacotados legítimos ainda não foi medido.
- A DLL exata que impede o LPAC não foi identificada.
- O tempo inclui criar o processo, carregar o Qt e o banco de assinaturas a cada arquivo. Um processo reaproveitado reduziria o custo, com o risco de um item contaminar o seguinte.
