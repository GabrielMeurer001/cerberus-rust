---
id: EXP-10
title: Classificador estático para PE de 32 bits
status: vigente
owner: deteccao
updated: 2026-11-19
---

# Classificador estático para PE de 32 bits

[ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md) · [EXP-07](Modelos-Externos.md) · [EXP-09](Gaming-Benchmark.md) · [Plano](../07-Planejamento/Plano-Arquitetura-Hibrida.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

**Pergunta.** Um LightGBM treinado no EMBER2024 Win32, com o mesmo vetor EMBER v3 reproduzido em Rust, cobre os PEs de 32 bits sem estourar os falsos positivos em software de jogos?

**Por que.** O G1 só pontua PE32+ (EMBER2024 Win64). No Gaming Benchmark, 40 mil dos 68 mil PEs coletados são de 32 bits e ficavam em abstenção. Também é a maior parte de jogos antigos, launchers e mods.

## Dados

- `Win32_train.zip` (12,3 GB) e `Win32_test.zip` (2,6 GB) da revisão fixada `3d23efef` do Hugging Face, conferidos pelos SHA-256 publicados (LFS) e registrados em `tools/ml/manifesto_ember2024.json` com `subconjunto: Win32`.
- Mesma divisão temporal do Win64 (36 + 8 + 4 + 4 + 12 semanas), materializada com `cerberus-lab materialize --subset Win32 --workers 6` em `corpus/local/ember2024/splits_win32_v1/`.
- Auditoria ML-01 aprovada: 1.919.994 registros mantidos, nenhum hash entre splits, nenhuma inversão temporal. Treino com 1.080.000 (balanceado), validação com 240.000, calibração com 120.000, limiar com 120.000 e teste selado com 359.994.
- As 174 colunas de `MISSING` ficam `NaN` na mesma posição, como no G1, para o avaliador Rust aceitar o modelo.

## Modelo

`cerberus-lab train-g1 --models lgbm --domain pe32 --name ember2024-win32-lgbm`, com os hiperparâmetros do G1, exportado em `models/lgbm-ember2024-win32-g1/` (fora do git) com `domain: pe32` no manifesto. Treino de 822 s; o limite de 1.500 iterações foi atingido.

| Conjunto | Métrica | Valor |
| --- | --- | --- |
| Validação (8 semanas) | PR-AUC | 0,998 |
| Validação | TPR a FPR 0,1% / 0,01% | 90,9% / 81,8% |
| Split de limiar | TPR a FPR 0,1% / limiar | 86,7% / 0,9397 |
| Teste selado | — | não aberto |

## Avaliação sem vazamento

`cerberus-lab eval-domain` tira dos benignos todo hash presente em qualquer zip do EMBER2024 (Win64 e Win32) e confere a interseção com `ember2024/Win32_train` antes de pontuar. O challenge set é disjunto por construção.

| Conjunto | Resultado no limiar 0,9397 |
| --- | --- |
| Challenge set Win32 (3.225 maliciosos evasivos) | 1.233 detectados, recall de 38,2%; no G1 Win64 o recall era 7% |
| Benignos PE32 nativos (18.526 arquivos, 6.231 grupos) | 5 FP; limite de 95% de 0,057% por arquivo e de 0,12% por grupo |
| Benignos PE32 .NET (20.390 arquivos, 986 grupos) | 0 FP; limite de 0,015% por arquivo |
| Windows PE32 (15.649) | 0 FP; limite de 0,019% |

Os 5 falsos positivos, revisados:

| Arquivo | Produto | Score | Leitura |
| --- | --- | ---: | --- |
| `autohotkey32.exe` | AutoHotkey | 0,9977 | interpretador sem assinatura, muito reaproveitado por malware |
| `ahk2exe.exe` | AutoHotkey | 0,9975 | compilador de scripts em executável, sem assinatura |
| `autohotkey32_uia.exe` | AutoHotkey | 0,9907 | assinado; mesma classe |
| `uninstall.exe` | Unity | 0,9803 | desinstalador NSIS sem assinatura |
| `usvfs_proxy_x86.exe` | Mod Organizer 2 | 0,9539 | proxy de injeção de DLL do sistema de arquivos virtual de mods, sem assinatura |

São as mesmas classes que antivírus costumam marcar: interpretadores de script empacotáveis, instaladores NSIS e ferramentas que injetam DLL. Em shadow, nenhuma delas muda o veredito.

## Integração no núcleo

O manifesto ganhou `domain` (`pe64` por omissão, ou `pe32`). A CLI aceita um `--model` por domínio, e o `Model` em Rust guarda um booster por domínio; o mesmo domínio duas vezes é recusado. Cada PE é pontuado pelo booster do seu domínio, e PE sem booster correspondente vira abstenção com o motivo. Numa varredura com os dois modelos, 40 executáveis do `SysWOW64` foram pontuados pelo Win32 e o `notepad.exe` pelo G1, sem abstenção, e os scores bateram com o LightGBM do Python até o arredondamento do relatório (0,0005). O roteador do perfil inteligente passa a receber o sinal do ML também em PE32. Desde o [EXP-11](Modelo-DotNet.md), PE .NET não é mais pontuado por este modelo: vai para o booster `dotnet` ou vira abstenção.

## Calibração e faixa de revisão

`cerberus-lab calibrate` ajustou no split de calibração uma tabela isotônica de 164 pontos. No split de limiar, o Brier caiu de 0,0195 para 0,0184. A faixa de revisão vai de 0,103 (1% dos maliciosos do split de limiar abaixo) ao limiar de 0,940. Ela contém 9,2% do split de limiar, 6,0% dos benignos desse split e 0,64% dos PE32 benignos do EXP-09 (6,9% dos de categorias de jogos). O manifesto ganhou `calibration`, `review_threshold` e `training_scope` (`ember2024/Win32_train`); o booster não mudou.

## Leitura e limites

- O recall no challenge Win32 é muito maior que o do G1 no Win64, mas os dois conjuntos são diferentes: não é comparação do mesmo modelo.
- Por grupo de produto, o limite de 0,12% passa da meta de 0,1% de `GAME-01`. Categorias de jogos têm volume insuficiente (4 a 10 grupos).
- O modelo continua em shadow. `ML-01` a `ML-03` seguem bloqueados para ele também, e o teste selado só abre na avaliação final.
