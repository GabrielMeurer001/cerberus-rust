---
id: EXP-11
title: Classificador estático para PE .NET
status: vigente
owner: deteccao
updated: 2026-11-19
---

# Classificador estático para PE .NET

[ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md) · [EXP-10](Modelo-Win32.md) · [EXP-09](Gaming-Benchmark.md) · [Plano](../07-Planejamento/Plano-Arquitetura-Hibrida.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

**Pergunta.** Um LightGBM treinado no EMBER2024 Dot_Net, com o mesmo vetor EMBER v3, detecta .NET malicioso melhor que os modelos Win32 e Win64, sem estourar os falsos positivos em software de jogos e mods?

**Por que.** Mods de Unity (BepInEx, MelonLoader), launchers e ferramentas de jogos são em grande parte .NET. O EMBER2024 separa .NET de Win32 e Win64: numa amostra de 21 mil registros por subconjunto, todo `Dot_Net` tem cabeçalho CLR (89% i386, 10% AMD64), contra cerca de 1% no Win32 e no Win64. Até aqui, o Win32 e o G1 pontuavam .NET fora da população de treino.

## Dados

- `Dot_Net_train.zip` (937 MB) e `Dot_Net_test.zip` (220 MB) da revisão fixada `3d23efef` do Hugging Face, conferidos pelos SHA-256 publicados (LFS) e registrados em `tools/ml/manifesto_ember2024.json` com `subconjunto: Dot_Net`.
- **Cada registro aparece duas vezes nos zips publicados**: 640 mil linhas, 319.953 SHA-256 únicos. A deduplicação por hash da auditoria ML-01 remove a cópia. No treino, as duas cópias têm rótulo e semana iguais; no teste selado, 94 pares divergem em rótulo ou semana. A primeira ocorrência fica, e o teste continua fechado.
- Mesma divisão temporal do Win64 (36 + 8 + 4 + 4 + 12 semanas), materializada com `cerberus-lab materialize --subset Dot_Net` em `corpus/local/ember2024/splits_dotnet_v1/`. Auditoria ML-01 aprovada: nenhum hash entre splits, nenhuma inversão temporal. Treino com 180.000 (balanceado), validação com 40.000, calibração com 20.000, limiar com 20.000 e teste selado com 59.953.

## Modelo

`cerberus-lab train-g1 --models lgbm --domain dotnet --name ember2024-dotnet-lgbm`, com os hiperparâmetros do G1, exportado em `models/lgbm-ember2024-dotnet-g1/` (fora do git) com `domain: dotnet`. Treino de 71 s; parada antecipada na iteração 423.

| Conjunto | Métrica | Valor |
| --- | --- | --- |
| Validação (8 semanas) | PR-AUC | 0,995 |
| Validação | TPR a FPR 0,1% / 0,01% | 73,1% / 55,7% |
| Split de limiar | TPR a FPR 0,1% / limiar | 77,2% / 0,9931 |
| Teste selado | — | não aberto |

O volume é um sexto do Win32, e o TPR fica abaixo dos modelos nativos. A calibração isotônica (92 pontos) não melhorou o Brier no split de limiar (0,0220 para 0,0223): a probabilidade calibrada aparece só como informação, como nos outros modelos. A faixa de revisão vai de 0,148 ao limiar de 0,993.

## Comparação com os modelos existentes

Os três modelos foram aplicados ao mesmo .NET, com a mesma trava de vazamento (`eval-domain --pe-kind DOTNET`, benignos sem nenhum hash do EMBER2024 e conferidos contra o escopo de treino de cada modelo).

| Modelo | Split de limiar .NET: TPR no próprio limiar / a FPR 0,1% | Challenge .NET (829 evasivos) no próprio limiar | FP em 23.861 benignos .NET do EXP-09 |
| --- | --- | --- | --- |
| Win32 (EXP-10) | 47,0% / 49,9% | 1 (0,1%) | 0 |
| G1 Win64 | 50,5% / 46,2% | 8 (1,0%) | 0 |
| **Dot_Net** | 77,2% / 77,2% | **499 (60,2%)** | 1 |

O ganho no challenge é a razão do domínio próprio: os modelos nativos praticamente não reconhecem malware .NET evasivo. O custo é 1 falso positivo.

## Benignos do EXP-09

23.861 arquivos .NET (1.007 grupos de produto e versão), de 32 e 64 bits.

| Recorte | Resultado no limiar 0,9931 |
| --- | --- |
| Todos | 1 FP; limite de 95% de 0,020% por arquivo e de 0,47% por grupo |
| Windows (2.845 arquivos, 966 grupos) | 0 FP; limite de 0,11% por arquivo |
| Jogos, mods, launchers e engines (852 arquivos) | 0 FP; volume insuficiente (1 a 4 grupos por categoria) |
| Faixa de revisão | 1,0% dos benignos .NET; 4,2% dos de categorias de jogos |

O falso positivo é `hydra-epic-process.exe` (score 0,9991), um processo auxiliar sem assinatura do launcher Hydra que interage com a Epic Games Store. Abaixo do limiar, os maiores scores são `cleaner-btd6.exe` (0,984, ferramenta de jogo sem assinatura) e versões antigas sem assinatura de `microsoft.directx.direct3dx.dll` no GAC.

A taxa de 42 em 2.044 nos "benignos locais (EXP-06)" impressa pelo `train-g1` não vale para este modelo: aquele conjunto é quase todo PE nativo, que o núcleo nunca entrega ao booster .NET.

## Integração no núcleo

O `Domain` em Rust ganhou `dotnet`. PE com diretório CLR vai sempre para o booster `dotnet`, seja de 32 ou de 64 bits. Sem esse booster, o PE .NET vira abstenção com o motivo "PE .NET fora do domínio dos modelos carregados", em vez de cair no Win32 ou no G1, que viram .NET só como exceção no treino. Numa varredura com os três modelos, 7 executáveis do .NET Framework (6 de 32 e 1 de 64 bits) foram pontuados pelo `dotnet`, o `cmd.exe` do `SysWOW64` pelo Win32 e o `notepad.exe` pelo G1. Os scores bateram com o LightGBM do Python até 0,0005.

## Leitura e limites

- Por grupo, o limite de 0,47% fica acima da meta de 0,1% de `GAME-01`: 1.007 grupos não bastam. As categorias de jogos têm volume insuficiente.
- O modelo continua em shadow. `ML-01` a `ML-03` seguem bloqueados, e o teste selado só abre na avaliação final.
- Quem carregar só o Win32 ou o G1 passa a ver abstenção em PE .NET onde antes via um score. Era um score fora do domínio, com recall de 0,1% no challenge .NET.
