---
id: EXP-13
title: Protocolo pré-registrado de ML-02 e abertura do teste selado
status: vigente
owner: deteccao
updated: 2026-11-19
---

# Protocolo pré-registrado de ML-02 e abertura do teste selado

[EXP-12](Fechamento-ML.md) · [ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md)

Este protocolo foi commitado **antes** da abertura do split `test` dos três subconjuntos. O código que o executa é `lab/src/cerberus_lab/evaluation/sealed_eval.py` (`cerberus-lab eval-sealed --unseal-test`), no mesmo commit. A seção **Resultado** é acrescentada depois da abertura, sem mudar nada acima dela.

## Decisão do dono

O braço "sem ML" de `ML-02` passa a ser **"nenhuma detecção"** no conjunto de vetores. Hashes e regras YARA leem bytes, e o EMBER2024 só traz features; o projeto não guarda malware. Por isso, o ganho de recall é a própria recall do modelo.

**Limitação declarada:** isso superestima o ganho sobre o Cerberus sem ML, porque as regras pegariam parte desses maliciosos. O resultado não pode ser citado como "ganho sobre as regras".

## Modelos congelados

Os manifestos em `models/` no commit deste protocolo, com o booster conferido pelo SHA-256 antes de pontuar:

| Modelo | Subconjunto | Limiar (FPR 0,1% no split de limiar) |
| --- | --- | --- |
| `lgbm-ember2024-g1` | Win64, `splits_v1` | o do manifesto |
| `lgbm-ember2024-win32-g1` | Win32, `splits_win32_v1` | o do manifesto |
| `lgbm-ember2024-dotnet-g1` | Dot_Net, `splits_dotnet_v1` | o do manifesto |

Nenhum limiar, calibração ou hiperparâmetro é ajustado no teste.

## Conjunto

Split `test` de cada subconjunto: as 12 semanas do `*_test.zip` (semanas 52 a 63), deduplicadas por SHA-256 e auditadas no EXP-12. Os rótulos do `metadata.parquet` precisam bater linha a linha com `y_test.npy`.

## Métricas

- **Primária, por modelo:**
  - ganho de recall (recall no limiar congelado), com IC 95% por bootstrap de blocos semanais (2.000 reamostragens, semente 20261119);
  - FPR no limiar congelado, com IC de Clopper-Pearson.
- **Secundárias (informativas):**
  - PR-AUC;
  - Brier cru e calibrado (tabela do manifesto);
  - TPR a FPR 0,1% escolhido no próprio teste, só como teto informativo;
  - fração de maliciosos e de benignos na faixa de revisão;
  - abstenção (zero por construção: todo registro está no domínio do modelo).

## Coortes pré-especificadas

| Coorte | Definição |
| --- | --- |
| `familia_vista` | malicioso com família presente entre os maliciosos do treino |
| `familia_nova` | malicioso com família ausente do treino |
| `sem_familia` | registro sem família |
| `tlsh_igual_treino` / `tlsh_diferente` | digest TLSH igual ou não a alguma amostra do treino |
| `mes1`, `mes2`, `mes3` | semanas 52–55, 56–59 e 60–63 |

## Critério de aprovação, por modelo

1. Limite inferior do IC 95% (bootstrap semanal) do ganho de recall > 0.
2. FPR observado no teste ≤ 0,2%. O teto é de 0,1% no split de limiar, com folga de 2 vezes para a deriva temporal de 12 semanas.
3. Em toda coorte com pelo menos 100 maliciosos, limite inferior de Clopper-Pearson da recall > 0. Com o braço "sem ML" em zero, "sem regressão material" só pode ser lido assim.
4. FPR de cada mês ≤ 0,2%.
5. `DET-02` não muda. O ML chega no máximo a `Suspicious`, e `DET-02` mede alerta forte.

`ML-02` passa para um modelo só se os cinco itens passarem. Um modelo reprovado continua em shadow; os outros podem seguir.

## Regras de execução

- `--unseal-test` explícito. Sem ele, a avaliação é recusada.
- O commit em uso precisa conter este documento.
- Cada subconjunto grava `test_unsealed.json`, com o commit e o SHA-256 do booster, antes de pontuar, e marca `done` com o hash do relatório no fim. Uma segunda execução depois de `done` é recusada.
- Os relatórios ficam em `models/<modelo>/sealed_eval.json`.
- Depois da abertura, o split `test` deixa de ser cego para estes modelos. Modelos futuros precisam de um novo teste temporal (semanas posteriores) ou de outro conjunto.

## Resultado

Teste aberto uma única vez a partir do commit `8b2198b`. Os registros `test_unsealed.json` dos três subconjuntos estão em `done`, com o hash de cada relatório. Os relatórios completos ficam em `models/<modelo>/sealed_eval.json`.

| Modelo | Teste (maliciosos / benignos) | Ganho de recall (IC 95% semanal) | FPR (IC 95%) | PR-AUC | Aprovado |
| --- | --- | --- | --- | --- | --- |
| G1 Win64 | 60.000 / 59.993 | 87,2% (85,5–88,7%) | 0,09% (0,07–0,12%) | 0,998 | sim |
| Win32 | 180.000 / 179.994 | 88,6% (87,4–89,8%) | 0,11% (0,10–0,13%) | 0,998 | sim |
| .NET | 30.000 / 29.953 | 79,1% (78,2–80,0%) | 0,13% (0,10–0,18%) | 0,997 | sim |

Recall por coorte (maliciosos):

| Coorte | G1 | Win32 | .NET |
| --- | --- | --- | --- |
| Família vista no treino | 89,3% | 90,9% | 83,3% |
| Família nova | 81,8% (1.519) | 65,4% (2.322) | 70,3% (704) |
| Sem família | 80,3% | 73,2% | 59,2% |
| TLSH igual ao treino | 85,0% (20) | 94,8% (77) | 86,7% (15) |
| Mês 1 / 2 / 3 | 84,0 / 88,0 / 89,7% | 90,6 / 89,0 / 86,2% | 78,4 / 80,1 / 78,9% |

FPR por mês: G1 de 0,06% a 0,12%; Win32 de 0,07% a 0,14%; .NET de 0,10% a 0,16%. Todos ficaram dentro do limite de 0,2%.

**Leitura:**
- No Win32 e no .NET, o FPR passou do teto de 0,1% calibrado no split de limiar. No Win32, ele sobe mês a mês (0,07%, 0,13%, 0,14%). É deriva temporal dentro da folga registrada, e indica que o limiar precisará ser recalibrado com dados mais novos.
- Família nova é a coorte mais fraca do Win32 (65%) e do .NET (70%). Malware sem família conhecida também cai (59% no .NET).
- A recall no teste ficou perto do TPR do split de limiar (G1 84,1%, Win32 86,7%, .NET 77,2%).
- A calibração isotônica melhorou o Brier no Win32 (0,0198 para 0,0187) e no .NET (0,0224 para 0,0217); no G1 ficou igual (0,0145).
- O ganho é sobre "nenhuma detecção" nos vetores, não sobre as regras YARA.
- O split `test` deixou de ser cego para estes modelos.
