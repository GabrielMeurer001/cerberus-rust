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
