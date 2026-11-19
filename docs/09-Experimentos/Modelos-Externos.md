---
id: EXP-07
title: Modelos externos sem vazamento
status: vigente
owner: deteccao
updated: 2026-11-19
---

# Modelos externos sem vazamento

[ADR-015](../08-ADRs/ADR-015-Classificador-Estatico.md) · [EXP-06](Paridade-de-Features.md) · [Aceite](../06-Qualidade/Criterios-de-Aceite.md) · [Acompanhamento](../10-Acompanhamento/README.md)

**Pergunta.** Dá para aproveitar modelos prontos (EMBER2024 oficial, SOREL-20M, MalwareNet) como baseline, warm-start, professor ou fusão, sem gerar métricas infladas por vazamento?

**Risco central.** O `EMBER2024_Win64.model` oficial foi treinado no `Win64_train` inteiro, de 52 semanas. Esse conjunto contém todos os nossos splits fora do teste: treino (36 semanas), validação (8), calibração (4) e limiar (4). Qualquer score do oficial nesses splits é *in-sample*. O mesmo vale para todo modelo derivado dele: warm-start, aluno de destilação ou meta-modelo de fusão.

## Regra e trava

Uma métrica do modelo M no conjunto D só vale se `D ∩ treino(M) = ∅`, comprovado por SHA-256. Datas e nomes não bastam.

- `lab/configs/external_models.json` declara, para cada modelo, revisão, SHA-256, licença e `training_scope` (para o oficial, `ember2024/Win64_train`).
- `lab/src/cerberus_lab/evaluation/leakage.py` transforma o escopo no conjunto real de hashes, lido de todos os zips conferidos (`hash_index.parquet`), e recusa a avaliação quando há interseção. O split `test` fica selado: `_load_split` recusa abri-lo sem `unseal_test`.
- Os testes em `lab/tests/test_leakage_guard.py` cobrem os casos que precisam falhar ou passar:
  - pontuar a validação com o oficial falha;
  - abrir o `test` sem a flag falha;
  - escopo desconhecido ou zip ausente falha;
  - download com hash divergente não deixa arquivo;
  - teste mais challenge sem interseção passa.

| Conjunto | G1 próprio | EMBER2024 oficial | Uso permitido do oficial |
| --- | --- | --- | --- |
| treino (36 sem.) | treinou | treinou | nenhum |
| validação, calibração, limiar (16 sem.) | seleção e ajuste | treinou | nenhum |
| teste oficial (12 sem.) | selado | não viu | uma única vez, no G4 |
| challenge Win64 (814) | não viu | não viu | robustez |
| benignos locais EXP-06 | não viu | não viu, após remover 36 | falsos positivos |

## Decisões

- **Warm-start (`init_model`) a partir do oficial: rejeitado.** O modelo derivado herdaria as 16 semanas de validação, calibração e limiar, e toda seleção feita nelas ficaria otimista.
- **Destilação com o oficial como professor: rejeitada.** As soft labels no nosso treino carregam o que o professor aprendeu da validação. Só o teste, que é de uso único, mediria o ganho sem viés. Destilação, se houver, usa professores próprios (G3).
- **Fusão e stacking com o oficial: rejeitados nesta rodada.** O meta-modelo precisa de previsões fora da amostra, e todo dado disponível fora do teste está no treino do oficial. Fica para quando houver coleta própria posterior a 12/2024.
- **SOREL-20M: descartado.** Usa features EMBER v2 (2.381 colunas), e o extrator Rust gera v3 (2.568).
- **MalwareNet: bloqueado.** É ONNX (fora pelo ADR-015), a licença dos pesos não foi confirmada e o treino provavelmente usou o mesmo EMBER2024.
- **Oficial no núcleo Rust: impossível hoje.** 18,0% do ganho do modelo vem das 174 colunas de `MISSING`, e ele tem 105 divisões categóricas (features 2–6, 701 e 702). O carregador recusa as duas coisas.

## Resultados do E01 (comparador congelado)

Modelo `EMBER2024_Win64.model`, revisão HF `e5b945dd`, SHA-256 `8eddddc2…`, LightGBM com 500 árvores, `num_leaves=64`, `learning_rate=0.1`. Saída em `lab/artifacts/external/e01_report.json`, run `cerberus-lab-external` no MLflow. Interseção com o escopo de treino: 0 em todos os conjuntos avaliados. Teste aberto: não.

O oficial não tem dado limpo fora do teste para escolher um limiar. Por isso a comparação usa limiares fixos, iguais para os dois modelos.

**Benignos locais.** 36 dos 2.044 PEs do EXP-06 estão no EMBER2024 e saíram da conta. Os resultados anteriores do G1 nesses benignos os incluíam. Sobram 2.008: 1.033 PE64, 974 PE32 e 1 de outro tipo.

| Benignos acima do limiar | ≥ 0,5 | ≥ 0,9 | ≥ 0,99 | ≥ 0,999 |
| --- | --- | --- | --- | --- |
| Oficial, PE64 (1.033) | 13 | 1 | 0 | 0 |
| G1, PE64 | 10 | 2 | 1 | 0 |
| Oficial, PE32 (974) | 30 | 3 | 0 | 0 |
| G1, PE32 | 62 | 11 | 2 | 0 |

No limiar próprio do G1 (0,9936, escolhido no split de limiar a FPR de 0,1%): 0 de 1.033 PE64, com limite superior de 95% de cerca de 0,29%. Os 2 casos PE32 ficam fora do domínio, porque o núcleo se abstém em PE32.

**Challenge set.** São 6.315 maliciosos que nenhum dos cerca de 70 AVs detectava no dia zero, 814 deles Win64. Nenhum aparece no treino ou no teste.

| Detectados (de 814) | ≥ 0,5 | ≥ 0,9 | ≥ 0,99 | ≥ 0,999 |
| --- | --- | --- | --- | --- |
| Oficial, colunas completas | 510 | 298 | 69 | 17 |
| G1 (colunas reproduzidas) | 463 | 260 | 68 | 16 |
| Oficial com as 174 colunas mascaradas | 359 | 152 | 36 | 0 |

**Leitura.**

1. Nos limiares altos, que são os que importam para o FPR, o G1 empata com o oficial: 68 contra 69 em ≥ 0,99. Usar o oficial como motor não traria ganho.
2. **No limiar operacional, o G1 pega só 7,0% do malware evasivo** (57 de 814). Na validação, o TPR é de 92,4% a FPR de 0,1%. A distância entre os dois números é o achado mais importante deste experimento.
3. O oficial com as colunas mascaradas perde muito, mas isso mede um modelo usado fora da distribuição do treino, não o valor das colunas. Esse valor sai da ablação A3.

## Ablação e hiperparâmetros oficiais (A3/A4)

Em execução (`cerberus-lab train-variants`, mesmos splits, seed 42, bootstrap pareado com 1.000 reamostragens na validação).

## Limitações

- Os benignos locais vêm de uma única máquina, com rótulo por origem. Arquivos de versões próximas reduzem a independência e, portanto, a força do limite 3/N.
- O challenge set só tem maliciosos, então mede recall, não FPR.
- A interseção é por SHA-256 exato. Variantes quase idênticas (mesmo software, outro build) não são detectadas. A auditoria de similaridade do `ML-01` continua pendente.
