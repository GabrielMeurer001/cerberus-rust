---
id: RESUMO-ML-LIMITES
title: Baselines do laboratório, orçamentos e fuzzing
status: vigente
owner: engenharia
updated: 2026-11-20
---

# Baselines do laboratório, orçamentos e fuzzing

[Portal](../00-Inicio/Home.md) · [README](../../README.md) · [Arquitetura híbrida](../03-Arquitetura/Arquitetura-Hibrida.md) · [Fechamento ML](../09-Experimentos/Fechamento-ML.md) · [Fuzzing](../09-Experimentos/Fuzzing.md)

Esta nota concentra os detalhes de ablação, comparadores de laboratório, modelos planejados, orçamentos operacionais e métricas de fuzzing que ficavam resumidos no [README](../../README.md).

## Baselines, ablações e comparadores no `lab/`

| Modelo / Experimento | Escopo e população | Métricas observadas | Uso no projeto |
| :--- | :--- | :--- | :--- |
| **`Logistic Regression`** (`lab/mlflow.db`) | G1 subset (`30k` treino / `10k` val, colunas `NaN→0`) | PR-AUC `0,9805` · TPR @ FPR 0,1% = `0,0%` · Brier `0,0460` | Baseline linear descartado (`G1`) |
| **`Random Forest`** (`lab/mlflow.db`) | G1 subset (`30k` treino / `10k` val, `100` árvores) | PR-AUC `0,9934` · TPR @ FPR 0,1% = `58,7%` · Brier `0,0356` | Baseline de árvore superado pelo LightGBM |
| **`LightGBM subset`** (`lab/mlflow.db`) | G1 subset (`30k` treino / `10k` val, `227` árvores) | PR-AUC `0,9974` · TPR @ FPR 0,1% = `87,9%` · Brier `0,0187` | Prova de conceito antes do treino completo |
| **Ablação `A3`** (`EXP-07`) | Win64 completo (`2.568` cols sem máscara, `993` árvores) | Val `80k`: TPR @ FPR 0,1% = `93,64%` (`+1,21 pp` sobre `92,42%`) | Mede valor das `174` colunas ausentes (ganho pequeno vs custo Authenticode) |
| **Ablação `A4`** (`EXP-07`) | Win64 com hiperparâmetros oficiais EMBER2024 (`485` árvores) | Val `80k`: TPR @ FPR 0,1% = `92,20%` · `250 s` (`-33%` tempo) | Candidato de inferência mais enxuta caso haja retreino |
| **`EMBER2024_Win64.model`** (`external`) | Oficial Hugging Face (`500` árvores, `105` splits categóricos) | Challenge `814`: `69` (`>=0,99`) vs `68` do G1; `18%` ganho em `MISSING` | **Apenas comparador no lab** ([EXP-07](Modelos-Externos.md)); incompatível com o carregador Rust |

![Baselines do Lab e Gaming Benchmark](../assets/charts/lab-baselines-and-gaming.png)

## Modelos pesquisados / planejados (não ativos)

| Modelo / Família | Papel previsto | Estado e motivo técnico |
| :--- | :--- | :--- |
| **`G2–G6` (`XGBoost`, `CatBoost`, `MLP` PyTorch, `SHAP`, `ONNX`, `GNN`)** | Evolução eventual de `Detect` e explicabilidade | Extras declarados em `lab/pyproject.toml`; só entram se mostrarem ganho pareado sem violar orçamento |
| **`Structure`** (`Isolation Forest` / `LOF`) | Anomalia estrutural em PEs benignos (`H6`) | Em planejamento ([PESQ-MODELOS](../02-Pesquisa/Modelos-Especializados.md)); precisa superar códigos determinísticos sem inflar FP em jogos protegidos |
| **`Fusion`** (Regressão Logística calibrada / LightGBM meta-modelo) | Fusão *out-of-fold* entre detectores (`H6`, [ADR-018](../08-ADRs/ADR-018-Roteamento-e-Fusao.md)) | `FUS-01` `BLOCKED`: exige 2+ detectores próprios calibrados com máscara de ausência |
| **`Behavior`** (`Sentinel S5`) | Anomalia sobre janelas temporais de processos/rede | Planejado para `lab/sentinel/` após fechamento da matriz `WIN-01` |
| **`Foundation-Sec-8B`** (Cisco, base Llama 3.1, Q4) | LLM explicativa da Camada 6 / `Knowledge` (`K3`/`K6`) | Escolhida para rodar via Ollama externo **sem ferramentas e sem autoridade** (`Llama-Primus` e `CyberPal 2.0` como comparadores); `LLM-01` `BLOCKED` |
| **`Packed` e `Capability`** | Classificadores de empacotamento e capacidades | **Descartados no momento:** `DiE`/`capa`/entropia resolvem de forma determinística e rótulos do EMBER2024 só cobrem maliciosos |

## Detecção determinística, orçamentos e fuzzing

- **Regras YARA-X (`rules/cerberus-base.yar`):** `13` regras originais (`MIT OR Apache-2.0`) cobrindo nota de resgate (`CRB-0001`), PowerShell Base64 (`CRB-0002`), script baixa-e-executa (`CRB-0003`), desativação do Defender (`CRB-0004`), minerador (`CRB-0005`), Discord token stealer (`CRB-0006`, única regra `malicious` direta), coleta de navegadores (`CRB-0007`), UPX (`CRB-0008`), PE cifrado com poucos imports (`CRB-0009`) e **4 regras específicas para mods `.NET`** (`BepInEx`/`MelonLoader`/`0Harmony`: `CRB-0010` a `CRB-0013`).
- **Falsos positivos de regras ([EXP-04](Pacote-de-Regras.md), [EXP-05](Corpus-de-Mods.md), [EXP-09](Gaming-Benchmark.md)):** `0` ameaças em `8.000` benignos (`4.843` de `System32` + `3.157` mods, com `1` suspeito legítimo no MSI do Gale) e `0` suspeitos em `1.886` PEs de jogos.
- **Orçamento padrão (`src/domain/budget.rs`):** arquivo máximo `512 MiB`, parse estrutural `64 MiB`, expansão máxima `256 MiB`, `10.000` entradas por contêiner, profundidade `3`, `10.000` imports, timeout `30.000 ms`, teto do worker `1 GiB` de RAM e até `64` vetores ML por seleção.
- **Fuzzing ([EXP-03](Fuzzing.md)):** `15.952.677` execuções em `parse_object` (`4.048` arestas) e `16.551.302` execuções em `worker_response` (`3.134` arestas) em `libFuzzer` + ASan sem falhas observadas nessa campanha (sem provar ausência de defeitos fora dos alvos/entradas cobertos), além de `12.200` mutações determinísticas (`PE`, `ZIP`, `7z`, `RAR`, `JSON`) no `cargo test`.

![Desempenho do Worker LPAC e Persistência SQLite](../assets/charts/latency-and-sqlite.png)
