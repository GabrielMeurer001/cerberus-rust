# Cerberus Lab

Laboratório Python isolado (`uv` + Python 3.12) para pesquisa, treinamento, calibração e exportação de classificadores estáticos do Cerberus ([ADR-015](../docs/08-ADRs/ADR-015-Classificador-Estatico.md)).

O laboratório **não** entra no binário nem na interface do produto. Os modelos aprovados são exportados como artefatos verificáveis (inicialmente `cerberus-lgbm/1`, consumidos pelo avaliador nativo em `src/engines/ml.rs`).

## Comandos

```powershell
cd lab
uv sync --extra dev
uv run pytest
uv run cerberus-lab check-contract
uv run cerberus-lab smoke --mlflow-uri sqlite:///mlflow.db
# Download conferido por SHA-256 do EMBER2024 Win64 (~7 GB) para corpus/local/ember2024/:
uv run cerberus-lab ingest --download
# Materializar splits temporais congelados (36 + 8 + 4 + 4 + 12 semanas) + auditoria ML-01:
uv run cerberus-lab materialize
# Treinar os 3 baselines G1 (LogReg, RF, LightGBM) + calibração + exportação nativa:
uv run cerberus-lab train-g1
# Modelo externo (registry em configs/external_models.json, revisão e SHA-256 fixos):
uv run cerberus-lab fetch-external ember2024-win64
# E01: oficial e G1 só em conjuntos sem interseção com o treino do oficial (benignos locais, challenge):
uv run cerberus-lab compare-external
# H4 · Win32 (EXP-10): download conferido (~15 GB), splits, modelo pe32 e avaliação por domínio:
uv run cerberus-lab ingest --download --subset Win32
uv run cerberus-lab materialize --subset Win32 --workers 6 --out-dir ../corpus/local/ember2024/splits_win32_v1
uv run cerberus-lab train-g1 --splits-dir ../corpus/local/ember2024/splits_win32_v1 --models lgbm --domain pe32 --name ember2024-win32-lgbm --export-dir ../models/lgbm-ember2024-win32-g1
uv run cerberus-lab eval-domain ../models/lgbm-ember2024-win32-g1/manifest.json --pe-kind PE32 --training-scope ember2024/Win32_train --challenge-type Win32
# H4 · calibração isotônica e faixa de revisão no manifesto, sem retreinar:
uv run cerberus-lab calibrate ../models/lgbm-ember2024-g1/manifest.json --splits-dir ../corpus/local/ember2024/splits_v1 --training-scope ember2024/Win64_train
uv run cerberus-lab calibrate ../models/lgbm-ember2024-win32-g1/manifest.json --splits-dir ../corpus/local/ember2024/splits_win32_v1 --training-scope ember2024/Win32_train
# ML-01 (EXP-12): grupos proibidos, famílias e TLSH entre splits, sem abrir scores do teste:
uv run cerberus-lab audit-similarity --splits-dir ../corpus/local/ember2024/splits_v1
# H4 · .NET (EXP-11): download conferido (~1,2 GB), splits, modelo dotnet, calibração e avaliação por domínio:
uv run cerberus-lab ingest --download --subset Dot_Net
uv run cerberus-lab materialize --subset Dot_Net --workers 6 --out-dir ../corpus/local/ember2024/splits_dotnet_v1
uv run cerberus-lab train-g1 --splits-dir ../corpus/local/ember2024/splits_dotnet_v1 --models lgbm --domain dotnet --name ember2024-dotnet-lgbm --export-dir ../models/lgbm-ember2024-dotnet-g1
uv run cerberus-lab calibrate ../models/lgbm-ember2024-dotnet-g1/manifest.json --splits-dir ../corpus/local/ember2024/splits_dotnet_v1 --training-scope ember2024/Dot_Net_train
uv run cerberus-lab eval-domain ../models/lgbm-ember2024-dotnet-g1/manifest.json --pe-kind DOTNET --training-scope ember2024/Dot_Net_train --challenge-type Dot_Net
# S5 (Sentinel, sem treino): janelas agregadas de uma cópia do sentinel.sqlite, uma por linha em JSON:
uv run cerberus-lab sentinel-windows caminho/da/copia/sentinel.sqlite --window-ms 300000
# A3/A4: ablação das 174 colunas e hiperparâmetros oficiais, contra a base no mesmo val:
uv run cerberus-lab materialize --unmasked --splits train,val --out-dir ../corpus/local/ember2024/splits_v1_full
uv run cerberus-lab train-variants
# EXP-09: benignos por origem (só leitura; retomável) e FP do G1/oficial por categoria:
uv run cerberus-lab collect-benign --source game="C:/Program Files (x86)/Steam/steamapps/common"@1 --source mod=../corpus/local/download/thunderstore
uv run cerberus-lab eval-benign
# GAME-01 (EXP-09, rodada 2): amostra Thunderstore, features e veredito por categoria no modelo de cada domínio:
python -I ../tools/ml/baixar_amostra_thunderstore.py ../corpus/local/benign_thunderstore --n 6000
uv run cerberus-lab collect-benign --source mod=../corpus/local/benign_thunderstore@2 --out-dir ../corpus/local/benign_game01 --workers 6
uv run cerberus-lab eval-game --benign-dir ../corpus/local/benign_gaming --benign-dir ../corpus/local/benign_game01
```

Extras opcionais por gate:
- G2 (`XGBoost` + `CatBoost`): `uv sync --extra dev --extra boosting`
- G3 (`MLP` PyTorch): `uv sync --extra dev --extra neural`
- G4 (`SHAP` + gráficos): `uv sync --extra dev --extra explain`
- G5b (`ONNX` condicional): `uv sync --extra dev --extra export`
- G6 (`GNN` piloto): `uv sync --extra dev --extra gnn`
