"""Gera o modelo LightGBM de teste e as predições esperadas (T-INF-02).

O modelo é treinado em dados sintéticos com a dimensão do vetor EMBER v3: serve só para conferir
que o avaliador em Rust (`src/engines/ml.rs`) dá a mesma probabilidade que o LightGBM. Não detecta
nada. Rode no venv do oráculo com `pip install lightgbm`:

    python -I tools/ml/gerar_fixture_modelo.py tests/fixtures/ml
"""

import hashlib
import json
import sys
from pathlib import Path

import lightgbm as lgb
import numpy as np

DIM = 2568
# Igual à constante MISSING de src/parsers/pe_features.rs.
MISSING = [(619, 696), (2438, 2439), (2472, 2568)]
SCHEMA = "ember-v3/cerberus-1"


def main(out: Path) -> None:
    rng = np.random.default_rng(20261118)
    allowed = np.array([i for i in range(DIM) if not any(a <= i < b for a, b in MISSING)])
    active = np.sort(rng.choice(allowed, size=24, replace=False))
    with_nan = active[:8]  # só estas colunas têm NaN no treino (missing_type=NaN)

    def rows(n: int, nan_cols, nan_rate: float) -> np.ndarray:
        x = np.zeros((n, DIM), dtype=np.float32)
        for a, b in MISSING:
            x[:, a:b] = np.nan
        vals = rng.normal(0, 3, size=(n, len(active))).astype(np.float32)
        vals[rng.random(vals.shape) < 0.15] = 0.0
        x[:, active] = vals
        for c in nan_cols:
            x[rng.random(n) < nan_rate, c] = np.nan
        return x

    train = rows(4000, with_nan, 0.2)
    logit = np.nansum(train[:, active[:6]], axis=1) - 0.7 * np.nan_to_num(train[:, active[10]])
    label = (logit + rng.normal(0, 1, 4000) > 0).astype(int)
    params = {
        "objective": "binary",
        "num_leaves": 15,
        "min_data_in_leaf": 20,
        "learning_rate": 0.2,
        "verbose": -1,
        "seed": 1,
        "deterministic": True,
    }
    booster = lgb.train(params, lgb.Dataset(train, label), num_boost_round=30)

    # Teste: NaN também em colunas sem NaN no treino (o LightGBM troca por 0 nesses nós).
    test = rows(80, active, 0.15)
    test[:5, active] = 0.0
    expected = booster.predict(test.astype(np.float64))

    out.mkdir(parents=True, exist_ok=True)
    model_path = out / "modelo.txt"
    booster.save_model(str(model_path))
    digest = hashlib.sha256(model_path.read_bytes()).hexdigest()
    (out / "modelo.json").write_text(
        json.dumps(
            {
                "format": "cerberus-lgbm/1",
                "name": "fixture-sintetica",
                "feature_schema_version": SCHEMA,
                "threshold": 0.5,
                "booster_file": "modelo.txt",
                "booster_sha256": digest,
                "nota": "modelo sintético de teste; não detecta nada",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    def cell(v: float):
        return None if np.isnan(v) else float(v)

    (out / "predicoes.json").write_text(
        json.dumps(
            {
                "lightgbm": lgb.__version__,
                "indices": [int(i) for i in active],
                "rows": [[cell(v) for v in r[active]] for r in test],
                "expected": [float(p) for p in expected],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"{model_path} sha256={digest} trees={booster.num_trees()}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
