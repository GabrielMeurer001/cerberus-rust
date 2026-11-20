"""Baselines G1 (Logistic Regression, Random Forest, LightGBM) com registro em MLflow."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass
from pathlib import Path

import lightgbm as lgb
import mlflow
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from cerberus_lab.contract import FeatureContract, load_contract
from cerberus_lab.evaluation.metrics import BinaryMetrics, evaluate_binary
from cerberus_lab.export.lgbm_native import export_cerberus_lgbm_v1


@dataclass(frozen=True)
class RunResult:
    model_name: str
    train_seconds: float
    predict_ms_per_1k: float
    val_metrics: BinaryMetrics
    exported_manifest: Path | None = None


def _reproduced_slice(x: np.ndarray, contract: FeatureContract) -> np.ndarray:
    """Seleciona só as 2.394 colunas reproduzidas em Rust (modelos sklearn não usam NaN nativo)."""
    return np.nan_to_num(x[:, contract.reproduced_indices], nan=0.0, posinf=0.0, neginf=0.0)


def train_logistic_regression(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    *,
    contract: FeatureContract,
    c: float = 1.0,
    seed: int = 42,
) -> tuple[Pipeline, RunResult]:
    xtr = _reproduced_slice(x_train, contract)
    xva = _reproduced_slice(x_val, contract)
    pipe = Pipeline(
        [
            ("impute", SimpleImputer(strategy="median")),
            ("scale", StandardScaler()),
            ("clf", LogisticRegression(C=c, max_iter=500, random_state=seed)),
        ]
    )
    t0 = time.perf_counter()
    pipe.fit(xtr, y_train)
    train_s = time.perf_counter() - t0

    t1 = time.perf_counter()
    scores = pipe.predict_proba(xva)[:, 1]
    pred_ms = ((time.perf_counter() - t1) * 1000.0) / max(len(xva), 1) * 1000.0
    metrics = evaluate_binary(y_val, scores)
    return pipe, RunResult("logistic_regression", train_s, pred_ms, metrics)


def train_random_forest(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    *,
    contract: FeatureContract,
    n_estimators: int = 100,
    max_depth: int = 12,
    min_samples_leaf: int = 5,
    seed: int = 42,
) -> tuple[RandomForestClassifier, RunResult]:
    xtr = _reproduced_slice(x_train, contract)
    xva = _reproduced_slice(x_val, contract)
    clf = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        min_samples_leaf=min_samples_leaf,
        max_features="sqrt",
        n_jobs=4,
        random_state=seed,
    )
    t0 = time.perf_counter()
    clf.fit(xtr, y_train)
    train_s = time.perf_counter() - t0

    t1 = time.perf_counter()
    scores = clf.predict_proba(xva)[:, 1]
    pred_ms = ((time.perf_counter() - t1) * 1000.0) / max(len(xva), 1) * 1000.0
    metrics = evaluate_binary(y_val, scores)
    return clf, RunResult("random_forest", train_s, pred_ms, metrics)


def train_lightgbm(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    *,
    contract: FeatureContract,
    num_boost_round: int = 200,
    num_leaves: int = 31,
    learning_rate: float = 0.05,
    min_data_in_leaf: int = 20,
    seed: int = 42,
    export_dir: Path | None = None,
    export_name: str = "lgbm-baseline",
) -> tuple[lgb.Booster, RunResult]:
    # Mantém 2.568 colunas na posição exata do contrato, com as 174 colunas de MISSING em NaN.
    xtr = contract.mask_missing(x_train, copy=True)
    xva = contract.mask_missing(x_val, copy=True)
    dtrain = lgb.Dataset(xtr, label=y_train, free_raw_data=False)
    dval = lgb.Dataset(xva, label=y_val, reference=dtrain, free_raw_data=False)
    params = {
        "objective": "binary",
        "metric": "binary_logloss",
        "learning_rate": learning_rate,
        "num_leaves": num_leaves,
        "min_data_in_leaf": min_data_in_leaf,
        "feature_fraction": 0.8,
        "seed": seed,
        "verbose": -1,
        "n_jobs": 6,
    }
    t0 = time.perf_counter()
    booster = lgb.train(
        params,
        dtrain,
        num_boost_round=num_boost_round,
        valid_sets=[dval],
        callbacks=[lgb.early_stopping(30, verbose=False)],
    )
    train_s = time.perf_counter() - t0

    t1 = time.perf_counter()
    scores = booster.predict(xva, num_iteration=booster.best_iteration)
    pred_ms = ((time.perf_counter() - t1) * 1000.0) / max(len(xva), 1) * 1000.0
    metrics = evaluate_binary(y_val, scores)

    manifest_path = None
    if export_dir is not None:
        thr = metrics.threshold_at_fpr_0_1pct
        if not (0.0 < thr < 1.0):
            thr = 0.5
        manifest_path = export_cerberus_lgbm_v1(
            booster,
            export_dir,
            name=export_name,
            threshold=thr,
            contract=contract,
        )
    return booster, RunResult("lightgbm", train_s, pred_ms, metrics, manifest_path)


def run_synthetic_smoke(
    *,
    mlflow_uri: str,
    export_dir: Path,
    n_train: int = 800,
    n_val: int = 300,
    seed: int = 42,
    contract: FeatureContract | None = None,
) -> list[RunResult]:
    """Smoke test G0/G1: valida contrato, treino dos 3 baselines, MLflow e exportação nativa."""
    ctr = contract or load_contract()
    rng = np.random.default_rng(seed)

    def make_split(n: int):
        x = rng.normal(0.0, 1.0, size=(n, ctr.dim)).astype(np.float32)
        y = rng.integers(0, 2, size=n, dtype=np.int32)
        # Sinal sintético só nas colunas reproduzidas (grupos general/histogram/section).
        signal_cols = [0, 1, 10, 270, 775, 1000]
        x[y == 1][:, signal_cols]  # validação de índice
        for col in signal_cols:
            x[:, col] += y * 1.4
        return ctr.mask_missing(x, copy=False), y

    x_train, y_train = make_split(n_train)
    x_val, y_val = make_split(n_val)

    mlflow.set_tracking_uri(mlflow_uri)
    mlflow.set_experiment("cerberus-lab-smoke")

    results: list[RunResult] = []
    runners = [
        lambda: train_logistic_regression(x_train, y_train, x_val, y_val, contract=ctr, seed=seed),
        lambda: train_random_forest(
            x_train, y_train, x_val, y_val, contract=ctr, n_estimators=40, max_depth=8, seed=seed
        ),
        lambda: train_lightgbm(
            x_train,
            y_train,
            x_val,
            y_val,
            contract=ctr,
            num_boost_round=60,
            num_leaves=15,
            min_data_in_leaf=10,
            seed=seed,
            export_dir=export_dir,
            export_name="smoke-lgbm",
        ),
    ]
    for fn in runners:
        _, res = fn()
        with mlflow.start_run(run_name=res.model_name):
            mlflow.log_params(
                {
                    "model": res.model_name,
                    "feature_schema_version": ctr.feature_schema_version,
                    "seed": seed,
                    "mode": "smoke",
                }
            )
            mlflow.log_metrics(
                {
                    "train_seconds": res.train_seconds,
                    "predict_ms_per_1k": res.predict_ms_per_1k,
                    **{
                        k: float(v)
                        for k, v in asdict(res.val_metrics).items()
                        if isinstance(v, (int, float))
                    },
                }
            )
            if res.exported_manifest is not None:
                mlflow.log_artifact(str(res.exported_manifest))
        results.append(res)
    return results
