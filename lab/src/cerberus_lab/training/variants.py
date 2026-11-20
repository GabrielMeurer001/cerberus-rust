"""Variantes do G1 comparadas no mesmo `val` com bootstrap pareado (A3 e A4 do Volume 03).

- `full-columns`: mesmas linhas e hiperparâmetros, mas com as 174 colunas `MISSING` reais. Mede
  quanto vale fechar a paridade no Rust. O modelo não é exportável para o núcleo.
- `official-params`: hiperparâmetros lidos do modelo oficial EMBER2024, treinados do zero nos nossos
  splits. Só a configuração é copiada; os pesos oficiais nunca entram (eles viram `val`).
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict
from pathlib import Path

import numpy as np
import polars as pl
from sklearn.metrics import roc_curve

from cerberus_lab.contract import LAB_ROOT
from cerberus_lab.data.ingest import DEFAULT_STORAGE_DIR
from cerberus_lab.evaluation.external import EXTERNAL_DIR
from cerberus_lab.evaluation.metrics import evaluate_binary
from cerberus_lab.training.g1_real import _load_split, fit_lgbm

VARIANTS = ("full-columns", "official-params")
# Hiperparâmetros copiados do oficial; categóricos ficam fora porque o loader Rust os recusa.
OFFICIAL_KEYS = (
    "learning_rate",
    "num_leaves",
    "min_data_in_leaf",
    "feature_fraction",
    "bagging_fraction",
    "bagging_freq",
    "lambda_l1",
    "lambda_l2",
    "max_depth",
    "max_bin",
)


def official_params(model_path: Path) -> tuple[dict, int]:
    """Lê a seção `parameters:` do texto LightGBM: (hiperparâmetros, num_iterations)."""
    text = model_path.read_text(encoding="utf-8", errors="replace")
    found = dict(re.findall(r"^\[(\w+): ([^\]]*)\]$", text, re.M))
    if not found:
        raise ValueError(f"{model_path} sem seção parameters")
    params = {}
    for key in OFFICIAL_KEYS:
        if key in found:
            raw = found[key]
            params[key] = int(raw) if re.fullmatch(r"-?\d+", raw) else float(raw)
    return params, int(found.get("num_iterations", "100"))


def _tpr(y: np.ndarray, s: np.ndarray, target: float) -> float:
    fpr, tpr, _ = roc_curve(y, s)
    return float(tpr[np.flatnonzero(fpr <= target)[-1]])


def paired_bootstrap(
    y: np.ndarray, base: np.ndarray, variant: np.ndarray, target_fpr: float, *, n_boot: int = 1000, seed: int = 0
) -> dict:
    """Delta de TPR @ FPR (variante − base) com IC95% por reamostragem pareada das mesmas linhas."""
    rng = np.random.default_rng(seed)
    deltas = np.empty(n_boot)
    n = len(y)
    for i in range(n_boot):
        idx = rng.integers(0, n, n)
        deltas[i] = _tpr(y[idx], variant[idx], target_fpr) - _tpr(y[idx], base[idx], target_fpr)
    return {
        "target_fpr": target_fpr,
        "delta": _tpr(y, variant, target_fpr) - _tpr(y, base, target_fpr),
        "ci95_low": float(np.quantile(deltas, 0.025)),
        "ci95_high": float(np.quantile(deltas, 0.975)),
    }


def _same_rows(a: Path, b: Path, split: str) -> None:
    """A ablação só vale se as duas materializações tiverem as mesmas linhas na mesma ordem."""

    def order(d: Path) -> list[str]:
        meta = pl.read_parquet(d / "metadata.parquet").filter(pl.col("split") == split).sort("split_row")
        return meta["sha256"].to_list()

    if order(a) != order(b):
        raise RuntimeError(f"{a} e {b} divergem nas linhas de '{split}'; rematerialize com a mesma revisão")


def run_variants(
    variants: tuple[str, ...],
    *,
    splits_dir: Path = DEFAULT_STORAGE_DIR / "splits_v1",
    full_splits_dir: Path = DEFAULT_STORAGE_DIR / "splits_v1_full",
    official_model: Path = EXTERNAL_DIR / "ember2024-win64" / "EMBER2024_Win64.model",
    seed: int = 42,
    rounds: int = 1500,
    n_boot: int = 1000,
    out_path: Path = LAB_ROOT / "artifacts" / "external" / "variants_report.json",
    mlflow_uri: str | None = None,
) -> dict:
    unknown = set(variants) - set(VARIANTS)
    if unknown:
        raise ValueError(f"variantes desconhecidas: {sorted(unknown)}")
    x_train, y_train = _load_split(splits_dir, "train")
    x_val, y_val = _load_split(splits_dir, "val")
    y = np.asarray(y_val, dtype=np.int32)

    def fit(xt, xv, **kw) -> tuple[np.ndarray, dict]:
        t0 = time.perf_counter()
        booster = fit_lgbm(xt, y_train, xv, y_val, seed=seed, **kw)
        scores = booster.predict(np.asarray(xv, dtype=np.float32), num_iteration=booster.best_iteration)
        info = {"best_iteration": int(booster.best_iteration), "train_seconds": round(time.perf_counter() - t0, 1)}
        return scores, info

    print("[variantes] base: G1 mascarado...", flush=True)
    base_scores, base_info = fit(x_train, x_val, rounds=rounds)
    report: dict = {
        "seed": seed,
        "test_unsealed": False,
        "base": {**base_info, "val": asdict(evaluate_binary(y, base_scores))},
        "variants": {},
    }

    for name in variants:
        print(f"[variantes] {name}...", flush=True)
        extra: dict = {}
        if name == "full-columns":
            for split in ("train", "val"):
                _same_rows(splits_dir, full_splits_dir, split)
            xt, _ = _load_split(full_splits_dir, "train")
            xv, _ = _load_split(full_splits_dir, "val")
            scores, info = fit(xt, xv, rounds=rounds)
        else:
            params, n_iter = official_params(official_model)
            extra = {"official_params": params, "official_num_iterations": n_iter, "categorical": "excluído (Rust)"}
            scores, info = fit(x_train, x_val, rounds=n_iter, params=params)
        report["variants"][name] = {
            **info,
            **extra,
            "val": asdict(evaluate_binary(y, scores)),
            "delta_vs_base": [
                paired_bootstrap(y, base_scores, scores, t, n_boot=n_boot, seed=seed) for t in (0.001, 0.0001)
            ],
        }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if mlflow_uri:
        import mlflow

        mlflow.set_tracking_uri(mlflow_uri)
        mlflow.set_experiment("cerberus-lab-variants")
        with mlflow.start_run(run_name="+".join(variants)):
            mlflow.log_params({"variants": ",".join(variants), "seed": seed, "test_unsealed": False})
            for name, v in report["variants"].items():
                for d in v["delta_vs_base"]:
                    tag = f"{name}_tpr_delta_fpr_{d['target_fpr']}"
                    mlflow.log_metrics({tag: d["delta"], f"{tag}_ci_low": d["ci95_low"], f"{tag}_ci_high": d["ci95_high"]})
            mlflow.log_artifact(str(out_path))
    return report
