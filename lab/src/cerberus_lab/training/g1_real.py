"""Execução real do Gate G1 sobre os splits congelados do EMBER2024 Win64 (sem tocar no teste oficial)."""

from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path

import lightgbm as lgb
import mlflow
import numpy as np

from cerberus_lab.contract import LAB_ROOT, REPO_ROOT, load_contract
from cerberus_lab.data.ingest import DEFAULT_STORAGE_DIR
from cerberus_lab.evaluation.leakage import assert_split_allowed
from cerberus_lab.evaluation.metrics import (
    apply_calibrator,
    evaluate_binary,
    fit_calibrator,
    select_two_thresholds,
)
from cerberus_lab.export.lgbm_native import export_cerberus_lgbm_v1
from cerberus_lab.training.baselines import (
    RunResult,
    train_lightgbm,
    train_logistic_regression,
    train_random_forest,
)


def _load_split(
    splits_dir: Path, name: str, limit: int | None = None, *, unseal_test: bool = False
) -> tuple[np.ndarray, np.ndarray]:
    assert_split_allowed(name, unseal_test=unseal_test)
    x = np.load(splits_dir / f"X_{name}.npy", mmap_mode="r")
    y = np.load(splits_dir / f"y_{name}.npy", mmap_mode="r")
    if limit is not None and limit < len(y):
        return np.array(x[:limit], dtype=np.float32), np.array(y[:limit], dtype=np.int32)
    return x, y


G1_LGBM_PARAMS = {
    "objective": "binary",
    "metric": "binary_logloss",
    "learning_rate": 0.05,
    "num_leaves": 63,
    "min_data_in_leaf": 50,
    "feature_fraction": 0.8,
    "bagging_fraction": 0.8,
    "bagging_freq": 1,
    "verbose": -1,
    "n_jobs": 10,
}


def fit_lgbm(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    *,
    seed: int,
    rounds: int,
    params: dict | None = None,
) -> lgb.Booster:
    """LightGBM do G1 com early stopping na `val`; `params` sobrescreve os hiperparâmetros."""
    dtrain = lgb.Dataset(np.asarray(x_train, dtype=np.float32), label=np.asarray(y_train, dtype=np.int32), free_raw_data=True)
    dval = lgb.Dataset(np.asarray(x_val, dtype=np.float32), label=np.asarray(y_val, dtype=np.int32), reference=dtrain, free_raw_data=True)
    return lgb.train(
        {**G1_LGBM_PARAMS, **(params or {}), "seed": seed},
        dtrain,
        num_boost_round=rounds,
        valid_sets=[dval],
        callbacks=[lgb.early_stopping(50, verbose=False)],
    )


def evaluate_local_benign_oracle(
    booster: lgb.Booster,
    threshold: float,
    jsonl_path: Path = REPO_ROOT / "corpus" / "local" / "paridade_total.jsonl",
) -> dict | None:
    """Mede taxa de alerta (shadow) nos 2.044 PEs benignos locais do EXP-06."""
    if not jsonl_path.is_file():
        return None
    ctr = load_contract()
    vecs = []
    with jsonl_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            vecs.append(row["vector"])
    x = ctr.mask_missing(np.asarray(vecs, dtype=np.float32), copy=False)
    scores = booster.predict(x, num_iteration=booster.best_iteration)
    flagged = int((scores >= threshold).sum())
    return {
        "n_benign_local": len(vecs),
        "threshold": float(threshold),
        "flagged_above_threshold": flagged,
        "fpr_local": flagged / max(len(vecs), 1),
        "score_p50": float(np.quantile(scores, 0.50)),
        "score_p95": float(np.quantile(scores, 0.95)),
        "score_p99": float(np.quantile(scores, 0.99)),
        "score_max": float(np.max(scores)),
    }


def run_g1_baselines(
    *,
    splits_dir: Path = DEFAULT_STORAGE_DIR / "splits_v1",
    mlflow_uri: str = f"sqlite:///{(LAB_ROOT / 'mlflow.db').as_posix()}",
    export_dir: Path = REPO_ROOT / "models" / "lgbm-ember2024-g1",
    models: tuple[str, ...] = ("logreg", "rf", "lgbm"),
    max_train: int | None = None,
    max_val: int | None = None,
    seed: int = 42,
    name: str | None = None,
    domain: str = "pe64",
) -> dict:
    """Treina baselines G1 no split congelado `train`/`val`, calibra em `calibration` e define limiares em `threshold`.

    O split `test` (12 semanas oficiais) nunca é aberto nesta etapa.
    """
    ctr = load_contract()
    x_train, y_train = _load_split(splits_dir, "train", limit=max_train)
    x_val, y_val = _load_split(splits_dir, "val", limit=max_val)
    x_cal, y_cal = _load_split(splits_dir, "calibration")
    x_thr, y_thr = _load_split(splits_dir, "threshold")

    mlflow.set_tracking_uri(mlflow_uri)
    exp_name = "cerberus-lab-g1-subset" if max_train else "cerberus-lab-g1-full"
    mlflow.set_experiment(exp_name)

    summary: dict[str, dict] = {}
    tag = "subset" if max_train else "full"

    def log_run(res: RunResult, extra_metrics: dict | None = None, artifact: Path | None = None) -> None:
        with mlflow.start_run(run_name=f"{res.model_name}-{tag}"):
            mlflow.log_params(
                {
                    "model": res.model_name,
                    "feature_schema_version": ctr.feature_schema_version,
                    "n_train": int(len(y_train)),
                    "n_val": int(len(y_val)),
                    "seed": seed,
                    "mode": tag,
                }
            )
            metrics_dict = {
                "train_seconds": res.train_seconds,
                "predict_ms_per_1k": res.predict_ms_per_1k,
                **{
                    k: float(v)
                    for k, v in asdict(res.val_metrics).items()
                    if isinstance(v, (int, float))
                },
            }
            if extra_metrics:
                metrics_dict.update({k: float(v) for k, v in extra_metrics.items() if isinstance(v, (int, float))})
            mlflow.log_metrics(metrics_dict)
            if artifact is not None and artifact.is_file():
                mlflow.log_artifact(str(artifact))

    if "logreg" in models:
        print(f"[G1] Treinando Logistic Regression ({len(y_train):,} treino / {len(y_val):,} val)...", flush=True)
        _, res = train_logistic_regression(
            np.asarray(x_train, dtype=np.float32),
            np.asarray(y_train, dtype=np.int32),
            np.asarray(x_val, dtype=np.float32),
            np.asarray(y_val, dtype=np.int32),
            contract=ctr,
            c=1.0,
            seed=seed,
        )
        log_run(res)
        summary["logistic_regression"] = asdict(res)
        print(
            f"  LogReg: PR-AUC={res.val_metrics.pr_auc:.4f} TPR@0.1%={res.val_metrics.tpr_at_fpr_0_1pct:.4f} "
            f"TPR@0.01%={res.val_metrics.tpr_at_fpr_0_01pct:.4f} ({res.train_seconds:.1f}s)",
            flush=True,
        )

    if "rf" in models:
        print(f"[G1] Treinando Random Forest ({len(y_train):,} treino / {len(y_val):,} val)...", flush=True)
        _, res = train_random_forest(
            np.asarray(x_train, dtype=np.float32),
            np.asarray(y_train, dtype=np.int32),
            np.asarray(x_val, dtype=np.float32),
            np.asarray(y_val, dtype=np.int32),
            contract=ctr,
            n_estimators=100 if max_train else 200,
            max_depth=18 if max_train else 24,
            min_samples_leaf=5,
            seed=seed,
        )
        log_run(res)
        summary["random_forest"] = asdict(res)
        print(
            f"  RF:     PR-AUC={res.val_metrics.pr_auc:.4f} TPR@0.1%={res.val_metrics.tpr_at_fpr_0_1pct:.4f} "
            f"TPR@0.01%={res.val_metrics.tpr_at_fpr_0_01pct:.4f} ({res.train_seconds:.1f}s)",
            flush=True,
        )

    if "lgbm" in models:
        print(f"[G1] Treinando LightGBM ({len(y_train):,} treino / {len(y_val):,} val)...", flush=True)
        t0 = time.perf_counter()
        booster = fit_lgbm(x_train, y_train, x_val, y_val, seed=seed, rounds=500 if max_train else 1500)
        train_s = time.perf_counter() - t0

        t1 = time.perf_counter()
        val_scores = booster.predict(np.asarray(x_val, dtype=np.float32), num_iteration=booster.best_iteration)
        pred_ms = ((time.perf_counter() - t1) * 1000.0) / max(len(y_val), 1) * 1000.0
        val_metrics = evaluate_binary(np.asarray(y_val, dtype=np.int32), val_scores)

        # Calibração isotônica na partição `calibration` (4 sem) e política de limiares em `threshold` (4 sem).
        cal_raw = booster.predict(np.asarray(x_cal, dtype=np.float32), num_iteration=booster.best_iteration)
        cal = fit_calibrator(cal_raw, np.asarray(y_cal, dtype=np.int32), method="isotonic")
        thr_raw = booster.predict(np.asarray(x_thr, dtype=np.float32), num_iteration=booster.best_iteration)
        thr_cal = apply_calibrator(cal, thr_raw)
        thr_metrics_raw = evaluate_binary(np.asarray(y_thr, dtype=np.int32), thr_raw)
        thr_metrics_cal = evaluate_binary(np.asarray(y_thr, dtype=np.int32), thr_cal)
        two_thr = select_two_thresholds(np.asarray(y_thr, dtype=np.int32), thr_cal, high_fpr_target=0.001, low_fnr_target=0.01)

        raw_threshold = thr_metrics_raw.threshold_at_fpr_0_1pct
        if not (0.0 < raw_threshold < 1.0):
            raw_threshold = 0.5
        manifest_path = export_cerberus_lgbm_v1(
            booster,
            export_dir,
            name=name or f"ember2024-lgbm-{tag}",
            threshold=raw_threshold,
            contract=ctr,
            domain=domain,
        )
        local_benign = evaluate_local_benign_oracle(booster, raw_threshold)

        res = RunResult("lightgbm", train_s, pred_ms, val_metrics, manifest_path)
        extra = {
            "best_iteration": booster.best_iteration,
            "thr_split_brier_raw": thr_metrics_raw.brier,
            "thr_split_brier_cal": thr_metrics_cal.brier,
            "thr_split_tpr_at_0_1pct": thr_metrics_raw.tpr_at_fpr_0_1pct,
            "thr_split_tpr_at_0_01pct": thr_metrics_raw.tpr_at_fpr_0_01pct,
            "policy_threshold_low_cal": two_thr["threshold_low"],
            "policy_threshold_high_cal": two_thr["threshold_high"],
            "policy_review_band_rate": two_thr["review_band_rate"],
            **({f"local_benign_{k}": v for k, v in local_benign.items() if isinstance(v, (int, float))} if local_benign else {}),
        }
        log_run(res, extra_metrics=extra, artifact=manifest_path)

        lgbm_report = {
            "model": "lightgbm",
            "best_iteration": booster.best_iteration,
            "train_seconds": round(train_s, 2),
            "predict_ms_per_1k": round(pred_ms, 2),
            "val_metrics": asdict(val_metrics),
            "threshold_split_raw": asdict(thr_metrics_raw),
            "threshold_split_calibrated": asdict(thr_metrics_cal),
            "two_thresholds_calibrated": two_thr,
            "local_benign_exp06": local_benign,
            "exported_manifest": str(manifest_path),
        }
        (export_dir / "g1_report.json").write_text(json.dumps(lgbm_report, indent=2) + "\n", encoding="utf-8")
        summary["lightgbm"] = lgbm_report
        print(
            f"  LGBM:   PR-AUC={val_metrics.pr_auc:.4f} TPR@0.1%={val_metrics.tpr_at_fpr_0_1pct:.4f} "
            f"TPR@0.01%={val_metrics.tpr_at_fpr_0_01pct:.4f} best_iter={booster.best_iteration} ({train_s:.1f}s)\n"
            f"          Calibração Brier {thr_metrics_raw.brier:.5f} -> {thr_metrics_cal.brier:.5f} | "
            f"Manifesto: {manifest_path}",
            flush=True,
        )
        if local_benign:
            print(
                f"          Benignos locais (EXP-06): {local_benign['flagged_above_threshold']}/{local_benign['n_benign_local']} "
                f"acima de {raw_threshold:.4f} (p95={local_benign['score_p95']:.4f}, max={local_benign['score_max']:.4f})",
                flush=True,
            )

    return summary
