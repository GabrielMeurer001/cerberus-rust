"""Smoke test G0/G1: 3 baselines, MLflow local, calibração e exportação cerberus-lgbm/1."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import numpy as np

from cerberus_lab.contract import load_contract
from cerberus_lab.evaluation.metrics import apply_calibrator, fit_calibrator, select_two_thresholds
from cerberus_lab.training.baselines import run_synthetic_smoke


def test_smoke_baselines_mlflow_and_native_export(tmp_path: Path) -> None:
    mlflow_db = tmp_path / "mlflow.db"
    export_dir = tmp_path / "lgbm"

    results = run_synthetic_smoke(
        mlflow_uri=f"sqlite:///{mlflow_db.as_posix()}",
        export_dir=export_dir,
        n_train=400,
        n_val=200,
        seed=42,
    )
    assert [r.model_name for r in results] == ["logistic_regression", "random_forest", "lightgbm"]
    for res in results:
        assert res.val_metrics.pr_auc > 0.7

    manifest_path = export_dir / "manifest.json"
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    contract = load_contract()
    assert manifest["format"] == "cerberus-lgbm/1"
    assert manifest["feature_schema_version"] == contract.feature_schema_version
    booster_bytes = (export_dir / manifest["booster_file"]).read_bytes()
    assert hashlib.sha256(booster_bytes).hexdigest() == manifest["booster_sha256"]
    assert mlflow_db.is_file()


def test_calibration_and_two_thresholds() -> None:
    rng = np.random.default_rng(7)
    y = np.concatenate([np.zeros(400, dtype=np.int32), np.ones(400, dtype=np.int32)])
    raw = np.concatenate([rng.uniform(0.01, 0.35, 400), rng.uniform(0.65, 0.99, 400)])
    for method in ("isotonic", "platt"):
        cal = fit_calibrator(raw, y, method=method)
        scores = apply_calibrator(cal, raw)
        assert np.all((scores >= 0.0) & (scores <= 1.0))
        policy = select_two_thresholds(y, scores)
        assert 0.0 <= policy["threshold_low"] <= policy["threshold_high"] <= 1.0


def test_export_declares_pe_domain(tmp_path: Path) -> None:
    import lightgbm as lgb
    import pytest

    from cerberus_lab.export.lgbm_native import export_cerberus_lgbm_v1

    contract = load_contract()
    rng = np.random.default_rng(0)
    x = rng.normal(size=(200, contract.dim)).astype(np.float32)
    x = contract.mask_missing(x)
    y = (x[:, 0] > 0).astype(np.int32)
    booster = lgb.train({"objective": "binary", "verbose": -1, "num_leaves": 4}, lgb.Dataset(x, y), 3)

    default = json.loads(export_cerberus_lgbm_v1(booster, tmp_path / "a", name="a", threshold=0.5).read_text())
    assert default["domain"] == "pe64"
    pe32 = json.loads(
        export_cerberus_lgbm_v1(booster, tmp_path / "b", name="b", threshold=0.5, domain="pe32").read_text()
    )
    assert pe32["domain"] == "pe32"
    net = json.loads(
        export_cerberus_lgbm_v1(booster, tmp_path / "d", name="d", threshold=0.5, domain="dotnet").read_text()
    )
    assert net["domain"] == "dotnet"
    with pytest.raises(ValueError):
        export_cerberus_lgbm_v1(booster, tmp_path / "c", name="c", threshold=0.5, domain="arm64")


def test_calibrate_adds_isotonic_table_and_review_band_without_touching_booster(tmp_path: Path) -> None:
    import lightgbm as lgb

    from cerberus_lab.export.calibration import calibrate_manifest
    from cerberus_lab.export.lgbm_native import export_cerberus_lgbm_v1

    contract = load_contract()
    rng = np.random.default_rng(1)

    def split(n: int) -> tuple[np.ndarray, np.ndarray]:
        x = contract.mask_missing(rng.normal(size=(n, contract.dim)).astype(np.float32))
        y = (x[:, 0] + rng.normal(scale=0.5, size=n) > 0).astype(np.int32)
        return x, y

    x_tr, y_tr = split(600)
    booster = lgb.train({"objective": "binary", "verbose": -1, "num_leaves": 8}, lgb.Dataset(x_tr, y_tr), 20)
    splits = tmp_path / "splits"
    splits.mkdir()
    for name in ("calibration", "threshold"):
        x, y = split(400)
        np.save(splits / f"X_{name}.npy", x)
        np.save(splits / f"y_{name}.npy", y)
    path = export_cerberus_lgbm_v1(booster, tmp_path / "m", name="m", threshold=0.9)
    before = json.loads(path.read_text())

    report = calibrate_manifest(path, splits, training_scope="ember2024/Win64_train")
    after = json.loads(path.read_text())
    xs, ys = after["calibration"]["x"], after["calibration"]["y"]
    assert after["booster_sha256"] == before["booster_sha256"]
    assert after["calibration"]["method"] == "isotonic" and len(xs) == len(ys) >= 2
    assert all(a < b for a, b in zip(xs, xs[1:])) and all(a <= b for a, b in zip(ys, ys[1:]))
    assert 0.0 < after["review_threshold"] < after["threshold"] == before["threshold"]
    assert after["training_scope"] == "ember2024/Win64_train"
    assert report["test_unsealed"] is False
