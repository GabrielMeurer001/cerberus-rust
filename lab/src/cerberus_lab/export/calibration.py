"""Calibração e faixa de revisão de um modelo `cerberus-lgbm/1` já exportado, sem retreinar (H4).

- O calibrador isotônico é ajustado só no split `calibration` e exportado como tabela de pontos
  (`x` crescente, `y` não decrescente), que o núcleo interpola linearmente como o
  `IsotonicRegression.predict` do scikit-learn.
- O limiar baixo da faixa de revisão é escolhido no split `threshold`, em score cru, para que só
  `low_fnr_target` dos maliciosos fiquem abaixo dele. O limiar alto continua o do manifesto.
- O booster não muda: o SHA-256 no manifesto continua valendo. O split `test` não é aberto.
"""

from __future__ import annotations

import json
from pathlib import Path

import lightgbm as lgb
import numpy as np

from cerberus_lab.evaluation.metrics import evaluate_binary, fit_calibrator, select_two_thresholds
from cerberus_lab.training.g1_real import _load_split

MAX_POINTS = 10_000


def calibrate_manifest(
    manifest_path: Path,
    splits_dir: Path,
    *,
    training_scope: str,
    low_fnr_target: float = 0.01,
) -> dict:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    booster = lgb.Booster(model_file=str(manifest_path.parent / manifest["booster_file"]))
    high = float(manifest["threshold"])

    x_cal, y_cal = _load_split(splits_dir, "calibration")
    x_thr, y_thr = _load_split(splits_dir, "threshold")
    cal_raw = booster.predict(np.asarray(x_cal, dtype=np.float32))
    thr_raw = booster.predict(np.asarray(x_thr, dtype=np.float32))
    y_thr = np.asarray(y_thr, dtype=np.int32)

    iso = fit_calibrator(cal_raw, np.asarray(y_cal, dtype=np.int32), method="isotonic")
    xs = np.asarray(iso.X_thresholds_, dtype=np.float64)
    ys = np.asarray(iso.y_thresholds_, dtype=np.float64)
    if len(xs) < 2 or len(xs) > MAX_POINTS:
        raise ValueError(f"tabela isotônica com {len(xs)} pontos; esperado 2 a {MAX_POINTS}")

    pos = thr_raw[y_thr == 1]
    low = float(np.quantile(pos, low_fnr_target))
    if not (0.0 < low < high):
        raise ValueError(f"limiar baixo {low} fora de (0, {high})")
    band = select_two_thresholds(y_thr, thr_raw, low_fnr_target=low_fnr_target)

    manifest["calibration"] = {
        "method": "isotonic",
        "fit_split": "calibration",
        "x": xs.tolist(),
        "y": ys.tolist(),
    }
    manifest["review_threshold"] = low
    manifest["training_scope"] = training_scope
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    calibrated = np.interp(thr_raw, xs, ys)
    return {
        "manifest": str(manifest_path),
        "points": int(len(xs)),
        "threshold": high,
        "review_threshold": low,
        "low_fnr_target": low_fnr_target,
        "review_band_rate_threshold_split": float(np.mean((thr_raw >= low) & (thr_raw < high))),
        "review_band_rate_benign_threshold_split": float(np.mean((thr_raw[y_thr == 0] >= low) & (thr_raw[y_thr == 0] < high))),
        "high_threshold_recomputed": band["threshold_high"],
        "brier_raw": evaluate_binary(y_thr, thr_raw).brier,
        "brier_calibrated": evaluate_binary(y_thr, calibrated).brier,
        "test_unsealed": False,
    }
