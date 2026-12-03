"""Métricas de segurança, calibração e política de dois limiares (PDF p. 11–12)."""

from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, log_loss, roc_curve


@dataclass(frozen=True)
class BinaryMetrics:
    n_samples: int
    n_malicious: int
    n_benign: int
    prevalence: float
    pr_auc: float
    brier: float
    logloss: float
    tpr_at_fpr_0_1pct: float
    threshold_at_fpr_0_1pct: float
    observed_fpr_at_0_1pct: float
    tpr_at_fpr_0_01pct: float
    threshold_at_fpr_0_01pct: float
    observed_fpr_at_0_01pct: float


def tpr_at_fpr(y_true: np.ndarray, y_score: np.ndarray, target_fpr: float) -> tuple[float, float, float]:
    """Retorna (tpr, threshold, observed_fpr) no maior TPR com FPR <= target_fpr."""
    fpr, tpr, thresholds = roc_curve(y_true, y_score)
    valid = np.flatnonzero(fpr <= target_fpr)
    if len(valid) == 0:
        return 0.0, 1.0, 0.0
    idx = int(valid[-1])
    thr = float(thresholds[idx])
    if not math.isfinite(thr):
        thr = 1.0
    return float(tpr[idx]), float(min(max(thr, 1e-6), 1.0 - 1e-6)), float(fpr[idx])


def evaluate_binary(y_true: np.ndarray, y_score: np.ndarray) -> BinaryMetrics:
    y = np.asarray(y_true, dtype=np.int32)
    s = np.clip(np.asarray(y_score, dtype=np.float64), 1e-7, 1.0 - 1e-7)
    n = int(len(y))
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    if n_pos == 0 or n_neg == 0:
        raise ValueError("avaliação binária exige exemplos positivos e negativos")

    tpr_01, thr_01, fpr_01 = tpr_at_fpr(y, s, 0.001)
    tpr_001, thr_001, fpr_001 = tpr_at_fpr(y, s, 0.0001)
    return BinaryMetrics(
        n_samples=n,
        n_malicious=n_pos,
        n_benign=n_neg,
        prevalence=n_pos / n,
        pr_auc=float(average_precision_score(y, s)),
        brier=float(brier_score_loss(y, s)),
        logloss=float(log_loss(y, s)),
        tpr_at_fpr_0_1pct=tpr_01,
        threshold_at_fpr_0_1pct=thr_01,
        observed_fpr_at_0_1pct=fpr_01,
        tpr_at_fpr_0_01pct=tpr_001,
        threshold_at_fpr_0_01pct=thr_001,
        observed_fpr_at_0_01pct=fpr_001,
    )


def fit_calibrator(scores: np.ndarray, y_true: np.ndarray, method: str = "isotonic"):
    """Ajusta calibração em partição separada (nunca no treino nem no teste)."""
    s = np.asarray(scores, dtype=np.float64)
    y = np.asarray(y_true, dtype=np.int32)
    if method == "isotonic":
        cal = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
        cal.fit(s, y)
        return cal
    if method == "platt":
        logits = np.log(np.clip(s, 1e-7, 1 - 1e-7) / (1.0 - np.clip(s, 1e-7, 1 - 1e-7)))
        cal = LogisticRegression(C=1e6, solver="lbfgs")
        cal.fit(logits.reshape(-1, 1), y)
        return cal
    raise ValueError(f"método de calibração desconhecido: {method}")


def apply_calibrator(cal, scores: np.ndarray) -> np.ndarray:
    s = np.asarray(scores, dtype=np.float64)
    if isinstance(cal, IsotonicRegression):
        return np.asarray(cal.predict(s), dtype=np.float64)
    logits = np.log(np.clip(s, 1e-7, 1 - 1e-7) / (1.0 - np.clip(s, 1e-7, 1 - 1e-7)))
    return np.asarray(cal.predict_proba(logits.reshape(-1, 1))[:, 1], dtype=np.float64)


def select_two_thresholds(
    y_true: np.ndarray,
    calibrated_scores: np.ndarray,
    *,
    high_fpr_target: float = 0.001,
    low_fnr_target: float = 0.01,
) -> dict[str, float]:
    """Seleciona limiar alto (FPR <= high_fpr_target) e limiar baixo (FNR <= low_fnr_target)."""
    y = np.asarray(y_true, dtype=np.int32)
    s = np.asarray(calibrated_scores, dtype=np.float64)
    _, high_thr, obs_fpr = tpr_at_fpr(y, s, high_fpr_target)
    pos_scores = s[y == 1]
    low_thr = float(np.quantile(pos_scores, low_fnr_target)) if len(pos_scores) else 0.0
    low_thr = min(low_thr, high_thr)
    review_rate = float(np.mean((s >= low_thr) & (s < high_thr)))
    return {
        "threshold_low": float(low_thr),
        "threshold_high": float(high_thr),
        "observed_high_fpr": float(obs_fpr),
        "review_band_rate": review_rate,
    }
