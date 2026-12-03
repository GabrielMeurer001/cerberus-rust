"""Avaliação única do teste selado para `ML-02` (protocolo em docs/09-Experimentos/Protocolo-ML-02.md).

O protocolo, os limiares e as coortes são fixados e commitados antes da abertura. Cada subconjunto
grava `test_unsealed.json` ao começar: uma segunda execução depois de `done` é recusada.
O braço "sem ML" é "nenhuma detecção" (hashes e regras YARA não leem vetores), então o ganho de
recall é a própria recall do modelo, com essa limitação declarada.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import polars as pl
from scipy.stats import beta

from cerberus_lab.contract import REPO_ROOT
from cerberus_lab.data.ingest import DEFAULT_STORAGE_DIR
from cerberus_lab.evaluation.metrics import evaluate_binary
from cerberus_lab.evaluation.similarity_audit import read_tlsh
from cerberus_lab.training.g1_real import _load_split

PROTOCOL_ID = "ML-02/v1"
PROTOCOL_DOC = "docs/09-Experimentos/Protocolo-ML-02.md"
MODELS = (
    ("lgbm-ember2024-g1", "splits_v1"),
    ("lgbm-ember2024-win32-g1", "splits_win32_v1"),
    ("lgbm-ember2024-dotnet-g1", "splits_dotnet_v1"),
)
BOOTSTRAP = 2000
SEED = 20261119
FPR_LIMIT = 0.002  # teto de 0,1% no split de limiar, com folga de 2x para deriva temporal
MIN_COHORT_MALICIOUS = 100
MONTHS = {"mes1": (52, 55), "mes2": (56, 59), "mes3": (60, 63)}


def clopper_pearson(k: int, n: int) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    lo = 0.0 if k == 0 else float(beta.ppf(0.025, k, n - k + 1))
    hi = 1.0 if k == n else float(beta.ppf(0.975, k + 1, n - k))
    return (lo, hi)


def week_block_bootstrap(weeks: np.ndarray, hits: np.ndarray, *, b: int = BOOTSTRAP, seed: int = SEED) -> tuple[float, float]:
    """IC 95% da recall reamostrando semanas inteiras, para respeitar a correlação dentro da semana."""
    uniq = np.unique(weeks)
    k = np.array([hits[weeks == w].sum() for w in uniq], dtype=np.float64)
    n = np.array([(weeks == w).sum() for w in uniq], dtype=np.float64)
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(uniq), size=(b, len(uniq)))
    rates = k[idx].sum(axis=1) / n[idx].sum(axis=1)
    return (float(np.quantile(rates, 0.025)), float(np.quantile(rates, 0.975)))


def _rate(flag: np.ndarray) -> dict:
    k, n = int(flag.sum()), int(flag.size)
    lo, hi = clopper_pearson(k, n)
    return {"k": k, "n": n, "rate": k / n if n else None, "ci95_cp": [lo, hi]}


def cohort_masks(meta: pl.DataFrame, train_families: set[str], train_tlsh: set[str]) -> dict[str, np.ndarray]:
    fam = meta["family"].fill_null("").to_numpy()
    seen = np.array([f in train_families for f in fam])
    tl = meta["tlsh"].to_list()
    same = np.array([t is not None and t in train_tlsh for t in tl])
    week = meta["week"].to_numpy()
    masks = {
        "familia_vista": (fam != "") & seen,
        "familia_nova": (fam != "") & ~seen,
        "sem_familia": fam == "",
        "tlsh_igual_treino": same,
        "tlsh_diferente": ~same,
    }
    for name, (lo, hi) in MONTHS.items():
        masks[name] = (week >= lo) & (week <= hi)
    return masks


def evaluate_model(model: str, splits: str, storage_dir: Path, ledger_info: dict) -> dict:
    model_dir = REPO_ROOT / "models" / model
    manifest = json.loads((model_dir / "manifest.json").read_text(encoding="utf-8"))
    booster_path = model_dir / manifest["booster_file"]
    digest = hashlib.sha256(booster_path.read_bytes()).hexdigest()
    if digest != manifest["booster_sha256"]:
        raise RuntimeError(f"{model}: booster com SHA-256 diferente do manifesto")
    splits_dir = storage_dir / splits
    ledger = splits_dir / "test_unsealed.json"
    if ledger.is_file() and json.loads(ledger.read_text(encoding="utf-8")).get("status") == "done":
        raise RuntimeError(f"{splits}: teste selado já aberto; o protocolo permite uma única avaliação")
    ledger.write_text(json.dumps({**ledger_info, "model": model, "booster_sha256": digest, "status": "started"}, indent=2), encoding="utf-8")

    meta_all = pl.read_parquet(splits_dir / "metadata.parquet")
    train = meta_all.filter(pl.col("split") == "train")
    meta = meta_all.filter(pl.col("split") == "test").sort("split_row")
    tl_meta = read_tlsh(pl.concat([train, meta]), storage_dir)
    train_tlsh = set(tl_meta.filter(pl.col("split") == "train")["tlsh"].drop_nulls().to_list())
    meta = tl_meta.filter(pl.col("split") == "test").sort("split_row")
    train_families = set(train.filter(pl.col("label") == 1)["family"].drop_nulls().to_list()) - {""}

    x, y = _load_split(splits_dir, "test", unseal_test=True)
    y = np.asarray(y, dtype=np.int32)
    if not np.array_equal(meta["label"].to_numpy(), y):
        raise RuntimeError(f"{splits}: rótulos do metadata e de y_test divergem")
    booster = lgb.Booster(model_file=str(booster_path))
    p = np.concatenate([booster.predict(np.asarray(x[i : i + 50_000], dtype=np.float32)) for i in range(0, len(y), 50_000)])
    thr = float(manifest["threshold"])
    review = manifest.get("review_threshold")
    hit = p >= thr
    mal, ben = y == 1, y == 0
    weeks = meta["week"].to_numpy()

    m = evaluate_binary(y, p)
    cal = manifest.get("calibration")
    calibrated = np.interp(p, cal["x"], cal["y"]) if cal else None
    recall = _rate(hit[mal])
    recall["ci95_week_bootstrap"] = list(week_block_bootstrap(weeks[mal], hit[mal]))
    fpr = _rate(hit[ben])

    cohorts = {}
    for name, mask in cohort_masks(meta, train_families, train_tlsh).items():
        entry = {"recall": _rate(hit[mask & mal]), "fpr": _rate(hit[mask & ben])}
        cohorts[name] = entry

    checks = {
        "recall_gain_ci_low_positive": recall["ci95_week_bootstrap"][0] > 0,
        "fpr_within_limit": fpr["rate"] <= FPR_LIMIT,
        "cohorts_recall_ci_low_positive": all(
            c["recall"]["ci95_cp"][0] > 0 for c in cohorts.values() if c["recall"]["n"] >= MIN_COHORT_MALICIOUS
        ),
        "months_fpr_within_limit": all(cohorts[k]["fpr"]["rate"] <= FPR_LIMIT for k in MONTHS),
    }
    report = {
        "protocol": PROTOCOL_ID,
        "model": model,
        "domain": manifest.get("domain", "pe64"),
        "booster_sha256": digest,
        "threshold": thr,
        "review_threshold": review,
        "n": int(len(y)),
        "n_malicious": int(mal.sum()),
        "n_benign": int(ben.sum()),
        "arm_without_ml": "nenhuma detecção (hashes e YARA não leem vetores); ganho = recall do modelo",
        "recall_gain": recall,
        "fpr": fpr,
        "pr_auc": m.pr_auc,
        "brier_raw": m.brier,
        "brier_calibrated": evaluate_binary(y, calibrated).brier if calibrated is not None else None,
        "tpr_at_test_fpr_0_1pct_informative": m.tpr_at_fpr_0_1pct,
        "review_band_rate": {
            "malicious": float(((p >= review) & (p < thr))[mal].mean()) if review else None,
            "benign": float(((p >= review) & (p < thr))[ben].mean()) if review else None,
        },
        "abstention": 0,
        "cohorts": cohorts,
        "checks": checks,
        "passed": all(checks.values()),
    }
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    (model_dir / "sealed_eval.json").write_text(text, encoding="utf-8")
    ledger.write_text(
        json.dumps({**ledger_info, "model": model, "booster_sha256": digest, "status": "done",
                    "report_sha256": hashlib.sha256(text.encode()).hexdigest()}, indent=2),
        encoding="utf-8",
    )
    return report


def run_sealed_eval(*, unseal_test: bool, storage_dir: Path = DEFAULT_STORAGE_DIR) -> dict:
    if not unseal_test:
        raise RuntimeError("a avaliação do teste selado exige --unseal-test explícito")
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, check=True).stdout.strip()
    # O protocolo precisa estar commitado antes da abertura.
    subprocess.run(["git", "cat-file", "-e", f"HEAD:{PROTOCOL_DOC}"], cwd=REPO_ROOT, check=True)
    info = {"protocol": PROTOCOL_ID, "protocol_commit": head, "opened_unix": int(time.time())}
    return {model: evaluate_model(model, splits, storage_dir, info) for model, splits in MODELS}
