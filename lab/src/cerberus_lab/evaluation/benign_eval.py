"""Falsos positivos do G1 (e do oficial, como comparador) em benignos por origem (EXP-09).

Antes de pontuar, sai todo hash presente em qualquer zip do EMBER2024 e a trava confere a
interseção com o treino do modelo externo. O limite superior de 95% é Clopper-Pearson
unilateral, reportado por arquivo e por grupo (categoria + produto), que é o número honesto
quando há versões próximas do mesmo software.
"""

from __future__ import annotations

import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
import polars as pl
from scipy.stats import beta

from cerberus_lab.contract import LAB_ROOT, REPO_ROOT, load_contract
from cerberus_lab.data.benign import load_benign
from cerberus_lab.data.ingest import DEFAULT_STORAGE_DIR
from cerberus_lab.evaluation.external import SCORE_GRID, load_external
from cerberus_lab.evaluation.leakage import assert_disjoint, load_hash_index, scope_hashes

DEFAULT_BENIGN_DIR = REPO_ROOT / "corpus" / "local" / "benign_gaming"


def upper95(k: int, n: int) -> float:
    """Limite superior unilateral de 95% (Clopper-Pearson) para k eventos em n."""
    if n == 0:
        return 1.0
    return 1.0 if k >= n else float(beta.ppf(0.95, k + 1, n - k))


def _stratum(df: pl.DataFrame, flagged: np.ndarray) -> dict:
    n = df.height
    k = int(flagged.sum())
    groups = df.select("category", "product").unique().height
    flagged_groups = df.filter(pl.Series(flagged)).select("category", "product").unique().height if k else 0
    return {
        "n_files": n,
        "fp_files": k,
        "fpr_upper95_files": upper95(k, n),
        "n_groups": groups,
        "fp_groups": flagged_groups,
        "fpr_upper95_groups": upper95(flagged_groups, groups),
    }


def run_benign_eval(
    *,
    benign_dir: Path = DEFAULT_BENIGN_DIR,
    storage_dir: Path = DEFAULT_STORAGE_DIR,
    g1_manifest: Path = REPO_ROOT / "models" / "lgbm-ember2024-g1" / "manifest.json",
    external_id: str = "ember2024-win64",
    out_path: Path = LAB_ROOT / "artifacts" / "external" / "benign_eval.json",
    mlflow_uri: str | None = None,
    top_k: int = 40,
) -> dict:
    ctr = load_contract()
    df = load_benign(benign_dir, with_vectors=True)
    n_collected = df.height
    ember = set(load_hash_index(storage_dir)["sha256"].to_list())
    df = df.filter(~pl.col("sha256").is_in(list(ember)))
    removed = n_collected - df.height

    booster, prov = load_external(external_id)
    assert_disjoint(scope_hashes(prov["training_scope"], storage_dir), df["sha256"].to_list(), what="benignos EXP-09")

    meta = json.loads(g1_manifest.read_text(encoding="utf-8"))
    g1 = lgb.Booster(model_file=str(g1_manifest.parent / meta["booster_file"]))
    thr = float(meta["threshold"])

    x = df["vector"].to_numpy().astype(np.float32)
    g1_scores = g1.predict(ctr.mask_missing(x))
    off_scores = booster.predict(x)
    df = df.drop("vector").with_columns(
        pl.Series("g1", g1_scores),
        pl.Series("official", off_scores),
        pl.col("origin").str.split("!").list.last().str.split("\\").list.last().str.to_lowercase().alias("basename"),
    )

    # Domínio do núcleo Rust: PE64 nativo (o EMBER2024 Win64 separa .NET em outro conjunto).
    domain = (pl.col("pe_kind") == "PE64") & (~pl.col("dotnet"))
    strata = {
        "PE64_nativo": df.filter(domain),
        "PE64_dotnet": df.filter((pl.col("pe_kind") == "PE64") & pl.col("dotnet")),
        "PE32_abstencao": df.filter(pl.col("pe_kind") == "PE32"),
    }
    report: dict = {
        "g1": {"name": meta["name"], "threshold": thr, "booster_sha256": meta["booster_sha256"]},
        "official": {"model_sha256": prov["sha256"], "training_scope": prov["training_scope"]},
        "test_unsealed": False,
        "n_collected": n_collected,
        "removed_in_ember2024": removed,
        "n_evaluated": df.height,
        "strata": {},
        "by_category_pe64_nativo": {},
    }
    for name, sub in strata.items():
        if sub.height == 0:
            continue
        g = sub["g1"].to_numpy()
        o = sub["official"].to_numpy()
        report["strata"][name] = {
            "g1_own_threshold": _stratum(sub, g >= thr),
            "g1_grid": {f">={t}": int((g >= t).sum()) for t in SCORE_GRID},
            "official_grid": {f">={t}": int((o >= t).sum()) for t in SCORE_GRID},
            "distinct_basenames": sub["basename"].n_unique(),
            "signed_embedded_share": float(sub["signed_embedded"].mean()),
        }
    nat = strata["PE64_nativo"]
    for cat in sorted(nat["category"].unique().to_list()):
        sub = nat.filter(pl.col("category") == cat)
        report["by_category_pe64_nativo"][cat] = _stratum(sub, sub["g1"].to_numpy() >= thr)

    flagged = nat.filter(pl.col("g1") >= min(thr, 0.9)).sort("g1", descending=True).head(top_k)
    report["top_g1_pe64_nativo"] = flagged.select(
        "sha256", "category", "product", "basename", "signed_embedded", "g1", "official"
    ).to_dicts()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if mlflow_uri:
        import mlflow

        mlflow.set_tracking_uri(mlflow_uri)
        mlflow.set_experiment("cerberus-lab-benign")
        with mlflow.start_run(run_name="exp09-benign"):
            mlflow.log_params({"g1_sha256": meta["booster_sha256"], "test_unsealed": False})
            s = report["strata"]["PE64_nativo"]["g1_own_threshold"]
            mlflow.log_metrics(
                {
                    "removed_in_ember2024": removed,
                    "pe64_n_files": s["n_files"],
                    "pe64_fp_files": s["fp_files"],
                    "pe64_fpr_upper95_files": s["fpr_upper95_files"],
                    "pe64_n_groups": s["n_groups"],
                    "pe64_fpr_upper95_groups": s["fpr_upper95_groups"],
                }
            )
            mlflow.log_artifact(str(out_path))
    return report
