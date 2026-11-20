"""GAME-01: falsos positivos do ML como o núcleo o usa, por categoria de software ligado a jogos.

Cada benigno vai para o booster do seu domínio (`dotnet` para PE .NET, `pe64` e `pe32` para os
nativos), no limiar do manifesto. O limite superior unilateral de 95% (Clopper-Pearson) é
reportado por arquivo, por grupo (categoria + produto) e, quando há, por autor. Volume
suficiente é o número de grupos em que zero FP já daria limite ≤ 0,1% (2.995).
Antes de pontuar, sai todo hash presente em qualquer zip do EMBER2024.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import lightgbm as lgb
import numpy as np
import polars as pl

from cerberus_lab.contract import LAB_ROOT, REPO_ROOT, load_contract
from cerberus_lab.data.benign import load_benign
from cerberus_lab.data.ingest import DEFAULT_STORAGE_DIR
from cerberus_lab.evaluation.benign_eval import upper95
from cerberus_lab.evaluation.leakage import load_hash_index

TARGET = 0.001
MODELS = {"pe64": "lgbm-ember2024-g1", "pe32": "lgbm-ember2024-win32-g1", "dotnet": "lgbm-ember2024-dotnet-g1"}
# Pacote Thunderstore da rodada 1 (EXP-05): `<comunidade>__<Autor>-<Nome>-<versão>.zip!membro`.
_TS_ZIP = re.compile(r"[\\/]thunderstore[\\/][^\\/]+__([^\\/!]+?)-([^\\/!]+?)-\d+(?:\.\d+)*\.zip!")


def sufficient_groups(target: float = TARGET) -> int:
    n = 1
    while upper95(0, n) > target:
        n = int(n * 1.1) + 1
    lo, hi = n // 2, n
    while lo < hi:
        mid = (lo + hi) // 2
        if upper95(0, mid) <= target:
            hi = mid
        else:
            lo = mid + 1
    return lo


def regroup(df: pl.DataFrame) -> pl.DataFrame:
    """Produto e autor: pacotes Thunderstore da rodada 1 viram um grupo por pacote."""
    def fix(origin: str, product: str) -> tuple[str, str]:
        m = _TS_ZIP.search(origin)
        if m:
            return f"{m.group(1)}/{m.group(2)}", m.group(1)
        return product, product.split("/")[0]

    pairs = [fix(o, p) for o, p in zip(df["origin"].to_list(), df["product"].to_list(), strict=True)]
    return df.with_columns(pl.Series("product", [p for p, _ in pairs]), pl.Series("author", [a for _, a in pairs]))


def score_by_domain(df: pl.DataFrame, models_dir: Path = REPO_ROOT / "models") -> pl.DataFrame:
    ctr = load_contract()
    domain = np.where(df["dotnet"].to_numpy(), "dotnet", np.where(df["pe_kind"].to_numpy() == "PE64", "pe64", "pe32"))
    score = np.zeros(df.height)
    thr = np.zeros(df.height)
    x = df["vector"].to_numpy()
    for dom, name in MODELS.items():
        idx = np.where(domain == dom)[0]
        if idx.size == 0:
            continue
        man = json.loads((models_dir / name / "manifest.json").read_text(encoding="utf-8"))
        booster = lgb.Booster(model_file=str(models_dir / name / man["booster_file"]))
        score[idx] = booster.predict(ctr.mask_missing(x[idx].astype(np.float32)))
        thr[idx] = float(man["threshold"])
    return df.drop("vector").with_columns(
        pl.Series("domain", domain), pl.Series("score", score), pl.Series("fp", score >= thr)
    )


def stratum(df: pl.DataFrame) -> dict:
    need = sufficient_groups()
    fp = df.filter(pl.col("fp"))
    groups = df.select("category", "product").unique().height
    fp_groups = fp.select("category", "product").unique().height
    authors = df.select("category", "author").unique().height
    fp_authors = fp.select("category", "author").unique().height
    up = upper95(fp_groups, groups)
    verdict = "pass" if up <= TARGET else ("fail" if groups >= need else "insuficiente")
    return {
        "n_files": df.height,
        "fp_files": fp.height,
        "upper95_files": upper95(fp.height, df.height),
        "n_groups": groups,
        "fp_groups": fp_groups,
        "upper95_groups": up,
        "n_authors": authors,
        "fp_authors": fp_authors,
        "upper95_authors": upper95(fp_authors, authors),
        "verdict": verdict,
    }


def run_game_eval(benign_dirs: list[Path], *, storage_dir: Path = DEFAULT_STORAGE_DIR, out_path: Path | None = None) -> dict:
    df = pl.concat([load_benign(d, with_vectors=True) for d in benign_dirs]).unique(subset=["sha256"], keep="first", maintain_order=True)
    n_collected = df.height
    ember = set(load_hash_index(storage_dir)["sha256"].to_list())
    df = regroup(df.filter(~pl.col("sha256").is_in(list(ember))))
    df = score_by_domain(df)
    report = {
        "benign_dirs": [str(d) for d in benign_dirs],
        "n_collected": n_collected,
        "removed_in_ember2024": n_collected - df.height,
        "target": TARGET,
        "sufficient_groups": sufficient_groups(),
        "by_category": {c: stratum(df.filter(pl.col("category") == c)) for c in sorted(df["category"].unique().to_list())},
        "by_category_domain": {
            f"{c}/{d}": stratum(s)
            for (c, d), s in sorted(df.group_by(["category", "domain"]), key=lambda kv: kv[0])
        },
        "false_positives": df.filter(pl.col("fp"))
        .select("category", "product", "domain", "origin", "signed_embedded", "score")
        .sort("score", descending=True)
        .to_dicts(),
    }
    out = out_path or (LAB_ROOT / "artifacts" / "game01_eval.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report
