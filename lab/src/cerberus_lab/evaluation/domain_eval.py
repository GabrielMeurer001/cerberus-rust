"""Avaliação de um modelo `cerberus-lgbm/1` no seu domínio de PE (H4).

Mede, sem abrir o teste selado do treino:
- falsos positivos nos benignos do EXP-09 do mesmo domínio (`PE32`, `PE64` ou `DOTNET`, este de
  32 e 64 bits), depois de tirar
  todo hash presente em qualquer zip do EMBER2024 e de conferir a interseção com o escopo de
  treino do modelo;
- recall no challenge set do mesmo tipo de arquivo (malware evasivo, nunca treinado).
"""

from __future__ import annotations

import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
import polars as pl

from cerberus_lab.contract import LAB_ROOT, load_contract
from cerberus_lab.data.benign import load_benign
from cerberus_lab.data.ingest import DEFAULT_STORAGE_DIR
from cerberus_lab.evaluation.benign_eval import DEFAULT_BENIGN_DIR, _stratum
from cerberus_lab.evaluation.external import SCORE_GRID, _load_challenge
from cerberus_lab.evaluation.leakage import assert_disjoint, load_hash_index, scope_hashes


def run_domain_eval(
    manifest_path: Path,
    *,
    pe_kind: str,
    training_scope: str,
    challenge_type: str,
    benign_dir: Path = DEFAULT_BENIGN_DIR,
    storage_dir: Path = DEFAULT_STORAGE_DIR,
    out_path: Path | None = None,
    top_k: int = 40,
) -> dict:
    ctr = load_contract()
    meta = json.loads(manifest_path.read_text(encoding="utf-8"))
    model = lgb.Booster(model_file=str(manifest_path.parent / meta["booster_file"]))
    thr = float(meta["threshold"])
    seen = scope_hashes(training_scope, storage_dir)

    df = load_benign(benign_dir, with_vectors=True)
    n_collected = df.height
    ember = set(load_hash_index(storage_dir)["sha256"].to_list())
    in_domain = pl.col("dotnet") if pe_kind == "DOTNET" else pl.col("pe_kind") == pe_kind
    df = df.filter(~pl.col("sha256").is_in(list(ember)) & in_domain)
    assert_disjoint(seen, df["sha256"].to_list(), what=f"benignos EXP-09 {pe_kind}")
    scores = model.predict(ctr.mask_missing(df["vector"].to_numpy().astype(np.float32)))
    df = df.drop("vector").with_columns(
        pl.Series("score", scores),
        pl.col("origin").str.split("!").list.last().str.split("\\").list.last().str.to_lowercase().alias("basename"),
    )

    report: dict = {
        "model": {"name": meta["name"], "domain": meta.get("domain", "pe64"), "threshold": thr,
                  "booster_sha256": meta["booster_sha256"], "training_scope": training_scope},
        "test_unsealed": False,
        "benign": {"n_collected": n_collected, "pe_kind": pe_kind, "strata": {}, "by_category_native": {}},
    }
    strata = {"nativo": df.filter(~pl.col("dotnet")), "dotnet": df.filter(pl.col("dotnet"))}
    for name, sub in strata.items():
        if sub.height == 0:
            continue
        s = sub["score"].to_numpy()
        report["benign"]["strata"][name] = {
            "own_threshold": _stratum(sub, s >= thr),
            "grid": {f">={t}": int((s >= t).sum()) for t in SCORE_GRID},
        }
    # Categorias e maiores scores no domínio do modelo: nativos para PE32/PE64, .NET para DOTNET.
    native = strata["dotnet"] if pe_kind == "DOTNET" else strata["nativo"]
    for cat in sorted(native["category"].unique().to_list()):
        sub = native.filter(pl.col("category") == cat)
        report["benign"]["by_category_native"][cat] = _stratum(sub, sub["score"].to_numpy() >= thr)
    report["benign"]["top_native"] = (
        native.filter(pl.col("score") >= min(thr, 0.9))
        .sort("score", descending=True)
        .head(top_k)
        .select("sha256", "category", "product", "basename", "signed_embedded", "score")
        .to_dicts()
    )

    hashes, x = _load_challenge(storage_dir, file_type=challenge_type)
    assert_disjoint(seen, hashes, what=f"challenge {challenge_type}")
    c = model.predict(ctr.mask_missing(x))
    report["challenge"] = {
        "file_type": challenge_type,
        "n": len(hashes),
        "detected_at_threshold": int((c >= thr).sum()),
        "recall_at_threshold": float((c >= thr).mean()),
        "grid": {f">={t}": int((c >= t).sum()) for t in SCORE_GRID},
    }

    out = out_path or (LAB_ROOT / "artifacts" / f"domain_eval_{pe_kind.lower()}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report
