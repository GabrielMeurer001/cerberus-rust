"""Registry de modelos externos e comparador E01 restrito a conjuntos comprovadamente limpos.

O modelo oficial EMBER2024 viu todo o `Win64_train`, que contém os splits train/val/calibration/
threshold. Por isso ele nunca é pontuado nesses splits: só nos benignos locais (EXP-06) e no
challenge set, depois de remover qualquer hash presente em qualquer zip EMBER2024.
"""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path

import lightgbm as lgb
import numpy as np
import polars as pl

from cerberus_lab.contract import LAB_ROOT, REPO_ROOT, FeatureContract, load_contract
from cerberus_lab.data.ingest import DEFAULT_STORAGE_DIR, download_verified, sha256_file
from cerberus_lab.evaluation.leakage import LeakageError, assert_disjoint, load_hash_index, scope_hashes

REGISTRY_PATH = LAB_ROOT / "configs" / "external_models.json"
EXTERNAL_DIR = REPO_ROOT / "models" / "external"
LOCAL_BENIGN = REPO_ROOT / "corpus" / "local" / "paridade_total.jsonl"
# Limiares fixos: o oficial não tem dado limpo fora do teste para escolher um limiar próprio.
SCORE_GRID = (0.5, 0.9, 0.99, 0.999)


def load_registry(path: Path = REGISTRY_PATH) -> dict[str, dict]:
    return {m["id"]: m for m in json.loads(path.read_text(encoding="utf-8"))["modelos"]}


def fetch_external(model_id: str, *, registry_path: Path = REGISTRY_PATH, base_dir: Path = EXTERNAL_DIR) -> Path:
    """Baixa o artefato na revisão fixada, confere SHA-256 e grava `provenance.json` ao lado."""
    entry = load_registry(registry_path)[model_id]
    target_dir = base_dir / model_id
    target = target_dir / entry["arquivo"]
    if not (target.is_file() and sha256_file(target) == entry["sha256"]):
        url = f"{entry['repositorio'].rstrip('/')}/resolve/{entry['revisao']}/{entry['arquivo']}"
        download_verified(url, target, entry["sha256"], int(entry["bytes"]))
    provenance = {**entry, "origin_url": f"{entry['repositorio']}/blob/{entry['revisao']}/{entry['arquivo']}"}
    (target_dir / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    return target_dir


def load_external(model_id: str, *, base_dir: Path = EXTERNAL_DIR) -> tuple[lgb.Booster, dict]:
    """Carrega só se o arquivo ainda confere com a proveniência registrada."""
    target_dir = base_dir / model_id
    prov = json.loads((target_dir / "provenance.json").read_text(encoding="utf-8"))
    path = target_dir / prov["arquivo"]
    if sha256_file(path) != prov["sha256"]:
        raise RuntimeError(f"{path} não confere com a proveniência; refaça fetch-external")
    if not prov.get("training_scope"):
        raise LeakageError(f"{model_id} sem training_scope; avaliação recusada")
    return lgb.Booster(model_file=str(path)), prov


def feature_usage(booster: lgb.Booster, contract: FeatureContract) -> dict:
    """Quanto do ganho do modelo depende das colunas que o Rust ainda não reproduz."""
    gain = booster.feature_importance(importance_type="gain").astype(np.float64)
    splits = booster.feature_importance(importance_type="split").astype(np.float64)
    if len(gain) != contract.dim:
        raise ValueError(f"modelo com {len(gain)} features; contrato exige {contract.dim}")
    mask = contract.missing_mask
    text = booster.model_to_string()
    by_group = {name: float(gain[s:e].sum() / gain.sum()) for name, s, e in contract.groups}
    return {
        "gain_share_missing": float(gain[mask].sum() / gain.sum()),
        "split_share_missing": float(splits[mask].sum() / splits.sum()),
        "categorical_splits": int(sum(1 for t in re.findall(r"^decision_type=(.*)$", text, re.M) for d in t.split() if int(d) & 1)),
        "num_trees": int(booster.num_trees()),
        "gain_share_by_group": dict(sorted(by_group.items(), key=lambda kv: -kv[1])),
    }


def _load_local_benign(path: Path) -> tuple[list[str], list[str], np.ndarray]:
    hashes, paths, vecs = [], [], []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            hashes.append(str(row["sha256"]).lower())
            paths.append(row["path"])
            vecs.append(row["vector"])
    return hashes, paths, np.asarray(vecs, dtype=np.float32)


def _load_challenge(storage_dir: Path, file_type: str = "Win64") -> tuple[list[str], np.ndarray]:
    """Vetoriza (sem máscara) só os registros de `file_type` do challenge set; nunca usado em treino."""
    from thrember.features import PEFeatureExtractor

    ext = PEFeatureExtractor()
    hashes, vecs = [], []
    with zipfile.ZipFile(storage_dir / "challenge.zip") as zf:
        for member in sorted(zf.namelist()):
            if not member.endswith(".jsonl"):
                continue
            with zf.open(member) as fh:
                for line in fh:
                    raw = json.loads(line)
                    if raw.get("file_type") != file_type:
                        continue
                    hashes.append(str(raw["sha256"]).lower())
                    vecs.append(ext.process_raw_features(raw))
    if not hashes:
        raise ValueError(f"challenge.zip sem registros {file_type}")
    return hashes, np.asarray(vecs, dtype=np.float32)


def _drop_known(hashes: list[str], x: np.ndarray, known: set[str]) -> tuple[list[str], np.ndarray, int]:
    keep = np.array([h not in known for h in hashes], dtype=bool)
    return [h for h, k in zip(hashes, keep, strict=True) if k], x[keep], int((~keep).sum())


def _pe_machine(path: str) -> str:
    """PE32/PE64 lido do próprio arquivo local (o núcleo Rust se abstém em PE32)."""
    import pefile

    try:
        pe = pefile.PE(path, fast_load=True)
        return "PE64" if pe.OPTIONAL_HEADER.Magic == 0x20B else "PE32"
    except (OSError, pefile.PEFormatError):
        return "unknown"


def _rate_grid(scores: np.ndarray) -> dict[str, int]:
    return {f">={t}": int((scores >= t).sum()) for t in SCORE_GRID}


def run_external_comparison(
    model_id: str = "ember2024-win64",
    *,
    storage_dir: Path = DEFAULT_STORAGE_DIR,
    g1_manifest: Path = REPO_ROOT / "models" / "lgbm-ember2024-g1" / "manifest.json",
    benign_path: Path = LOCAL_BENIGN,
    out_path: Path = LAB_ROOT / "artifacts" / "external" / "e01_report.json",
    mlflow_uri: str | None = None,
) -> dict:
    ctr = load_contract()
    booster, prov = load_external(model_id)
    seen = scope_hashes(prov["training_scope"], storage_dir)
    all_ember = set(load_hash_index(storage_dir)["sha256"].to_list())

    g1_meta = json.loads(g1_manifest.read_text(encoding="utf-8"))
    g1 = lgb.Booster(model_file=str(g1_manifest.parent / g1_meta["booster_file"]))
    g1_thr = float(g1_meta["threshold"])

    report: dict = {
        "model_id": model_id,
        "model_sha256": prov["sha256"],
        "training_scope": prov["training_scope"],
        "test_unsealed": False,
        "score_grid": list(SCORE_GRID),
        "feature_usage": feature_usage(booster, ctr),
        "g1": {"name": g1_meta["name"], "threshold_raw": g1_thr, "booster_sha256": g1_meta["booster_sha256"]},
    }

    # Benignos locais: tudo que aparece em qualquer zip EMBER2024 sai antes de pontuar.
    b_hash, b_path, b_x = _load_local_benign(benign_path)
    n_total = len(b_hash)
    machines_all = dict(zip(b_hash, (_pe_machine(p) for p in b_path), strict=True))
    b_hash, b_x, removed = _drop_known(b_hash, b_x, all_ember)
    report["local_benign"] = {"n_total": n_total, "removed_in_ember2024": removed}
    report["local_benign"]["n_checked_disjoint"] = assert_disjoint(seen, b_hash, what="benignos locais")
    b_machine = np.array([machines_all[h] for h in b_hash])
    off_full = booster.predict(b_x)
    off_masked = booster.predict(ctr.mask_missing(b_x))
    g1_scores = g1.predict(ctr.mask_missing(b_x))
    by_machine = {}
    for m in sorted(set(b_machine.tolist())):
        sel = b_machine == m
        by_machine[m] = {
            "n": int(sel.sum()),
            "official_full_above": _rate_grid(off_full[sel]),
            "official_masked_above": _rate_grid(off_masked[sel]),
            "g1_above_own_threshold": int((g1_scores[sel] >= g1_thr).sum()),
            "g1_above": _rate_grid(g1_scores[sel]),
            # Com zero FP em N independentes, o limite superior unilateral de 95% é ~3/N.
            "fpr_upper95_if_zero": 3.0 / max(int(sel.sum()), 1),
        }
    report["local_benign"]["by_machine"] = by_machine
    report["local_benign"]["official_full_max"] = float(off_full.max())
    report["local_benign"]["official_masked_vs_full_mean_abs_delta"] = float(np.mean(np.abs(off_masked - off_full)))

    # Challenge set: só avaliação de robustez; também sem interseção com qualquer zip de treino/teste.
    if (storage_dir / "challenge.zip").is_file():
        c_hash, c_x = _load_challenge(storage_dir)
        non_challenge = set(load_hash_index(storage_dir).filter(pl.col("source") != "challenge")["sha256"].to_list())
        c_hash, c_x, c_removed = _drop_known(c_hash, c_x, non_challenge)
        n_checked = assert_disjoint(seen, c_hash, what="challenge set")
        c_off = booster.predict(c_x)
        c_g1 = g1.predict(ctr.mask_missing(c_x))
        report["challenge"] = {
            "n_win64": n_checked,
            "removed_in_train_or_test": c_removed,
            "official_full_detected": _rate_grid(c_off),
            "official_masked_detected": _rate_grid(booster.predict(ctr.mask_missing(c_x))),
            "g1_detected_own_threshold": int((c_g1 >= g1_thr).sum()),
            "g1_detected": _rate_grid(c_g1),
            "g1_detection_rate": float((c_g1 >= g1_thr).mean()),
        }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if mlflow_uri:
        _log_mlflow(report, mlflow_uri, out_path)
    return report


def _log_mlflow(report: dict, uri: str, artifact: Path) -> None:
    import mlflow

    mlflow.set_tracking_uri(uri)
    mlflow.set_experiment("cerberus-lab-external")
    with mlflow.start_run(run_name=f"e01-{report['model_id']}"):
        mlflow.log_params(
            {
                "model_id": report["model_id"],
                "model_sha256": report["model_sha256"],
                "training_scope": report["training_scope"],
                "test_unsealed": report["test_unsealed"],
            }
        )
        metrics = {
            "intersection_with_training_scope": 0.0,  # assert_disjoint já falhou fechado se fosse > 0
            "local_benign_removed_in_ember2024": report["local_benign"]["removed_in_ember2024"],
            "gain_share_missing": report["feature_usage"]["gain_share_missing"],
        }
        if "challenge" in report:
            metrics["challenge_g1_detection_rate"] = report["challenge"]["g1_detection_rate"]
        mlflow.log_metrics(metrics)
        mlflow.log_artifact(str(artifact))
