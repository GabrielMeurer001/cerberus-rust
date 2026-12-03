"""Exporta um Booster LightGBM 4 para o formato nativo `cerberus-lgbm/1` (ADR-015)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import lightgbm as lgb

from cerberus_lab.contract import FeatureContract, load_contract

MANIFEST_FORMAT = "cerberus-lgbm/1"
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def check_no_missing_splits(booster_text: str, contract: FeatureContract) -> None:
    """Falha antes de publicar se qualquer árvore dividir em coluna de `MISSING`."""
    missing = set(int(i) for i in contract.missing_indices)
    for line in booster_text.splitlines():
        if line.startswith("split_feature="):
            for tok in line.split("=", 1)[1].split():
                idx = int(tok)
                if idx in missing or idx < 0 or idx >= contract.dim:
                    raise ValueError(
                        f"modelo LightGBM dividiu na coluna {idx}, que está fora das colunas reproduzidas em Rust"
                    )


def export_cerberus_lgbm_v1(
    booster: lgb.Booster,
    out_dir: Path,
    *,
    name: str,
    threshold: float,
    contract: FeatureContract | None = None,
    booster_filename: str = "modelo.txt",
    manifest_filename: str = "manifest.json",
    domain: str = "pe64",
) -> Path:
    """Salva `modelo.txt` (LF) e `manifest.json` no contrato exato de `src/engines/ml.rs`."""
    ctr = contract or load_contract()
    if not NAME_RE.match(name):
        raise ValueError("nome deve ter até 64 caracteres em [A-Za-z0-9._-]")
    if not (0.0 < threshold < 1.0):
        raise ValueError(f"threshold fora de (0, 1): {threshold}")
    if domain not in ("pe64", "pe32", "dotnet"):
        raise ValueError(f"domínio não suportado pelo núcleo: {domain}")
    if Path(booster_filename).name != booster_filename:
        raise ValueError("booster_filename deve ser apenas um nome de arquivo")

    out_dir.mkdir(parents=True, exist_ok=True)
    text = booster.model_to_string().replace("\r\n", "\n")
    check_no_missing_splits(text, ctr)

    booster_path = out_dir / booster_filename
    raw = text.encode("utf-8")
    booster_path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()

    manifest = {
        "format": MANIFEST_FORMAT,
        "name": name,
        "feature_schema_version": ctr.feature_schema_version,
        "threshold": float(threshold),
        "booster_file": booster_filename,
        "booster_sha256": digest,
        "domain": domain,
    }
    manifest_path = out_dir / manifest_filename
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest_path
