"""Contrato canônico de features sincronizado com `src/parsers/pe_features.rs` (ADR-015)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np

LAB_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = LAB_ROOT.parent
DEFAULT_CONTRACT_PATH = LAB_ROOT / "configs" / "feature_contract.json"


@dataclass(frozen=True)
class FeatureContract:
    feature_schema_version: str
    dim: int
    dtype: str
    groups: tuple[tuple[str, int, int], ...]
    missing_ranges: tuple[tuple[int, int], ...]

    @property
    def missing_mask(self) -> np.ndarray:
        mask = np.zeros(self.dim, dtype=bool)
        for start, end in self.missing_ranges:
            mask[start:end] = True
        return mask

    @property
    def reproduced_indices(self) -> np.ndarray:
        return np.flatnonzero(~self.missing_mask)

    @property
    def missing_indices(self) -> np.ndarray:
        return np.flatnonzero(self.missing_mask)

    def mask_missing(self, x: np.ndarray, *, copy: bool = True) -> np.ndarray:
        """Mantém 2.568 colunas na mesma posição e marca as 174 colunas ausentes como NaN."""
        arr = np.array(x, dtype=np.float32, copy=copy)
        if arr.ndim != 2 or arr.shape[1] != self.dim:
            raise ValueError(f"esperava matriz (N, {self.dim}), recebido {arr.shape}")
        for start, end in self.missing_ranges:
            arr[:, start:end] = np.nan
        return arr


def load_contract(path: Path = DEFAULT_CONTRACT_PATH) -> FeatureContract:
    raw = json.loads(path.read_text(encoding="utf-8"))
    groups = tuple((g["name"], int(g["start"]), int(g["end"])) for g in raw["groups"])
    missing = tuple((int(a), int(b)) for a, b in raw["missing_ranges"])
    contract = FeatureContract(
        feature_schema_version=str(raw["feature_schema_version"]),
        dim=int(raw["dim"]),
        dtype=str(raw["dtype"]),
        groups=groups,
        missing_ranges=missing,
    )
    if int(contract.missing_mask.sum()) != int(raw["missing_count"]):
        raise ValueError("missing_count divergente das faixas missing_ranges")
    if contract.dim - int(contract.missing_mask.sum()) != int(raw["reproduced_count"]):
        raise ValueError("reproduced_count divergente de dim - missing_count")
    return contract
