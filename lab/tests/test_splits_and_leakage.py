"""Testa particionamento temporal, deduplicação sem leakage e máscara MISSING (ML-01)."""

from __future__ import annotations

import numpy as np
import polars as pl

from cerberus_lab.contract import load_contract
from cerberus_lab.data.splits import assign_temporal_splits


def test_temporal_splits_dedup_and_no_leakage() -> None:
    rows = []
    # 52 semanas de desenvolvimento + 12 de teste oficial
    for wk in range(64):
        is_test = wk >= 52
        for k in range(4):
            rows.append(
                {
                    "sha256": f"h-{wk:02d}-{k}",
                    "week": wk,
                    "label": k % 2,
                    "is_official_test": is_test,
                }
            )
    # Duplicata cruzando treino -> teste (deve ficar só no treino)
    rows.append({"sha256": "h-00-0", "week": 55, "label": 0, "is_official_test": True})
    # Rótulo desconhecido (-1) e conflitante (mesmo hash com 0 e 1)
    rows.append({"sha256": "h-unknown", "week": 10, "label": -1, "is_official_test": False})
    rows.append({"sha256": "h-conflict", "week": 10, "label": 0, "is_official_test": False})
    rows.append({"sha256": "h-conflict", "week": 12, "label": 1, "is_official_test": False})

    df = pl.DataFrame(rows)
    assigned, audit = assign_temporal_splits(df)

    assert audit.passed
    assert audit.cross_split_hash_leaks == 0
    assert audit.temporal_inversions == 0
    assert audit.excluded_unknown_or_conflict == 3
    assert audit.deduplicated_rows == 1
    assert set(assigned["split"].unique().to_list()) == {"train", "val", "calibration", "threshold", "test"}
    # A duplicata h-00-0 permaneceu no split mais antigo (train), nunca no teste.
    h0 = assigned.filter(pl.col("sha256") == "h-00-0")["split"].to_list()
    assert h0 == ["train"]


def test_mask_missing_preserves_shape_and_sets_only_missing_nan() -> None:
    contract = load_contract()
    x = np.ones((5, contract.dim), dtype=np.float32)
    masked = contract.mask_missing(x)
    assert masked.shape == (5, 2568)
    assert masked.dtype == np.float32
    assert np.isnan(masked[:, contract.missing_indices]).all()
    assert not np.isnan(masked[:, contract.reproduced_indices]).any()
