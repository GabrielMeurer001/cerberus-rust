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


def test_similarity_audit_counts_forbidden_groups_and_cohorts() -> None:
    import polars as pl

    from cerberus_lab.evaluation.similarity_audit import _tlsh_of, forbidden_report, overlap_report

    meta = pl.DataFrame(
        {
            "zip_file": ["a.zip"] * 6,
            "member": ["m"] * 6,
            "line_idx": list(range(6)),
            "sha256": ["h1", "h2", "h3", "h4", "h5", "h6"],
            "week": [0, 1, 2, 2, 3, 3],
            "label": [1, 0, 1, 1, 0, 1],
            "family": ["x", None, "x", "y", None, ""],
            "split": ["train", "train", "val", "val", "val", "test"],
            "tlsh": ["T1A", "T1B", "T1A", "T1C", "T1A", None],
        }
    )
    audit = {"cross_split_hash_leaks": 0, "temporal_inversions": 0, "excluded_unknown_or_conflict": 0}
    forbidden = forbidden_report(meta, audit)
    assert forbidden["sha256_in_two_splits"] == 0
    assert forbidden["train_week_after_eval_week"] == 0
    assert forbidden["rows_without_provenance"] == 0

    cohorts = overlap_report(meta)
    val = cohorts["val"]
    assert val["malicious_with_family"] == 2 and val["malicious_family_seen_in_train"] == 1
    assert val["malicious_tlsh_same_label_in_train"] == 1
    assert val["benign_tlsh_opposite_label_in_train"] == 1
    assert cohorts["test"]["malicious_tlsh_missing"] == 1

    leaked = meta.with_columns(pl.when(pl.col("line_idx") == 2).then(pl.lit("h1")).otherwise(pl.col("sha256")).alias("sha256"))
    assert forbidden_report(leaked, audit)["sha256_in_two_splits"] == 1
    late = meta.with_columns(pl.when(pl.col("line_idx") == 1).then(5).otherwise(pl.col("week")).alias("week"))
    assert forbidden_report(late, audit)["train_week_after_eval_week"] == 1

    assert _tlsh_of(b'{"sha256": "x", "tlsh": "T1ABC"}') == "T1ABC"
    assert _tlsh_of(b'{"sha256": "x", "tlsh": null}') is None
