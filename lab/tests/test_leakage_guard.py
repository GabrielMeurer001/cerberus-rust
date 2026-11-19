"""Trava anti-vazamento de modelos externos (ML-01, Volume 03): falha fechado por SHA-256."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import numpy as np
import pytest

from cerberus_lab.data.ingest import download_verified, sha256_file
from cerberus_lab.evaluation.leakage import (
    LeakageError,
    assert_disjoint,
    assert_split_allowed,
    load_hash_index,
    scope_hashes,
)
from cerberus_lab.training.g1_real import _load_split
from cerberus_lab.training.variants import paired_bootstrap


def _zip(path: Path, member: str, hashes: list[str]) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(member, "".join(json.dumps({"sha256": h, "label": 0}) + "\n" for h in hashes))


@pytest.fixture()
def ember_dir(tmp_path: Path) -> Path:
    _zip(tmp_path / "Win64_train.zip", "w1_Win64_train.jsonl", ["a" * 64, "B" * 64])
    _zip(tmp_path / "Win64_test.zip", "w53_Win64_test.jsonl", ["c" * 64])
    _zip(tmp_path / "challenge.zip", "challenge_Win64.jsonl", ["d" * 64])
    return tmp_path


def test_test_split_is_sealed() -> None:
    with pytest.raises(LeakageError):
        assert_split_allowed("test")
    assert_split_allowed("test", unseal_test=True)
    assert_split_allowed("val")


def test_loader_refuses_sealed_test(tmp_path: Path) -> None:
    np.save(tmp_path / "X_test.npy", np.zeros((1, 2), dtype=np.float32))
    np.save(tmp_path / "y_test.npy", np.zeros(1, dtype=np.int32))
    with pytest.raises(LeakageError):
        _load_split(tmp_path, "test")


def test_scope_resolves_real_hashes(ember_dir: Path) -> None:
    seen = scope_hashes("ember2024/Win64_train", ember_dir)
    assert seen == {"a" * 64, "b" * 64}
    # Cache reaproveitado e ainda cobrindo todos os zips.
    assert (ember_dir / "hash_index.parquet").is_file()
    assert set(load_hash_index(ember_dir)["source"].to_list()) == {"Win64_train", "Win64_test", "challenge"}


def test_overlap_with_training_scope_fails_closed(ember_dir: Path) -> None:
    seen = scope_hashes("ember2024/Win64_train", ember_dir)
    # Simula pontuar o oficial na val: as linhas da val estão no Win64_train.
    with pytest.raises(LeakageError, match="1 de 2"):
        assert_disjoint(seen, ["A" * 64, "e" * 64], what="val")
    assert assert_disjoint(seen, ["c" * 64, "d" * 64], what="test+challenge") == 2
    with pytest.raises(LeakageError):
        assert_disjoint(seen, [""], what="sem hash")


def test_unknown_or_absent_scope_fails_closed(ember_dir: Path) -> None:
    with pytest.raises(LeakageError):
        scope_hashes("sorel20m/train", ember_dir)
    with pytest.raises(LeakageError):
        scope_hashes("ember2024/Win32_train", ember_dir)


def test_download_with_wrong_hash_leaves_nothing(tmp_path: Path) -> None:
    src = tmp_path / "src.bin"
    src.write_bytes(b"pesos")
    target = tmp_path / "out" / "m.model"
    with pytest.raises(RuntimeError, match="SHA-256 divergente"):
        download_verified(src.as_uri(), target, "0" * 64, 5)
    assert not target.exists() and not target.with_suffix(".model.part").exists()
    assert download_verified(src.as_uri(), target, sha256_file(src), 5) == sha256_file(target)


def test_paired_bootstrap_identical_scores_has_zero_delta() -> None:
    rng = np.random.default_rng(1)
    y = np.r_[np.zeros(2000, dtype=np.int32), np.ones(2000, dtype=np.int32)]
    s = np.r_[rng.random(2000) * 0.6, 0.4 + rng.random(2000) * 0.6]
    d = paired_bootstrap(y, s, s, 0.001, n_boot=50)
    assert d["delta"] == 0.0 and d["ci95_low"] == 0.0 and d["ci95_high"] == 0.0


def test_sealed_eval_requires_explicit_unseal_and_bootstraps_by_week() -> None:
    import numpy as np
    import polars as pl

    from cerberus_lab.evaluation.sealed_eval import (
        clopper_pearson,
        cohort_masks,
        run_sealed_eval,
        week_block_bootstrap,
    )

    with pytest.raises(RuntimeError):
        run_sealed_eval(unseal_test=False)

    weeks = np.repeat(np.arange(52, 64), 50)
    hits = np.zeros(weeks.size, dtype=bool)
    hits[::2] = True
    lo, hi = week_block_bootstrap(weeks, hits, b=500)
    assert lo == pytest.approx(0.5) and hi == pytest.approx(0.5)
    hits[weeks == 52] = True
    lo, hi = week_block_bootstrap(weeks, hits, b=500)
    assert lo < hi and lo >= 0.5

    assert clopper_pearson(0, 100)[0] == 0.0 and 0.0 < clopper_pearson(0, 100)[1] < 0.04
    assert clopper_pearson(100, 100)[1] == 1.0

    meta = pl.DataFrame(
        {"family": ["a", "b", "", None], "tlsh": ["T1X", None, "T1Y", "T1Z"], "week": [52, 57, 60, 63]}
    )
    masks = cohort_masks(meta, {"a"}, {"T1X"})
    assert masks["familia_vista"].tolist() == [True, False, False, False]
    assert masks["familia_nova"].tolist() == [False, True, False, False]
    assert masks["sem_familia"].tolist() == [False, False, True, True]
    assert masks["tlsh_igual_treino"].tolist() == [True, False, False, False]
    assert masks["mes1"].tolist() == [True, False, False, False]
    assert masks["mes3"].tolist() == [False, False, True, True]
