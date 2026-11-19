"""Particionamento temporal (36 + 8 + 4 + 4 + 12 semanas) e auditoria de leakage (ML-01)."""

from __future__ import annotations

from dataclasses import dataclass

import polars as pl

SPLIT_ORDER = ("train", "val", "calibration", "threshold", "test")
DEFAULT_WEEKS = {"train": 36, "val": 8, "calibration": 4, "threshold": 4}


@dataclass(frozen=True)
class LeakageAudit:
    total_rows: int
    kept_binary_rows: int
    excluded_unknown_or_conflict: int
    deduplicated_rows: int
    cross_split_hash_leaks: int
    temporal_inversions: int
    counts_by_split: dict[str, dict[str, int]]

    @property
    def passed(self) -> bool:
        return self.cross_split_hash_leaks == 0 and self.temporal_inversions == 0


def assign_temporal_splits(
    df: pl.DataFrame,
    *,
    week_col: str = "week",
    hash_col: str = "sha256",
    label_col: str = "label",
    official_test_col: str = "is_official_test",
    weeks: dict[str, int] | None = None,
) -> tuple[pl.DataFrame, LeakageAudit]:
    """Atribui splits temporais sem vazamento de futuro e separa rótulos desconhecidos/conflitantes.

    Regras (ML-01 / PDF p. 5 e p. 10):
    - Rótulos diferentes de 0 ou 1 são registrados e excluídos do treino binário (nunca viram benignos).
    - Hashes com rótulo conflitante são excluídos e contabilizados.
    - Deduplicação por SHA-256 mantém somente a ocorrência mais antiga (evita vazamento para splits posteriores).
    - As semanas de teste oficial ficam sempre no split `test`.
    """
    cfg = weeks or DEFAULT_WEEKS
    total_rows = df.height
    if total_rows == 0:
        raise ValueError("DataFrame vazio não pode gerar splits temporais")

    # Detecta conflito de rótulo para o mesmo hash antes de filtrar.
    conflicts = (
        df.filter(pl.col(label_col).is_in([0, 1]))
        .group_by(hash_col)
        .agg(pl.col(label_col).n_unique().alias("n_labels"))
        .filter(pl.col("n_labels") > 1)
        .select(hash_col)
    )
    conflict_hashes = set(conflicts[hash_col].to_list())

    valid = df.filter(
        pl.col(label_col).is_in([0, 1]) & (~pl.col(hash_col).is_in(list(conflict_hashes)))
    )
    excluded_unknown_or_conflict = total_rows - valid.height

    # Ordena cronologicamente (teste oficial por último) e deduplica mantendo a primeira ocorrência.
    ordered = valid.sort([official_test_col, week_col, hash_col])
    deduped = ordered.unique(subset=[hash_col], keep="first", maintain_order=True)
    deduplicated_rows = valid.height - deduped.height

    # Mapeia semanas ordenadas da parte de desenvolvimento para train/val/calibration/threshold.
    dev_weeks = sorted(
        deduped.filter(~pl.col(official_test_col))[week_col].unique().to_list()
    )
    w_train = cfg["train"]
    w_val = cfg["val"]
    w_cal = cfg["calibration"]
    w_thr = cfg["threshold"]
    total_dev = w_train + w_val + w_cal + w_thr
    if dev_weeks:
        # Escala proporcionalmente caso o conjunto sintético/smoke tenha menos de 52 semanas.
        n = len(dev_weeks)
        c1 = max(1, round(n * w_train / total_dev))
        c2 = max(c1 + 1, round(n * (w_train + w_val) / total_dev)) if n >= 2 else n
        c3 = max(c2 + 1, round(n * (w_train + w_val + w_cal) / total_dev)) if n >= 3 else n
        week_to_split: dict[int, str] = {}
        for idx, wk in enumerate(dev_weeks):
            if idx < c1:
                week_to_split[wk] = "train"
            elif idx < c2:
                week_to_split[wk] = "val"
            elif idx < c3:
                week_to_split[wk] = "calibration"
            else:
                week_to_split[wk] = "threshold"
    else:
        week_to_split = {}

    split_series = [
        "test" if is_test else week_to_split[wk]
        for is_test, wk in zip(
            deduped[official_test_col].to_list(),
            deduped[week_col].to_list(),
            strict=True,
        )
    ]
    out = deduped.with_columns(pl.Series("split", split_series))

    # Auditoria independente pós-atribuição.
    cross_leaks = (
        out.group_by(hash_col)
        .agg(pl.col("split").n_unique().alias("n_splits"))
        .filter(pl.col("n_splits") > 1)
        .height
    )
    inversions = 0
    prev_max = None
    for name in SPLIT_ORDER:
        sub = out.filter(pl.col("split") == name)
        if sub.height == 0:
            continue
        cur_min = sub[week_col].min()
        cur_max = sub[week_col].max()
        if prev_max is not None and cur_min is not None and cur_min < prev_max:
            inversions += 1
        prev_max = cur_max

    counts: dict[str, dict[str, int]] = {}
    for name in SPLIT_ORDER:
        sub = out.filter(pl.col("split") == name)
        pos = int(sub.filter(pl.col(label_col) == 1).height)
        neg = int(sub.filter(pl.col(label_col) == 0).height)
        counts[name] = {"total": sub.height, "malicious": pos, "benign": neg}

    audit = LeakageAudit(
        total_rows=total_rows,
        kept_binary_rows=out.height,
        excluded_unknown_or_conflict=excluded_unknown_or_conflict,
        deduplicated_rows=deduplicated_rows,
        cross_split_hash_leaks=cross_leaks,
        temporal_inversions=inversions,
        counts_by_split=counts,
    )
    return out, audit
