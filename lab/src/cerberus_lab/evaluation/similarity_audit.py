"""Auditoria ML-01 de similaridade, famílias e proveniência dos splits congelados (H4).

Grupos proibidos entre splits (registrados antes da medição, ver Criterios-de-Aceite):
- o mesmo SHA-256 em dois splits;
- amostra de uma semana posterior no treino (inversão temporal);
- rótulo desconhecido ou conflitante mantido em qualquer split;
- linha sem proveniência completa (zip, membro, linha, SHA-256, semana, rótulo).

Família e TLSH iguais a uma amostra do treino **não** são proibidos no protocolo temporal: o
modelo em produção também já terá visto o passado (TESSERACT, restrição C1). Eles viram coortes
de avaliação ("família vista no treino", "TLSH igual ao treino"), medidas aqui por split.
Lê só metadados e o campo `tlsh`; nenhuma matriz de features e nenhum score do split `test`.
"""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path

import polars as pl

from cerberus_lab.data.ingest import DEFAULT_STORAGE_DIR

_TLSH_RE = re.compile(rb'"tlsh":\s*(?:"([^"]*)"|null)')
PROVENANCE_COLS = ("zip_file", "member", "line_idx", "sha256", "week", "label")


def _tlsh_of(raw: bytes) -> str | None:
    found = _TLSH_RE.findall(raw)
    if len(found) != 1:
        # Campo ausente ou repetido em estrutura aninhada: lê o registro inteiro.
        value = json.loads(raw).get("tlsh")
        return value or None
    return found[0].decode("ascii") or None


def read_tlsh(metadata: pl.DataFrame, storage_dir: Path) -> pl.DataFrame:
    """Acrescenta a coluna `tlsh` às linhas de `metadata`, lida dos zips na posição registrada."""
    wanted: dict[tuple[str, str], set[int]] = {}
    for zname, member, lidx in metadata.select("zip_file", "member", "line_idx").iter_rows():
        wanted.setdefault((zname, member), set()).add(lidx)
    rows: list[tuple[str, str, int, str | None]] = []
    for zname in sorted({z for z, _ in wanted}):
        with zipfile.ZipFile(storage_dir / zname) as zf:
            for (z, member), lines in sorted(wanted.items()):
                if z != zname:
                    continue
                with zf.open(member) as fh:
                    for lidx, raw in enumerate(fh):
                        if lidx in lines:
                            rows.append((z, member, lidx, _tlsh_of(raw)))
    tl = pl.DataFrame(rows, schema=["zip_file", "member", "line_idx", "tlsh"], orient="row")
    return metadata.join(tl, on=["zip_file", "member", "line_idx"], how="left")


def overlap_report(meta: pl.DataFrame) -> dict:
    """Coortes de sobreposição com o treino, por split de avaliação; `meta` precisa de `tlsh`."""
    train = meta.filter(pl.col("split") == "train")
    train_fam = set(train.filter((pl.col("label") == 1) & (pl.col("family") != ""))["family"].drop_nulls().to_list())
    train_tlsh = {
        lbl: set(train.filter(pl.col("label") == lbl)["tlsh"].drop_nulls().to_list()) for lbl in (0, 1)
    }
    out: dict = {}
    for split in sorted(set(meta["split"].to_list()) - {"train"}):
        sub = meta.filter(pl.col("split") == split)
        mal = sub.filter(pl.col("label") == 1)
        fam = mal["family"].fill_null("")
        with_fam = mal.filter(fam != "")
        entry: dict = {
            "n": sub.height,
            "malicious_with_family": with_fam.height,
            "malicious_family_seen_in_train": int(with_fam["family"].is_in(list(train_fam)).sum()),
        }
        for lbl, name in ((0, "benign"), (1, "malicious")):
            part = sub.filter(pl.col("label") == lbl)["tlsh"]
            entry[f"{name}_tlsh_missing"] = int(part.is_null().sum())
            entry[f"{name}_tlsh_same_label_in_train"] = int(part.is_in(list(train_tlsh[lbl])).sum())
            # Mesmo TLSH com o rótulo oposto no treino: sinal de ruído de rótulo, reportado à parte.
            entry[f"{name}_tlsh_opposite_label_in_train"] = int(part.is_in(list(train_tlsh[1 - lbl])).sum())
        out[split] = entry
    return out


def forbidden_report(meta: pl.DataFrame, audit: dict) -> dict:
    """Contagem dos grupos proibidos; todas precisam ser zero para `ML-01` passar."""
    per_split_hash = meta.group_by("sha256").agg(pl.col("split").n_unique().alias("k"))
    complete = meta.select(pl.all_horizontal([pl.col(c).is_not_null() for c in PROVENANCE_COLS])).to_series()
    inversions = (
        meta.group_by("split")
        .agg(pl.col("week").min().alias("lo"), pl.col("week").max().alias("hi"))
        .sort("lo")
    )
    order = inversions["split"].to_list()
    bounds = dict(zip(order, zip(inversions["lo"].to_list(), inversions["hi"].to_list(), strict=True), strict=True))
    train_hi = bounds["train"][1]
    later_lo = min(lo for s, (lo, _) in bounds.items() if s != "train")
    return {
        "sha256_in_two_splits": int((per_split_hash["k"] > 1).sum()),
        "train_week_after_eval_week": int(train_hi >= later_lo),
        "unknown_or_conflicting_labels_kept": int((~meta["label"].is_in([0, 1])).sum()),
        "rows_without_provenance": int((~complete).sum()),
        "provenance_rate": float(complete.mean()),
        "materialization_audit": {k: audit[k] for k in ("cross_split_hash_leaks", "temporal_inversions", "excluded_unknown_or_conflict")},
        "week_bounds": {s: list(b) for s, b in bounds.items()},
    }


def run_similarity_audit(splits_dir: Path, storage_dir: Path = DEFAULT_STORAGE_DIR, out_path: Path | None = None) -> dict:
    meta = pl.read_parquet(splits_dir / "metadata.parquet")
    audit = json.loads((splits_dir / "split_manifest.json").read_text(encoding="utf-8"))["audit"]
    meta = read_tlsh(meta, storage_dir)
    report = {
        "splits_dir": splits_dir.name,
        "forbidden": forbidden_report(meta, audit),
        "cohorts": overlap_report(meta),
        "test_scores_opened": False,
    }
    report["passed"] = all(
        report["forbidden"][k] == 0
        for k in ("sha256_in_two_splits", "train_week_after_eval_week", "unknown_or_conflicting_labels_kept", "rows_without_provenance")
    )
    out = out_path or (splits_dir / "similarity_audit.json")
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report
