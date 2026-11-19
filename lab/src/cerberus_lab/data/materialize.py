"""Materialização em 2 passagens do EMBER2024 Win64 (zip -> splits congelados em float32 memmap).

Evita descompactar 15+ GB de JSONL em disco, audita leakage (ML-01) antes de vetorizar e
mascara exatamente as 174 colunas de `MISSING` como NaN na mesma posição (2.568 colunas).
"""

from __future__ import annotations

import json
import os
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict
from pathlib import Path

import numpy as np
import polars as pl

from cerberus_lab.contract import FeatureContract, load_contract
from cerberus_lab.data.ingest import DEFAULT_STORAGE_DIR
from cerberus_lab.data.splits import SPLIT_ORDER, assign_temporal_splits

_WORKER_EXTRACTOR = None
_WORKER_MISSING: tuple[tuple[int, int], ...] = ()
_WORKER_DIM: int = 2568


def _init_worker(dim: int, missing_ranges: tuple[tuple[int, int], ...]) -> None:
    global _WORKER_EXTRACTOR, _WORKER_MISSING, _WORKER_DIM
    from thrember.features import PEFeatureExtractor

    _WORKER_EXTRACTOR = PEFeatureExtractor()
    _WORKER_MISSING = missing_ranges
    _WORKER_DIM = dim


def _vectorize_batch(lines: list[bytes]) -> np.ndarray:
    out = np.empty((len(lines), _WORKER_DIM), dtype=np.float32)
    ext = _WORKER_EXTRACTOR
    for i, raw_line in enumerate(lines):
        raw = json.loads(raw_line)
        vec = ext.process_raw_features(raw)
        out[i] = vec
    for start, end in _WORKER_MISSING:
        out[:, start:end] = np.nan
    return out


def _sorted_jsonl_members(zf: zipfile.ZipFile) -> list[str]:
    return sorted(m for m in zf.namelist() if m.endswith(".jsonl") and not m.startswith("__MACOSX"))


def _scan_metadata(
    train_zip: Path,
    test_zip: Path,
    max_per_week: int | None = None,
) -> pl.DataFrame:
    """Passagem 1: lê metadados e rótulos de todas as semanas sem alocar matrizes de features."""
    rows: list[dict] = []
    week_counter = 0

    for zip_path, is_test in ((train_zip, False), (test_zip, True)):
        with zipfile.ZipFile(zip_path, "r") as zf:
            members = _sorted_jsonl_members(zf)
            for member in members:
                wk = week_counter
                week_counter += 1
                with zf.open(member, "r") as fh:
                    for line_idx, raw_line in enumerate(fh):
                        if max_per_week is not None and line_idx >= max_per_week:
                            break
                        # Leitura rápida apenas dos metadados de rastreio e rótulo.
                        obj = json.loads(raw_line)
                        lbl = obj.get("label")
                        rows.append(
                            {
                                "zip_file": zip_path.name,
                                "member": member,
                                "line_idx": line_idx,
                                "sha256": str(obj.get("sha256", "")).lower(),
                                "week": wk,
                                "label": int(lbl) if isinstance(lbl, int) else -1,
                                "is_official_test": is_test,
                                "family": obj.get("family") or "",
                                "first_submission_date": str(obj.get("first_submission_date") or ""),
                            }
                        )
    return pl.DataFrame(rows)


def materialize_ember2024_win64(
    storage_dir: Path = DEFAULT_STORAGE_DIR,
    out_dir: Path | None = None,
    *,
    contract: FeatureContract | None = None,
    workers: int | None = None,
    batch_size: int = 2000,
    max_per_week: int | None = None,
    unmasked: bool = False,
    splits: tuple[str, ...] = SPLIT_ORDER,
    subset: str = "Win64",
) -> dict:
    """Gera splits congelados (`X_<split>.npy`, `y_<split>.npy`), `metadata.parquet` e `split_manifest.json`.

    `unmasked=True` mantém as 174 colunas `MISSING` com valor real (só para a ablação A3; o
    modelo resultante não carrega em Rust). `splits` restringe quais matrizes são vetorizadas;
    a atribuição temporal e a auditoria continuam sobre o conjunto inteiro.
    """
    unknown = set(splits) - set(SPLIT_ORDER)
    if unknown:
        raise ValueError(f"splits desconhecidos: {sorted(unknown)}")
    if "test" in splits and unmasked:
        raise ValueError("ablação sem máscara não materializa o split selado `test`")
    ctr = contract or load_contract()
    target_dir = out_dir or (storage_dir / "splits_v1")
    target_dir.mkdir(parents=True, exist_ok=True)

    if subset not in ("Win64", "Win32", "Dot_Net"):
        raise ValueError(f"subconjunto não suportado: {subset}")
    train_zip = storage_dir / f"{subset}_train.zip"
    test_zip = storage_dir / f"{subset}_test.zip"
    if not train_zip.is_file() or not test_zip.is_file():
        raise FileNotFoundError(f"zips {subset} ausentes em {storage_dir}; rode `cerberus-lab ingest --download`")

    t0 = time.perf_counter()
    print("Passagem 1/2: lendo metadados e auditando splits temporais (ML-01)...", flush=True)
    meta_raw = _scan_metadata(train_zip, test_zip, max_per_week=max_per_week)
    assigned, audit = assign_temporal_splits(meta_raw)
    if not audit.passed:
        raise RuntimeError(f"auditoria de leakage falhou: {audit}")

    # Atribui índice sequencial dentro de cada split congelado.
    assigned = assigned.with_columns(
        pl.int_range(0, pl.len()).over("split").alias("split_row")
    )
    meta_path = target_dir / "metadata.parquet"
    assigned.write_parquet(meta_path)
    print(
        f"  Auditoria ML-01 PASS: {audit.kept_binary_rows:,} mantidos, "
        f"{audit.deduplicated_rows:,} duplicados removidos, "
        f"{audit.excluded_unknown_or_conflict:,} desconhecidos/conflitantes excluídos "
        f"({time.perf_counter() - t0:.1f}s)",
        flush=True,
    )
    for split_name, counts in audit.counts_by_split.items():
        print(
            f"  split={split_name:11s} total={counts['total']:7,d} "
            f"mal={counts['malicious']:7,d} ben={counts['benign']:7,d}",
            flush=True,
        )

    # Pré-aloca memmaps .npy por split.
    x_maps: dict[str, np.memmap] = {}
    y_maps: dict[str, np.memmap] = {}
    for split_name in splits:
        n_rows = audit.counts_by_split[split_name]["total"]
        if n_rows == 0:
            continue
        x_maps[split_name] = np.lib.format.open_memmap(
            target_dir / f"X_{split_name}.npy",
            mode="w+",
            dtype=np.float32,
            shape=(n_rows, ctr.dim),
        )
        y_maps[split_name] = np.lib.format.open_memmap(
            target_dir / f"y_{split_name}.npy",
            mode="w+",
            dtype=np.int32,
            shape=(n_rows,),
        )

    # Mapeia (zip_file, member) -> dict[line_idx, (split, split_row, label)]
    lookup: dict[tuple[str, str], dict[int, tuple[str, int, int]]] = {}
    wanted_rows = assigned.filter(pl.col("split").is_in(list(splits)))
    for row in wanted_rows.select(["zip_file", "member", "line_idx", "split", "split_row", "label"]).iter_rows():
        zname, member, lidx, sname, srow, lbl = row
        lookup.setdefault((zname, member), {})[lidx] = (sname, srow, lbl)

    n_workers = workers or min(10, max(1, (os.cpu_count() or 4) - 2))
    n_target = wanted_rows.height
    print(f"Passagem 2/2: vetorizando {n_target:,} registros com {n_workers} workers...", flush=True)
    t1 = time.perf_counter()
    done = 0

    with ProcessPoolExecutor(
        max_workers=n_workers,
        initializer=_init_worker,
        initargs=(ctr.dim, () if unmasked else ctr.missing_ranges),
    ) as pool:
        for zip_path in (train_zip, test_zip):
            with zipfile.ZipFile(zip_path, "r") as zf:
                members = _sorted_jsonl_members(zf)
                for member in members:
                    wanted = lookup.get((zip_path.name, member))
                    if not wanted:
                        continue
                    lines_buf: list[bytes] = []
                    targets_buf: list[tuple[str, int, int]] = []
                    pending = []

                    def flush_buf():
                        if not lines_buf:
                            return
                        fut = pool.submit(_vectorize_batch, list(lines_buf))
                        pending.append((fut, list(targets_buf)))
                        lines_buf.clear()
                        targets_buf.clear()

                    def drain(limit: int):
                        nonlocal done
                        while len(pending) > limit:
                            fut, targets = pending.pop(0)
                            mat = fut.result()
                            for i, (sname, srow, lbl) in enumerate(targets):
                                x_maps[sname][srow] = mat[i]
                                y_maps[sname][srow] = lbl
                            done += len(targets)

                    with zf.open(member, "r") as fh:
                        for line_idx, raw_line in enumerate(fh):
                            target = wanted.get(line_idx)
                            if target is None:
                                continue
                            lines_buf.append(raw_line)
                            targets_buf.append(target)
                            if len(lines_buf) >= batch_size:
                                flush_buf()
                                drain(n_workers * 2)
                    flush_buf()
                    drain(0)
                    elapsed = time.perf_counter() - t1
                    rate = done / max(elapsed, 1e-3)
                    print(
                        f"  {member}: {done:,} / {n_target:,} ({done / n_target * 100:.1f}%, {rate:,.0f} arq/s)",
                        flush=True,
                    )

    for mm in (*x_maps.values(), *y_maps.values()):
        mm.flush()

    manifest = {
        "dataset_id": f"ember2024-{subset.lower()}",
        "feature_schema_version": ctr.feature_schema_version,
        "dim": ctr.dim,
        "dtype": ctr.dtype,
        "missing_ranges": [] if unmasked else [list(r) for r in ctr.missing_ranges],
        "unmasked": unmasked,
        "splits": list(splits),
        "audit": asdict(audit),
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
        "metadata_parquet": str(meta_path.name),
    }
    (target_dir / "split_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Splits congelados em {target_dir} ({manifest['elapsed_seconds']}s)", flush=True)
    return manifest
