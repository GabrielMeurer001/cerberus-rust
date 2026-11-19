"""Coleta de vetores EMBER v3 de PEs benignos por origem (EXP-09, Gaming Benchmark).

Só lê bytes: nada é executado, carregado como código ou extraído para disco. Membros PE de
zips (mods, pacotes portáteis) são lidos em memória. Cada linha guarda categoria, produto e
origem para o limite estatístico por grupo; os caminhos são pessoais e ficam fora do git.
A coleta é retomável: hashes já gravados são pulados.
"""

from __future__ import annotations

import hashlib
import os
from collections import deque
import zipfile
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import polars as pl

PE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi", ".mui", ".node", ".pyd"}
MAX_BYTES = 128 * 2**20
# Origem incerta (baixado e não instalado, temporário, lixeira): não conta como benigno.
EXCLUDED_DIRS = {"temp", "tmp", "downloads", "$recycle.bin", "softwaredistribution", "installer", "prefetch"}
DIM = 2568
_EXTRACTOR = None


@dataclass(frozen=True)
class Source:
    category: str
    root: Path
    # Nível de pasta (abaixo da raiz) que identifica o produto, para agrupar versões próximas.
    product_depth: int = 1


@dataclass(frozen=True)
class Candidate:
    category: str
    product: str
    origin: str
    data: bytes


def _product(source: Source, path: Path) -> str:
    # Arquivo solto na raiz pertence ao grupo da própria raiz (conservador para o limite 3/n).
    rel = path.relative_to(source.root).parts
    return "/".join(rel[: source.product_depth]) if len(rel) > source.product_depth else source.root.name


def iter_candidates(source: Source, max_bytes: int = MAX_BYTES) -> Iterator[Candidate]:
    """PEs (MZ) por extensão e membros PE de zips sob a raiz; erros de leitura são pulados."""
    root = source.root
    files = [root] if root.is_file() else (p for p in root.rglob("*"))
    for path in files:
        try:
            if not path.is_file() or path.is_symlink():
                continue
            if any(part.lower() in EXCLUDED_DIRS for part in path.relative_to(root).parts[:-1]):
                continue
            suffix = path.suffix.lower()
            size = path.stat().st_size
            if suffix == ".zip" and size <= 4 * max_bytes:
                yield from _zip_members(source, path, max_bytes)
                continue
            if suffix not in PE_EXTENSIONS or size > max_bytes or size < 64:
                continue
            data = path.read_bytes()
        except (OSError, ValueError):
            continue
        if data[:2] == b"MZ":
            yield Candidate(source.category, _product(source, path), str(path), data)


def _zip_members(source: Source, path: Path, max_bytes: int) -> Iterator[Candidate]:
    try:
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.is_dir() or Path(info.filename).suffix.lower() not in PE_EXTENSIONS:
                    continue
                if info.file_size > max_bytes or info.file_size < 64:
                    continue
                data = zf.read(info)
                if data[:2] == b"MZ":
                    yield Candidate(source.category, _product(source, path), f"{path}!{info.filename}", data)
    except (OSError, zipfile.BadZipFile, NotImplementedError, RuntimeError, ValueError):
        return


def _init() -> None:
    global _EXTRACTOR
    from thrember.features import PEFeatureExtractor

    _EXTRACTOR = PEFeatureExtractor()


def _vectorize(item: tuple[str, str, str, bytes]) -> dict | None:
    category, product, origin, data = item
    try:
        raw = _EXTRACTOR.raw_features(data)
        vec = np.asarray(_EXTRACTOR.process_raw_features(raw), dtype=np.float32)
    except Exception:  # noqa: BLE001 - PE que o pefile recusa fica fora, como no EMBER2024
        return None
    if vec.shape != (DIM,):
        return None
    header = raw.get("header") or {}
    magic = (header.get("optional") or {}).get("magic")
    clr = any(d.get("name") == "COM_DESCRIPTOR" and d.get("size", 0) > 0 for d in raw.get("datadirectories") or [])
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "category": category,
        "product": product,
        "origin": origin,
        "size": len(data),
        "pe_kind": "PE64" if magic == 0x20B else "PE32" if magic == 0x10B else "other",
        "dotnet": bool(clr),
        "signed_embedded": int((raw.get("authenticode") or {}).get("num_certs", 0)) > 0,
        "vector": vec,
    }


def collect(
    sources: list[Source],
    out_dir: Path,
    *,
    workers: int | None = None,
    chunk: int = 2000,
    max_bytes: int = MAX_BYTES,
) -> dict:
    """Vetoriza e grava `part-*.parquet` em `out_dir`; devolve contagens por categoria."""
    out_dir.mkdir(parents=True, exist_ok=True)
    seen = set(load_benign(out_dir)["sha256"].to_list()) if any(out_dir.glob("part-*.parquet")) else set()
    part = len(list(out_dir.glob("part-*.parquet")))
    counts: dict[str, int] = {}
    buf: list[dict] = []

    def flush() -> None:
        nonlocal part
        if not buf:
            return
        df = pl.DataFrame(
            {k: [r[k] for r in buf] for k in buf[0] if k != "vector"}
        ).with_columns(pl.Series("vector", np.stack([r["vector"] for r in buf]), dtype=pl.Array(pl.Float32, DIM)))
        df.write_parquet(out_dir / f"part-{part:05d}.parquet")
        part += 1
        buf.clear()

    n_workers = workers or min(10, max(1, (os.cpu_count() or 4) - 2))
    # Fila limitada por bytes: os workers seguem ocupados enquanto o processo principal lê o disco.
    max_pending_bytes = 1536 * 2**20
    with ProcessPoolExecutor(max_workers=n_workers, initializer=_init) as pool:
        pending: deque = deque()
        pending_bytes = 0

        def drain(limit_items: int, limit_bytes: int) -> None:
            nonlocal pending_bytes
            while pending and (len(pending) > limit_items or pending_bytes > limit_bytes):
                fut, size = pending.popleft()
                pending_bytes -= size
                row = fut.result()
                if row is not None:
                    buf.append(row)
                    counts[row["category"]] = counts.get(row["category"], 0) + 1
            if len(buf) >= chunk:
                flush()

        for source in sources:
            for cand in iter_candidates(source, max_bytes):
                digest = hashlib.sha256(cand.data).hexdigest()
                if digest in seen:
                    continue
                seen.add(digest)
                pending.append((pool.submit(_vectorize, (cand.category, cand.product, cand.origin, cand.data)), len(cand.data)))
                pending_bytes += len(cand.data)
                drain(n_workers * 8, max_pending_bytes)
            drain(0, 0)
            flush()
            print(f"  {source.category:12s} {source.root} -> total na categoria {counts.get(source.category, 0):,}", flush=True)
    return counts


def load_benign(out_dir: Path, *, with_vectors: bool = False) -> pl.DataFrame:
    cols = None if with_vectors else ["sha256", "category", "product", "origin", "size", "pe_kind", "dotnet", "signed_embedded"]
    df = pl.concat([pl.read_parquet(p, columns=cols) for p in sorted(out_dir.glob("part-*.parquet"))])
    return df.unique(subset=["sha256"], keep="first", maintain_order=True)
