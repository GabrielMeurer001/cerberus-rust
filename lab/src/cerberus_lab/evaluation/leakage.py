"""Trava anti-vazamento para modelos externos (ML-01, Volume 03).

Uma métrica do modelo M no conjunto D só vale se D ∩ treino(M) = ∅, comprovado por SHA-256.
O escopo de treino de cada modelo externo é declarado como `<dataset>/<zip>` (ex.:
`ember2024/Win64_train`) e resolvido para o conjunto real de hashes dos zips conferidos.
O split `test` fica selado até o G4.
"""

from __future__ import annotations

import re
import zipfile
from collections.abc import Iterable
from pathlib import Path

import polars as pl

from cerberus_lab.data.ingest import DEFAULT_STORAGE_DIR

SEALED_SPLITS = frozenset({"test"})
INDEX_NAME = "hash_index.parquet"
_SHA_RE = re.compile(rb'"sha256":\s*"([0-9a-fA-F]{64})"')


class LeakageError(RuntimeError):
    """Avaliação recusada: o conjunto pedido cruza o treino do modelo ou abre o teste selado."""


def assert_split_allowed(split: str, *, unseal_test: bool = False) -> None:
    if split in SEALED_SPLITS and not unseal_test:
        raise LeakageError(f"split '{split}' está selado até o G4; exige --unseal-test explícito")


def build_hash_index(storage_dir: Path = DEFAULT_STORAGE_DIR, zips: Iterable[str] | None = None) -> pl.DataFrame:
    """Lê todos os SHA-256 dos zips EMBER2024 locais (inclusive rótulo desconhecido) e grava cache."""
    names = list(zips) if zips is not None else sorted(p.name for p in storage_dir.glob("*.zip"))
    if not names:
        raise FileNotFoundError(f"nenhum zip EMBER2024 em {storage_dir}")
    rows: list[tuple[str, str]] = []
    for name in names:
        source = Path(name).stem
        with zipfile.ZipFile(storage_dir / name) as zf:
            for member in zf.namelist():
                if not member.endswith(".jsonl") or member.startswith("__MACOSX"):
                    continue
                with zf.open(member) as fh:
                    for line in fh:
                        m = _SHA_RE.search(line, 0, 4096)
                        if m is None:
                            raise ValueError(f"linha sem sha256 em {name}:{member}")
                        rows.append((m.group(1).decode().lower(), source))
    index = pl.DataFrame(rows, schema={"sha256": pl.Utf8, "source": pl.Utf8}, orient="row").unique()
    index.write_parquet(storage_dir / INDEX_NAME)
    return index


def load_hash_index(storage_dir: Path = DEFAULT_STORAGE_DIR) -> pl.DataFrame:
    path = storage_dir / INDEX_NAME
    zips = sorted(p.name for p in storage_dir.glob("*.zip"))
    if path.is_file():
        index = pl.read_parquet(path)
        # Cache só vale se cobrir todos os zips presentes.
        if set(index["source"].unique().to_list()) >= {Path(z).stem for z in zips}:
            return index
    return build_hash_index(storage_dir, zips)


def scope_hashes(training_scope: str, storage_dir: Path = DEFAULT_STORAGE_DIR) -> set[str]:
    """Resolve `ember2024/<zip-stem>[+<zip-stem>...]` para o conjunto de SHA-256 vistos no treino."""
    dataset, _, sources = training_scope.partition("/")
    if dataset != "ember2024" or not sources:
        raise LeakageError(f"training_scope desconhecido: {training_scope!r}; sem escopo não há avaliação")
    index = load_hash_index(storage_dir)
    wanted = sources.split("+")
    present = set(index["source"].unique().to_list())
    absent = [s for s in wanted if s not in present]
    if absent:
        raise LeakageError(f"escopo {training_scope!r} cita zips ausentes {absent}; baixe-os antes de avaliar")
    return set(index.filter(pl.col("source").is_in(wanted))["sha256"].to_list())


def assert_disjoint(seen: set[str], sample_hashes: Iterable[str], *, what: str) -> int:
    """Falha fechado se qualquer amostra estiver no treino do modelo; devolve o tamanho conferido."""
    hashes = [h.lower() for h in sample_hashes]
    if any(not h for h in hashes):
        raise LeakageError(f"{what}: amostra sem SHA-256 não pode ser conferida")
    overlap = seen.intersection(hashes)
    if overlap:
        raise LeakageError(f"{what}: {len(overlap)} de {len(hashes)} amostras estão no treino do modelo")
    return len(hashes)
