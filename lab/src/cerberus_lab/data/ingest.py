"""Ingestão conferida por SHA-256 do EMBER2024 Win64 (sem binários executáveis)."""

from __future__ import annotations

import hashlib
import json
import urllib.request
from pathlib import Path

from cerberus_lab.contract import REPO_ROOT

DEFAULT_DATASET_MANIFEST = REPO_ROOT / "tools" / "ml" / "manifesto_ember2024.json"
DEFAULT_STORAGE_DIR = REPO_ROOT / "corpus" / "local" / "ember2024"


def sha256_file(path: Path, chunk_size: int = 4 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def load_dataset_manifest(path: Path = DEFAULT_DATASET_MANIFEST) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _files(manifest: dict, subsets: tuple[str, ...]) -> list[dict]:
    return [f for f in manifest["fonte"]["arquivos"] if f.get("subconjunto", "Win64") in subsets]


def verify_local_zips(
    manifest_path: Path = DEFAULT_DATASET_MANIFEST,
    storage_dir: Path = DEFAULT_STORAGE_DIR,
    subsets: tuple[str, ...] = ("Win64",),
) -> list[dict]:
    """Confere presença, tamanho e SHA-256 dos arquivos já baixados dos subconjuntos pedidos."""
    manifest = load_dataset_manifest(manifest_path)
    results = []
    for item in _files(manifest, subsets):
        target = storage_dir / item["nome"]
        if not target.is_file():
            results.append({"name": item["nome"], "status": "missing", "path": str(target)})
            continue
        size = target.stat().st_size
        digest = sha256_file(target)
        ok = size == int(item["bytes"]) and digest.lower() == item["sha256"].lower()
        results.append(
            {
                "name": item["nome"],
                "status": "ok" if ok else "mismatch",
                "path": str(target),
                "bytes": size,
                "expected_bytes": int(item["bytes"]),
                "sha256": digest,
                "expected_sha256": item["sha256"],
            }
        )
    return results


def download_ember2024_win64(
    manifest_path: Path = DEFAULT_DATASET_MANIFEST,
    storage_dir: Path = DEFAULT_STORAGE_DIR,
    subsets: tuple[str, ...] = ("Win64",),
) -> list[dict]:
    """Baixa só os arquivos dos subconjuntos pedidos, na revisão fixada, e confere SHA-256."""
    manifest = load_dataset_manifest(manifest_path)
    repo = manifest["fonte"]["repositorio_dados"].rstrip("/")
    revision = manifest["fonte"]["revisao"]
    storage_dir.mkdir(parents=True, exist_ok=True)

    for item in _files(manifest, subsets):
        name = item["nome"]
        target = storage_dir / name
        if target.is_file() and target.stat().st_size == int(item["bytes"]):
            if sha256_file(target).lower() == item["sha256"].lower():
                continue
        download_verified(f"{repo}/resolve/{revision}/{name}", target, item["sha256"], int(item["bytes"]))

    return verify_local_zips(manifest_path, storage_dir, subsets)


def download_verified(url: str, target: Path, sha256: str, expected_bytes: int) -> str:
    """Baixa para `.part`, confere SHA-256 e só então publica em `target`; divergência não deixa arquivo."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".part")
    name = target.name
    print(f"Baixando {name} ({expected_bytes / (1024**2):.1f} MiB)...", flush=True)
    written = 0
    next_log = 256 * 1024 * 1024
    with urllib.request.urlopen(url, timeout=60) as resp, tmp.open("wb") as out:
        while chunk := resp.read(4 * 1024 * 1024):
            out.write(chunk)
            written += len(chunk)
            if written >= next_log:
                pct = (written / expected_bytes * 100.0) if expected_bytes else 0.0
                print(
                    f"  {name}: {written / (1024**3):.2f} / {expected_bytes / (1024**3):.2f} GiB ({pct:.1f}%)",
                    flush=True,
                )
                next_log += 256 * 1024 * 1024
    digest = sha256_file(tmp)
    if digest.lower() != sha256.lower():
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"SHA-256 divergente para {name}: obtido {digest}, esperado {sha256}")
    tmp.replace(target)
    print(f"OK {name} ({digest[:16]}...)", flush=True)
    return digest
