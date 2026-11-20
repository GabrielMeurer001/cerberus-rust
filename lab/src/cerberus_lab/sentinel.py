"""Laboratório comportamental do Sentinel (S5, ADR-020): infraestrutura sem treino.

Lê eventos de uma cópia do `sentinel.sqlite` só para leitura, conferindo o SHA-256 gravado de cada
evento, agrega janelas por host e boot e divide por host com a mesma trava anti-vazamento do
laboratório estático. Nenhum modelo é treinado aqui: os baselines (Isolation Forest, LogReg,
LightGBM) entram depois, com telemetria real e ML-01..03 próprios. Fica separado dos dados EMBER.
"""

from __future__ import annotations

import hashlib
import json
import random
import sqlite3
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from pathlib import Path

from cerberus_lab.evaluation.leakage import LeakageError, assert_disjoint

# Versão do esquema do sentinel.sqlite que este leitor conhece (src/store/sentinel.rs).
KNOWN_SCHEMAS = frozenset({1, 2})
EVENT_KINDS = (
    "process_create",
    "network_connect",
    "process_terminate",
    "image_load",
    "file_create",
    "registry_event",
    "dns_query",
    "other",
)
DEFAULT_WINDOW_MS = 5 * 60 * 1000


def read_events(db: Path) -> Iterator[dict]:
    """Eventos gravados, em ordem de observação. Recusa banco alheio, versão desconhecida e evento
    cujo JSON não confere com o SHA-256 gravado (mesma regra do núcleo)."""
    conn = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        has_marker = conn.execute(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'sentinel_snapshots'"
        ).fetchone()[0]
        if not has_marker or version not in KNOWN_SCHEMAS:
            raise ValueError(f"{db}: não é um sentinel.sqlite conhecido (versão {version})")
        rows = conn.execute(
            "SELECT event_sha256, event_json FROM sentinel_events ORDER BY observed_at_unix_ms, event_id"
        )
        for sha, text in rows:
            if hashlib.sha256(text.encode("utf-8")).hexdigest() != sha:
                raise ValueError(f"{db}: evento com SHA-256 divergente; cópia adulterada")
            yield json.loads(text)
    finally:
        conn.close()


def session_of(event: dict) -> tuple[str, int]:
    """(host, boot) do evento. Sem `process_key`, a origem faz o papel de host e o boot é 0."""
    key = event.get("process_key") or {}
    return (str(key.get("host_id") or event.get("source") or "desconhecido"), int(key.get("boot_id") or 0))


def windows(events: Iterable[dict], window_ms: int = DEFAULT_WINDOW_MS) -> list[dict]:
    """Agregados por (host, boot, janela): contagem por tipo de evento, executáveis distintos e
    total. Só contagens: nenhum caminho nem linha de comando sai daqui (SEC-02)."""
    if window_ms <= 0:
        raise ValueError("janela precisa ser positiva")
    buckets: dict[tuple[str, int, int], dict] = defaultdict(lambda: {"kinds": Counter(), "images": set()})
    for e in events:
        host, boot = session_of(e)
        start = int(e["observed_at_unix_ms"]) // window_ms * window_ms
        bucket = buckets[(host, boot, start)]
        kind = e.get("event_kind") if e.get("event_kind") in EVENT_KINDS else "other"
        bucket["kinds"][kind] += 1
        if e.get("image_path"):
            bucket["images"].add(e["image_path"].lower())
    out = []
    for (host, boot, start), b in sorted(buckets.items()):
        row = {"host": host, "boot": boot, "window_start_ms": start, "window_ms": window_ms}
        row.update({f"n_{k}": b["kinds"][k] for k in EVENT_KINDS})
        row["distinct_images"] = len(b["images"])
        row["events"] = sum(b["kinds"].values())
        out.append(row)
    return out


def split_by_host(rows: list[dict], eval_hosts: Iterable[str]) -> tuple[list[dict], list[dict]]:
    """Treino e avaliação por host inteiro: janelas do mesmo host nunca ficam dos dois lados.
    Falha fechado (LeakageError) se a divisão resultante cruzar hosts."""
    held = {h.lower() for h in eval_hosts}
    train = [r for r in rows if r["host"].lower() not in held]
    evaluate = [r for r in rows if r["host"].lower() in held]
    if not train or not evaluate:
        raise LeakageError("divisão por host precisa de janelas dos dois lados")
    assert_disjoint({r["host"].lower() for r in train}, (r["host"] for r in evaluate), what="hosts de avaliação")
    return train, evaluate


def synthetic_events(hosts: int = 3, per_host: int = 200, seed: int = 20261120) -> list[dict]:
    """Eventos sintéticos com o formato do EventEnvelope, para testar o pipeline sem telemetria
    real. Inofensivos por construção: caminhos fictícios em `C:/sintetico/`."""
    rng = random.Random(seed)
    base = 1_795_000_000_000
    out = []
    for h in range(hosts):
        for i in range(per_host):
            out.append(
                {
                    "event_id": f"sint-{h}-{i}",
                    "source": "sintetico",
                    "observed_at_unix_ms": base + rng.randrange(0, 3 * 60 * 60 * 1000),
                    "event_kind": rng.choice(EVENT_KINDS),
                    "image_path": f"C:/sintetico/app{rng.randrange(8)}.exe",
                    "process_key": {"host_id": f"host-{h}", "boot_id": 1, "pid": 100 + i, "created_at_unix_ms": base},
                }
            )
    return sorted(out, key=lambda e: e["observed_at_unix_ms"])
