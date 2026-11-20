"""T-SLAB-01: infraestrutura do laboratório comportamental do Sentinel (S5), sem treino."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from cerberus_lab.evaluation.leakage import LeakageError
from cerberus_lab.sentinel import read_events, split_by_host, synthetic_events, windows


def _db(path: Path, events: list[dict], *, version: int = 2, tamper: bool = False) -> Path:
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE sentinel_snapshots (snapshot_id TEXT PRIMARY KEY);"
        "CREATE TABLE sentinel_events (event_id TEXT PRIMARY KEY, observed_at_unix_ms INTEGER,"
        " event_sha256 TEXT, event_json TEXT);"
    )
    for e in events:
        text = json.dumps(e)
        sha = hashlib.sha256(text.encode()).hexdigest()
        if tamper:
            text = text.replace("sintetico", "alterado")
        conn.execute("INSERT INTO sentinel_events VALUES (?, ?, ?, ?)", (e["event_id"], e["observed_at_unix_ms"], sha, text))
    conn.execute(f"PRAGMA user_version = {version}")
    conn.commit()
    conn.close()
    return path


def test_leitura_confere_hash_e_recusa_banco_desconhecido(tmp_path: Path) -> None:
    events = synthetic_events(hosts=2, per_host=20)
    got = list(read_events(_db(tmp_path / "ok.sqlite", events)))
    assert [e["event_id"] for e in got] == [e["event_id"] for e in events]  # ordem por observação
    with pytest.raises(ValueError, match="adulterada"):
        list(read_events(_db(tmp_path / "adulterado.sqlite", events, tamper=True)))
    with pytest.raises(ValueError, match="conhecido"):
        list(read_events(_db(tmp_path / "futuro.sqlite", events, version=99)))


def test_janelas_contam_sem_expor_caminhos() -> None:
    rows = windows(synthetic_events(hosts=2, per_host=100), window_ms=60 * 60 * 1000)
    assert sum(r["events"] for r in rows) == 200
    assert all(r["events"] == sum(v for k, v in r.items() if k.startswith("n_")) for r in rows)
    assert not any("sintetico" in json.dumps(r) for r in rows)  # SEC-02: só contagens
    with pytest.raises(ValueError):
        windows([], window_ms=0)


def test_divisao_por_host_nunca_cruza() -> None:
    rows = windows(synthetic_events(hosts=3, per_host=50))
    train, evaluate = split_by_host(rows, ["HOST-2"])
    assert {r["host"] for r in evaluate} == {"host-2"}
    assert "host-2" not in {r["host"] for r in train}
    with pytest.raises(LeakageError):
        split_by_host(rows, ["host-0", "host-1", "host-2"])


def test_sinteticos_sao_reprodutiveis() -> None:
    assert synthetic_events(seed=7) == synthetic_events(seed=7)
    assert synthetic_events(seed=7) != synthetic_events(seed=8)
