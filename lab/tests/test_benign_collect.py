"""Coleta de benignos do EXP-09: leitura inerte, exclusões, agrupamento e limite estatístico."""

from __future__ import annotations

import zipfile
from pathlib import Path

from cerberus_lab.data.benign import Source, iter_candidates
from cerberus_lab.evaluation.benign_eval import upper95

PE = b"MZ" + b"\0" * 126


def test_candidates_read_pe_files_and_zip_members_without_extracting(tmp_path: Path) -> None:
    (tmp_path / "Jogo" / "bin").mkdir(parents=True)
    (tmp_path / "Jogo" / "bin" / "game.exe").write_bytes(PE)
    (tmp_path / "Jogo" / "readme.txt").write_bytes(PE)  # extensão fora da lista
    (tmp_path / "Jogo" / "fake.dll").write_bytes(b"XX" + b"\0" * 126)  # sem MZ
    (tmp_path / "Temp").mkdir()
    (tmp_path / "Temp" / "baixado.exe").write_bytes(PE)  # origem incerta
    with zipfile.ZipFile(tmp_path / "Mod.zip", "w") as zf:
        zf.writestr("plugins/mod.dll", PE)
        zf.writestr("plugins/notes.md", "x")

    found = {
        c.origin.replace(str(tmp_path), "").replace("\\", "/"): c for c in iter_candidates(Source("game", tmp_path))
    }
    assert set(found) == {"/Jogo/bin/game.exe", "/Mod.zip!plugins/mod.dll"}
    products = {c.product for c in found.values()}
    # Pasta do jogo agrupa seus arquivos; arquivo solto na raiz cai no grupo da própria raiz.
    assert products == {"Jogo", tmp_path.name}


def test_upper95_matches_rule_of_three_and_counts_events() -> None:
    assert abs(upper95(0, 30_000) - 3 / 30_000) < 1e-5
    assert upper95(0, 0) == 1.0
    assert upper95(2, 1000) > upper95(0, 1000)
    assert upper95(5, 5) == 1.0
