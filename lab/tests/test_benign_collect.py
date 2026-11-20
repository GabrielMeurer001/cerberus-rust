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


def test_game_eval_regroups_thunderstore_and_judges_volume() -> None:
    import polars as pl

    from cerberus_lab.evaluation.game_eval import regroup, stratum, sufficient_groups

    need = sufficient_groups()
    assert 2990 <= need <= 3000
    df = pl.DataFrame(
        {
            "origin": [
                r"C:\c\download\thunderstore\repo__Ako-FunnyItems-1.3.0.zip!a.dll",
                r"C:\c\download\thunderstore\repo__Ako-FunnyItems-1.4.0.zip!a.dll",
                r"C:\c\download\thunderstore\valheim__Bob-Thing-2.0.zip!b.dll",
                r"C:\c\benign_thunderstore\Ako\Other\1.0.0.zip!c.dll",
            ],
            "product": ["thunderstore", "thunderstore", "thunderstore", "Ako/Other"],
        }
    )
    out = regroup(df)
    assert out["product"].to_list() == ["Ako/FunnyItems", "Ako/FunnyItems", "Bob/Thing", "Ako/Other"]
    assert out["author"].to_list() == ["Ako", "Ako", "Bob", "Ako"]

    small = pl.DataFrame({"category": ["mod"] * 3, "product": ["a", "b", "c"], "author": ["x", "x", "y"], "fp": [False] * 3})
    assert stratum(small)["verdict"] == "insuficiente"
    big = pl.DataFrame({"category": ["mod"] * need, "product": [str(i) for i in range(need)],
                        "author": [str(i) for i in range(need)], "fp": [False] * need})
    assert stratum(big)["verdict"] == "pass"
    flagged = big.with_columns(pl.Series("fp", [True] + [False] * (need - 1)))
    assert stratum(flagged)["verdict"] == "fail"
