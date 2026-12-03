"""GAME-01, sensibilidade (OSS-01 OP-011): FP por domínio e extensão e McNemar do recorte promovido.

Roda de dentro de `lab/` (`uv run python ../tools/ml/sensibilidade_game01.py`), depois do `eval-game`.
Não repontua: cruza `artifacts/game01_eval.json` com os manifestos locais.
"""
import json
import sys
from pathlib import Path

import polars as pl
from scipy.stats import beta, binomtest

from cerberus_lab.data.benign import load_benign
from cerberus_lab.data.ingest import DEFAULT_STORAGE_DIR
from cerberus_lab.evaluation.game_eval import regroup
from cerberus_lab.evaluation.leakage import load_hash_index

lab = Path.cwd()
rep = json.loads((lab / "artifacts/game01_eval.json").read_text(encoding="utf-8"))
df = pl.concat([load_benign(lab / d) for d in rep["benign_dirs"]]).unique(
    subset=["sha256"], keep="first", maintain_order=True
)
ember = load_hash_index(DEFAULT_STORAGE_DIR).select("sha256")
df = regroup(df.join(ember, on="sha256", how="anti"))
assert df.height == rep["n_collected"] - rep["removed_in_ember2024"], df.height
ext = df["origin"].str.to_lowercase().str.extract(r"\.(exe|dll|sys|ocx|cpl|scr|efi|mui)$", 1).fill_null("outro")
domain = (
    pl.when(pl.col("dotnet")).then(pl.lit("dotnet"))
    .when(pl.col("pe_kind") == "PE64").then(pl.lit("pe64"))
    .otherwise(pl.lit("pe32"))
)
fps = [f["origin"] for f in rep["false_positives"]]
df = df.with_columns(ext.alias("ext"), domain.alias("domain"), pl.col("origin").is_in(fps).alias("fp"))
assert int(df["fp"].sum()) == len(fps)


def up(k: int, n: int) -> float:
    return float(beta.ppf(0.95, k + 1, n - k)) if n > k else 1.0


rows = []
for (dom, e), s in sorted(df.group_by(["domain", "ext"]), key=lambda kv: kv[0]):
    k, n = int(s["fp"].sum()), s.height
    g = s.select("category", "product").unique().height
    gk = s.filter(pl.col("fp")).select("category", "product").unique().height
    rows.append({"domain": dom, "ext": e, "n_files": n, "fp_files": k, "upper95_files": up(k, n),
                 "n_groups": g, "fp_groups": gk, "upper95_groups": up(gk, g)})

# McNemar exato, política com ML vs sem ML nos mesmos benignos. Só a promoção .NET em DLL muda a
# decisão; o ML nunca rebaixa avaliação (ADR-015), então c = 0 por construção.
promoted = df.filter((pl.col("domain") == "dotnet") & (pl.col("ext") == "dll"))
b, c = int(promoted["fp"].sum()), 0
p = binomtest(b, b + c, 0.5).pvalue if b + c else 1.0
json.dump({"by_domain_ext": rows,
           "mcnemar_benign_promoted": {"n": promoted.height, "b": b, "c": c, "p_exact": p}},
          sys.stdout, indent=1, ensure_ascii=False)
