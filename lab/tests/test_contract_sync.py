"""Garante que `lab/configs/feature_contract.json` nunca dessincronize de `src/parsers/pe_features.rs`."""

from __future__ import annotations

import re

from cerberus_lab.contract import REPO_ROOT, load_contract


def test_feature_contract_matches_rust_extractor() -> None:
    rs_path = REPO_ROOT / "src" / "parsers" / "pe_features.rs"
    src = rs_path.read_text(encoding="utf-8")
    contract = load_contract()

    ver = re.search(r'pub const FEATURE_SCHEMA_VERSION: &str = "([^"]+)";', src)
    assert ver is not None and ver.group(1) == contract.feature_schema_version

    dim = re.search(r"pub const DIM: usize = (\d+);", src)
    assert dim is not None and int(dim.group(1)) == contract.dim == 2568

    # Calcula offsets exatos das constantes de grupo do Rust.
    const_vals: dict[str, int] = {"DIM": contract.dim}
    for name, expr in re.findall(r"const ([A-Z]+): usize = ([^;]+);", src):
        if expr.strip().isdigit():
            const_vals[name] = int(expr.strip())
        else:
            parts = [p.strip() for p in expr.split("+")]
            const_vals[name] = sum(const_vals[p] if p in const_vals else int(p) for p in parts)

    missing_block = re.search(r"pub const MISSING: \[\(usize, usize\); \d+\] = \[(.*?)\];", src, re.S)
    assert missing_block is not None
    rust_missing = []
    for start_expr, end_expr in re.findall(r"\(([^,]+),\s*([^)]+)\)", missing_block.group(1)):
        def eval_expr(e: str) -> int:
            return sum(const_vals[p.strip()] if p.strip() in const_vals else int(p.strip()) for p in e.split("+"))

        rust_missing.append((eval_expr(start_expr), eval_expr(end_expr)))

    assert tuple(rust_missing) == contract.missing_ranges
    assert len(contract.missing_indices) == 174
    assert len(contract.reproduced_indices) == 2394
