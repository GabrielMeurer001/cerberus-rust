"""Oráculo de paridade: vetores EMBER v3 do extrator oficial (thrember) para PEs benignos locais.

Gera um JSONL {"path", "sha256", "vector"} que o teste ignorado `paridade_com_thrember` em
tests/pe_features.rs compara com o extrator Rust. Só lê arquivos; nada é executado.

Ambiente: venv isolado com pefile==2024.8.26, numpy, scikit-learn e signify, e um clone do
EMBER2024 (Apache-2.0) fixado no commit registrado em tools/ml/manifesto_ember2024.json.

Uso:
    python -I tools/ml/paridade_features.py --thrember <EMBER2024>/src/thrember \
        --saida corpus/local/paridade.jsonl --limite 300 C:/Windows/System32
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

EXTENSOES = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl"}


def candidatos(raizes, limite):
    vistos = 0
    for raiz in map(Path, raizes):
        arquivos = [raiz] if raiz.is_file() else sorted(raiz.rglob("*"))
        for arquivo in arquivos:
            if vistos >= limite:
                return
            try:
                if not arquivo.is_file() or arquivo.suffix.lower() not in EXTENSOES:
                    continue
                with arquivo.open("rb") as f:
                    if f.read(2) != b"MZ":
                        continue
            except OSError:
                continue
            vistos += 1
            yield arquivo


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--thrember", required=True, help="pasta src/thrember do clone do EMBER2024")
    ap.add_argument("--saida", required=True)
    ap.add_argument("--limite", type=int, default=300)
    ap.add_argument("--max-bytes", type=int, default=64 * 2**20)
    ap.add_argument("raizes", nargs="+")
    args = ap.parse_args()

    # Importa só features.py: o __init__ do pacote puxa lightgbm/polars, que o oráculo não usa.
    sys.path.insert(0, str(Path(args.thrember).resolve()))
    import features  # noqa: E402

    extrator = features.PEFeatureExtractor()
    escritos = 0
    with open(args.saida, "w", encoding="utf-8", newline="\n") as saida:
        for arquivo in candidatos(args.raizes, args.limite):
            try:
                dados = arquivo.read_bytes()
            except OSError:
                continue
            if len(dados) > args.max_bytes:
                continue
            try:
                vetor = extrator.feature_vector(dados)
            except Exception as erro:  # o oráculo também falha em PEs estranhos; só registra
                print(f"oráculo falhou em {arquivo}: {erro!r}", file=sys.stderr)
                continue
            linha = {
                "path": str(arquivo),
                "sha256": hashlib.sha256(dados).hexdigest(),
                "vector": [float(x) for x in vetor],
            }
            saida.write(json.dumps(linha) + "\n")
            escritos += 1
    print(f"{escritos} vetores em {args.saida} (dim {extrator.dim})")


if __name__ == "__main__":
    main()
