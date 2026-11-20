"""Amostra aleatória de pacotes do Thunderstore para o GAME-01 (EXP-09, rodada 2).

Lê o índice público de pacotes (`/api/experimental/package-index/`), fica com a última versão de
cada pacote de até `--max-mib`, sorteia `--n` pacotes com semente fixa e baixa cada um para
`<destino>/<namespace>/<nome>/<versão>.zip`, a no máximo 2 requisições por segundo. O índice,
a amostra e cada download (URL, bytes, SHA-256) ficam em `manifesto.jsonl`. Nada é executado:
os zips só são lidos depois, em memória, pelo `cerberus-lab collect-benign`, e apagados.

Uso: python -I tools/ml/baixar_amostra_thunderstore.py <destino> [--n 6000] [--max-mib 2] [--seed 20261119]
"""

import argparse
import gzip
import hashlib
import json
import random
import sys
import time
import urllib.request
from pathlib import Path

UA = "cerberus-benign-corpus/0.1"
INDEX = "https://thunderstore.io/api/experimental/package-index/"
MIN_INTERVAL = 0.5


def get(url, limit):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"resposta acima de {limit} bytes")
    return data


def version_key(v):
    return tuple(int(x) if x.isdigit() else 0 for x in v.split("."))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("destino", type=Path)
    ap.add_argument("--n", type=int, default=6000)
    ap.add_argument("--max-mib", type=float, default=2.0)
    ap.add_argument("--seed", type=int, default=20261119)
    args = ap.parse_args()
    args.destino.mkdir(parents=True, exist_ok=True)
    manifest = args.destino / "manifesto.jsonl"
    done = set()
    if manifest.is_file():
        for line in manifest.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if row.get("tipo") == "pacote":
                done.add((row["namespace"], row["name"]))

    raw = get(INDEX, 512 * 2**20)
    index_sha = hashlib.sha256(raw).hexdigest()
    rows = [json.loads(line) for line in gzip.decompress(raw).decode("utf-8").splitlines() if line.strip()]
    latest = {}
    for r in rows:
        k = (r["namespace"], r["name"])
        if k not in latest or version_key(r["version_number"]) > version_key(latest[k]["version_number"]):
            latest[k] = r
    cap = int(args.max_mib * 2**20)
    pool = sorted((r for r in latest.values() if 0 < r["file_size"] <= cap), key=lambda r: (r["namespace"], r["name"]))
    sample = random.Random(args.seed).sample(pool, min(args.n, len(pool)))

    with manifest.open("a", encoding="utf-8", newline="\n") as log:
        if not done:
            log.write(json.dumps({"tipo": "indice", "url": INDEX, "sha256": index_sha, "pacotes": len(latest),
                                  "elegiveis": len(pool), "amostra": len(sample), "seed": args.seed,
                                  "max_mib": args.max_mib, "data": time.strftime("%Y-%m-%d")}) + "\n")
        last = 0.0
        for i, r in enumerate(sample, 1):
            ns, name, ver = r["namespace"], r["name"], r["version_number"]
            if (ns, name) in done:
                continue
            wait = MIN_INTERVAL - (time.monotonic() - last)
            if wait > 0:
                time.sleep(wait)
            last = time.monotonic()
            url = f"https://thunderstore.io/package/download/{ns}/{name}/{ver}/"
            target = args.destino / ns / name / f"{ver}.zip"
            try:
                data = get(url, cap + 2**20)
            except Exception as e:  # pacote removido ou rede: registra e segue
                log.write(json.dumps({"tipo": "erro", "namespace": ns, "name": name, "version": ver, "erro": str(e)[:200]}) + "\n")
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            log.write(json.dumps({"tipo": "pacote", "namespace": ns, "name": name, "version": ver, "url": url,
                                  "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}) + "\n")
            log.flush()
            if i % 250 == 0:
                print(f"{i}/{len(sample)}", flush=True)
    print("ok", file=sys.stderr)


if __name__ == "__main__":
    main()
