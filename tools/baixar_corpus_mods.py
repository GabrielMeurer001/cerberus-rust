"""Baixa pacotes benignos populares do Thunderstore e do Modrinth para o corpus local.

CritÃ©rio de rÃ³tulo: muitos downloads, publicados antes de CUTOFF, ainda no ar e nÃ£o
depreciados. Arquivos sÃ£o sÃ³ gravados; nada Ã© extraÃ­do nem executado.
Uso: python -I tools/baixar_corpus_mods.py <pasta-destino>
"""
import hashlib
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

UA = "cerberus-corpus/0.1 (benign corpus builder)"
CUTOFF = "2026-05-18"  # seis meses antes da coleta
MAX_BYTES = 50 * 1024 * 1024
PER_SOURCE = 400
TS_COMMUNITIES = ["repo", "valheim"]


def get(url, timeout=120, limit=MAX_BYTES):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(limit + 1)


def save(dest: Path, data: bytes, log, meta):
    if len(data) > MAX_BYTES:
        log.write(json.dumps({**meta, "skip": "grande"}) + "\n")
        return False
    dest.write_bytes(data)
    log.write(json.dumps({**meta, "file": dest.name, "sha256": hashlib.sha256(data).hexdigest()}) + "\n")
    return True


def thunderstore(out: Path, log):
    pkgs = []
    for c in TS_COMMUNITIES:
        lst = json.loads(get(f"https://thunderstore.io/c/{c}/api/v1/package/", timeout=600, limit=1024**3))
        for p in lst:
            if p.get("is_deprecated") or p["date_created"][:10] >= CUTOFF or not p["versions"]:
                continue
            p["_dl"] = sum(v["downloads"] for v in p["versions"])
            p["_c"] = c
            pkgs.append(p)
    pkgs.sort(key=lambda p: -p["_dl"])
    got = 0
    for p in pkgs:
        if got >= PER_SOURCE:
            break
        v = p["versions"][0]
        if v["file_size"] > MAX_BYTES:
            continue
        name = f"{p['_c']}__{v['full_name']}.zip".replace("/", "_")
        dest = out / name
        if dest.exists():
            got += 1
            continue
        try:
            data = get(v["download_url"])
        except Exception as e:  # rede: registra e segue
            log.write(json.dumps({"src": "thunderstore", "pkg": v["full_name"], "erro": str(e)}) + "\n")
            continue
        meta = {"src": "thunderstore", "community": p["_c"], "pkg": v["full_name"], "downloads": p["_dl"], "created": p["date_created"]}
        got += save(dest, data, log, meta)
        time.sleep(0.2)
    return got


def modrinth(out: Path, log):
    got, offset = 0, 0
    facets = urllib.parse.quote(json.dumps([["project_type:mod"]]))
    while got < PER_SOURCE and offset < 3000:
        hits = json.loads(get(f"https://api.modrinth.com/v2/search?facets={facets}&index=downloads&limit=100&offset={offset}"))["hits"]
        if not hits:
            break
        offset += 100
        for h in hits:
            if got >= PER_SOURCE:
                break
            if h["date_created"][:10] >= CUTOFF:
                continue
            try:
                versions = json.loads(get(f"https://api.modrinth.com/v2/project/{h['project_id']}/version"))
            except Exception as e:
                log.write(json.dumps({"src": "modrinth", "pkg": h["slug"], "erro": str(e)}) + "\n")
                continue
            files = [f for v in versions[:1] for f in v["files"] if f.get("primary")] or [f for v in versions[:1] for f in v["files"]][:1]
            if not files or files[0]["size"] > MAX_BYTES:
                continue
            f = files[0]
            dest = out / f"{h['slug']}__{f['filename']}".replace("/", "_")
            if dest.exists():
                got += 1
                continue
            try:
                data = get(f["url"])
            except Exception as e:
                log.write(json.dumps({"src": "modrinth", "pkg": h["slug"], "erro": str(e)}) + "\n")
                continue
            if hashlib.sha512(data).hexdigest() != f["hashes"]["sha512"]:
                log.write(json.dumps({"src": "modrinth", "pkg": h["slug"], "erro": "sha512 diverge"}) + "\n")
                continue
            meta = {"src": "modrinth", "pkg": h["slug"], "downloads": h["downloads"], "created": h["date_created"]}
            got += save(dest, data, log, meta)
            time.sleep(0.25)
    return got


def main():
    root = Path(sys.argv[1])
    for name, fn in [("thunderstore", thunderstore), ("modrinth", modrinth)]:
        out = root / name
        out.mkdir(parents=True, exist_ok=True)
        with open(root / f"{name}.jsonl", "a", encoding="utf-8") as log:
            print(name, fn(out, log), flush=True)


if __name__ == "__main__":
    main()
