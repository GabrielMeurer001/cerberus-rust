"""Baixa pacotes Windows x64 oficiais de projetos open-source ligados a jogos para o EXP-09.

Fonte: releases do GitHub dos próprios projetos (engines, emuladores, jogos, ferramentas de
mod e streaming). Cada download é conferido contra o SHA-256 que o GitHub publica para o asset
e registrado em `manifesto.jsonl` (repositório, tag, asset, URL, licença, SHA-256). Arquivos
.7z e instaladores NSIS são abertos pelo 7-Zip local numa pasta própria; nada é executado.
Os binários ficam em corpus/local (fora do git) e servem só para extrair features localmente.

Uso: python -I tools/ml/baixar_benignos_jogos.py <pasta-destino> [--7z <caminho do 7z.exe>]
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

UA = "cerberus-benign-corpus/0.1"
MAX_ASSET = 450 * 2**20

# (categoria, repositório, regex do asset Windows x64)
PROJETOS = [
    ("engine", "godotengine/godot", r"^Godot_v[\d.]+-stable_win64\.exe\.zip$"),
    ("engine", "BepInEx/BepInEx", r"^BepInEx_win_x64_[\d.]+\.zip$"),
    ("emulador", "stenzek/duckstation", r"^duckstation-windows-x64-release\.zip$"),
    ("emulador", "PCSX2/pcsx2", r"^pcsx2-v[\d.]+-windows-x64-Qt\.7z$"),
    ("emulador", "mgba-emu/mgba", r"^mGBA-[\d.]+-win64\.7z$"),
    ("emulador", "dosbox-staging/dosbox-staging", r"^dosbox-staging-windows-x64-v[\d.]+\.zip$"),
    ("emulador", "xemu-project/xemu", r"^xemu-win-x86_64-release\.zip$"),
    ("emulador", "cemu-project/Cemu", r"^cemu-[\d.]+-windows-x64\.zip$"),
    ("emulador", "melonDS-emu/melonDS", r"^melonDS-.*windows-x86_64\.zip$"),
    ("emulador", "RPCS3/rpcs3-binaries-win", r"^rpcs3-.*_win64.*\.7z$"),
    ("emulador", "flyinghead/flycast", r"^flycast-win64-.*\.zip$"),
    ("emulador", "hrydgard/ppsspp", r"^PPSSPPWindows.*\.zip$"),
    ("jogo", "luanti-org/luanti", r"^luanti-[\d.]+-win64\.zip$"),
    ("jogo", "OpenRA/OpenRA", r"^OpenRA-.*-x64-winportable\.zip$"),
    ("jogo", "CleverRaven/Cataclysm-DDA", r"^cdda-windows-with-graphics-and-sounds-x64-.*\.zip$"),
    ("jogo", "Warzone2100/warzone2100", r"^warzone2100_win_x64_portable\.zip$"),
    ("jogo", "OpenTTD/OpenTTD", r"^openttd-[\d.]+-windows-win64\.zip$"),
    ("jogo", "TheAssemblyArmada/Thyme", r"^.*win64.*\.zip$"),
    ("ferramenta", "obsproject/obs-studio", r"^OBS-Studio-[\d.]+-Windows-x64\.zip$"),
    ("ferramenta", "ModOrganizer2/modorganizer", r"^Mod\.Organizer-[\d.]+\.7z$"),
    ("ferramenta", "ebkr/r2modmanPlus", r"^r2modman-Setup-[\d.]+\.exe$"),
    ("ferramenta", "LizardByte/Sunshine", r"^sunshine-windows-portable\.zip$"),
    ("ferramenta", "moonlight-stream/moonlight-qt", r"^MoonlightPortable-x64-[\d.]+\.zip$"),
    ("ferramenta", "GameTechDev/PresentMon", r"^PresentMon-[\d.]+-x64\.exe$"),
    ("ferramenta", "Heroic-Games-Launcher/HeroicGamesLauncher", r"^Heroic-[\d.]+-Setup-x64\.exe$"),
    ("ferramenta", "JosefNemec/Playnite", r"^Playnite\d+\.zip$"),
    ("ferramenta", "SpecialKO/SpecialK", r"^SpecialK_.*\.7z$"),
]


def api(path):
    req = urllib.request.Request(f"https://api.github.com/{path}", headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def baixar(url, destino, sha_esperado, tamanho):
    tmp = destino.with_suffix(destino.suffix + ".part")
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=120) as r, tmp.open("wb") as out:
        while chunk := r.read(4 * 2**20):
            out.write(chunk)
            h.update(chunk)
    digest = h.hexdigest()
    if (sha_esperado and digest != sha_esperado) or tmp.stat().st_size != tamanho:
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"{destino.name}: hash ou tamanho divergente")
    tmp.replace(destino)
    return digest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("destino", type=Path)
    ap.add_argument("--7z", dest="sevenzip", default=r"C:\Program Files\7-Zip\7z.exe")
    args = ap.parse_args()
    args.destino.mkdir(parents=True, exist_ok=True)
    manifesto = args.destino / "manifesto.jsonl"
    feitos = set()
    if manifesto.is_file():
        feitos = {json.loads(l)["repositorio"] for l in manifesto.read_text(encoding="utf-8").splitlines() if '"sha256"' in l}

    with manifesto.open("a", encoding="utf-8") as log:
        for categoria, repo, padrao in PROJETOS:
            if repo in feitos:
                continue
            try:
                licenca = (api(f"repos/{repo}").get("license") or {}).get("spdx_id")
                asset = tag = None
                for rel in api(f"repos/{repo}/releases?per_page=6"):
                    if rel.get("draft") or rel.get("prerelease"):
                        continue
                    asset = next((a for a in rel["assets"] if re.match(padrao, a["name"])), None)
                    if asset:
                        tag = rel["tag_name"]
                        break
                if asset is None:
                    log.write(json.dumps({"repositorio": repo, "erro": "sem asset Windows x64 estável"}) + "\n")
                    continue
                if asset["size"] > MAX_ASSET:
                    log.write(json.dumps({"repositorio": repo, "erro": f"asset grande ({asset['size']})"}) + "\n")
                    continue
                pasta = args.destino / categoria / repo.replace("/", "__")
                pasta.mkdir(parents=True, exist_ok=True)
                destino = pasta / asset["name"]
                sha_gh = (asset.get("digest") or "").removeprefix("sha256:") or None
                digest = baixar(asset["browser_download_url"], destino, sha_gh, asset["size"])
                if destino.suffix.lower() in {".7z", ".exe"}:
                    # 7-Zip só lê o arquivo; o conteúdo vai para uma pasta própria e nunca é executado.
                    subprocess.run([args.sevenzip, "x", "-y", f"-o{pasta / 'extraido'}", str(destino)],
                                   check=False, capture_output=True, timeout=900)
                    # Instaladores Electron (NSIS) guardam o app num .7z interno.
                    for interno in (pasta / "extraido").rglob("*.7z"):
                        subprocess.run([args.sevenzip, "x", "-y", f"-o{interno.with_suffix('')}_x", str(interno)],
                                       check=False, capture_output=True, timeout=900)
                log.write(json.dumps({
                    "categoria": categoria, "repositorio": repo, "tag": tag, "asset": asset["name"],
                    "url": asset["browser_download_url"], "bytes": asset["size"], "sha256": digest,
                    "sha256_conferido_github": bool(sha_gh), "licenca": licenca,
                    "baixado_em": time.strftime("%Y-%m-%d"),
                }) + "\n")
                log.flush()
                print(f"OK {repo} {tag} {asset['name']}", flush=True)
            except Exception as e:  # noqa: BLE001 - um projeto falho não para os outros
                log.write(json.dumps({"repositorio": repo, "erro": str(e)[:200]}) + "\n")
                print(f"ERRO {repo}: {e}", file=sys.stderr, flush=True)

        # Fora do GitHub: buildbot oficial do libretro (sem hash publicado; o SHA-256 é o da coleta).
        repo = "libretro/RetroArch (buildbot oficial)"
        if repo not in feitos:
            pasta = args.destino / "emulador" / "libretro__RetroArch"
            pasta.mkdir(parents=True, exist_ok=True)
            for nome in ("RetroArch.7z", "RetroArch_cores.7z"):
                url = f"https://buildbot.libretro.com/stable/1.22.2/windows/x86_64/{nome}"
                req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=60) as r:
                    tamanho = int(r.headers["Content-Length"])
                digest = baixar(url, pasta / nome, None, tamanho)
                subprocess.run([args.sevenzip, "x", "-y", f"-o{pasta / 'extraido'}", str(pasta / nome)],
                               check=False, capture_output=True, timeout=900)
                log.write(json.dumps({
                    "categoria": "emulador", "repositorio": repo, "tag": "1.22.2", "asset": nome, "url": url,
                    "bytes": tamanho, "sha256": digest, "sha256_conferido_github": False, "licenca": "GPL-3.0",
                    "baixado_em": time.strftime("%Y-%m-%d"),
                }) + "\n")


if __name__ == "__main__":
    main()
