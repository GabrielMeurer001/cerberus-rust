"""Remove a franja magenta deixada pelo fundo #FF00FF depois da pixelização (rodar após pixelize.py)."""
import colorsys
import sys
from pathlib import Path

from PIL import Image

OUTLINE = (20, 13, 24, 255)


def magenta_tint(r, g, b):
    return r - g > 18 and b - g > 18


def clean(path: Path):
    im = Image.open(path).convert('RGBA')
    px = im.load()
    w, h = im.size
    removed = recolored = 0
    for _ in range(2):  # duas passadas: a franja costuma ter 1-2 px
        edge = set()
        for y in range(h):
            for x in range(w):
                if px[x, y][3] == 0:
                    continue
                if any(not (0 <= x + dx < w and 0 <= y + dy < h) or px[x + dx, y + dy][3] == 0
                       for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1))):
                    edge.add((x, y))
        for y in range(h):
            for x in range(w):
                r, g, b, a = px[x, y]
                if a == 0:
                    continue
                hue, sat, val = colorsys.rgb_to_hsv(r / 255, g / 255, b / 255)
                keyish = min(r, b) > 90 and g < 0.6 * min(r, b) and 0.78 < hue < 0.95
                if keyish:
                    px[x, y] = (0, 0, 0, 0)
                    removed += 1
                elif val < 0.45 and magenta_tint(r, g, b):
                    px[x, y] = OUTLINE
                    recolored += 1
                elif (x, y) in edge and magenta_tint(r, g, b) and sat > 0.35 and 0.75 < hue < 0.97:
                    px[x, y] = OUTLINE
                    recolored += 1
    im.save(path, optimize=True)
    return removed, recolored


if len(sys.argv) == 2:
    for file in sorted(Path(sys.argv[1]).glob('*.png')):
        if file.name.startswith('scene-'):
            continue
        print(file.name, *clean(file))


def despeckle(path: Path):
    """Pixels rosados soltos ou colados ao fundo viram a cor dos vizinhos (orelha/nariz, que são blocos, ficam)."""
    from collections import Counter
    im = Image.open(path).convert('RGBA')
    px = im.load()
    w, h = im.size

    def pink(p):
        r, g, b, a = p
        if not a:
            return False
        hue, sat, val = colorsys.rgb_to_hsv(r / 255, g / 255, b / 255)
        return val > 0.4 and sat > 0.25 and (hue > 0.88 or hue < 0.02)

    changes = {}
    for y in range(h):
        for x in range(w):
            if not pink(px[x, y]):
                continue
            around = [px[x + dx, y + dy] if 0 <= x + dx < w and 0 <= y + dy < h else (0, 0, 0, 0)
                      for dx in (-1, 0, 1) for dy in (-1, 0, 1) if dx or dy]
            pinks = sum(pink(p) for p in around)
            touches_bg = any(p[3] == 0 for p in around)
            if pinks <= 1 or (touches_bg and pinks <= 3):
                others = [p for p in around if not pink(p)]
                opaque = [p for p in others if p[3]]
                changes[(x, y)] = Counter(opaque).most_common(1)[0][0] if len(opaque) >= len(others) / 2 and opaque else (0, 0, 0, 0)
    for xy, color in changes.items():
        px[xy] = color
    im.save(path, optimize=True)
    return len(changes)


if len(sys.argv) > 2:  # uso: defringe.py <pasta> <prefixo>  -> só o despeckle nos arquivos do prefixo
    for file in sorted(Path(sys.argv[1]).glob(sys.argv[2] + '-*.png')):
        print(file.name, 'despeckle', despeckle(file))
