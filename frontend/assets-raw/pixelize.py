"""Pixeliza imagens 'falso pixel art' geradas por IA: estima o tamanho do bloco, reamostra por moda,
remove fundo magenta, reduz cores e recorta poses por célula da grade."""
import sys, os
from collections import Counter
from PIL import Image

RAW, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)


def is_key(p):
    r, g, b = p[:3]
    return r > 170 and b > 170 and g < 110 and abs(r - b) < 90


def best_grid(im, fixed=None):
    """Procura (bloco, offset) cujo upscale do quadro amostrado mais se parece com o original."""
    small = im.convert('RGB')
    w, h = small.size
    crop = small.crop((w // 4, h // 4, w // 4 + 320, h // 4 + 320))
    px = crop.load()
    best = None
    for f10 in ([int(fixed * 10)] if fixed else range(50, 161, 2)):
        f = f10 / 10
        for ox10 in range(0, int(f * 10), 10):
            ox = ox10 / 10
            err = 0
            n = 0
            for y in range(0, 320, 3):
                cy = int(((y - ox) // f) * f + ox + f / 2)
                for x in range(0, 320, 3):
                    cx = int(((x - ox) // f) * f + ox + f / 2)
                    if 0 <= cx < 320 and 0 <= cy < 320:
                        a, b = px[x, y], px[cx, cy]
                        err += abs(a[0] - b[0]) + abs(a[1] - b[1]) + abs(a[2] - b[2])
                        n += 1
            score = err / n + f * -0.6  # leve preferência por blocos maiores (menos ruído)
            if best is None or score < best[0]:
                best = (score, f, ox)
    return best[1], best[2]


def pixelize(im, f, ox, keyed=True, colors=40):
    im = im.convert('RGB')
    w, h = im.size
    nw, nh = int((w - ox) // f), int((h - ox) // f)
    src = im.load()
    out = Image.new('RGBA', (nw, nh))
    o = out.load()
    for j in range(nh):
        for i in range(nw):
            x0, y0 = ox + i * f, ox + j * f
            samples = []
            for dy in (0.3, 0.5, 0.7):
                for dx in (0.3, 0.5, 0.7):
                    samples.append(src[min(w - 1, int(x0 + dx * f)), min(h - 1, int(y0 + dy * f))])
            keys = sum(1 for s in samples if is_key(s))
            if keyed and keys >= 5:
                o[i, j] = (0, 0, 0, 0)
                continue
            solid = [s for s in samples if not is_key(s)] or samples
            q = Counter((s[0] // 12, s[1] // 12, s[2] // 12) for s in solid).most_common(1)[0][0]
            match = [s for s in solid if (s[0] // 12, s[1] // 12, s[2] // 12) == q]
            o[i, j] = tuple(sum(c[k] for c in match) // len(match) for k in range(3)) + (255,)
    # reduz cores mantendo alfa
    alpha = out.getchannel('A')
    rgb = out.convert('RGB').quantize(colors=colors, method=Image.Quantize.MEDIANCUT).convert('RGB')
    rgb.putalpha(alpha.point(lambda a: 255 if a > 0 else 0))
    return rgb


def bbox_cells(img, cols, rows):
    w, h = img.size
    cells = []
    for r in range(rows):
        for c in range(cols):
            box = (round(c * w / cols), round(r * h / rows), round((c + 1) * w / cols), round((r + 1) * h / rows))
            cell = img.crop(box)
            bb = cell.getbbox()
            cells.append(cell.crop(bb) if bb else None)
    return cells


def pad(img, W, H):
    canvas = Image.new('RGBA', (W, H))
    canvas.paste(img, ((W - img.width) // 2, H - img.height))
    return canvas


def load(name):
    return Image.open(os.path.join(RAW, name + '.webp'))


report = []
# Gatos: mesma grade estimada para os seis, poses com o mesmo quadro (pés alinhados embaixo).
cats = ['momo', 'sumi', 'yuki', 'tora', 'kuro', 'nori']
poses = ['sit', 'walk', 'alert', 'lick', 'sleep', 'wave']
all_cells = {}
for cat in cats:
    im = load('cat-' + cat)
    f, ox = best_grid(im, fixed=5.0)
    px = pixelize(im, f, ox)
    all_cells[cat] = bbox_cells(px, 3, 2)
    report.append(f'cat-{cat}: bloco {f} off {ox} -> {px.size}')
W = max(c.width for cells in all_cells.values() for c in cells)
H = max(c.height for cells in all_cells.values() for c in cells)
report.append(f'quadro dos gatos {W}x{H}')
for cat, cells in all_cells.items():
    for pose, cell in zip(poses, cells):
        pad(cell, W, H).save(os.path.join(OUT, f'{cat}-{pose}.png'), optimize=True)

for name, cols, rows, keyed in [('hero-portrait', 1, 1, True), ('sleepy-cushion', 1, 1, True), ('logo-cat', 1, 1, True),
                                ('decor-cats', 3, 2, True), ('empty-states', 3, 1, True), ('scene-window', 1, 1, False)]:
    im = load(name)
    f, ox = best_grid(im)
    px = pixelize(im, f, ox, keyed=keyed, colors=48 if not keyed else 40)
    if not keyed:
        px.save(os.path.join(OUT, name + '.png'), optimize=True)
    else:
        cells = bbox_cells(px, cols, rows)
        if len(cells) == 1:
            cells[0].save(os.path.join(OUT, name + '.png'), optimize=True)
        else:
            for k, cell in enumerate(cells, 1):
                cell.save(os.path.join(OUT, f'{name.split("-")[0]}-{k}.png'), optimize=True)
    report.append(f'{name}: bloco {f} off {ox} -> {px.size}')
print('\n'.join(report))
