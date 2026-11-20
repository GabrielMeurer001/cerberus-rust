# Prompts de imagem (ChatGPT) para o frontend lo-fi

Gere cada imagem no ChatGPT, baixe o PNG e salve **nesta pasta** (`frontend/assets-raw/`) com o nome indicado.
Depois eu rodo um script que: remove o fundo magenta, detecta o tamanho real do "pixel", reduz com vizinho-mais-próximo,
trava na paleta abaixo e empacota no formato que `src/ui/PixelMascot.tsx` lê.

## Regras que valem para TODOS os prompts

Cole este bloco no início de cada conversa (ou no começo de cada prompt):

```
STYLE LOCK (apply to every image in this chat):
- True pixel art, 16-bit cozy lo-fi style, like a SNES-era indie game. Hard pixel edges, NO anti-aliasing, NO blur, NO gradients, NO soft shadows, NO painterly texture.
- Every "pixel" must be a perfect square on a uniform grid, the same size across the whole image.
- Limited palette, use ONLY these colors (plus pure black outline #140d18):
  plum dark #17111c, plum #2b1f31, mauve line #5b4057, dusty rose #8a5a6e,
  pink #f2a7c8, soft pink #f8cfe0, cream #f4e9dc, warm yellow #f2c879, pale moon #f6e3a1,
  mint green #93d9a6, leaf green #6fae74, coral red #e8798f, lilac #c9a3e6,
  and for cat fur only: orange #e89a4f, ginger dark #b86a32, white #fbf6ee, grey #8d8794, dark grey #4a4452, black fur #241c2a, siamese brown #6b4a3a, cream fur #e8d6b8.
- 1px dark outline (#140d18) around characters.
- Background: flat solid magenta #FF00FF filling everything outside the subject (unless the prompt says it is a full scene). No floor, no shadow on the background.
- No text, no letters, no watermark, no UI, no frame around the image.
- Cute, warm, slightly chubby proportions, big expressive eyes with a single white highlight pixel.
```

## 1. Companheiros, folha de poses (6 imagens)

Uma imagem por gato. A IA não mantém um ciclo de animação quadro a quadro com consistência, então peço **poses estáticas** bem feitas. A animação (respirar, piscar, balançar, zZz) eu faço em CSS com `steps()`, o que fica mais limpo que quadros inconsistentes.

Nomes dos arquivos: `cat-momo.png`, `cat-sumi.png`, `cat-yuki.png`, `cat-tora.png`, `cat-kuro.png`, `cat-nori.png`.

```
Pixel art character pose sheet of ONE cat, same cat in every cell, identical design, colors, size and outline thickness in all poses.
Canvas 1536x1024, a 3-column x 2-row grid of equal 512x512 cells, each cell is one pose drawn at about 64x64 native pixels scaled up 8x, centered, feet resting on the same baseline near the bottom of each cell, generous magenta margin. No grid lines drawn.
Row 1: (1) sitting facing the viewer, calm, tail curled around paws; (2) walking side view facing right, mid-stride; (3) alert: standing, ears up, mouth open meowing, small yellow "!" pixel symbol floating above the head.
Row 2: (4) sitting side view licking a raised front paw; (5) sleeping curled in a round loaf, eyes closed, tail over the nose; (6) waving: sitting facing the viewer, one front paw raised in a hello, happy closed-eye smile.
Cat: [DESCRIÇÃO DO GATO]
```

Troque `[DESCRIÇÃO DO GATO]` por:

| Arquivo | Descrição |
|---|---|
| `cat-momo.png` | Momo: calico cat (white base #fbf6ee with orange #e89a4f and dark grey #4a4452 patches), a small pink #f2a7c8 bandana scarf around the neck, green-yellow eyes. |
| `cat-sumi.png` | Sumi: solid black cat (#241c2a with #4a4452 highlights), big round warm-yellow #f2c879 eyes, a thin mint #93d9a6 collar with a tiny bell. |
| `cat-yuki.png` | Yuki: fluffy white cat (#fbf6ee shaded with #e8d6b8), one blue and one yellow eye, a small pink #f2a7c8 bow on one ear. |
| `cat-tora.png` | Tora: orange tabby (#e89a4f with #b86a32 stripes), cream #f4e9dc belly and muzzle, mint #93d9a6 scarf, green eyes. |
| `cat-kuro.png` | Kuro: siamese (cream #e8d6b8 body, dark brown #6b4a3a face mask, ears, paws and tail), blue eyes, lilac #c9a3e6 collar. |
| `cat-nori.png` | Nori: grey #8d8794 cat with a white chest and white socks, round glasses made of 1px lines, coral #e8798f collar, curious expression. |

Dica: depois do primeiro gato ficar bom, peça na mesma conversa: "Same style, same grid, same poses, new cat: ...". Ajuda a manter o estilo entre os seis.

## 2. Retrato do hero do Dashboard

Arquivo: `hero-portrait.png`

```
Pixel art portrait, canvas 1024x1024, a single cat drawn at about 96x96 native pixels scaled up evenly, centered, waist-up, facing the viewer, waving one paw, cheerful open smile, little pink #f2a7c8 bandana, two tiny yellow #f2c879 sparkle pixels near the raised paw. Cat design identical to this cat: [cole aqui a descrição da Momo]. Flat magenta #FF00FF background.
```

(Se quiser um retrato por gato, repita com cada descrição: `hero-<nome>.png`.)

## 3. Cena lo-fi do hero (janela à noite)

Arquivo: `scene-window.png`. Esta é uma cena completa, **sem** fundo magenta.

```
Pixel art cozy lo-fi interior scene, canvas 1536x768 (2:1 wide), drawn at about 192x96 native pixels scaled up 8x.
A dark plum bedroom wall (#17111c / #2b1f31) with a large window on the right two-thirds showing a night city skyline in purple tones with a few warm-yellow #f2c879 lit windows, a big pale moon #f6e3a1 and tiny stars.
On the window sill: a black cat silhouette sitting with its back to the viewer, looking at the moon; a small glowing paper lantern with warm light; a stack of three books with a calico cat sleeping on top; a potted plant.
Hanging vines with leaf-green #6fae74 leaves draping from the top edge. Soft warm lamp glow made only with flat color bands (no gradients).
Calm, quiet, late-night lofi mood. No text, no people.
```

## 4. Gato dormindo na almofada (rodapé da sidebar)

Arquivo: `sleepy-cushion.png`

```
Pixel art, canvas 1024x1024, about 64x48 native pixels scaled up evenly, centered: a grey-and-white cat curled up asleep on a round dusty-rose #8a5a6e cushion with a darker rim, three small "z" shapes floating above drawn in lilac #c9a3e6 pixels. Flat magenta #FF00FF background.
```

## 5. Gatinhos decorativos dos cards (uma folha)

Arquivo: `decor-cats.png`

```
Pixel art sticker sheet, canvas 1536x1024, 3 columns x 2 rows of equal 512x512 cells, each a small cat about 48x48 native pixels scaled up evenly, centered, all in the same style and outline:
(1) calico cat walking right with small paw prints behind it;
(2) orange cat peeking over a horizontal ledge, only head and front paws visible, little "!" lines of excitement;
(3) black cat sitting with a small yellow "!" speech bubble next to its head;
(4) grey tabby lying stretched out lazily on its side, eyes closed, "zZ";
(5) white-grey cat playing with a red yarn ball #e8798f, thread trailing;
(6) a single row of four tiny paw prints in pink #f2a7c8 (no cat).
Flat magenta #FF00FF background.
```

## 6. Logo / emblema da sidebar

Arquivo: `logo-cat.png`

```
Pixel art app icon, canvas 1024x1024, about 32x32 native pixels scaled up evenly: a cute calico cat face, front view, big eyes, tiny pink #f2a7c8 heart floating above the right ear, inside a square plum #2b1f31 tile with a 2px mauve #5b4057 border and a hard 2px drop shadow to the bottom-right. Flat magenta #FF00FF outside the tile.
```

## 7. Estados vazios e de erro (opcional)

Arquivo: `empty-states.png`

```
Pixel art sheet, canvas 1536x512, 3 equal cells 512x512, small cats about 48x48 native pixels each, same style:
(1) "nothing here yet": cat sitting next to an empty cardboard box, curious;
(2) "loading": cat chasing its own tail, motion lines;
(3) "error": cat that knocked over a mug, small spill, guilty face.
Flat magenta #FF00FF background.
```

## Checklist antes de me passar

- [ ] Fundo magenta liso (menos a cena 3). Se vier com gradiente ou sombra, peça "flat solid #FF00FF background, no shadow".
- [ ] Pixels quadrados e do mesmo tamanho. Se vier "pintado", peça "make it true low-resolution pixel art, hard edges, no anti-aliasing".
- [ ] Mesmo gato em todas as poses da folha.
- [ ] Nomes de arquivo como na tabela.
