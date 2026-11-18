# Origem dos assets visuais

- **Arte:** gerada pelo mantenedor no ChatGPT a partir dos prompts em `frontend/assets-raw/PROMPTS.md`. Os originais (`.webp`) ficam em `frontend/assets-raw/`.
- **Processamento:** `assets-raw/pixelize.py` remove o fundo magenta, alinha na grade de pixels e reduz as cores. Depois `assets-raw/defringe.py` limpa a franja magenta das bordas.
- **Conteúdo:** `cats/<gato>-<pose>.png` traz 6 gatos × 6 poses no mesmo quadro de 89×90. `art/` traz o retrato do hero, a cena lo-fi, o gato da almofada, o logo, 6 gatinhos decorativos e 3 ilustrações de estado vazio/erro.
- Nenhum asset de terceiros. Tudo é empacotado localmente (`SEC-02`, sem rede).
