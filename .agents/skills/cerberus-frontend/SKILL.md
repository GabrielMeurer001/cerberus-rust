---
name: cerberus-frontend
description: Define organização modular, design system pixelado retrô, acessibilidade e padrões de animação para o frontend React/TypeScript do Cerberus em `frontend/`.
---

# cerberus-frontend

Parta de um requisito ou fatia aprovada e respeite [ADR-001](../../../docs/08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md), [ADR-004](../../../docs/08-ADRs/ADR-004-Evidencia-e-Cobertura.md), [ADR-010](../../../docs/08-ADRs/ADR-010-Prototipo-Web.md), [contratos](../../../docs/03-Arquitetura/Contratos.md), [validação desktop](../../../docs/06-Qualidade/Validacao-do-Prototipo-Desktop.md) e a [política de PR](../../../docs/governance/PR_REVIEW_POLICY.md) (`R1` para UI não privilegiada).

1. **Fronteiras e invariantes na UI:**
   - **Zero regra de negócio na interface:** classificação, severidade, política, quarentena e autorização pertencem ao núcleo Rust. A UI apenas valida e apresenta o que recebeu.
   - **Classificação e cobertura separadas:** exiba `Assessment` e `ReadStatus` como eixos distintos; leitura parcial, erro ou ausência de motores nunca pode parecer arquivo limpo.
   - **Knowledge e Quarentena:** o chat de segurança é somente explicativo (separa base curada de observações do scanner com cobertura/lacunas, cita fontes, abstém quando não há suporte e nunca dispara exclusão/quarentena automática); fluxos simulados de quarentena devem sinalizar o estado simulado e exigir confirmação explícita com destino e verificação de conflito.
   - **Validação na borda:** toda entrada externa (IPC, arquivo JSON, snapshot ou delta) entra como `unknown` e passa por validação de versão major e sequência monotônica (`adaptReport`, `applyPacket`) antes de atualizar a tela. Nunca execute entradas nem use injeção de HTML cru.
   - **Sem dependências de rede:** o frontend opera localmente em loopback ou webview embutida, sem chamadas externas nem fontes/telemetria remotas (`SEC-02`).

2. **Organização modular de `frontend/src/` (dependências acíclicas):**
   - `domain/`: contratos, validações de fronteira, labels e portas genéricas (`ScanPort<TOptions>`, `KnowledgePort`, `QuarantinePort`) sem acoplamento a cenários de teste; **zero React ou DOM**.
   - `state/`: controladores externos (`ScanController`), sincronização snapshot/delta e *throttling* de atualização.
   - `adapters/`: implementações concretas das portas (simuladores/fixtures separados de futuros adaptadores Tauri/IPC).
   - `ui/`: Design System puro (`primitives.tsx`, `status-badges.tsx`, `PixelMascot.tsx`, `PixelCharts.tsx`, `format.ts`), sem conhecer rotas.
   - `features/`: módulos por área funcional (`dashboard/`, `scan/`, `graph/`, `knowledge/`, `quarantine/`, `settings/`) compondo `ui/`, `state/` e `domain/`. Só crie novas pastas quando houver código real.
   - `app/`: shell, navegação (`navigation.ts`) e composição de dependências (`App.tsx`); `main.tsx` faz o bootstrap e importa fontes locais.
   - `styles/`: CSS modular por camada (`tokens.css` → `base.css` → `layout.css` → `components.css` → `features.css`). Extraia helpers, tokens e componentes repetidos para `ui/` ou `domain/` em vez de duplicar entre telas.

3. **Design system pixelado retrô 16-bit, gráficos e acessibilidade:**
   - **Estética pixel-HUD sem cara de template genérico:** use fonte pixelada empacotada offline (ex.: `@fontsource/silkscreen`, licença OFL-1.1) para títulos, rótulos HUD, botões e abas, combinada com mono/sans nítida para caminhos, SHA-256 e textos longos. Use molduras com sombra dura (`--pixel-shadow`), chanfros internos (`--pixel-bevel`), cursor retrô (`▶`) e barras segmentadas em blocos.
   - **Gatos e cenas em PNG pixelado, gráficos em CSS:** arte em `src/assets/cats` e `src/assets/art` (paleta ameixa/rosa/creme dos tokens), gerada a partir dos originais em `frontend/assets-raw/` com `pixelize.py` + `defringe.py`, com origem em `src/assets/ORIGEM.md`. Exibir com `image-rendering: pixelated` em escala inteira (ou reduções exatas), **parados** (sem tremer) e em `PixelMascot.tsx`. Gráficos ficam em SVG/CSS puro (waffle de cobertura, blocos por dia, barras), sem bibliotecas pesadas.
   - **Mapa de evidências legível e ampliável:** garanta viewport amplo com opção de expansão, caminhos SVG ortogonais diferenciados por relação, destaque de vizinhança, pan por arraste e alternativa textual paginada (`Lista de relações`).
   - **Acessibilidade e estados completos:** contraste WCAG AA, tons semânticos (`info`, `purple`, `warning`, `success`, `danger`, `neutral`) sempre com texto + ícone `aria-hidden="true"`, efeito CRT opcional desligado por padrão (`data-crt="false"`), controles nativos (`<dialog>`, `<button>`, `<label>`), navegação por teclado (`Tabs` com setas/`Home`/`End`, `Escape` e retorno de foco), `role="alert"` apenas para erros críticos e teto de renderização para cargas grandes.

4. **Padrões de animação e movimento:**
   - **Funcional e discreta:** animações orientam foco, transição de painel/inspetor, chegada de lotes ou estados do mascote (`idle`, `scanning`, `alert`, `guide`) em `steps(...)` curtos; nunca atrasam interação.
   - **GPU-only:** anime apenas `transform` e `opacity`; não anime propriedades de layout (`width`, `height`, `top`, `left`) nem grandes listas ou arestas.
   - **Tokens de movimento e redução:** mantenha durações curtas (`--fast` ≤ 100 ms, `--page-motion` / `--arrival-motion` / `--progress-motion` / `--inspect-motion` ≤ 160 ms) em CSS nativo e respeite simultaneamente `@media (prefers-reduced-motion: reduce)`, `data-motion="system|reduced|off"`, `data-hidden="true"` e `data-animate`.

5. **Gate de verificação do frontend:**
   - Rode no diretório `frontend/`: `npm run lint`, `npm test`, `npm run build` e `npm run test:e2e` (incluindo `@axe-core/playwright` em `wcag2a`/`wcag2aa`/`wcag21aa`, teclado, modos de movimento, bloqueio de rede externa e teste de carga `p95 <= 150 ms`).
   - Não desabilite regras de lint, testes ou verificações de acessibilidade para obter verde. Informe o status real e marque itens não executados como `BLOCKED` ou `NOT TESTED`.
