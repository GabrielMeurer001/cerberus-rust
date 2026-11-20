---
id: ADR-022
title: Quarentena real no desktop, opcional e desligada por padrão
status: provisorio
owner: arquitetura
updated: 2026-11-20
---

# Quarentena real no desktop, opcional e desligada por padrão

[Registro](Registro.md) · [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md) · [ADR-011](ADR-011-Historico-em-SQLite.md) · [ADR-014](ADR-014-Shell-Desktop-Tauri.md) · [Modelo de ameaças](../04-Seguranca/Modelo-de-Ameacas.md) · [Catálogo de testes](../06-Qualidade/Catalogo-de-Testes.md)

**Estado.** Decisão provisória, pedida pelo mantenedor em 20/11/2026. Implementada em `src/domain/quarantine.rs`, `src/store/quarantine.rs`, `src/quarantine.rs` e `frontend/src-tauri/src/quarantine_cmd.rs`. Pela [política de revisão](../governance/PR_REVIEW_POLICY.md), quarentena é classe R4 e pede revisão humana do mantenedor.

**Contexto.** A tela de Quarentena era um cofre simulado em memória e o modelo de ameaças excluía resposta que altera arquivos na fase inicial. O mantenedor pediu o fim das simulações e uma opção de quarentena real, desligada por padrão, com automática só para "ameaça identificada" e exclusão definitiva com confirmação explícita.

**Decisão.**
1. **Opcional e desligada.** A quarentena automática é uma preferência da janela (`cerberus.quarantine.auto`), desligada por padrão. Só um `true` gravado pelo próprio usuário a liga. A CLI não move arquivos.
2. **O que entra decide o núcleo.** `domain::quarantine::auto_targets` escolhe só objetos de topo com `ThreatIdentified` e SHA-256 conhecido. Suspeito, inconclusivo e objeto interno de contêiner ficam onde estão. Contêiner com ameaça propagada entra inteiro. A interface e o banco não decidem nada ([ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md)).
3. **Mover só o que foi analisado.** Antes de mover, o SHA-256 do arquivo precisa bater com o da análise. Depois de mover, o hash é conferido de novo e, se divergir, o arquivo volta. Sem `rename` possível (outro volume), copia para `.parcial`, confere, renomeia e só então apaga a origem.
4. **Cofre local.** `%LOCALAPPDATA%\Cerberus\quarentena\<id>.quarentena`, sem a extensão original para não ser executado por duplo clique, e `quarentena.sqlite` (tabela STRICT e índice, sem CHECK, DEFAULT, TRIGGER nem CASE) com caminho original, hash, tamanho, análise, motivo e estado.
5. **Restaurar e excluir a pedido.** Restaurar recusa se já houver algo no caminho original ou se o arquivo do cofre não conferir com o hash registrado. Excluir só vale para item no cofre, exige confirmação explícita na janela e não pode ser desfeito. Cada passo grava o estado e reverte o arquivo ou o registro quando a outra metade falha.

**Alternativas.**
- *Ligada por padrão.* Rejeitada: mover arquivo de mod ou jogo sem o usuário pedir quebra instalações, e o produto é análise sob demanda.
- *Mover também suspeitos.* Rejeitada: suspeito não é veredito; o usuário decide a partir do relatório.
- *Lixeira do Windows.* Rejeitada: o arquivo continua executável e fora do controle de hash.
- *Criptografar o arquivo no cofre.* Adiada: a extensão neutra e a pasta do perfil bastam para a primeira fatia; reavaliar se o antivírus do sistema reagir ao cofre.

**Consequências.** A linha "resposta automática ou restauração incorreta" do modelo de ameaças passa a ter controle testado (`T-QUAR-01`, `T-GUI-04`). A interface no navegador não oferece quarentena. Backup do `quarentena.sqlite` ainda não entra no `cerberus backup`.

**Reavaliação.** Se aparecer arquivo travado recorrente (jogo aberto), conflito com antivírus do sistema, ou pedido de quarentena para suspeitos.
