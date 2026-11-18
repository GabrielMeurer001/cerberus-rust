# Cerberus

Cerberus é um projeto em Rust para analisar, sob demanda e no próprio Windows, arquivos de jogos, mods e instaladores de origem incerta. A proposta é ajudar jogadores e pessoas que avaliam esses arquivos a decidir se precisam investigar mais antes de executá-los.

## Casos de uso

- Selecionar um instalador recebido de uma fonte desconhecida e verificar quais evidências a análise conseguiu coletar.
- Examinar uma pasta de jogo ou mod e identificar quais arquivos pedem atenção, com a justificativa de cada achado.
- Identificar o que ficou fora da análise e por quê, por exemplo, quando um arquivo está inacessível ou um limite é atingido.

## Estado do projeto

O projeto está em pesquisa. Esta versão do repositório contém a documentação de partida. O primeiro lançamento funcional tem como objetivo oferecer uma CLI e uma interface gráfica no Windows. Ambas devem apresentar resultados e limitações de modo consistente. Uma análise sem detecções representa o resultado dos mecanismos aplicados aos arquivos que puderam ser examinados.

- [Aprendizados do protótipo em Python](docs/lessons-from-legacy.md)
- [Plano de pesquisa e decisões abertas](docs/research-plan.md)
- [Portal de engenharia e vault Obsidian](docs/00-Inicio/Home.md)
- [Protótipo da interface desktop com dados simulados](frontend/README.md)
- [Regra de arquitetura para persistência](docs/08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md)
- [Contribuições](CONTRIBUTING.md) e [relato de vulnerabilidades](SECURITY.md)
- [Cerberus Knowledge, proposta futura](docs/11-Knowledge/Visao-e-Requisitos.md)
