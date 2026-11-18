---
id: ADR-003
title: Persistência, eventos e projeção
status: provisorio
owner: arquitetura
updated: 2026-11-17
---

# Persistência, eventos e projeção

[Registro](Registro.md) · [ADR-001](ADR-001-Regras-de-negocio-na-aplicacao.md) · [EXP-02](../09-Experimentos/Benchmark-de-Persistencia.md)

**Contexto.** Integrado pp. 6, 10 e 24 sugere SQLite/WAL e grafo em tempo real. Adendo pp. 12–16 dá preferência provisória a redb e propõe SQLite, redb e Fjall sob o mesmo workload.

**Decisão provisória.** Use arquivo de relatório na primeira fatia. Trate SQLite/WAL como baseline para o histórico operacional. A engine do produto permanece aberta. Compare redb quando a fatia durável tiver workload e considere Fjall se a pressão de escrita/compactação justificar. Use apenas uma engine operacional. Separe cache descartável, projeção reconstruível, exportação analítica e artefatos assinados.

**Semântica.** A aplicação gera projeções. Fatos, revisão de achado e cursor necessários ao replay pertencem ao mesmo lote durável quando o histórico entrar. O grafo parte de objetos, evidências e relações documentadas. Seu armazenamento materializado exige ganho medido. O stream envia sequência por sessão, snapshot com watermark e retomada após lacuna. CLI estática pode entregar relações em JSON antes de existir UI.

**Alternativas, consequências e revisão.** KV exige índices de vizinhança e consulta mantidos explicitamente. SQLite permite consultas relacionais, com um escritor simultâneo no WAL. A necessidade de engine de grafo, OLAP ou vetores depende de consultas reais e custo de distribuição. Se resultados forem inconclusivos, preserve a alternativa mais simples que passe pelos controles de integridade e recuperação e deixe a escolha de produto em aberto até haver orçamento medido. [SQLite WAL](https://www.sqlite.org/wal.html) · [redb](https://github.com/cberner/redb) · [Fjall](https://github.com/fjall-rs/fjall).
