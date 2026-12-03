---
id: TEC
title: Pesquisa de tecnologias
status: vigente
owner: pesquisa
updated: 2026-11-17
---

# Pesquisa de tecnologias

[Mapa](../00-Inicio/Mapa-do-Conhecimento.md) · [Matriz crítica](../01-Fundamentos/Matriz-de-Decisoes-Iniciais.md)

Consulta a fontes primárias em 17/11/2026. A função descrita nas fontes é fato documentado. Recomendação e ganho para o Cerberus são hipóteses. Licenças indicadas resumem os projetos consultados. Fixe a tag, dependências, binários e pacote de assinaturas/regras antes de escolher distribuição. A maturidade de projetos de terceiros no workload do Cerberus permanece sem teste local.

## Análise de arquivo e correlação

| Tema | Arquitetura, integração e licença | Limites, custo e decisão |
| --- | --- | --- |
| PE e classificação de tipo | PE/COFF oficial define o formato. goblin é biblioteca Rust sob MIT. Uma sondagem simples valida cabeçalhos com leitura limitada. | Extensão e magic bytes isolados são insuficientes. Provar limites de offsets e benefício do parser em processo restrito. [PE/COFF](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) · [goblin](https://github.com/m4b/goblin) |
| LIEF | Núcleo C++ e SDK Rust/Python, Apache-2.0. Bibliotecas e FFI elevam custo de distribuição. Em 19/11/2026 o crate baixa `LIEF.lib` pré-compilada no build. **Rejeitado** no [ADR-016](../08-ADRs/ADR-016-Ferramentas-Externas-Contidas.md); versões das ferramentas em [Camadas de detecção](Camadas-de-Deteccao.md). | Avaliar comparativamente se PE complexo trouxer lacunas relevantes. Adiar parser duplicado. [LIEF](https://lief.re/doc/latest/) |
| Magika | Classificador de tipo publicado pelo Google, Apache-2.0, com integração Rust. | Resultado estatístico e dependência de runtime/modelo. Medir desconhecidos e ambiguidade após baseline determinístico. [Magika](https://github.com/google/magika) |
| ZIP e multi-formato | zip-rs em Rust, MIT. libarchive em C com interface de streaming e licenças BSD por arquivo. | ZIP primeiro. Limites de bytes e entradas envolvem mais que streaming. libarchive como alternativa/expansão quando formato e FFI se justificarem. [zip-rs](https://github.com/zip-rs/zip2) · [libarchive](https://github.com/libarchive/libarchive) |
| Pacotes de jogos | repak em Rust sob MIT/Apache-2.0 para Unreal PAK. CUE4Parse em C# e UnityPy em Python são referências para formatos próprios dos motores. | Disponibilidade por versão, codec, criptografia e distribuição precisa de corpus autorizado. Avaliar inventário de PAK sem obrigar extração. Adiar outras integrações. [repak](https://github.com/trumank/repak) · [CUE4Parse](https://github.com/FabianFG/CUE4Parse) · [UnityPy](https://github.com/K0lb3/UnityPy) |
| Assinaturas | Hash identifica bytes iguais. YARA-X é Rust e usa BSD-3-Clause no motor. ClamAV documenta integração C em libclamav sob GPLv2. | Identidade exige procedência. Regra e corpus têm licenças próprias. Worker e assinatura de pacote. Considerar ClamAV só com ganho e revisão de distribuição. [YARA-X](https://github.com/VirusTotal/yara-x) · [libclamav](https://docs.clamav.net/manual/Development/libclamav.html) |
| Capacidades e strings | capa e FLOSS são ferramentas Mandiant/FLARE em Python sob Apache-2.0 para análise defensiva. Use subprocesso opcional e resultado tipado. | Capacidade não prova uso. Executar sobre toda a base tem custo e ruído. Validar procedência das regras e ablação antes de levar ao runtime. [capa](https://github.com/mandiant/capa) · [FLOSS](https://github.com/mandiant/flare-floss) |
| Comportamento | Sigma é especificação para regras sobre logs. Sensor e tradução de campos são necessários. ETW e Sysmon fornecem eventos Windows. AMSI integra solicitantes e provedores antimalware. | Medir ausência, campos incompatíveis e perda de eventos. Sysmon exige instalação/configuração própria. Revisar licença da regra, não apenas da ferramenta. [Sigma](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) · [ETW](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing) · [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [AMSI](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal) |
| Windows Health e assinatura | APIs suportadas e verificações por build. WinVerifyTrust avalia confiança segundo política do Windows. | Status de certificado é contexto. Revogação e operação offline precisam de casos distintos. Health inicia por leitura, com estados desconhecido e inaplicável. [WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust) |
| Contenção e emulação | AppContainer/LPAC fornecem identidade/capacidades. Job Objects aplicam limites. Speakeasy é emulador da Mandiant lançado sob MIT. Windows Sandbox usa virtualização. | Separar o confinamento de parser da pesquisa isolada de comportamento. Emulação cobre um modelo parcial. Teste de integração com fixtures benignas. [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer) · [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) · [Speakeasy](https://github.com/mandiant/speakeasy) · [Isolamento Windows](https://learn.microsoft.com/en-us/windows/security/book/application-security-application-isolation) |
| Atualização e distribuição | TUF define metadados assinados, versão e expiração. Cosign verifica identidade de artefatos. Tauri 2 é candidato futuro para GUI com fronteira WebView/Rust. | Política de chaves, compatibilidade, rollback autorizado e testes de crash exigem desenho. Cada biblioteca e artefato entra no inventário de licenças. [TUF](https://theupdateframework.github.io/specification/latest/) · [Cosign](https://docs.sigstore.dev/quickstart/quickstart-cosign/) · [Tauri](https://v2.tauri.app/security/) |

## Persistência

| Candidato | Benefício e custos a medir | Recomendação |
| --- | --- | --- |
| SQLite | Engine SQL em C de domínio público. WAL permite leitores com um escritor, com trade-off de checkpoint e recuperação. Backup online documentado. Rust usa adaptador com binding. | Baseline relacional. Medir escrita em lote, vizinhos e restore. [WAL](https://www.sqlite.org/wal.html) · [Backup](https://www.sqlite.org/backup.html) |
| redb | KV embarcado Rust, MIT/Apache-2.0. Transações e B-trees. Índices de relacionamento e migração exigem lógica de infraestrutura explícita. | Comparar com SQLite no mesmo workload. [redb](https://github.com/cberner/redb) |
| Fjall | LSM Rust MIT/Apache-2.0. Escrita em lote e compactação influenciam cauda de latência, disco e recuperação. | Candidato quando medição mostrar escrita sustentada. [Fjall](https://github.com/fjall-rs/fjall) |
| RocksDB | LSM C++ com bindings, opções e distribuição nativa. Projeto dual GPLv2/Apache-2.0. | Adiar até preencher gargalo que compense custo de integração. [RocksDB](https://github.com/meta/rocksdb) |
| DuckDB e Parquet | DuckDB analítico embutido MIT. Parquet é formato colunar para leitura em lote, com implementações no ecossistema Apache. | Laboratório/exportação quando houver corpus revisado. Integridade transacional do histórico fica no store operacional. [DuckDB](https://duckdb.org/docs/2.0/connect/concurrency) · [Parquet](https://parquet.apache.org/docs/overview/) |
| Grafo dedicado e índice vetorial | LadybugDB e USearch citados no Adendo p. 13. Introduzem artefatos de distribuição, reconstrução e licença adicionais a confirmar. | Hipótese posterior. Primeiro medir adjacência e subgrafo em store único. [Benchmark](../09-Experimentos/Benchmark-de-Persistencia.md) |

O inventário do PDF ainda inclui Detect It Easy, Ghidra, 7-Zip SDK, libdeflate, paksmith, UAssetAPI, AssetRipper, osquery, Wazuh, Velociraptor, Suricata e CAPE. Esses itens ficam como referências ou pesquisa posterior nos grupos `D-05`, `D-06`, `D-13`, `D-14`. Versão, manutenção, licença e distribuição específicas permanecem por verificar se o roadmap justificar piloto. A [pesquisa de ML](Machine-Learning.md) cobre modelos e benchmarks.
