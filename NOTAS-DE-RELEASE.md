# Notas da release

Cerberus é um analisador estático local para arquivos, mods e instaladores no Windows. Ele lê os bytes num processo isolado (AppContainer e Job Object) e nunca executa o arquivo analisado.

## O que vem no pacote

- `cerberus.exe`: a linha de comando.
- `cerberus-desktop.exe`: o app desktop. Precisa do WebView2, que já vem no Windows 11.
- `cerberus-base.yar`: as regras base.
- Avisos de terceiros (`THIRD_PARTY_NOTICES.md`, com a licença do UnRAR).
- SBOMs CycloneDX e `SHA256SUMS`.
- Licença: MIT ou Apache-2.0, à escolha (`LICENSE-MIT`, `LICENSE-APACHE`).

Modelos de ML não vêm no pacote. Quem quiser usá-los instala com `cerberus models install <manifest.json>`.

## Escopo testado

- **Sistema:** Windows 11 Pro, build 26200, na máquina de referência. Outras edições e builds ainda não foram testadas.
- **Formatos:** PE (32 e 64 bits, .NET), ZIP, 7z e RAR 5.
- **Detecção que decide:**
  - lista de hashes;
  - regras YARA-X;
  - assinatura Authenticode, verificada offline;
  - o modelo .NET validado, que só decide em DLL .NET e só até "Suspeito".
- **Em shadow:** os outros modelos e as ferramentas externas (Detect It Easy). Eles registram evidência, mas não mudam a avaliação.

## Prévias

As telas a seguir mostram um selo de prévia ou de simulação:
- **Sentinel:** processos, rede e integridade, só em leitura. A matriz de builds do Windows ainda não foi testada.
- **Biblioteca:** busca local na coleção oficial, sem IA. Ainda responde a algumas perguntas fora do escopo que usam o vocabulário dos artigos.
- **Studio:** algumas partes são demonstração.

## Quarentena

A quarentena automática vem **desligada**. Ligada em Configurações, ela move ao fim de cada análise só os arquivos com **ameaça identificada** para `%LOCALAPPDATA%\Cerberus\quarentena`, depois de conferir o SHA-256. Suspeitos ficam onde estão. Na tela Quarentena dá para restaurar (recusado se já houver arquivo no caminho original) ou excluir definitivamente, com confirmação.

## Privacidade

- **O que fica no computador:** o Cerberus não envia arquivos, hashes, relatórios nem dados pessoais. A análise e o histórico (`%LOCALAPPDATA%\Cerberus\historico.sqlite`) ficam só no computador, e o histórico pode ser apagado em Configurações › Dados locais. Exportações do Report Studio saem com a pasta do usuário, o nome de usuário e o nome da máquina redigidos.
- **Medição:** no teste do app desktop, o processo `cerberus-desktop.exe` só abriu conexões locais (loopback).
- **Conexão do WebView2:** a janela do app usa o **Microsoft Edge WebView2**, componente do Windows. Na máquina de referência, o runtime do WebView2 (`msedgewebview2.exe`) abriu uma conexão cifrada com servidores da Microsoft cerca de 2,5 segundos depois de abrir o app.
  - Isso aconteceu sem nenhuma ação do usuário e antes de qualquer análise.
  - Os argumentos que desligam a rede de fundo do WebView2 não impediram a conexão. O conteúdo dela não foi inspecionado.
  - Esse comportamento é do componente da Microsoft, não do código do Cerberus.
  - **Sem o WebView2:** a linha de comando (`cerberus.exe`) não usa o WebView2.

## Verificação do pacote

- **Somas:** confira as somas com `SHA256SUMS`.
- **Atestação:** quando o repositório estiver público, a atestação de proveniência confere com `gh attestation verify <arquivo> --repo <dono>/<repositório>`.
