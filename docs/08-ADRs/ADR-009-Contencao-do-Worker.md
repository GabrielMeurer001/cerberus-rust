---
id: ADR-009
title: Contenção do worker de parsing
status: provisorio
owner: seguranca
updated: 2026-11-18
---

# Contenção do worker de parsing

[Registro](Registro.md) · [ADR-002](ADR-002-Nucleo-e-fronteiras.md) · [EXP-01](../09-Experimentos/Primeira-Fatia.md) · [Ameaças](../04-Seguranca/Modelo-de-Ameacas.md)

**Contexto.** O [EXP-01](../09-Experimentos/Primeira-Fatia.md) encerrou com o worker sob Job Object, mas ainda capaz de ler arquivos e usar a rede da conta do usuário. O [ADR-002](ADR-002-Nucleo-e-fronteiras.md) exige fronteira demonstrável antes de entrada desconhecida e cita AppContainer ou LPAC.

**Decisão provisória.** O worker roda num **AppContainer sem capacidades**, criado suspenso, colocado no Job Object (memória, um processo, encerramento com o job, morte em exceção não tratada) e só então retomado. Nenhuma instrução do worker executa fora dos limites. Sem contenção, o item não é analisado e recebe lacuna; não existe caminho de execução desprotegido.

**Efeitos na máquina do usuário.**

- Perfil AppContainer `Cerberus.ParserWorker` registrado para o usuário na primeira análise. O Windows exige o perfil para criar o diretório de objetos do contêiner; só o SID derivado falha com "arquivo não encontrado". `cerberus sandbox-reset` remove o perfil.
- ACE de leitura e execução para o SID do contêiner no próprio executável do Cerberus, porque fora de pastas do sistema a imagem não é legível pelo contêiner. Nenhum outro arquivo tem ACL alterada.
- O bloco de ambiente do worker contém só `SystemRoot`, `SystemDrive`, `USERPROFILE`, `LOCALAPPDATA`, `TEMP` e `TMP`. Para AppContainer o Windows reescreve TEMP e LOCALAPPDATA para a pasta do contêiner e a criação falha (erro 203) sem essas variáveis. São só caminhos: o contêiner não tem acesso às pastas.

**Evidência.** `T-WRK-03`: o worker tenta ler o arquivo analisado pelo caminho, escrever na pasta dele e conectar a uma porta local aberta pelo teste. Os três acessos são negados. Controle negativo: o mesmo worker fora do contêiner lê o arquivo (código 6). `T-WRK-01/02` continuam válidos dentro do contêiner. Custo medido no corpus de sistema: p50 de 18 ms para cerca de 34 ms por arquivo, pico de memória inalterado.

**LPAC (2026-11-18).** O worker passou a nascer como LPAC (`PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY` com `PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT`). Assim ele perde também o acesso concedido a "todos os pacotes de aplicativo" (S-1-15-2-1). As DLLs do sistema continuam carregando pelo SID de pacotes restritos, e toda a suíte do worker, do CLI e da assinatura passa. `T-WRK-03/lpac-nega-todos-os-pacotes` cria um arquivo legível só por esse SID: o AppContainer comum o lia (o teste falhou antes da mudança), e o LPAC não lê. Efeito colateral: dentro do LPAC o Winsock nem inicializa, então a rede fica negada antes da conexão. Custo medido junto com a assinatura sob demanda ([ADR-012](ADR-012-Assinatura-Authenticode.md)): sem regressão no `eval compare` dos dois corpora.

**Alternativas e custos.** Token restrito com nível de integridade baixo bloqueia escrita, mas não leitura. Token restrito com nível de integridade baixo bloqueia escrita, mas não leitura. Processo por item custa cerca de 15 ms a mais que o Job Object sozinho; um worker reutilizado por sessão reduziria o custo, com o risco de um item contaminar o seguinte.

**Motor de regras.** O YARA-X (com compilação JIT do wasmtime) roda dentro do contêiner sem ajustes: AppContainer não bloqueia código dinâmico. Com regras, o pico do worker sobe para cerca de 122 MiB, dentro do limite de 1 GiB do job.

**Limites.** O fuzzing do parser e da resposta do worker está no [EXP-03](../09-Experimentos/Fuzzing.md); precisa ser repetido a cada mudança de parser ou protocolo. O worker ainda lê o que o sistema libera a todos os pacotes (pastas do Windows). Fora do Windows não há contenção.

**Reavaliação.** Ao adotar worker reutilizável, ou se uma versão do Windows mudar o comportamento de perfil ou ambiente.
