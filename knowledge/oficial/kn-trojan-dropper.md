---
id: kn-trojan-dropper
title: Trojan, Dropper e Infostealer: o que observar
topic: malware
layer: official
source: Cerberus · Guias Defensivos
version: 1.0
license: CC-BY-4.0 / Referência MITRE ATT&CK
updated: 2026-11-18
summary: Diferencia programas disfarçados, instaladores de segundo estágio e coletores de credenciais antes da execução.
keywords: virus, malware, trojan, dropper, infostealer, stealer, backdoor, ameaca, ransomware, keylogger
---

Um Trojan se disfarça de utilitário, mod ou instalador legítimo para induzir o usuário a executá-lo. Já um Dropper carrega ou baixa outro binário para dentro do sistema.

Infostealers costumam buscar arquivos de sessão de navegador, tokens, variáveis de ambiente e carteiras locais. Na análise estática, sinais como imports de rede combinados com acesso a pastas de perfil pedem contexto antes de executar.

Nenhum sinal isolado confirma malícia sem procedência e corroboração: compare sempre o hash e a origem oficial do download.
