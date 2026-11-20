/*
  Pacote base de regras do Cerberus (cerberus-base).
  Licença: MIT OR Apache-2.0, como o projeto. Regras originais, escritas a partir de técnicas
  documentadas publicamente; nenhuma copiada de outros conjuntos.

  Severidade (ADR-004): regra sem metadado `cerberus` produz "suspeito" (justifica investigação);
  `cerberus = "malicious"` produz "ameaça" e só é usado com três traços independentes.
  Cada regra declara id estável (CRB-NNNN), descrição e falsos positivos plausíveis.
  Mudança de regra exige caso no T-YARA-03 e medição de falsos positivos (EXP-04).
*/

import "pe"
import "math"
import "dotnet"

// Regras de script só valem fora de executáveis: binários de sistema e ferramentas de
// administração citam essas APIs legitimamente.
private rule cerberus_nao_pe
{
    condition:
        uint16(0) != 0x5A4D
}

rule CRB_0001_nota_de_resgate
{
    meta:
        id = "CRB-0001"
        description = "nota de resgate: arquivos cifrados e pagamento em criptomoeda"
        false_positives = "artigos ou guias sobre ransomware"
    strings:
        $c1 = "your files have been encrypted" nocase ascii wide
        $c2 = "all your files are encrypted" nocase ascii wide
        $c3 = "seus arquivos foram criptografados" nocase ascii wide
        $p1 = "bitcoin" nocase ascii wide
        $p2 = "monero" nocase ascii wide
        $p3 = "decrypt" nocase ascii wide
        $p4 = ".onion" nocase ascii wide
    condition:
        any of ($c*) and 2 of ($p*)
}

rule CRB_0002_powershell_codificado
{
    meta:
        id = "CRB-0002"
        description = "script chama PowerShell com comando codificado em Base64"
        false_positives = "scripts de administração que escondem aspas com -EncodedCommand"
    strings:
        $ps = "powershell" nocase ascii wide
        $enc = /-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{40,}/ nocase ascii wide
    condition:
        cerberus_nao_pe and $ps and $enc
}

rule CRB_0003_baixa_e_executa
{
    meta:
        id = "CRB-0003"
        description = "script baixa conteúdo da internet e executa"
        false_positives = "instaladores em script que baixam dependências oficiais"
    strings:
        $d1 = "DownloadString" nocase ascii wide
        $d2 = "DownloadFile" nocase ascii wide
        $d3 = "Invoke-WebRequest" nocase ascii wide
        $d4 = "Net.WebClient" nocase ascii wide
        $d5 = "certutil -urlcache" nocase ascii wide
        $x1 = "Invoke-Expression" nocase ascii wide
        $x2 = /\bIEX\s*\(/ nocase ascii wide
        $x3 = "Start-Process" nocase ascii wide
        $x4 = "rundll32" nocase ascii wide
    condition:
        cerberus_nao_pe and any of ($d*) and any of ($x*)
}

rule CRB_0004_desativa_defender
{
    meta:
        id = "CRB-0004"
        description = "script desativa proteção em tempo real ou cria exclusão no Microsoft Defender"
        false_positives = "scripts de laboratório ou de desempenho que desligam o antivírus"
    strings:
        $a = "Set-MpPreference" nocase ascii wide
        $b = "-DisableRealtimeMonitoring" nocase ascii wide
        $c = "Add-MpPreference" nocase ascii wide
        $d = "-ExclusionPath" nocase ascii wide
        $e = "DisableAntiSpyware" nocase ascii wide
        $r1 = "reg add" nocase ascii wide
        $r2 = "Set-ItemProperty" nocase ascii wide
        $r3 = "New-ItemProperty" nocase ascii wide
    condition:
        // O nome da política aparece sozinho em arquivos de configuração do próprio Windows;
        // só conta junto de um comando que altera o registro (EXP-04).
        cerberus_nao_pe and (($a and $b) or ($c and $d) or ($e and any of ($r*)))
}

rule CRB_0005_minerador_de_criptomoeda
{
    meta:
        id = "CRB-0005"
        description = "configuração de minerador: pool stratum e parâmetros típicos"
        false_positives = "mineradores instalados de propósito pelo usuário"
    strings:
        $s1 = "stratum+tcp://" nocase ascii wide
        $s2 = "stratum+ssl://" nocase ascii wide
        $m1 = "xmrig" nocase ascii wide
        $m2 = "--donate-level" ascii wide
        $m3 = "randomx" nocase ascii wide
        $m4 = "--cpu-max-threads-hint" ascii wide
    condition:
        any of ($s*) and any of ($m*)
}

rule CRB_0006_ladrao_de_token_discord
{
    meta:
        id = "CRB-0006"
        cerberus = "malicious"
        description = "lê o armazenamento local do Discord e envia para um webhook fixo"
        false_positives = "ferramentas de pesquisa de segurança com webhook de teste"
    strings:
        $leveldb = "Local Storage\\leveldb" nocase ascii wide
        $discord = "discord" nocase ascii wide
        $webhook = /discord(app)?\.com\/api\/webhooks\/[0-9]{17,20}\// nocase ascii wide
    condition:
        $leveldb and $discord and $webhook
}

rule CRB_0007_coleta_dados_de_navegador
{
    meta:
        id = "CRB-0007"
        description = "procura senhas e chaves de vários navegadores e decifra com DPAPI"
        false_positives = "importadores de senhas e ferramentas de migração de perfil"
    strings:
        $p1 = "\\Google\\Chrome\\User Data" nocase ascii wide
        $p2 = "\\Microsoft\\Edge\\User Data" nocase ascii wide
        $p3 = "\\BraveSoftware\\Brave-Browser\\User Data" nocase ascii wide
        $p4 = "\\Mozilla\\Firefox\\Profiles" nocase ascii wide
        $f1 = "Login Data" ascii wide
        $f2 = "Local State" ascii wide
        $f3 = "encrypted_key" ascii wide
        $f4 = "logins.json" ascii wide
        $dpapi = "CryptUnprotectData" ascii wide
    condition:
        2 of ($p*) and 2 of ($f*) and $dpapi
}

rule CRB_0008_pe_empacotado_upx
{
    meta:
        id = "CRB-0008"
        description = "executável comprimido com UPX: esconde o código do exame estático"
        false_positives = "ferramentas pequenas e cracks de jogos distribuídos com UPX"
        // Empacotamento: vira contexto quando o arquivo tem assinatura válida (ADR-012).
        cerberus = "packing"
    condition:
        pe.is_pe and for any s in pe.sections : (s.name == "UPX0" or s.name == "UPX1")
}

rule CRB_0009_pe_cifrado_com_poucos_imports
{
    meta:
        id = "CRB-0009"
        description = "executável com seção executável grande, de entropia muito alta, e quase nenhum import"
        false_positives = "protetores comerciais de software e DRM"
        cerberus = "packing"
    condition:
        // Só seções executáveis: DLLs só de recursos têm dados comprimidos sem código (EXP-04).
        // Assemblies .NET (cabeçalho CLR) não têm imports nativos e guardam recursos
        // comprimidos em .text; contar imports não diz nada sobre eles (EXP-05).
        pe.is_pe
        and pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].virtual_address == 0
        and pe.number_of_imported_functions < 10
        and for any s in pe.sections : (
            s.characteristics & pe.SECTION_MEM_EXECUTE != 0
            and s.raw_data_size > 16384
            and math.entropy(s.raw_data_offset, s.raw_data_size) >= 7.5
        )
}

// Mods .NET (H5): assembly que referencia um carregador de mods. Os nomes de tipos e métodos
// usados ficam no heap #Strings em ASCII; textos do programa ficam no #US em UTF-16 (`wide`).
// Mod não tem motivo para baixar executável, se instalar no logon, ler credenciais de outros
// programas ou abrir shell escondido; o resto do assembly .NET comum não é alvo destas regras.
private rule cerberus_mod_dotnet
{
    condition:
        dotnet.is_dotnet
        and for any r in dotnet.assembly_refs : (
            r.name == "BepInEx" or r.name == "BepInEx.Core" or r.name == "BepInEx.Unity.Mono"
            or r.name == "BepInEx.Unity.IL2CPP" or r.name == "BepInEx.Preloader"
            or r.name == "MelonLoader" or r.name == "0Harmony"
        )
}

rule CRB_0010_mod_baixa_e_executa
{
    meta:
        id = "CRB-0010"
        description = "mod .NET baixa arquivo da internet, cita executável e inicia processo"
        false_positives = "gerenciadores de mods que atualizam ferramentas externas"
    strings:
        $d1 = "DownloadFile" ascii
        $d2 = "DownloadData" ascii
        $d3 = "GetByteArrayAsync" ascii
        $p1 = "ProcessStartInfo" ascii
        $p2 = "Process" ascii fullword
        $url_exe = /https?:\/\/[^\x00"' ]{4,200}\.exe/ nocase wide
    condition:
        // Baixar texto (DownloadString) e abrir a página do mod no navegador é comum: só conta
        // download para arquivo ou bytes, junto de processo e de um URL que termina em .exe.
        // Executável auxiliar do próprio pacote, sem URL, não conta (XUnity.AutoTranslator, H5).
        cerberus_mod_dotnet and any of ($d*) and any of ($p*) and $url_exe
}

rule CRB_0011_mod_persistencia
{
    meta:
        id = "CRB-0011"
        description = "mod .NET grava inicialização automática no logon (Run, tarefa agendada ou pasta Inicializar)"
        false_positives = "utilitários que se oferecem para iniciar com o Windows"
    strings:
        $run = "\\CurrentVersion\\Run" nocase wide
        $set = "SetValue" ascii
        $task = "schtasks" nocase wide
        $startup = "\\Start Menu\\Programs\\Startup" nocase wide
    condition:
        cerberus_mod_dotnet and (($run and $set) or $task or $startup)
}

rule CRB_0012_mod_credenciais_e_envio
{
    meta:
        id = "CRB-0012"
        description = "mod .NET cita arquivo de credenciais de outro programa e envia dados pela rede"
        false_positives = "ferramentas de backup de contas, raras em mods"
    strings:
        $s1 = "Local Storage\\leveldb" nocase wide
        $s2 = "Login Data" nocase wide
        $s3 = "loginusers.vdf" nocase wide
        $s4 = "Telegram Desktop" nocase wide
        $s5 = "Electrum\\wallets" nocase wide
        $s6 = "nkbihfbeogaeaoehlefnkodbefgpgknn" nocase wide
        $s7 = "\\Exodus\\" nocase wide
        $n1 = "UploadFile" ascii
        $n2 = "UploadData" ascii
        $n3 = "UploadString" ascii
        $n4 = "UploadValues" ascii
        $n5 = "PostAsync" ascii
        $hook = /(discord(app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot)/ nocase wide
    condition:
        cerberus_mod_dotnet and any of ($s*) and (any of ($n*) or $hook)
}

rule CRB_0013_mod_shell_oculto
{
    meta:
        id = "CRB-0013"
        description = "mod .NET abre PowerShell ou cmd escondido, codificado ou mexendo no Defender"
        false_positives = "mods que chamam scripts de manutenção sem janela"
    strings:
        $ps = "powershell" nocase wide
        $cmd = "cmd.exe" nocase wide
        $h1 = "-WindowStyle Hidden" nocase wide
        $h2 = "-w hidden" nocase wide
        $h3 = "-EncodedCommand" nocase wide
        $h4 = "Add-MpPreference" nocase wide
        $h5 = "Set-MpPreference" nocase wide
        $nowin = "set_CreateNoWindow" ascii
    condition:
        cerberus_mod_dotnet and (($ps and (any of ($h*) or $nowin)) or ($cmd and any of ($h*)))
}
