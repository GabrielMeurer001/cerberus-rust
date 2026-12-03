//! Assinatura Authenticode embutida do arquivo selecionado (ADR-012), via `WinVerifyTrust`.
//! Roda no núcleo sobre o handle já aberto, offline: sem revogação nem download de cadeia.
//! Catálogos do sistema não são consultados, então arquivo assinado só por catálogo aparece
//! como "sem assinatura embutida".

use std::fs::File;

use crate::domain::contract::{Evidence, EvidenceCategory, Indicator};

pub const ENGINE: &str = "authenticode:wintrust";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    /// Cadeia válida até uma raiz confiável da máquina.
    Valid { signer: String },
    /// Nenhuma assinatura embutida.
    Unsigned,
    /// Assinatura presente que não confere com o conteúdo (arquivo alterado depois de assinado).
    BadDigest,
    /// Assinatura presente, mas não confiável aqui (raiz desconhecida, certificado vencido...).
    Untrusted { code: u32 },
}

/// Evidência de contexto para o objeto. Só `Valid` carrega indicador, interpretado pela política.
pub fn evidence(subject_id: &str, signature: &Signature) -> Evidence {
    let (description, indicator) = match signature {
        Signature::Valid { signer } => (
            format!("assinatura Authenticode válida de \"{signer}\" (offline, sem revogação)"),
            Some(Indicator::ValidSignature),
        ),
        Signature::Unsigned => (
            "sem assinatura Authenticode embutida (catálogo do sistema não consultado)".into(),
            None,
        ),
        Signature::BadDigest => (
            "assinatura Authenticode não confere com o conteúdo: arquivo alterado depois de assinado"
                .into(),
            None,
        ),
        Signature::Untrusted { code } => (
            format!("assinatura Authenticode presente mas não confiável (0x{code:08X})"),
            None,
        ),
    };
    Evidence {
        evidence_id: format!("e-{subject_id}-assinatura"),
        subject_id: subject_id.to_string(),
        origin: ENGINE.to_string(),
        origin_version: "wintrust".to_string(),
        category: EvidenceCategory::Observation,
        description,
        indicator,
    }
}

#[cfg(windows)]
pub fn verify(file: &File) -> Signature {
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Security::Cryptography::{
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    };

    const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
    const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;
    const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;

    // Caminho vazio + handle: o Wintrust lê pelo handle que já está aberto e foi hasheado.
    let empty = [0u16; 1];
    // SAFETY: estruturas C zeradas são o estado inicial documentado; todos os ponteiros
    // apontam para dados vivos até o WTD_STATEACTION_CLOSE abaixo.
    unsafe {
        let mut info: WINTRUST_FILE_INFO = std::mem::zeroed();
        info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        info.pcwszFilePath = empty.as_ptr();
        info.hFile = file.as_raw_handle();
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut info;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status =
            WinVerifyTrust(std::ptr::null_mut(), &mut action, (&raw mut data).cast()) as u32;
        let result = match status {
            0 => {
                let mut signer = String::from("signatário sem nome");
                let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
                let sgnr = if prov.is_null() {
                    std::ptr::null_mut()
                } else {
                    WTHelperGetProvSignerFromChain(prov, 0, 0, 0)
                };
                let cert = if sgnr.is_null() {
                    std::ptr::null_mut()
                } else {
                    WTHelperGetProvCertFromChain(sgnr, 0)
                };
                if !cert.is_null() && !(*cert).pCert.is_null() {
                    let mut buf = [0u16; 256];
                    let n = CertGetNameStringW(
                        (*cert).pCert,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        std::ptr::null(),
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                    ) as usize;
                    if n > 1 {
                        // O nome vem do certificado do arquivo: limitado antes de ir ao relatório.
                        signer = String::from_utf16_lossy(&buf[..n - 1])
                            .chars()
                            .take(128)
                            .collect();
                    }
                }
                Signature::Valid { signer }
            }
            TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
                Signature::Unsigned
            }
            TRUST_E_BAD_DIGEST => Signature::BadDigest,
            code => Signature::Untrusted { code },
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut action, (&raw mut data).cast());
        result
    }
}

#[cfg(not(windows))]
pub fn verify(_file: &File) -> Signature {
    Signature::Untrusted { code: 0 }
}
