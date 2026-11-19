//! Extrator de RAR com o UnRAR (C++, via crate `unrar`), ADR-013. O UnRAR só abre arquivo pelo
//! caminho: os bytes recebidos vão para um arquivo temporário numa pasta de rascunho, que no
//! worker é a pasta privada do AppContainer. O conteúdo vai para a memória, nunca para disco.
//!
//! Licença do UnRAR (código modificado pelo `unrar_sys`; avisos em THIRD_PARTY_NOTICES.md),
//! parágrafo que a licença manda reproduzir nos comentários do pacote resultante:
//!
//! UnRAR source code may be used in any software to handle RAR archives without limitations
//! free of charge, but cannot be used to develop RAR (WinRAR) compatible archiver and to
//! re-create RAR compression algorithm, which is proprietary. Distribution of modified UnRAR
//! source code in separate form or as a part of other software is permitted, provided that full
//! text of this paragraph, starting from "UnRAR source code" words, is included in license, or
//! in documentation if license is not available, and in source code comments of resulting
//! package.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::domain::budget::{ExtractedEntry, RarExtractor};
use crate::domain::contract::ReadStatus;
use crate::parsers::truncate_error;

// O `unrar_sys` chama o registro (GetRarDataPath) sem declarar a advapi32 para o linker.
#[cfg(windows)]
#[link(name = "advapi32")]
unsafe extern "system" {}

/// No contêiner LPAC (`cerberus worker`), `USER32.dll` pode falhar em `DllMain` (`0xC0000142`) ao
/// tentar conectar à WindowStation. O UnRAR importa `USER32.dll` apenas para conversão textual
/// (`CharUpperW`, `CharLowerW`, `CharToOem*`, `OemToChar*`). Com `/DELAYLOAD:user32.dll` no
/// `build.rs`, este hook oficial do `delayimp.lib` (`__pfnDliFailureHook2`) fornece substitutos
/// em Rust puro somente quando o carregamento de `USER32.dll` falha no worker LPAC.
#[cfg(windows)]
mod delayload_fallback {
    use core::ffi::{CStr, c_char, c_void};

    const DLI_FAIL_LOAD_LIB: u32 = 3;
    const DLI_FAIL_GET_PROC: u32 = 4;
    const FAKE_USER32_HMODULE: *mut c_void = std::ptr::dangling_mut::<c_void>();

    #[repr(C)]
    pub struct DelayLoadProc {
        f_import_by_name: i32,
        sz_proc_name: *const c_char,
    }

    #[repr(C)]
    pub struct DelayLoadInfo {
        cb: u32,
        pidd: *const c_void,
        ppfn: *mut *const c_void,
        sz_dll: *const c_char,
        dlp: DelayLoadProc,
        hmod_cur: *mut c_void,
        pfn_cur: *mut c_void,
        dw_last_error: u32,
    }

    unsafe extern "system" fn char_upper_w(lpsz: *mut u16) -> *mut u16 {
        let addr = lpsz as usize;
        if (addr >> 16) == 0 {
            let ch = char::from_u32(addr as u32)
                .map(|c| c.to_ascii_uppercase() as usize)
                .unwrap_or(addr);
            return ch as *mut u16;
        }
        unsafe {
            let mut p = lpsz;
            while *p != 0 {
                if let Some(c) = char::from_u32(u32::from(*p)) {
                    let up = c.to_uppercase().next().unwrap_or(c);
                    if (up as u32) <= u32::from(u16::MAX) {
                        *p = up as u16;
                    }
                }
                p = p.add(1);
            }
        }
        lpsz
    }

    unsafe extern "system" fn char_lower_w(lpsz: *mut u16) -> *mut u16 {
        let addr = lpsz as usize;
        if (addr >> 16) == 0 {
            let ch = char::from_u32(addr as u32)
                .map(|c| c.to_ascii_lowercase() as usize)
                .unwrap_or(addr);
            return ch as *mut u16;
        }
        unsafe {
            let mut p = lpsz;
            while *p != 0 {
                if let Some(c) = char::from_u32(u32::from(*p)) {
                    let lo = c.to_lowercase().next().unwrap_or(c);
                    if (lo as u32) <= u32::from(u16::MAX) {
                        *p = lo as u16;
                    }
                }
                p = p.add(1);
            }
        }
        lpsz
    }

    unsafe extern "system" fn copy_cstr(src: *const u8, dst: *mut u8) -> i32 {
        if src.is_null() || dst.is_null() {
            return 0;
        }
        unsafe {
            let mut i = 0usize;
            loop {
                let b = *src.add(i);
                *dst.add(i) = b;
                if b == 0 {
                    break;
                }
                i += 1;
            }
        }
        1
    }

    unsafe extern "system" fn char_to_oem_buff_w(src: *const u16, dst: *mut u8, len: u32) -> i32 {
        if src.is_null() || dst.is_null() {
            return 0;
        }
        unsafe {
            for i in 0..(len as usize) {
                let w = *src.add(i);
                *dst.add(i) = if w < 0x80 { w as u8 } else { b'?' };
            }
        }
        1
    }

    unsafe extern "system" fn oem_to_char_buff_a(src: *const u8, dst: *mut u8, len: u32) -> i32 {
        if src.is_null() || dst.is_null() {
            return 0;
        }
        unsafe {
            std::ptr::copy(src, dst, len as usize);
        }
        1
    }

    unsafe extern "system" fn dli_failure_hook(
        dli_notify: u32,
        pdli: *const DelayLoadInfo,
    ) -> *mut c_void {
        if pdli.is_null() {
            return std::ptr::null_mut();
        }
        let info = unsafe { &*pdli };
        if info.sz_dll.is_null() {
            return std::ptr::null_mut();
        }
        let dll = unsafe { CStr::from_ptr(info.sz_dll) }.to_string_lossy();
        if !dll.eq_ignore_ascii_case("user32.dll") {
            return std::ptr::null_mut();
        }
        match dli_notify {
            DLI_FAIL_LOAD_LIB => FAKE_USER32_HMODULE,
            DLI_FAIL_GET_PROC
                if info.dlp.f_import_by_name != 0 && !info.dlp.sz_proc_name.is_null() =>
            {
                let proc_name = unsafe { CStr::from_ptr(info.dlp.sz_proc_name) }.to_bytes();
                match proc_name {
                    b"CharUpperW" => char_upper_w as *mut c_void,
                    b"CharLowerW" => char_lower_w as *mut c_void,
                    b"CharToOemA" | b"OemToCharA" => copy_cstr as *mut c_void,
                    b"CharToOemBuffW" => char_to_oem_buff_w as *mut c_void,
                    b"OemToCharBuffA" => oem_to_char_buff_a as *mut c_void,
                    _ => std::ptr::null_mut(),
                }
            }
            _ => std::ptr::null_mut(),
        }
    }

    #[unsafe(no_mangle)]
    pub static __pfnDliFailureHook2: unsafe extern "system" fn(
        u32,
        *const DelayLoadInfo,
    ) -> *mut c_void = dli_failure_hook;
}

pub struct UnrarExtractor {
    scratch: PathBuf,
}

impl UnrarExtractor {
    pub fn new(scratch: impl Into<PathBuf>) -> Self {
        Self {
            scratch: scratch.into(),
        }
    }
}

/// Apaga o arquivo temporário em qualquer saída, inclusive erro.
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn unique_path(dir: &Path) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    dir.join(format!(
        "cerberus-{}-{}.rar",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn gap(e: impl std::fmt::Display) -> (ReadStatus, String) {
    (
        ReadStatus::ParserError,
        format!("RAR ilegível: {}", truncate_error(&e.to_string())),
    )
}

impl RarExtractor for UnrarExtractor {
    fn extract(
        &mut self,
        bytes: &[u8],
        max_entries: usize,
        per_entry: u64,
        total: u64,
    ) -> Result<(Vec<ExtractedEntry>, usize), (ReadStatus, String)> {
        let temp = TempFile(unique_path(&self.scratch));
        std::fs::write(&temp.0, bytes).map_err(|e| {
            (
                ReadStatus::IoError,
                format!(
                    "RAR não extraído: pasta de rascunho indisponível ({})",
                    e.kind()
                ),
            )
        })?;
        let mut archive = unrar::Archive::new(&temp.0)
            .open_for_processing()
            .map_err(gap)?;
        let mut entries = Vec::new();
        let mut declared = 0usize;
        let mut used = 0u64;
        while let Some(header) = archive.read_header().map_err(gap)? {
            let info = header.entry();
            if info.is_directory() {
                archive = header.skip().map_err(gap)?;
                continue;
            }
            declared += 1;
            let name = info
                .filename
                .to_string_lossy()
                .chars()
                .take(512)
                .collect::<String>();
            let limit = per_entry.min(total.saturating_sub(used));
            if entries.len() >= max_entries {
                archive = header.skip().map_err(gap)?;
                continue;
            }
            let refused = if info.is_encrypted() {
                Some((
                    ReadStatus::Encrypted,
                    "entrada cifrada; conteúdo não extraído".to_string(),
                ))
            } else if info.is_split() {
                Some((
                    ReadStatus::Partial,
                    "entrada dividida em volumes; só um volume recebido".to_string(),
                ))
            } else if info.unpacked_size > limit {
                Some((
                    ReadStatus::BudgetExceeded,
                    format!(
                        "entrada declara {} bytes, acima do limite de {limit}",
                        info.unpacked_size
                    ),
                ))
            } else {
                None
            };
            if let Some(why) = refused {
                entries.push(ExtractedEntry {
                    name,
                    content: Err(why),
                });
                archive = header.skip().map_err(gap)?;
                continue;
            }
            // O UnRAR para no tamanho declarado, que já está dentro do limite.
            match header.read() {
                Ok((data, next)) => {
                    used = used.saturating_add(data.len() as u64);
                    entries.push(ExtractedEntry {
                        name,
                        content: Ok(data),
                    });
                    archive = next;
                }
                Err(e) => {
                    entries.push(ExtractedEntry {
                        name,
                        content: Err(gap(e)),
                    });
                    break;
                }
            }
        }
        Ok((entries, declared))
    }
}
