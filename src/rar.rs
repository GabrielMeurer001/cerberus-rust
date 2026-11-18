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
