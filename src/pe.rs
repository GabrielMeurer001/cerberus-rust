//! Leitura estática de PE. Bytes são dados inertes: nada é carregado, mapeado como código ou executado.

use crate::contract::{ImportedLibrary, PeInfo, ReadStatus, SectionInfo};

pub const PE_PARSER: &str = "goblin 0.10";

/// Limites aplicados ao conteúdo já carregado em memória.
#[derive(Debug, Clone, Copy)]
pub struct PeBudget {
    pub max_imports: usize,
}

pub struct PeOutcome {
    pub read_status: ReadStatus,
    pub info: Option<PeInfo>,
    pub gaps: Vec<String>,
}

pub fn analyze(bytes: &[u8], budget: PeBudget) -> PeOutcome {
    // Defesa em profundidade: um pânico no parser vira falha do item, não do núcleo.
    let parsed = std::panic::catch_unwind(|| goblin::pe::PE::parse(bytes));
    let pe = match parsed {
        Ok(Ok(pe)) => pe,
        Ok(Err(e)) => return failure(format!("PE inválido: {}", truncate(&e.to_string()))),
        Err(_) => return failure("parser PE abortou ao ler a entrada".to_string()),
    };

    let mut gaps = Vec::new();
    let file_len = bytes.len() as u64;
    let mut sections = Vec::with_capacity(pe.sections.len());
    for s in &pe.sections {
        let name = s.name().unwrap_or("<nome inválido>").to_string();
        let end = u64::from(s.pointer_to_raw_data).checked_add(u64::from(s.size_of_raw_data));
        if end.is_none_or(|end| end > file_len) {
            gaps.push(format!("seção {name} declara dados além do fim do arquivo"));
        }
        sections.push(SectionInfo {
            name,
            virtual_size: s.virtual_size,
            raw_size: s.size_of_raw_data,
            raw_offset: s.pointer_to_raw_data,
            characteristics: s.characteristics,
        });
    }

    let mut imports: Vec<ImportedLibrary> = Vec::new();
    for (count, import) in pe.imports.iter().enumerate() {
        if count >= budget.max_imports {
            gaps.push(format!(
                "{} imports acima do orçamento de {}; restante não listado",
                pe.imports.len() - count,
                budget.max_imports
            ));
            break;
        }
        let function = import.name.to_string();
        match imports.iter_mut().find(|lib| lib.dll == import.dll) {
            Some(lib) => lib.functions.push(function),
            None => imports.push(ImportedLibrary {
                dll: import.dll.to_string(),
                functions: vec![function],
            }),
        }
    }

    let header = &pe.header;
    let has_certificate_table = header
        .optional_header
        .and_then(|oh| oh.data_directories.get_certificate_table().copied())
        .is_some_and(|dd| dd.size > 0);

    PeOutcome {
        read_status: if gaps.is_empty() {
            ReadStatus::Complete
        } else {
            ReadStatus::Partial
        },
        info: Some(PeInfo {
            parser: PE_PARSER.to_string(),
            machine: header.coff_header.machine,
            is_64: pe.is_64,
            is_dll: pe.is_lib,
            entry_point_rva: pe.entry,
            has_certificate_table,
            sections,
            imports,
        }),
        gaps,
    }
}

fn failure(gap: String) -> PeOutcome {
    PeOutcome {
        read_status: ReadStatus::ParserError,
        info: None,
        gaps: vec![gap],
    }
}

/// Mensagens de erro vêm da entrada; limite o tamanho antes de publicar no relatório.
fn truncate(message: &str) -> String {
    message.chars().take(200).collect()
}
