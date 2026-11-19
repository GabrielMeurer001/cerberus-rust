//! Leitura estática de PE. Bytes são dados inertes: nada é carregado, mapeado como código ou executado.

use crate::domain::contract::{
    HIGH_ENTROPY_MILLI, IMAGE_SCN_MEM_EXECUTE, ImportedLibrary, Overlay, PeAnomaly, PeInfo,
    ReadStatus, SectionInfo,
};

use super::pe_features::entropy_h;
use super::run_guarded;

pub const PE_PARSER: &str = "goblin 0.10";

/// Seções menores que isto não entram na anomalia de entropia: poucos bytes dão entropia instável.
const MIN_ENTROPY_BYTES: usize = 512;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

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
    let parse = |b| {
        run_guarded("PE inválido", "parser PE abortou ao ler a entrada", || {
            goblin::pe::PE::parse(b)
        })
    };
    let patched;
    let pe = match parse(bytes) {
        Ok(pe) => pe,
        // Protetores deixam .pdata ou callbacks TLS fora do arquivo. O Cerberus não usa essas
        // tabelas, então elas não podem derrubar a leitura do resto do PE (EXP-09).
        Err(gap) => {
            patched = without_unused_directories(bytes);
            match patched.as_deref().map(parse) {
                Some(Ok(pe)) => pe,
                _ => return failure(gap),
            }
        }
    };

    let mut gaps = Vec::new();
    let mut anomalies = Vec::new();
    let mut flag = |a: PeAnomaly| {
        if !anomalies.contains(&a) {
            anomalies.push(a);
        }
    };
    let file_len = bytes.len() as u64;
    let mut sections = Vec::with_capacity(pe.sections.len());
    let mut last_raw_end = 0u64;
    let mut entry_inside = pe.entry == 0;
    for s in &pe.sections {
        let name = s.name().unwrap_or("<nome inválido>").to_string();
        let start = u64::from(s.pointer_to_raw_data);
        let end = start.checked_add(u64::from(s.size_of_raw_data));
        if end.is_none_or(|end| end > file_len) {
            gaps.push(format!("seção {name} declara dados além do fim do arquivo"));
            flag(PeAnomaly::SectionBeyondEof);
        }
        // Só os bytes que existem no arquivo; tamanho declarado não é confiável.
        let data = bytes
            .get(start.min(file_len) as usize..end.unwrap_or(file_len).min(file_len) as usize)
            .unwrap_or(&[]);
        if !data.is_empty() {
            last_raw_end = last_raw_end.max(start + data.len() as u64);
        }
        let entropy_milli = (!data.is_empty()).then(|| (entropy_h(data) * 1000.0).round() as u16);
        if entropy_milli.is_some_and(|e| e > HIGH_ENTROPY_MILLI) && data.len() >= MIN_ENTROPY_BYTES
        {
            flag(PeAnomaly::HighEntropySection);
        }
        if s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
            && s.characteristics & IMAGE_SCN_MEM_WRITE != 0
        {
            flag(PeAnomaly::WritableExecutableSection);
        }
        let span = s.virtual_size.max(s.size_of_raw_data);
        let entry = pe.entry as u64;
        let va = u64::from(s.virtual_address);
        entry_inside |= va <= entry && entry < va + u64::from(span);
        sections.push(SectionInfo {
            name,
            virtual_size: s.virtual_size,
            raw_size: s.size_of_raw_data,
            raw_offset: s.pointer_to_raw_data,
            characteristics: s.characteristics,
            entropy_milli,
        });
    }
    if !entry_inside {
        flag(PeAnomaly::EntryOutsideSections);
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
    let directories = header.optional_header.map(|oh| oh.data_directories);
    let certificate = directories
        .and_then(|dd| dd.get_certificate_table().copied())
        .filter(|dd| dd.size > 0);
    let is_dotnet = directories
        .and_then(|dd| dd.get_clr_runtime_header().copied())
        .is_some_and(|dd| dd.size > 0);

    // Overlay: bytes depois da última seção com dados. A tabela de certificados aponta por
    // offset de arquivo e costuma ocupar exatamente esse trecho em PE assinado.
    let overlay = (last_raw_end > 0 && file_len > last_raw_end).then(|| {
        let only_certificate = certificate.is_some_and(|c| {
            u64::from(c.virtual_address) == last_raw_end
                && u64::from(c.virtual_address) + u64::from(c.size) >= file_len
        });
        Overlay {
            offset: last_raw_end,
            size: file_len - last_raw_end,
            only_certificate,
        }
    });
    if overlay.as_ref().is_some_and(|o| !o.only_certificate) {
        flag(PeAnomaly::OverlayPresent);
    }

    let exports = pe
        .exports
        .iter()
        .filter_map(|e| e.name)
        .take(budget.max_imports)
        .map(str::to_string)
        .collect();
    let resource_types = pe.resource_data.as_ref().map_or(0, |r| {
        let dir = &r.image_resource_directory;
        u32::from(dir.number_of_named_entries) + u32::from(dir.number_of_id_entries)
    });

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
            has_certificate_table: certificate.is_some(),
            sections,
            imports,
            exports,
            exports_total: u32::try_from(pe.exports.len()).unwrap_or(u32::MAX),
            overlay,
            is_dotnet,
            has_rich_header: header.rich_header.is_some(),
            resource_types,
            anomalies,
        }),
        gaps,
    }
}

/// Cópia com os diretórios de exceções (3) e TLS (9) zerados; o resto segue em modo estrito.
/// `with_parse_tls_data(false)` do goblin 0.10 não é respeitado, daí a cópia.
fn without_unused_directories(bytes: &[u8]) -> Option<Vec<u8>> {
    let lfanew = u32::from_le_bytes(bytes.get(0x3C..0x40)?.try_into().ok()?) as usize;
    let opt = lfanew.checked_add(24)?;
    let magic = u16::from_le_bytes(bytes.get(opt..opt + 2)?.try_into().ok()?);
    let dirs = opt + if magic == 0x20B { 112 } else { 96 };
    bytes.get(dirs..dirs + 10 * 8)?;
    let mut copy = bytes.to_vec();
    for index in [3, 9] {
        copy[dirs + index * 8..dirs + index * 8 + 8].fill(0);
    }
    Some(copy)
}

fn failure(gap: String) -> PeOutcome {
    PeOutcome {
        read_status: ReadStatus::ParserError,
        info: None,
        gaps: vec![gap],
    }
}
