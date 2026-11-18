//! Leitura de ZIP em memória com parser próprio do diretório central. Cada registro vira um
//! objeto, inclusive nomes repetidos, que bibliotecas de extração costumam colapsar.
//! Nada é gravado em disco: nomes de entrada servem só para apresentação.

use std::collections::HashSet;
use std::io::Read;

use flate2::read::DeflateDecoder;

use crate::contract::{Evidence, EvidenceCategory, ReadStatus, Subject};
use crate::scan::{Budget, Collected, Expansion, TOOL_VERSION, analyze_object, new_subject};

const EOCD_SIG: &[u8] = b"PK\x05\x06";
const CENTRAL_SIG: &[u8] = b"PK\x01\x02";
const LOCAL_SIG: &[u8] = b"PK\x03\x04";
const FLAG_ENCRYPTED: u16 = 1;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATED: u16 = 8;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}
fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

struct CentralRecord {
    name: String,
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u32,
    local_offset: u32,
}

struct CentralDirectory {
    declared: usize,
    records: Vec<CentralRecord>,
    /// Registro a partir do qual o diretório deixou de ser legível.
    broken_at: Option<usize>,
}

/// Erro que impede enumerar o contêiner inteiro.
struct Unreadable(ReadStatus, String);

fn read_central_directory(bytes: &[u8]) -> Result<CentralDirectory, Unreadable> {
    let invalid = |why: &str| Unreadable(ReadStatus::ParserError, format!("ZIP inválido: {why}"));
    // EOCD: 22 bytes + comentário de até 65535 bytes no fim do arquivo.
    let tail_start = bytes.len().saturating_sub(22 + 65_535);
    let eocd = tail_start
        + bytes[tail_start..]
            .windows(4)
            .rposition(|w| w == EOCD_SIG)
            .ok_or_else(|| invalid("fim do diretório central ausente"))?;
    let field16 =
        |at| u16_at(bytes, eocd + at).ok_or_else(|| invalid("fim do diretório central truncado"));
    let field32 =
        |at| u32_at(bytes, eocd + at).ok_or_else(|| invalid("fim do diretório central truncado"));
    let (disk, cd_disk, total) = (field16(4)?, field16(6)?, field16(10)?);
    let cd_offset = field32(16)?;
    if disk != 0 || cd_disk != 0 {
        return Err(Unreadable(
            ReadStatus::Unsupported,
            "ZIP multivolume não suportado; entradas não enumeradas".to_string(),
        ));
    }
    if total == u16::MAX || cd_offset == u32::MAX {
        // shortcut: ZIP64 não é lido; implementar o registro EOCD64 quando o corpus mostrar uso.
        return Err(Unreadable(
            ReadStatus::Unsupported,
            "ZIP64 não suportado; entradas não enumeradas".to_string(),
        ));
    }

    let declared = usize::from(total);
    let mut records = Vec::with_capacity(declared);
    let mut at = cd_offset as usize;
    for i in 0..declared {
        let record = (|| {
            if bytes.get(at..at.checked_add(4)?)? != CENTRAL_SIG {
                return None;
            }
            let name_len = usize::from(u16_at(bytes, at + 28)?);
            let extra_len = usize::from(u16_at(bytes, at + 30)?);
            let comment_len = usize::from(u16_at(bytes, at + 32)?);
            let name_start = at.checked_add(46)?;
            let name = bytes.get(name_start..name_start.checked_add(name_len)?)?;
            let next = name_start
                .checked_add(name_len)?
                .checked_add(extra_len)?
                .checked_add(comment_len)?;
            // shortcut: nomes CP437 são lidos como UTF-8 com substituição; só afeta apresentação.
            let record = CentralRecord {
                name: String::from_utf8_lossy(name).into_owned(),
                flags: u16_at(bytes, at + 8)?,
                method: u16_at(bytes, at + 10)?,
                crc: u32_at(bytes, at + 16)?,
                compressed: u32_at(bytes, at + 20)?,
                local_offset: u32_at(bytes, at + 42)?,
            };
            Some((record, next))
        })();
        match record {
            Some((record, next)) => {
                records.push(record);
                at = next;
            }
            None => {
                return Ok(CentralDirectory {
                    declared,
                    records,
                    broken_at: Some(i),
                });
            }
        }
    }
    Ok(CentralDirectory {
        declared,
        records,
        broken_at: None,
    })
}

/// Fatia dos dados comprimidos de uma entrada, validada contra o cabeçalho local e o arquivo.
fn entry_data<'a>(bytes: &'a [u8], r: &CentralRecord) -> Option<&'a [u8]> {
    let at = r.local_offset as usize;
    if bytes.get(at..at.checked_add(4)?)? != LOCAL_SIG {
        return None;
    }
    let name_len = usize::from(u16_at(bytes, at + 26)?);
    let extra_len = usize::from(u16_at(bytes, at + 28)?);
    let start = at
        .checked_add(30)?
        .checked_add(name_len)?
        .checked_add(extra_len)?;
    bytes.get(start..start.checked_add(r.compressed as usize)?)
}

/// Enumera as entradas de `parent`, analisa cada uma em memória sob orçamento e devolve o
/// status do pai. Pai fica `partial` quando alguma entrada não pôde ser examinada por completo.
pub fn analyze(
    parent: &mut Subject,
    bytes: &[u8],
    depth: u32,
    budget: &Budget,
    expansion: &mut Expansion,
    out: &mut Collected,
) -> ReadStatus {
    if depth >= budget.max_depth {
        parent.gaps.push(format!(
            "profundidade máxima de contêiner ({}) atingida; entradas não enumeradas",
            budget.max_depth
        ));
        return ReadStatus::BudgetExceeded;
    }
    let directory = match read_central_directory(bytes) {
        Ok(d) => d,
        Err(Unreadable(status, gap)) => {
            parent.gaps.push(gap);
            return status;
        }
    };

    let total = directory.declared;
    let mut incomplete = 0usize;
    if let Some(i) = directory.broken_at {
        parent.gaps.push(format!(
            "registro {i} do diretório central ilegível; {} de {total} entradas sem exame",
            total - i
        ));
        incomplete += total - i;
    }

    let mut seen = HashSet::new();
    for (i, record) in directory.records.iter().enumerate() {
        if expansion.entries >= budget.max_entries {
            let left = directory.records.len() - i;
            parent.gaps.push(format!(
                "{left} de {total} entradas não enumeradas: orçamento de {} entradas",
                budget.max_entries
            ));
            incomplete += left;
            break;
        }
        expansion.entries += 1;
        if record.name.ends_with('/') && record.compressed == 0 {
            continue;
        }
        let mut child = new_subject(
            format!("{}/{i}", parent.subject_id),
            Some(parent.subject_id.clone()),
            format!("{}!/{}", parent.locator, record.name),
        );
        if !seen.insert(record.name.as_str()) {
            out.evidence.push(Evidence {
                evidence_id: format!("e-{}-dup", child.subject_id),
                subject_id: child.subject_id.clone(),
                origin: "zip-reader".to_string(),
                origin_version: TOOL_VERSION.to_string(),
                category: EvidenceCategory::Observation,
                description: format!(
                    "nome de entrada repetido no ZIP: {}; extratores podem entregar outro conteúdo",
                    record.name
                ),
            });
        }

        let remaining = budget
            .max_expanded_bytes
            .saturating_sub(expansion.expanded_bytes);
        let limit = budget.max_parse_bytes.min(remaining);
        let outcome: Result<Vec<u8>, (ReadStatus, String)> = (|| {
            if record.flags & FLAG_ENCRYPTED != 0 {
                return Err((
                    ReadStatus::Encrypted,
                    "entrada cifrada; conteúdo não examinado".to_string(),
                ));
            }
            let data = entry_data(bytes, record).ok_or((
                ReadStatus::ParserError,
                "cabeçalho local ou dados da entrada fora do arquivo".to_string(),
            ))?;
            // O tamanho declarado não é confiável: lê até o limite + 1 para detectar expansão.
            let mut content = Vec::new();
            match record.method {
                METHOD_STORED => content
                    .extend_from_slice(&data[..data.len().min((limit as usize).saturating_add(1))]),
                METHOD_DEFLATED => {
                    DeflateDecoder::new(data)
                        .take(limit.saturating_add(1))
                        .read_to_end(&mut content)
                        .map_err(|e| {
                            (
                                ReadStatus::ParserError,
                                format!("falha ao descomprimir: {e}"),
                            )
                        })?;
                }
                other => {
                    return Err((
                        ReadStatus::Unsupported,
                        format!(
                            "método de compressão {other} não suportado; conteúdo não examinado"
                        ),
                    ));
                }
            }
            if content.len() as u64 > limit {
                return Err((
                    ReadStatus::BudgetExceeded,
                    format!(
                        "conteúdo expandido passa do orçamento de {limit} bytes; restante não examinado"
                    ),
                ));
            }
            if crc32fast::hash(&content) != record.crc {
                return Err((
                    ReadStatus::ParserError,
                    "CRC da entrada não confere".to_string(),
                ));
            }
            Ok(content)
        })();

        match outcome {
            Ok(content) => {
                let len = content.len() as u64;
                expansion.expanded_bytes = expansion.expanded_bytes.saturating_add(len);
                child.size = Some(len);
                child.bytes_read = len;
                let status = analyze_object(
                    child,
                    &record.name,
                    &content,
                    depth + 1,
                    budget,
                    expansion,
                    out,
                );
                if !matches!(status, ReadStatus::Complete | ReadStatus::Unsupported) {
                    incomplete += 1;
                }
            }
            Err((status, gap)) => {
                if status == ReadStatus::BudgetExceeded {
                    expansion.expanded_bytes = expansion.expanded_bytes.saturating_add(limit);
                    child.bytes_read = limit;
                }
                child.read_status = status;
                child.gaps.push(gap);
                out.subjects.push(child);
                incomplete += 1;
            }
        }
    }

    if incomplete == 0 {
        ReadStatus::Complete
    } else {
        parent.gaps.push(format!(
            "{incomplete} de {total} entradas com leitura incompleta; ver objetos filhos"
        ));
        ReadStatus::Partial
    }
}
