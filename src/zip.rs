//! Enumeração de ZIP em memória. Nada é gravado em disco: nomes de entrada servem só para
//! apresentação, então caminhos absolutos ou com `..` não têm efeito.

use std::io::{Cursor, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};

use ::zip::{CompressionMethod, ZipArchive};

use crate::contract::{ReadStatus, Subject};
use crate::scan::{Budget, Collected, Expansion, analyze_object, new_subject};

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
    let mut archive = match catch_unwind(|| ZipArchive::new(Cursor::new(bytes))) {
        Ok(Ok(archive)) => archive,
        Ok(Err(e)) => {
            parent
                .gaps
                .push(format!("ZIP inválido: {}", truncate(&e.to_string())));
            return ReadStatus::ParserError;
        }
        Err(_) => {
            parent
                .gaps
                .push("parser ZIP abortou ao ler a entrada".to_string());
            return ReadStatus::ParserError;
        }
    };

    let total = archive.len();
    let mut incomplete = 0usize;
    // O parser descarta registros com nome repetido; um objeto oculto não pode passar por cobertura.
    // shortcut: só detecta, não enumera os ocultos; parser próprio do diretório central se for preciso.
    if let Some(declared) = declared_entries(bytes)
        && declared != total
    {
        parent.gaps.push(format!(
            "diretório central declara {declared} entradas, {total} enumeradas \
             (nomes repetidos ou registros ilegíveis ficaram sem exame)"
        ));
        incomplete += declared.abs_diff(total);
    }
    for i in 0..total {
        if expansion.entries >= budget.max_entries {
            parent.gaps.push(format!(
                "{} de {total} entradas não enumeradas: orçamento de {} entradas",
                total - i,
                budget.max_entries
            ));
            incomplete += total - i;
            break;
        }
        expansion.entries += 1;
        let child_id = format!("{}/{i}", parent.subject_id);

        // Metadados sem descomprimir.
        let meta = archive.by_index_raw(i).map(|e| {
            let name = e.name().map(|n| n.into_owned()).ok();
            (name, e.is_dir(), e.encrypted(), e.compression())
        });
        let (name, is_dir, encrypted, method) = match meta {
            Ok(m) => m,
            Err(e) => {
                let mut child = new_subject(
                    child_id,
                    Some(parent.subject_id.clone()),
                    format!("{}!/#{i}", parent.locator),
                );
                child.read_status = ReadStatus::ParserError;
                child
                    .gaps
                    .push(format!("entrada ilegível: {}", truncate(&e.to_string())));
                out.subjects.push(child);
                incomplete += 1;
                continue;
            }
        };
        if is_dir {
            continue;
        }
        let name = name.unwrap_or_else(|| format!("#{i}"));
        let mut child = new_subject(
            child_id,
            Some(parent.subject_id.clone()),
            format!("{}!/{name}", parent.locator),
        );

        let skip = if encrypted {
            Some((
                ReadStatus::Encrypted,
                "entrada cifrada; conteúdo não examinado".to_string(),
            ))
        } else if !matches!(
            method,
            CompressionMethod::Stored | CompressionMethod::Deflated
        ) {
            Some((
                ReadStatus::Unsupported,
                format!("método de compressão {method} não suportado; conteúdo não examinado"),
            ))
        } else {
            None
        };
        if let Some((status, gap)) = skip {
            child.read_status = status;
            child.gaps.push(gap);
            out.subjects.push(child);
            incomplete += 1;
            continue;
        }

        // O tamanho declarado não é confiável: lê até o limite + 1 para detectar expansão excessiva.
        let remaining = budget
            .max_expanded_bytes
            .saturating_sub(expansion.expanded_bytes);
        let limit = budget.max_parse_bytes.min(remaining);
        let read = catch_unwind(AssertUnwindSafe(|| -> std::io::Result<Vec<u8>> {
            let entry = archive.by_index(i).map_err(std::io::Error::other)?;
            let mut content = Vec::new();
            entry
                .take(limit.saturating_add(1))
                .read_to_end(&mut content)?;
            Ok(content)
        }));
        let content = match read {
            Ok(Ok(content)) => content,
            Ok(Err(e)) => {
                child.read_status = ReadStatus::ParserError;
                child.gaps.push(format!(
                    "falha ao descomprimir: {}",
                    truncate(&e.to_string())
                ));
                out.subjects.push(child);
                incomplete += 1;
                continue;
            }
            Err(_) => {
                child.read_status = ReadStatus::ParserError;
                child.gaps.push("descompressão abortou".to_string());
                out.subjects.push(child);
                incomplete += 1;
                continue;
            }
        };
        let read_len = content.len() as u64;
        if read_len > limit {
            expansion.expanded_bytes = expansion.expanded_bytes.saturating_add(limit);
            child.read_status = ReadStatus::BudgetExceeded;
            child.bytes_read = limit;
            child.gaps.push(format!(
                "conteúdo expandido passa do orçamento de {limit} bytes; restante não examinado"
            ));
            out.subjects.push(child);
            incomplete += 1;
            continue;
        }
        expansion.expanded_bytes = expansion.expanded_bytes.saturating_add(read_len);
        child.size = Some(read_len);
        child.bytes_read = read_len;
        let status = analyze_object(child, &name, &content, depth + 1, budget, expansion, out);
        if !matches!(status, ReadStatus::Complete | ReadStatus::Unsupported) {
            incomplete += 1;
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

/// Total de entradas declarado no último registro EOCD. `None` quando ausente ou ZIP64
/// (0xFFFF), caso em que a conferência é pulada.
fn declared_entries(bytes: &[u8]) -> Option<usize> {
    // EOCD tem 22 bytes mais comentário de até 65535 bytes no fim do arquivo.
    let tail_start = bytes.len().saturating_sub(22 + 65_535);
    let tail = &bytes[tail_start..];
    let pos = tail.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let field = tail.get(pos + 10..pos + 12)?;
    let total = u16::from_le_bytes([field[0], field[1]]);
    (total != u16::MAX).then_some(usize::from(total))
}

/// Mensagens de erro vêm da entrada; limite o tamanho antes de publicar no relatório.
fn truncate(message: &str) -> String {
    message.chars().take(200).collect()
}
