//! Leitor de 7z em memória via `sevenz-rust2` (Rust puro). Cada entrada passa pelo mesmo
//! orçamento do ZIP. Ao esgotar entradas ou expansão a leitura para em vez de pular, porque em
//! bloco sólido pular uma entrada ainda exige descomprimi-la.

use std::collections::HashSet;
use std::io::{Cursor, Read};

use sevenz_rust2::{ArchiveReader, Password};

use super::{add_entry, run_guarded, truncate_error};
use crate::domain::budget::{Budget, Collected, Expansion};
use crate::domain::contract::{ReadStatus, Subject};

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
    // Dicionário do LZMA limitado a um quarto da memória do worker: cabeçalho pode pedir GBs.
    let memory_kb = usize::try_from(budget.max_worker_memory / 4 / 1024).unwrap_or(usize::MAX);
    let opened = run_guarded("7z ilegível", "leitor de 7z entrou em pânico", || {
        ArchiveReader::new_with_memory_limit(Cursor::new(bytes), Password::empty(), memory_kb)
    });
    let mut reader = match opened {
        Ok(r) => r,
        Err(gap) => {
            let status = if gap.to_ascii_lowercase().contains("password") {
                ReadStatus::Encrypted
            } else {
                ReadStatus::ParserError
            };
            parent.gaps.push(gap);
            return status;
        }
    };
    let total = reader
        .archive()
        .files
        .iter()
        .filter(|f| !f.is_directory)
        .count();

    let mut seen = HashSet::new();
    let mut incomplete = 0usize;
    let mut visited = 0usize;
    let mut stopped: Option<String> = None;
    let parent_ref: &Subject = parent;
    let walked = run_guarded(
        "7z: falha ao descomprimir",
        "leitor de 7z entrou em pânico",
        || {
            reader.for_each_entries(|entry, data| {
                if entry.is_directory {
                    return Ok(true);
                }
                if expansion.entries >= budget.max_entries {
                    stopped = Some(format!("orçamento de {} entradas", budget.max_entries));
                    return Ok(false);
                }
                expansion.entries += 1;
                let index = visited;
                visited += 1;
                let mut too_big = false;
                let entry_incomplete = add_entry(
                    parent_ref,
                    index,
                    &entry.name,
                    ("7z-reader", "7z"),
                    &mut seen,
                    |limit| {
                        if entry.size > limit {
                            too_big = true;
                            return Err((
                                ReadStatus::BudgetExceeded,
                                format!(
                                    "entrada declara {} bytes, acima do limite de {limit}",
                                    entry.size
                                ),
                            ));
                        }
                        let mut content = Vec::with_capacity(entry.size as usize);
                        match data.take(limit.saturating_add(1)).read_to_end(&mut content) {
                            Ok(_) if content.len() as u64 > limit => {
                                too_big = true;
                                Err((
                                    ReadStatus::BudgetExceeded,
                                    format!(
                                        "entrada passou do limite de {limit} bytes ao descomprimir"
                                    ),
                                ))
                            }
                            Ok(_) => Ok(content),
                            Err(e) => Err((
                                ReadStatus::ParserError,
                                format!("7z: {}", truncate_error(&e.to_string())),
                            )),
                        }
                    },
                    depth,
                    budget,
                    expansion,
                    out,
                );
                incomplete += usize::from(entry_incomplete);
                if too_big {
                    stopped = Some("orçamento de expansão".to_string());
                    return Ok(false);
                }
                Ok(true)
            })
        },
    );
    if let Err(gap) = walked {
        parent.gaps.push(gap);
        incomplete += 1;
    }
    let unreached = total.saturating_sub(visited);
    if let Some(why) = stopped
        && unreached > 0
    {
        parent.gaps.push(format!(
            "{unreached} de {total} entradas não examinadas: {why}"
        ));
        incomplete += unreached;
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
