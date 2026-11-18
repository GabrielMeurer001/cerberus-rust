//! RAR 4/5: as entradas vêm do extrator da orquestração (UnRAR, ADR-013) e passam pelo mesmo
//! orçamento e pela mesma análise recursiva do ZIP. Sem extrator, o RAR fica como lacuna.

use std::collections::HashSet;

use super::add_entry;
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
    let total_left = budget
        .max_expanded_bytes
        .saturating_sub(expansion.expanded_bytes);
    let entries_left = budget.max_entries.saturating_sub(expansion.entries);
    let Some(extractor) = expansion.rar.as_deref_mut() else {
        parent
            .gaps
            .push("leitor de RAR indisponível nesta execução; conteúdo não extraído".into());
        return ReadStatus::Unsupported;
    };
    let (entries, declared) = match extractor.extract(
        bytes,
        entries_left,
        budget.max_parse_bytes.min(total_left),
        total_left,
    ) {
        Ok(found) => found,
        Err((status, gap)) => {
            parent.gaps.push(gap);
            return status;
        }
    };

    let mut seen = HashSet::new();
    let mut incomplete = 0usize;
    let examined = entries.len();
    for (index, entry) in entries.into_iter().enumerate() {
        expansion.entries += 1;
        let entry_incomplete = add_entry(
            parent,
            index,
            &entry.name,
            ("rar-reader", "RAR"),
            &mut seen,
            // O extrator já limitou o conteúdo; o limite pode ter caído com entradas anteriores.
            |limit| match entry.content {
                Ok(content) if content.len() as u64 > limit => Err((
                    ReadStatus::BudgetExceeded,
                    format!(
                        "entrada com {} bytes acima do limite de {limit}",
                        content.len()
                    ),
                )),
                other => other,
            },
            depth,
            budget,
            expansion,
            out,
        );
        incomplete += usize::from(entry_incomplete);
    }
    let unreached = declared.saturating_sub(examined);
    if unreached > 0 {
        parent.gaps.push(format!(
            "{unreached} de {declared} entradas não examinadas: orçamento de {} entradas",
            budget.max_entries
        ));
        incomplete += unreached;
    }
    if incomplete == 0 {
        ReadStatus::Complete
    } else {
        parent.gaps.push(format!(
            "{incomplete} de {declared} entradas com leitura incompleta; ver objetos filhos"
        ));
        ReadStatus::Partial
    }
}
