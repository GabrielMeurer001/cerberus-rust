//! Leitores estáticos e classificação de bytes inertes (sem acesso a disco).

pub mod capa;
pub mod die;
pub mod floss;
pub mod pe;
pub mod pe_features;
mod pe_ordinals;
pub mod rar;
pub mod sevenz;
pub mod zip;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::TOOL_VERSION;
use crate::domain::budget::{Budget, Collected, Expansion, FeatureVector, MAX_FEATURE_VECTORS};
use crate::domain::contract::{Evidence, EvidenceCategory, Format, ReadStatus, Subject};

pub fn detect_format(prefix: &[u8]) -> Format {
    match prefix {
        [b'M', b'Z', ..] => Format::Pe,
        [b'P', b'K', 3, 4, ..] | [b'P', b'K', 5, 6, ..] => Format::Zip,
        [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, ..] => Format::SevenZip,
        [b'R', b'a', b'r', b'!', 0x1A, 0x07, ..] => Format::Rar,
        _ => Format::Unknown,
    }
}

fn expected_format_for_extension(name: &str) -> Option<Format> {
    let ext = Path::new(name).extension()?.to_str()?.to_ascii_lowercase();
    Some(match ext.as_str() {
        "exe" | "dll" | "sys" | "scr" | "ocx" | "cpl" => Format::Pe,
        "zip" | "jar" | "apk" | "nupkg" => Format::Zip,
        "7z" => Format::SevenZip,
        "rar" => Format::Rar,
        _ => Format::Unknown,
    })
}

/// Identifica o formato pelo cabeçalho e registra evidência se a extensão divergir.
pub fn classify_format(subject: &mut Subject, name: &str, prefix: &[u8], out: &mut Collected) {
    subject.format = detect_format(prefix);
    let Some(expected) = expected_format_for_extension(name) else {
        return;
    };
    if expected != subject.format {
        out.evidence.push(Evidence {
            evidence_id: format!("e-{}-ext", subject.subject_id),
            subject_id: subject.subject_id.clone(),
            origin: "format-detector".to_string(),
            origin_version: TOOL_VERSION.to_string(),
            category: EvidenceCategory::Observation,
            description: format!(
                "extensão sugere {expected:?}, conteúdo identificado como {:?}",
                subject.format
            ),
            indicator: None,
        });
    }
}

/// Analisa um objeto já em memória (arquivo selecionado ou entrada de contêiner) e o registra
/// em `out`, seguido dos objetos internos. Retorna o status final de leitura do objeto.
pub fn analyze_object(
    mut subject: Subject,
    name: &str,
    bytes: &[u8],
    depth: u32,
    budget: &Budget,
    expansion: &mut Expansion,
    out: &mut Collected,
) -> ReadStatus {
    if subject.sha256.is_none() {
        subject.sha256 = Some(format!("{:x}", Sha256::digest(bytes)));
    }
    classify_format(&mut subject, name, bytes, out);
    let want_features = subject.format == Format::Pe
        && expansion.features
        && out.features.len() < MAX_FEATURE_VECTORS;
    std::thread::scope(|scope| {
        // O vetor só lê `bytes`: corre junto com o YARA e a leitura do PE (ML-03, latência).
        // Falha do extrator vira abstenção no núcleo, não lacuna de leitura.
        let features = want_features.then(|| {
            scope.spawn(move || {
                run_guarded("features", "extrator de features abortou", || {
                    pe_features::extract(bytes)
                })
            })
        });
        if let Some(scanner) = expansion.scanner.as_deref_mut() {
            scanner.scan(&mut subject, bytes, out);
        }

        let index = out.subjects.len();
        out.subjects.push(subject.clone());
        subject.read_status = match subject.format {
            Format::Unknown => {
                subject.gaps.push("formato não suportado".to_string());
                ReadStatus::Unsupported
            }
            Format::Pe => {
                let outcome = pe::analyze(
                    bytes,
                    pe::PeBudget {
                        max_imports: budget.max_imports,
                    },
                );
                subject.gaps.extend(outcome.gaps);
                subject.pe = outcome.info;
                if let Some(Ok(Ok(v))) = features.map(|h| h.join()) {
                    out.features.push(FeatureVector {
                        subject_id: subject.subject_id.clone(),
                        values: v.into_iter().map(|x| (!x.is_nan()).then_some(x)).collect(),
                    });
                }
                outcome.read_status
            }
            Format::Zip => zip::analyze(&mut subject, bytes, depth, budget, expansion, out),
            Format::SevenZip => sevenz::analyze(&mut subject, bytes, depth, budget, expansion, out),
            Format::Rar => rar::analyze(&mut subject, bytes, depth, budget, expansion, out),
        };
        let status = subject.read_status;
        out.subjects[index] = subject;
        status
    })
}

/// Registra uma entrada de contêiner: cria o filho, avisa nome repetido e analisa o conteúdo sob
/// o orçamento de expansão. `read(limite)` devolve até `limite` bytes ou a lacuna. Comum a ZIP, 7z
/// e RAR. Retorna `true` quando a entrada ficou incompleta.
#[allow(clippy::too_many_arguments)]
pub(crate) fn add_entry(
    parent: &Subject,
    index: usize,
    name: &str,
    (reader, kind): (&str, &str),
    seen: &mut std::collections::HashSet<String>,
    read: impl FnOnce(u64) -> Result<Vec<u8>, (ReadStatus, String)>,
    depth: u32,
    budget: &Budget,
    expansion: &mut Expansion,
    out: &mut Collected,
) -> bool {
    let mut child = Subject::new(
        format!("{}/{index}", parent.subject_id),
        Some(parent.subject_id.clone()),
        format!("{}!/{name}", parent.locator),
    );
    if !seen.insert(name.to_string()) {
        out.evidence.push(Evidence {
            evidence_id: format!("e-{}-dup", child.subject_id),
            subject_id: child.subject_id.clone(),
            origin: reader.to_string(),
            origin_version: TOOL_VERSION.to_string(),
            category: EvidenceCategory::Observation,
            description: format!(
                "nome de entrada repetido no {kind}: {name}; extratores podem entregar outro conteúdo"
            ),
            indicator: None,
        });
    }
    let remaining = budget
        .max_expanded_bytes
        .saturating_sub(expansion.expanded_bytes);
    let limit = budget.max_parse_bytes.min(remaining);
    match read(limit) {
        Ok(content) => {
            let len = content.len() as u64;
            expansion.expanded_bytes = expansion.expanded_bytes.saturating_add(len);
            child.size = Some(len);
            child.bytes_read = len;
            let status = analyze_object(child, name, &content, depth + 1, budget, expansion, out);
            !matches!(status, ReadStatus::Complete | ReadStatus::Unsupported)
        }
        Err((status, gap)) => {
            if status == ReadStatus::BudgetExceeded {
                expansion.expanded_bytes = expansion.expanded_bytes.saturating_add(limit);
                child.bytes_read = limit;
            }
            child.read_status = status;
            child.gaps.push(gap);
            out.subjects.push(child);
            true
        }
    }
}

/// Mensagens de erro vêm da entrada; limite o tamanho antes de publicar no relatório.
pub(crate) fn truncate_error(message: &str) -> String {
    message.chars().take(200).collect()
}

/// Isola pânico ou falha de parser externo, devolvendo uma lacuna textual segura.
pub(crate) fn run_guarded<T, E: std::fmt::Display>(
    label: &str,
    panic_msg: &str,
    f: impl FnOnce() -> Result<T, E>,
) -> Result<T, String> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(format!("{label}: {}", truncate_error(&e.to_string()))),
        Err(_) => Err(panic_msg.to_string()),
    }
}

/// Invariantes estruturais de uma árvore de objetos: topo sem pai, IDs únicos, cada filho sob um
/// pai já visto, contagem dentro do orçamento e evidências só de objetos conhecidos.
/// Usada pela validação da resposta do worker, pelos testes de propriedade e pelo fuzzing.
pub fn check_tree(out: &Collected, budget: &Budget) -> Result<(), String> {
    let Some(root) = out.subjects.first() else {
        return Err("nenhum objeto".into());
    };
    if root.parent_id.is_some() {
        return Err("objeto de topo com pai".into());
    }
    if out.subjects.len() > budget.max_entries.saturating_add(1) {
        return Err("objetos acima do orçamento de entradas".into());
    }
    let mut ids = std::collections::HashSet::new();
    for s in &out.subjects {
        if let Some(parent) = &s.parent_id
            && (!ids.contains(parent.as_str()) || !s.subject_id.starts_with(&format!("{parent}/")))
        {
            return Err(format!("{} fora da árvore", s.subject_id));
        }
        if !ids.insert(s.subject_id.as_str()) {
            return Err(format!("ID repetido: {}", s.subject_id));
        }
        if s.read_status != ReadStatus::Complete && s.gaps.is_empty() {
            return Err(format!("{} incompleto sem lacuna", s.subject_id));
        }
    }
    if let Some(e) = out
        .evidence
        .iter()
        .find(|e| !ids.contains(e.subject_id.as_str()))
    {
        return Err(format!(
            "evidência {} de objeto desconhecido",
            e.evidence_id
        ));
    }
    Ok(())
}

/// `check_tree` mais o que o parser local garante: hash em objeto completo e leitura dentro dos
/// orçamentos de parsing e expansão.
pub fn check_parser_invariants(out: &Collected, budget: &Budget) -> Result<(), String> {
    check_tree(out, budget)?;
    let mut expanded = 0u64;
    for s in out.subjects.iter().skip(1) {
        if s.read_status == ReadStatus::Complete && s.sha256.is_none() {
            return Err(format!("{} completo sem hash", s.subject_id));
        }
        if s.bytes_read > budget.max_parse_bytes {
            return Err(format!("{} leu além do orçamento de parsing", s.subject_id));
        }
        expanded = expanded.saturating_add(s.bytes_read);
    }
    if expanded > budget.max_expanded_bytes {
        return Err(format!("expansão {expanded} acima do orçamento"));
    }
    Ok(())
}
