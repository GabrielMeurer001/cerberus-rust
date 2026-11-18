//! Leitores estáticos e classificação de bytes inertes (sem acesso a disco).

pub mod pe;
pub mod zip;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::TOOL_VERSION;
use crate::domain::budget::{Budget, Collected, Expansion};
use crate::domain::contract::{Evidence, EvidenceCategory, Format, ReadStatus, Subject};

pub fn detect_format(prefix: &[u8]) -> Format {
    match prefix {
        [b'M', b'Z', ..] => Format::Pe,
        [b'P', b'K', 3, 4, ..] | [b'P', b'K', 5, 6, ..] => Format::Zip,
        _ => Format::Unknown,
    }
}

fn expected_format_for_extension(name: &str) -> Option<Format> {
    let ext = Path::new(name).extension()?.to_str()?.to_ascii_lowercase();
    Some(match ext.as_str() {
        "exe" | "dll" | "sys" | "scr" | "ocx" | "cpl" => Format::Pe,
        "zip" | "jar" | "apk" | "nupkg" => Format::Zip,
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
            outcome.read_status
        }
        Format::Zip => zip::analyze(&mut subject, bytes, depth, budget, expansion, out),
    };
    let status = subject.read_status;
    out.subjects[index] = subject;
    status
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
