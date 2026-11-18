//! Varredura sequencial de arquivos selecionados. Lê bytes como dados inertes; nunca executa.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::contract::{
    Evidence, EvidenceCategory, Format, ReadStatus, SCHEMA_VERSION, ScanReport, Subject,
};
use crate::pe::{self, PeBudget};
use crate::policy::{POLICY_VERSION, assess};

pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Maior arquivo lido por inteiro. Acima disso o objeto fica `budget_exceeded`.
    pub max_file_bytes: u64,
    /// Maior arquivo mantido em memória para análise estrutural. Acima disso só há hash e formato.
    pub max_parse_bytes: u64,
    pub max_imports: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_file_bytes: 512 * 1024 * 1024,
            max_parse_bytes: 64 * 1024 * 1024,
            max_imports: 10_000,
        }
    }
}

pub fn detect_format(prefix: &[u8]) -> Format {
    match prefix {
        [b'M', b'Z', ..] => Format::Pe,
        [b'P', b'K', 3, 4, ..] | [b'P', b'K', 5, 6, ..] => Format::Zip,
        _ => Format::Unknown,
    }
}

fn expected_format_for_extension(path: &Path) -> Option<Format> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    Some(match ext.as_str() {
        "exe" | "dll" | "sys" | "scr" | "ocx" | "cpl" => Format::Pe,
        "zip" | "jar" | "apk" | "nupkg" => Format::Zip,
        _ => Format::Unknown,
    })
}

pub fn scan_paths(paths: &[&Path], budget: Budget) -> ScanReport {
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let clock = Instant::now();
    let mut subjects = Vec::new();
    let mut evidence = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        let (subject, mut found) = scan_file(path, &format!("s{index}"), budget);
        subjects.push(subject);
        evidence.append(&mut found);
    }
    // Nenhum motor de detecção existe na F1; a política decide com base em leitura e cobertura.
    let findings = subjects.iter().map(|s| assess(s, &[], &evidence)).collect();
    ScanReport {
        schema_version: SCHEMA_VERSION.to_string(),
        scan_id: format!("scan-{started}"),
        tool_version: TOOL_VERSION.to_string(),
        policy_version: POLICY_VERSION.to_string(),
        started_unix_ms: started,
        duration_ms: clock.elapsed().as_millis() as u64,
        subjects,
        evidence,
        findings,
    }
}

fn scan_file(path: &Path, subject_id: &str, budget: Budget) -> (Subject, Vec<Evidence>) {
    let mut subject = Subject {
        subject_id: subject_id.to_string(),
        parent_id: None,
        locator: path.display().to_string(),
        size: None,
        sha256: None,
        format: Format::Unknown,
        read_status: ReadStatus::IoError,
        bytes_read: 0,
        gaps: Vec::new(),
        pe: None,
    };

    let opened = File::open(path).and_then(|f| f.metadata().map(|m| (f, m)));
    let (mut file, meta) = match opened {
        Ok(pair) if pair.1.is_file() => pair,
        Ok(_) => {
            subject.gaps.push("não é um arquivo regular".to_string());
            return (subject, Vec::new());
        }
        Err(e) => {
            subject.gaps.push(format!("falha ao abrir: {}", e.kind()));
            return (subject, Vec::new());
        }
    };
    subject.size = Some(meta.len());
    if meta.len() > budget.max_file_bytes {
        subject.read_status = ReadStatus::BudgetExceeded;
        subject.gaps.push(format!(
            "tamanho {} acima do orçamento de {} bytes; conteúdo não lido",
            meta.len(),
            budget.max_file_bytes
        ));
        return (subject, Vec::new());
    }

    let mut hasher = Sha256::new();
    let mut prefix = Vec::with_capacity(8);
    // Conteúdo mantido para o parser; descartado se passar do orçamento de parsing.
    let mut kept = (meta.len() <= budget.max_parse_bytes).then(Vec::new);
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if prefix.len() < 8 {
                    let take = (8 - prefix.len()).min(n);
                    prefix.extend_from_slice(&buf[..take]);
                }
                hasher.update(&buf[..n]);
                if let Some(k) = &mut kept {
                    if (k.len() + n) as u64 <= budget.max_parse_bytes {
                        k.extend_from_slice(&buf[..n]);
                    } else {
                        kept = None;
                    }
                }
                subject.bytes_read = subject.bytes_read.saturating_add(n as u64);
                // O arquivo pode crescer durante a leitura; o orçamento vale para o que foi lido.
                if subject.bytes_read > budget.max_file_bytes {
                    subject.read_status = ReadStatus::BudgetExceeded;
                    subject
                        .gaps
                        .push("arquivo cresceu além do orçamento durante a leitura".into());
                    return (subject, Vec::new());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                subject.gaps.push(format!("falha de leitura: {}", e.kind()));
                return (subject, Vec::new());
            }
        }
    }
    subject.sha256 = Some(format!("{:x}", hasher.finalize()));
    subject.format = detect_format(&prefix);

    let mut evidence = Vec::new();
    if let Some(expected) = expected_format_for_extension(path)
        && expected != subject.format
    {
        evidence.push(Evidence {
            evidence_id: format!("e-{subject_id}-ext"),
            subject_id: subject_id.to_string(),
            origin: "format-detector".to_string(),
            origin_version: TOOL_VERSION.to_string(),
            category: EvidenceCategory::Observation,
            description: format!(
                "extensão sugere {expected:?}, conteúdo identificado como {:?}",
                subject.format
            ),
        });
    }

    subject.read_status = match subject.format {
        Format::Unknown => {
            subject.gaps.push("formato não suportado".to_string());
            ReadStatus::Unsupported
        }
        Format::Pe => match kept {
            Some(bytes) => {
                let outcome = pe::analyze(
                    &bytes,
                    PeBudget {
                        max_imports: budget.max_imports,
                    },
                );
                subject.gaps.extend(outcome.gaps);
                subject.pe = outcome.info;
                outcome.read_status
            }
            None => {
                subject.gaps.push(format!(
                    "estrutura PE não analisada: acima do orçamento de parsing de {} bytes",
                    budget.max_parse_bytes
                ));
                ReadStatus::Partial
            }
        },
        // Identificado por magic bytes; a estrutura interna ainda não é lida (PR3).
        Format::Zip => {
            subject.gaps.push(format!(
                "estrutura {:?} ainda não analisada",
                subject.format
            ));
            ReadStatus::Partial
        }
    };
    (subject, evidence)
}
