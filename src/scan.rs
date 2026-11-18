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
use crate::zip;

pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Maior arquivo lido por inteiro. Acima disso o objeto fica `budget_exceeded`.
    pub max_file_bytes: u64,
    /// Maior objeto mantido em memória para análise estrutural. Acima disso só há hash e formato.
    pub max_parse_bytes: u64,
    pub max_imports: usize,
    /// Níveis de contêiner abertos abaixo do arquivo selecionado.
    pub max_depth: u32,
    /// Bytes descomprimidos somados por arquivo selecionado.
    pub max_expanded_bytes: u64,
    /// Entradas de contêiner enumeradas por arquivo selecionado.
    pub max_entries: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_file_bytes: 512 * 1024 * 1024,
            max_parse_bytes: 64 * 1024 * 1024,
            max_imports: 10_000,
            max_depth: 3,
            max_expanded_bytes: 256 * 1024 * 1024,
            max_entries: 10_000,
        }
    }
}

/// Orçamento já consumido ao expandir contêineres de um arquivo selecionado.
#[derive(Debug, Default)]
pub struct Expansion {
    pub expanded_bytes: u64,
    pub entries: usize,
}

/// Objetos e evidências acumulados; o pai sempre antecede os filhos.
#[derive(Debug, Default)]
pub struct Collected {
    pub subjects: Vec<Subject>,
    pub evidence: Vec<Evidence>,
}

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

fn extension_evidence(subject: &Subject, name: &str) -> Option<Evidence> {
    let expected = expected_format_for_extension(name)?;
    (expected != subject.format).then(|| Evidence {
        evidence_id: format!("e-{}-ext", subject.subject_id),
        subject_id: subject.subject_id.clone(),
        origin: "format-detector".to_string(),
        origin_version: TOOL_VERSION.to_string(),
        category: EvidenceCategory::Observation,
        description: format!(
            "extensão sugere {expected:?}, conteúdo identificado como {:?}",
            subject.format
        ),
    })
}

pub fn new_subject(subject_id: String, parent_id: Option<String>, locator: String) -> Subject {
    Subject {
        subject_id,
        parent_id,
        locator,
        size: None,
        sha256: None,
        format: Format::Unknown,
        read_status: ReadStatus::IoError,
        bytes_read: 0,
        gaps: Vec::new(),
        pe: None,
    }
}

pub fn scan_paths(paths: &[&Path], budget: Budget) -> ScanReport {
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let clock = Instant::now();
    let mut out = Collected::default();
    for (index, path) in paths.iter().enumerate() {
        scan_file(path, &format!("s{index}"), &budget, &mut out);
    }
    // Nenhum motor de detecção existe na F1; a política decide com base em leitura e cobertura.
    let findings = out
        .subjects
        .iter()
        .map(|s| assess(s, &[], &out.evidence))
        .collect();
    ScanReport {
        schema_version: SCHEMA_VERSION.to_string(),
        scan_id: format!("scan-{started}"),
        tool_version: TOOL_VERSION.to_string(),
        policy_version: POLICY_VERSION.to_string(),
        started_unix_ms: started,
        duration_ms: clock.elapsed().as_millis() as u64,
        subjects: out.subjects,
        evidence: out.evidence,
        findings,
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
    subject.format = detect_format(bytes);
    out.evidence.extend(extension_evidence(&subject, name));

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
                PeBudget {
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

fn scan_file(path: &Path, subject_id: &str, budget: &Budget, out: &mut Collected) {
    let mut subject = new_subject(subject_id.to_string(), None, path.display().to_string());

    let opened = File::open(path).and_then(|f| f.metadata().map(|m| (f, m)));
    let (mut file, meta) = match opened {
        Ok(pair) if pair.1.is_file() => pair,
        Ok(_) => {
            subject.gaps.push("não é um arquivo regular".to_string());
            return out.subjects.push(subject);
        }
        Err(e) => {
            subject.gaps.push(format!("falha ao abrir: {}", e.kind()));
            return out.subjects.push(subject);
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
        return out.subjects.push(subject);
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
                    return out.subjects.push(subject);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                subject.gaps.push(format!("falha de leitura: {}", e.kind()));
                return out.subjects.push(subject);
            }
        }
    }
    subject.sha256 = Some(format!("{:x}", hasher.finalize()));
    let name = path.to_string_lossy();

    match kept {
        Some(bytes) => {
            analyze_object(
                subject,
                &name,
                &bytes,
                0,
                budget,
                &mut Expansion::default(),
                out,
            );
        }
        None => {
            subject.format = detect_format(&prefix);
            out.evidence.extend(extension_evidence(&subject, &name));
            subject.read_status = if subject.format == Format::Unknown {
                subject.gaps.push("formato não suportado".to_string());
                ReadStatus::Unsupported
            } else {
                subject.gaps.push(format!(
                    "estrutura {:?} não analisada: acima do orçamento de parsing de {} bytes",
                    subject.format, budget.max_parse_bytes
                ));
                ReadStatus::Partial
            };
            out.subjects.push(subject);
        }
    }
}
