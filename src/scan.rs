//! Varredura sequencial de arquivos selecionados. Lê bytes como dados inertes; nunca executa.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::TOOL_VERSION;
use crate::domain::budget::{Budget, Collected, Expansion};
use crate::domain::contract::{Format, ReadStatus, SCHEMA_VERSION, ScanReport, Subject};
use crate::domain::policy::{POLICY_VERSION, assess};
use crate::parsers::{analyze_object, classify_format};
use crate::worker::analyze_in_worker;

/// Onde os bytes não confiáveis são interpretados.
#[derive(Debug, Clone)]
pub enum Isolation {
    /// No próprio processo: só para testes de parser e fixtures próprias.
    InProcess,
    /// Em `<exe> worker`, sob Job Object e prazo (padrão da CLI).
    Worker(PathBuf),
}

pub fn scan_paths(paths: &[&Path], budget: Budget) -> ScanReport {
    scan_paths_with(paths, budget, &Isolation::InProcess)
}

pub fn scan_paths_with(paths: &[&Path], budget: Budget, isolation: &Isolation) -> ScanReport {
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let clock = Instant::now();
    let mut out = Collected::default();
    for (index, path) in paths.iter().enumerate() {
        scan_file(path, &format!("s{index}"), &budget, isolation, &mut out);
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

fn scan_file(
    path: &Path,
    subject_id: &str,
    budget: &Budget,
    isolation: &Isolation,
    out: &mut Collected,
) {
    let mut subject = Subject::new(subject_id, None, path.display().to_string());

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
        Some(bytes) => match isolation {
            Isolation::InProcess => {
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
            Isolation::Worker(exe) => analyze_in_worker(exe, subject, &name, &bytes, budget, out),
        },
        None => {
            classify_format(&mut subject, &name, &prefix, out);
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
