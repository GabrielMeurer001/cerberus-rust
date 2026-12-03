//! Motor de regras YARA-X. As regras (configuração local confiável) são compiladas no núcleo; o
//! casamento roda no worker contido, porque módulos como `pe` interpretam bytes não confiáveis.
//!
//! Veredito por regra: metadado `cerberus = "malicious"` gera `malicious_pattern`; qualquer outra
//! regra que casa gera `suspicious_pattern` (ADR-004).

use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::domain::budget::{Collected, ContentScanner};
use crate::domain::contract::{Evidence, EvidenceCategory, Indicator, Subject};

pub const ENGINE: &str = "yara-x";
/// Maior arquivo de regras aceito.
pub const MAX_RULES_BYTES: usize = 16 * 1024 * 1024;
/// Máximo de evidências por objeto; uma regra genérica não pode inundar o relatório.
const MAX_MATCHES_PER_OBJECT: usize = 64;

/// Conjunto de regras compilado, com identificador derivado do conteúdo das fontes.
pub struct RuleSet {
    rules: yara_x::Rules,
    id: String,
    /// Forma enviada ao worker; só existe no conjunto compilado pelo núcleo.
    serialized: Vec<u8>,
}

impl RuleSet {
    /// Compila cada fonte `(rótulo para mensagens, texto)` num namespace próprio. Qualquer erro
    /// recusa o conjunto inteiro.
    pub fn compile(sources: &[(String, String)]) -> Result<Self, String> {
        let mut compiler = yara_x::Compiler::new();
        let mut digest = Sha256::new();
        for (i, (label, source)) in sources.iter().enumerate() {
            if source.len() > MAX_RULES_BYTES {
                return Err(format!("regras {label}: acima de {MAX_RULES_BYTES} bytes"));
            }
            compiler.new_namespace(&format!("r{i}"));
            compiler
                .add_source(source.as_str())
                .map_err(|e| format!("regras {label}: {e}"))?;
            digest.update((source.len() as u64).to_le_bytes());
            digest.update(source.as_bytes());
        }
        let hash = format!("{:x}", digest.finalize());
        let rules = compiler.build();
        let serialized = rules
            .serialize()
            .map_err(|e| format!("regras não serializaram: {e}"))?;
        Ok(Self {
            rules,
            id: format!("{ENGINE}:regras@{}", &hash[..12]),
            serialized,
        })
    }

    /// Reconstrói o conjunto enviado pelo núcleo ao worker.
    pub fn deserialize(id: String, bytes: &[u8]) -> Result<Self, String> {
        let rules = yara_x::Rules::deserialize(bytes)
            .map_err(|e| format!("regras serializadas inválidas: {e}"))?;
        Ok(Self {
            rules,
            id,
            serialized: Vec::new(),
        })
    }

    /// Bytes enviados ao worker junto com o objeto.
    pub fn serialized(&self) -> &[u8] {
        &self.serialized
    }

    /// `yara-x:regras@<12 hex do SHA-256 das fontes>`.
    pub fn engine_id(&self) -> &str {
        &self.id
    }

    pub fn scanner(&self, timeout: Duration) -> RuleScanner<'_> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(timeout);
        RuleScanner {
            scanner,
            engine_id: self.id.clone(),
        }
    }
}

/// Aplica as regras a cada objeto lido e registra o motor em `scanned_by`.
pub struct RuleScanner<'r> {
    scanner: yara_x::Scanner<'r>,
    engine_id: String,
}

impl ContentScanner for RuleScanner<'_> {
    fn scan(&mut self, subject: &mut Subject, bytes: &[u8], out: &mut Collected) {
        let results = match self.scanner.scan(bytes) {
            Ok(results) => results,
            Err(e) => {
                // Sem `scanned_by`: o plano mínimo fica incompleto para este objeto.
                subject.gaps.push(format!("YARA-X não concluiu: {e}"));
                return;
            }
        };
        subject.scanned_by.push(self.engine_id.clone());
        for (n, rule) in results
            .matching_rules()
            .take(MAX_MATCHES_PER_OBJECT)
            .enumerate()
        {
            let meta_text = |wanted: &str| {
                rule.metadata().find_map(|(key, value)| match value {
                    yara_x::MetaValue::String(text) if key == wanted => Some(text),
                    _ => None,
                })
            };
            let (indicator, kind) = match meta_text("cerberus") {
                Some("malicious") => (Indicator::MaliciousPattern, "maliciosa"),
                Some("packing") => (Indicator::PackingPattern, "de empacotamento"),
                _ => (Indicator::SuspiciousPattern, "suspeita"),
            };
            // Metadados vêm das regras (configuração local); limitados antes de entrar no relatório.
            let about: String = meta_text("description")
                .map(|d| format!(": {}", d.chars().take(200).collect::<String>()))
                .unwrap_or_default();
            out.evidence.push(Evidence {
                evidence_id: format!("e-{}-yara-{n}", subject.subject_id),
                subject_id: subject.subject_id.clone(),
                origin: self.engine_id.clone(),
                origin_version: self.engine_id.rsplit('@').next().unwrap_or("").to_string(),
                category: EvidenceCategory::Observation,
                description: format!(
                    "regra {kind} {} casou{about} ({})",
                    rule.identifier(),
                    self.engine_id
                ),
                indicator: Some(indicator),
            });
        }
    }
}
