//! Motor de lista de hashes: SHA-256 exato contra listas locais versionadas.
//!
//! Formato de uma lista (JSON):
//! `{"name": "minha-lista", "version": "2026-11-18", "entries": [{"sha256": "<64 hex>",
//! "verdict": "known_malicious" | "known_benign", "note": "opcional"}]}`
//!
//! O hash do arquivo selecionado vem do núcleo. O de objetos internos vem do worker contido
//! (ADR-009); um worker comprometido poderia forjá-lo, risco aceito e registrado no ADR-004.

use std::collections::HashMap;

use serde::Deserialize;

use crate::domain::contract::{Evidence, EvidenceCategory, Indicator, Subject};

/// Identificador do motor no relatório e no plano mínimo da política.
pub const ENGINE: &str = "hash-list";
const MAX_LABEL_CHARS: usize = 128;
const MAX_NOTE_CHARS: usize = 512;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListFile {
    name: String,
    version: String,
    entries: Vec<EntryFile>,
}

/// Vereditos aceitos numa lista de hashes; padrões de regra não cabem aqui.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Verdict {
    KnownMalicious,
    KnownBenign,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryFile {
    sha256: String,
    verdict: Verdict,
    #[serde(default)]
    note: String,
}

struct List {
    name: String,
    version: String,
    entries: HashMap<String, (Verdict, String)>,
}

/// Listas carregadas e validadas.
#[derive(Default)]
pub struct HashIndex {
    lists: Vec<List>,
}

fn valid_label(value: &str) -> bool {
    !value.trim().is_empty()
        && value.chars().count() <= MAX_LABEL_CHARS
        && !value
            .chars()
            .any(|c| c.is_control() || c == ':' || c == '@')
}

impl HashIndex {
    /// Valida cada fonte `(rótulo para mensagens, bytes)`. Qualquer erro recusa todas: lista
    /// parcial daria cobertura falsa.
    pub fn from_sources(sources: &[(String, Vec<u8>)]) -> Result<Self, String> {
        let mut lists = Vec::with_capacity(sources.len());
        for (label, bytes) in sources {
            let file: ListFile = serde_json::from_slice(bytes)
                .map_err(|e| format!("lista de hashes {label}: JSON inválido: {e}"))?;
            if !valid_label(&file.name) || !valid_label(&file.version) {
                return Err(format!(
                    "lista de hashes {label}: name e version precisam de 1 a {MAX_LABEL_CHARS} caracteres, sem ':' nem '@'"
                ));
            }
            let mut entries = HashMap::with_capacity(file.entries.len());
            for (i, e) in file.entries.into_iter().enumerate() {
                let sha = e.sha256.to_ascii_lowercase();
                if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "lista de hashes {label}: entrada {i} não é SHA-256 hexadecimal"
                    ));
                }
                let note: String = e
                    .note
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(MAX_NOTE_CHARS)
                    .collect();
                if let Some((previous, _)) = entries.insert(sha, (e.verdict, note))
                    && previous != e.verdict
                {
                    return Err(format!(
                        "lista de hashes {label}: entrada {i} repete um hash com veredito diferente"
                    ));
                }
            }
            lists.push(List {
                name: file.name,
                version: file.version,
                entries,
            });
        }
        Ok(Self { lists })
    }

    pub fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }

    /// Um identificador por lista, no formato `hash-list:<nome>@<versão>`.
    pub fn engine_ids(&self) -> Vec<String> {
        self.lists
            .iter()
            .map(|l| format!("{ENGINE}:{}@{}", l.name, l.version))
            .collect()
    }

    /// Evidências para os objetos cujo SHA-256 consta em alguma lista.
    pub fn apply(&self, subjects: &[Subject]) -> Vec<Evidence> {
        let mut found = Vec::new();
        for s in subjects {
            let Some(sha) = s.sha256.as_deref() else {
                continue;
            };
            let sha = sha.to_ascii_lowercase();
            for (i, list) in self.lists.iter().enumerate() {
                let Some((verdict, note)) = list.entries.get(&sha) else {
                    continue;
                };
                let (indicator, verdict) = match verdict {
                    Verdict::KnownMalicious => (Indicator::KnownMalicious, "conhecido malicioso"),
                    Verdict::KnownBenign => (Indicator::KnownBenign, "conhecido benigno"),
                };
                let note = if note.is_empty() {
                    String::new()
                } else {
                    format!(" ({note})")
                };
                found.push(Evidence {
                    evidence_id: format!("e-{}-hash-{i}", s.subject_id),
                    subject_id: s.subject_id.clone(),
                    origin: format!("{ENGINE}:{}", list.name),
                    origin_version: list.version.clone(),
                    category: EvidenceCategory::Observation,
                    description: format!(
                        "SHA-256 consta como {verdict} na lista {}@{}{note}",
                        list.name, list.version
                    ),
                    indicator: Some(indicator),
                });
            }
        }
        found
    }
}
