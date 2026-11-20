//! Casos de uso do Knowledge (K1/K2): carregar a coleção oficial conferindo o manifesto, construir
//! o índice e responder. A coleção mora em `knowledge/oficial/` (Markdown + `manifesto.json`).

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::domain::knowledge::{Article, parse_article};

pub const MANIFEST_FORMAT: &str = "cerberus-knowledge/1";
const MAX_ARTICLE_BYTES: u64 = 256 * 1024;
const MAX_ARTICLES: usize = 1_000;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub id: String,
    pub arquivo: String,
    pub sha256: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub formato: String,
    pub artigos: Vec<ManifestEntry>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn read_article(path: &Path) -> Result<Vec<u8>, String> {
    let len = std::fs::metadata(path)
        .map_err(|e| format!("{}: {}", path.display(), e.kind()))?
        .len();
    if len > MAX_ARTICLE_BYTES {
        return Err(format!(
            "{}: acima de {MAX_ARTICLE_BYTES} bytes",
            path.display()
        ));
    }
    std::fs::read(path).map_err(|e| format!("{}: {}", path.display(), e.kind()))
}

/// Manifesto dos `.md` de `dir`, em ordem de nome. Recusa artigo inválido ou id repetido.
pub fn manifest_for(dir: &Path) -> Result<Manifest, String> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {}", dir.display(), e.kind()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "md"))
        .collect();
    files.sort();
    if files.len() > MAX_ARTICLES {
        return Err(format!("mais de {MAX_ARTICLES} artigos"));
    }
    let mut artigos: Vec<ManifestEntry> = Vec::new();
    for path in files {
        let bytes = read_article(&path)?;
        let text = String::from_utf8(bytes.clone())
            .map_err(|_| format!("{}: não é UTF-8", path.display()))?;
        let article = parse_article(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if artigos.iter().any(|a| a.id == article.id) {
            return Err(format!("id repetido: {}", article.id));
        }
        artigos.push(ManifestEntry {
            id: article.id,
            arquivo: path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            sha256: sha256_hex(&bytes),
        });
    }
    Ok(Manifest {
        formato: MANIFEST_FORMAT.into(),
        artigos,
    })
}

/// Coleção conferida contra `manifesto.json`: artigo alterado, ausente, a mais ou fora do
/// formato recusa a coleção inteira (KN-AC02). Devolve os artigos e o SHA-256 do manifesto.
pub fn load_collection(dir: &Path) -> Result<(Vec<Article>, String), String> {
    let raw = std::fs::read(dir.join("manifesto.json"))
        .map_err(|e| format!("manifesto da coleção: {}", e.kind()))?;
    let declared: Manifest =
        serde_json::from_slice(&raw).map_err(|e| format!("manifesto da coleção: {e}"))?;
    if declared.formato != MANIFEST_FORMAT {
        return Err(format!(
            "manifesto da coleção: formato {} não suportado",
            declared.formato
        ));
    }
    let actual = manifest_for(dir)?;
    if actual != declared {
        return Err(
            "a coleção não confere com o manifesto (artigo alterado, ausente ou a mais)".into(),
        );
    }
    let mut articles = Vec::new();
    for entry in &declared.artigos {
        let text = String::from_utf8(read_article(&dir.join(&entry.arquivo))?)
            .map_err(|_| format!("{}: não é UTF-8", entry.arquivo))?;
        articles.push(parse_article(&text)?);
    }
    Ok((articles, sha256_hex(&raw)))
}
