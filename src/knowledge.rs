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

/// Coleção oficial embutida no binário: o desktop e o pacote não dependem de arquivos soltos. A
/// lista acompanha `knowledge/oficial/` (o teste T-KN-01 confere que é a mesma).
pub const OFFICIAL_MANIFEST: &str = include_str!("../knowledge/oficial/manifesto.json");
pub const OFFICIAL: [(&str, &str); 7] = [
    (
        "kn-coverage-inconclusive.md",
        include_str!("../knowledge/oficial/kn-coverage-inconclusive.md"),
    ),
    (
        "kn-mods-fp.md",
        include_str!("../knowledge/oficial/kn-mods-fp.md"),
    ),
    (
        "kn-pe-imports.md",
        include_str!("../knowledge/oficial/kn-pe-imports.md"),
    ),
    (
        "kn-pup-adware.md",
        include_str!("../knowledge/oficial/kn-pup-adware.md"),
    ),
    (
        "kn-trojan-dropper.md",
        include_str!("../knowledge/oficial/kn-trojan-dropper.md"),
    ),
    (
        "kn-verify-hash.md",
        include_str!("../knowledge/oficial/kn-verify-hash.md"),
    ),
    (
        "kn-zip-containers.md",
        include_str!("../knowledge/oficial/kn-zip-containers.md"),
    ),
];

/// Manifesto de arquivos já em memória (`nome`, bytes), em ordem de nome.
fn manifest_of(mut files: Vec<(String, Vec<u8>)>) -> Result<Manifest, String> {
    files.sort();
    if files.len() > MAX_ARTICLES {
        return Err(format!("mais de {MAX_ARTICLES} artigos"));
    }
    let mut artigos: Vec<ManifestEntry> = Vec::new();
    for (name, bytes) in files {
        if bytes.len() as u64 > MAX_ARTICLE_BYTES {
            return Err(format!("{name}: acima de {MAX_ARTICLE_BYTES} bytes"));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| format!("{name}: não é UTF-8"))?;
        let article = parse_article(text).map_err(|e| format!("{name}: {e}"))?;
        if artigos.iter().any(|a| a.id == article.id) {
            return Err(format!("id repetido: {}", article.id));
        }
        artigos.push(ManifestEntry {
            id: article.id,
            arquivo: name,
            sha256: sha256_hex(&bytes),
        });
    }
    Ok(Manifest {
        formato: MANIFEST_FORMAT.into(),
        artigos,
    })
}

fn md_files(dir: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {}", dir.display(), e.kind()))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_some_and(|x| x == "md") {
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            out.push((name, read_article(&path)?));
        }
    }
    Ok(out)
}

/// Manifesto dos `.md` de `dir`, em ordem de nome. Recusa artigo inválido ou id repetido.
pub fn manifest_for(dir: &Path) -> Result<Manifest, String> {
    manifest_of(md_files(dir)?)
}

/// Confere os arquivos contra o manifesto declarado e devolve os artigos e o SHA-256 dele.
fn verified(raw: &[u8], files: Vec<(String, Vec<u8>)>) -> Result<(Vec<Article>, String), String> {
    let declared: Manifest =
        serde_json::from_slice(raw).map_err(|e| format!("manifesto da coleção: {e}"))?;
    if declared.formato != MANIFEST_FORMAT {
        return Err(format!(
            "manifesto da coleção: formato {} não suportado",
            declared.formato
        ));
    }
    if manifest_of(files.clone())? != declared {
        return Err(
            "a coleção não confere com o manifesto (artigo alterado, ausente ou a mais)".into(),
        );
    }
    let mut sorted = files;
    sorted.sort();
    let articles = sorted
        .iter()
        .map(|(_, b)| parse_article(std::str::from_utf8(b).map_err(|e| e.to_string())?))
        .collect::<Result<_, _>>()?;
    Ok((articles, sha256_hex(raw)))
}

/// Coleção conferida contra `manifesto.json`: artigo alterado, ausente, a mais ou fora do
/// formato recusa a coleção inteira (KN-AC02). Devolve os artigos e o SHA-256 do manifesto.
pub fn load_collection(dir: &Path) -> Result<(Vec<Article>, String), String> {
    let raw = std::fs::read(dir.join("manifesto.json"))
        .map_err(|e| format!("manifesto da coleção: {}", e.kind()))?;
    verified(&raw, md_files(dir)?)
}

/// A coleção oficial embutida, conferida pelo mesmo manifesto.
pub fn load_official() -> Result<(Vec<Article>, String), String> {
    let files = OFFICIAL
        .iter()
        .map(|(n, t)| (n.to_string(), t.as_bytes().to_vec()))
        .collect();
    verified(OFFICIAL_MANIFEST.as_bytes(), files)
}
