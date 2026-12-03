//! Catálogo do Studio em leitura (etapa Fundação, ADR-019): monta documentos `studio-v1` a partir
//! dos arquivos reais (manifestos de modelo, relatório G1 e manifesto de ferramentas), sem Python,
//! sem gravar nada e sem tocar nos modelos ativos. Cada documento fixa o SHA-256 do arquivo de
//! origem (`pin`): o Studio mostra o que está no disco, não uma cópia que possa divergir.

use std::path::Path;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::domain::policy::VALIDATED_ML;
use crate::tools::ToolSpec;

/// Documento `studio-v1` já montado (JSON), para quem consome o catálogo sem depender do serde_json.
pub type Document = Value;

/// Maior arquivo de manifesto ou relatório lido para o catálogo.
const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Identificador no padrão do schema (`^[a-z][a-z0-9._-]{0,63}$`); `None` se não der para formar.
fn studio_id(raw: &str) -> Option<String> {
    let id: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    id.starts_with(|c: char| c.is_ascii_lowercase())
        .then_some(id)
}

fn text(raw: &str) -> String {
    let clean: String = raw.chars().filter(|c| !c.is_control()).take(256).collect();
    if clean.trim().is_empty() {
        "não declarado".into()
    } else {
        clean
    }
}

fn pin(id: &str, sha256: &str) -> Value {
    json!({ "id": id, "revision": 1, "sha256": sha256 })
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let len = std::fs::metadata(path)
        .map_err(|e| format!("{}: {}", path.display(), e.kind()))?
        .len();
    if len > MAX_SOURCE_BYTES {
        return Err(format!(
            "{}: acima de {MAX_SOURCE_BYTES} bytes",
            path.display()
        ));
    }
    std::fs::read(path).map_err(|e| format!("{}: {}", path.display(), e.kind()))
}

/// Documento `model` de uma pasta com `manifest.json` (e `g1_report.json`, se houver).
pub fn model_document(dir: &Path) -> Result<Value, String> {
    let manifest_path = dir.join("manifest.json");
    let bytes = read_bounded(&manifest_path)?;
    let m: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let field = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or_default();
    if field("format") != "cerberus-lgbm/1" {
        return Err(format!(
            "{}: formato não suportado",
            manifest_path.display()
        ));
    }
    let booster = field("booster_sha256").to_ascii_lowercase();
    if booster.len() != 64 || !booster.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{}: booster_sha256 inválido",
            manifest_path.display()
        ));
    }
    let id = studio_id(field("name"))
        .ok_or_else(|| format!("{}: nome inválido", manifest_path.display()))?;
    let domain = if field("domain").is_empty() {
        "pe64"
    } else {
        field("domain")
    };
    // Mesmo identificador do motor no relatório: `lightgbm:<nome>@<12 hex>`.
    let engine = format!("lightgbm:{}@{}", field("name"), &booster[..12]);
    let effect = if VALIDATED_ML.contains(&engine.as_str()) {
        "decide até suspeito em DLL .NET"
    } else {
        "shadow"
    };
    let calibration = m
        .get("calibration")
        .and_then(|c| c.get("method"))
        .and_then(Value::as_str)
        .unwrap_or("raw");
    let mut spec = json!({
        "format": "cerberus-lgbm/1",
        "manifest": pin(&id, &sha256_hex(&bytes)),
        "booster_sha256": booster,
        "feature_schema": text(field("feature_schema_version")),
        "domain": text(domain),
        "source": text(&dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()),
        "license": "não declarada no manifesto do modelo",
        "training_scope": text(field("training_scope")),
        "calibration": text(calibration),
    });
    if let Ok(report) = read_bounded(&dir.join("g1_report.json")) {
        spec["lab_result"] = pin(&format!("{id}.g1"), &sha256_hex(&report));
    }
    Ok(json!({
        "kind": "model",
        "schema_version": 1,
        "id": id,
        "revision": 1,
        "presentation": {
            "name": text(field("name")),
            "description": text(&format!("domínio {domain} · {effect}")),
        },
        "spec": spec,
    }))
}

/// Documento `tool` de uma entrada do manifesto de ferramentas (`manifest_sha256` do texto).
pub fn tool_document(spec: &ToolSpec, manifest_sha256: &str) -> Result<Value, String> {
    let id = studio_id(&spec.tool_id)
        .ok_or_else(|| format!("ferramenta {}: id inválido", spec.tool_id))?;
    let schema = studio_id(&spec.schema_version)
        .ok_or_else(|| format!("ferramenta {}: esquema de saída inválido", spec.tool_id))?;
    let adapter = studio_id(spec.adapter()).unwrap_or_else(|| id.clone());
    Ok(json!({
        "kind": "tool",
        "schema_version": 1,
        "id": id,
        "revision": 1,
        "presentation": {
            "name": text(&spec.name),
            "description": text(&format!("versão {} · shadow", spec.version)),
        },
        "spec": {
            "adapter": pin(&adapter, manifest_sha256),
            "binary_sha256": spec.exe_sha256.to_ascii_lowercase(),
            "source": text(&spec.source_url),
            "license": text(&spec.license),
            "formats": spec.supported_formats,
            "output_schema": pin(&schema, manifest_sha256),
            "capabilities": ["private_input", "bounded_stdout"],
            "timeout_ms": spec.timeout_ms,
            "max_output_bytes": spec.max_output_bytes,
        },
    }))
}

/// Catálogo inteiro: modelos de cada subpasta de `models_root` e as ferramentas do manifesto.
/// Pasta sem `manifest.json` é ignorada; manifesto inválido vira erro listado, sem derrubar o resto.
pub fn catalog(
    models_root: &Path,
    tools: &[ToolSpec],
    tools_manifest: &str,
) -> (Vec<Value>, Vec<String>) {
    let mut docs = Vec::new();
    let mut errors = Vec::new();
    let mut dirs: Vec<_> = std::fs::read_dir(models_root)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join("manifest.json").is_file())
        .collect();
    dirs.sort();
    for dir in dirs {
        match model_document(&dir) {
            Ok(doc) => docs.push(doc),
            Err(e) => errors.push(e),
        }
    }
    let manifest_sha = sha256_hex(tools_manifest.as_bytes());
    for spec in tools {
        match tool_document(spec, &manifest_sha) {
            Ok(doc) => docs.push(doc),
            Err(e) => errors.push(e),
        }
    }
    (docs, errors)
}
