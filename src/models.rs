//! Modelos instalados pelo usuário (ADR-015): a release não leva modelos; quem quiser o ML copia
//! manifesto e booster verificados para `%LOCALAPPDATA%\Cerberus\models`. CLI e desktop carregam
//! dali pela mesma função. Nada aqui decide: a política continua em `domain::policy`.

use std::path::{Path, PathBuf};

use crate::engines::ml::Model;
use crate::scan::load_model;

const MANIFEST: &str = "manifest.json";

pub fn default_root() -> Result<PathBuf, String> {
    std::env::var_os("LOCALAPPDATA")
        .map(|base| PathBuf::from(base).join("Cerberus").join("models"))
        .ok_or_else(|| "LOCALAPPDATA indefinida; não há onde instalar modelos".to_string())
}

fn booster_file(manifest: &Path) -> Result<String, String> {
    #[derive(serde::Deserialize)]
    struct Pointer {
        booster_file: String,
    }
    let text = std::fs::read(manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    serde_json::from_slice::<Pointer>(&text)
        .map(|p| p.booster_file)
        .map_err(|e| format!("{}: {e}", manifest.display()))
}

/// Instala o modelo de `manifest` em `root/<pasta do manifesto>`. Valida (formato, esquema de
/// features, SHA-256 do booster) antes e depois de copiar, recusa domínio já instalado e nunca
/// sobrescreve uma instalação existente. Devolve a pasta instalada.
pub fn install(manifest: &Path, root: &Path) -> Result<PathBuf, String> {
    let model = load_model(manifest)?;
    let name = manifest
        .parent()
        .and_then(Path::file_name)
        .ok_or_else(|| format!("{}: manifesto precisa estar numa pasta", manifest.display()))?;
    let dest = root.join(name);
    if dest.exists() {
        return Err(format!("{} já está instalado", dest.display()));
    }
    if let Some(current) = installed(root)? {
        current.merge(model)?;
    }
    let booster = booster_file(manifest)?;
    let staged = root.join(format!("{}.parcial", name.to_string_lossy()));
    let _ = std::fs::remove_dir_all(&staged);
    std::fs::create_dir_all(&staged).map_err(|e| format!("{}: {e}", staged.display()))?;
    let source_dir = manifest.parent().unwrap_or(Path::new("."));
    let copied = std::fs::copy(manifest, staged.join(MANIFEST))
        .and_then(|_| std::fs::copy(source_dir.join(&booster), staged.join(&booster)))
        .map_err(|e| format!("cópia do modelo: {e}"))
        .and_then(|_| load_model(&staged.join(MANIFEST)))
        .and_then(|_| {
            std::fs::rename(&staged, &dest).map_err(|e| format!("{}: {e}", dest.display()))
        });
    if let Err(e) = copied {
        let _ = std::fs::remove_dir_all(&staged);
        return Err(e);
    }
    Ok(dest)
}

/// Junta todos os modelos instalados (um por domínio). `None` sem nenhum; erro se algum estiver
/// adulterado, porque carregar só parte esconderia a falha.
pub fn installed(root: &Path) -> Result<Option<Model>, String> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Ok(None);
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join(MANIFEST).is_file() && p.extension().is_none_or(|x| x != "parcial"))
        .collect();
    dirs.sort();
    let mut merged: Option<Model> = None;
    for dir in dirs {
        let model = load_model(&dir.join(MANIFEST))?;
        merged = Some(match merged {
            None => model,
            Some(m) => m.merge(model)?,
        });
    }
    Ok(merged)
}
