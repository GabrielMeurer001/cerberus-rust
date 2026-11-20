//! Catálogo do Studio lido dos arquivos reais (ADR-019, Fundação): modelos instalados e
//! ferramentas do manifesto embutido. Só leitura.

#[derive(serde::Serialize)]
pub struct StudioCatalog {
    documents: Vec<cerberus::studio::Document>,
    errors: Vec<String>,
}

#[tauri::command]
pub async fn studio_catalog() -> Result<StudioCatalog, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let root = cerberus::models::default_root()?;
        let (documents, errors) = cerberus::studio::catalog(
            &root,
            &cerberus::tools::manifest(),
            cerberus::tools::MANIFEST,
        );
        Ok(StudioCatalog { documents, errors })
    })
    .await
    .map_err(|e| e.to_string())?
}
