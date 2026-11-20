//! T-STU-01: catálogo do Studio em leitura a partir dos arquivos reais (ADR-019, Fundação).

use std::path::Path;

use cerberus::studio::catalog;
use cerberus::tools::{MANIFEST, manifest};

#[test]
fn t_stu_01_catalogo_le_arquivos_reais_sem_gravar() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    // golden: o mesmo catálogo que o frontend valida contra o schema studio-v1
    // (frontend/tests/studio-catalog.test.ts). Regenerar com `cerberus studio catalog --models models`.
    let (docs, errors) = catalog(&root.join("models"), &manifest(), MANIFEST);
    assert!(errors.is_empty(), "T-STU-01/sem-erros: {errors:?}");
    let golden: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("frontend/tests/fixtures/studio-catalog.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        serde_json::Value::Array(docs.clone()),
        golden,
        "T-STU-01/golden"
    );
    // efeito-da-politica: só o booster validado aparece como decisor.
    let deciding: Vec<_> = docs
        .iter()
        .filter(|d| {
            d["presentation"]["description"]
                .as_str()
                .unwrap()
                .contains("decide")
        })
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        deciding,
        ["ember2024-dotnet-lgbm"],
        "T-STU-01/so-o-validado-decide"
    );

    // corrompido-vira-erro-listado: manifesto quebrado não derruba os outros nem é gravado.
    let dir = std::env::temp_dir().join(format!("cerberus-t-stu-01-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for (name, content) in [
        (
            "bom",
            std::fs::read(root.join("tests/fixtures/ml/modelo.json")).unwrap(),
        ),
        ("quebrado", b"{ nao e json".to_vec()),
        (
            "outro-formato",
            br#"{"format":"onnx/1","name":"x","booster_sha256":"00"}"#.to_vec(),
        ),
    ] {
        std::fs::create_dir_all(dir.join(name)).unwrap();
        std::fs::write(dir.join(name).join("manifest.json"), content).unwrap();
    }
    std::fs::create_dir_all(dir.join("sem-manifesto")).unwrap();
    let before: Vec<_> = walk(&dir);
    let (docs, errors) = catalog(&dir, &[], MANIFEST);
    assert_eq!(docs.len(), 1, "T-STU-01/um-valido");
    assert_eq!(errors.len(), 2, "T-STU-01/dois-erros: {errors:?}");
    assert_eq!(walk(&dir), before, "T-STU-01/nada-gravado");
    // pasta-ausente: catálogo vazio, sem pânico.
    let (docs, errors) = catalog(&dir.join("nao-existe"), &[], MANIFEST);
    assert!(
        docs.is_empty() && errors.is_empty(),
        "T-STU-01/pasta-ausente"
    );
}

fn walk(dir: &Path) -> Vec<(String, u64)> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .flat_map(|e| {
            let p = e.path();
            if p.is_dir() {
                walk(&p)
            } else {
                vec![(p.display().to_string(), p.metadata().unwrap().len())]
            }
        })
        .collect();
    out.sort();
    out
}
