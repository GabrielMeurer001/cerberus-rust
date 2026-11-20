//! ML-03: pontua com o avaliador Rust uma matriz de vetores já mascarados (f32 little-endian,
//! linha a linha) e grava os scores em f64 little-endian, para comparar com o LightGBM.
//! Uso: cargo run --release --example ml_paridade -- <manifest.json> <vetores.f32> <scores.f64>

use std::path::Path;

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [manifest, vectors, out] = args.as_slice() else {
        return Err("uso: ml_paridade <manifest.json> <vetores.f32> <scores.f64>".into());
    };
    let manifest = Path::new(manifest);
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(manifest).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let booster = manifest.with_file_name(
        meta["booster_file"]
            .as_str()
            .ok_or("booster_file ausente")?,
    );
    let model = cerberus::engines::ml::Model::parse(
        &std::fs::read(manifest).map_err(|e| e.to_string())?,
        &std::fs::read(booster).map_err(|e| e.to_string())?,
    )?;
    let dim = cerberus::parsers::pe_features::DIM;
    let raw = std::fs::read(vectors).map_err(|e| e.to_string())?;
    if raw.len() % (dim * 4) != 0 {
        return Err(format!("arquivo de vetores não é múltiplo de {dim} f32"));
    }
    let mut scores = Vec::with_capacity(raw.len() / (dim * 4) * 8);
    for row in raw.chunks_exact(dim * 4) {
        let x: Vec<f32> = row
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| f32::from_le_bytes(*b))
            .collect();
        let p = model.score(&x).ok_or("vetor com dimensão errada")?;
        scores.extend_from_slice(&p.to_le_bytes());
    }
    std::fs::write(out, scores).map_err(|e| e.to_string())
}
