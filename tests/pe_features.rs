//! Área FEAT — vetor de features EMBER v3 para o classificador (P1). Catálogo:
//! docs/06-Qualidade/Catalogo-de-Testes.md. Fixtures: PE mínimo sintético e o próprio binário
//! do Cerberus; a paridade com o extrator oficial roda sob demanda em PEs benignos locais.

mod common;

use cerberus::parsers::pe_features::{DIM, GROUPS, MISSING, extract};
use common::{minimal_pe64, own_binary};
use sha2::Digest;

fn is_missing(col: usize) -> bool {
    MISSING.iter().any(|&(s, e)| (s..e).contains(&col))
}

fn group_of(col: usize) -> &'static str {
    GROUPS
        .iter()
        .rev()
        .find(|(_, start)| col >= *start)
        .map_or("?", |(name, _)| name)
}

#[test]
fn t_feat_01_vetor_tem_layout_e_ausentes_declarados() {
    for (name, bytes) in [("pe64-minimo", minimal_pe64()), ("cerberus", own_binary())] {
        let v = extract(&bytes).unwrap_or_else(|e| panic!("T-FEAT-01/{name}: {e}"));
        assert_eq!(v.len(), DIM, "T-FEAT-01/{name}");
        for (col, x) in v.iter().enumerate() {
            assert_eq!(
                x.is_nan(),
                is_missing(col),
                "T-FEAT-01/{name}: coluna {col} ({}) = {x}",
                group_of(col)
            );
        }
        // general: tamanho, is_pe e "MZ" nos primeiros bytes.
        assert_eq!(v[0], bytes.len() as f32, "T-FEAT-01/{name}");
        assert_eq!((v[2], v[3], v[4]), (1.0, 77.0, 90.0), "T-FEAT-01/{name}");
    }
}

#[test]
fn t_feat_02_entrada_que_nao_e_pe_abstem() {
    let mut sem_pe = minimal_pe64();
    common::patch(&mut sem_pe, b"PE\0\0", b"XX\0\0");
    let cases: [(&str, Vec<u8>); 4] = [
        ("vazio", Vec::new()),
        ("texto", b"nao sou um executavel".to_vec()),
        ("mz-truncado", b"MZ".to_vec()),
        ("sem-assinatura-pe", sem_pe),
    ];
    for (name, bytes) in cases {
        assert!(extract(&bytes).is_err(), "T-FEAT-02/{name}: deveria abster");
    }
}

#[test]
fn t_feat_03_extracao_deterministica() {
    let bytes = own_binary();
    let a = extract(&bytes).expect("T-FEAT-03");
    let b = extract(&bytes).expect("T-FEAT-03");
    assert!(
        a.iter().zip(&b).all(|(x, y)| x.to_bits() == y.to_bits()),
        "T-FEAT-03: duas extrações diferem"
    );
}

/// T-FEAT-04: paridade com o thrember. Gere o JSONL com `tools/ml/paridade_features.py` e rode
/// `CERBERUS_PARIDADE=<jsonl> cargo test --test pe_features -- --ignored --nocapture`.
#[test]
#[ignore = "precisa do JSONL do oráculo (tools/ml/paridade_features.py)"]
fn t_feat_04_paridade_com_thrember() {
    let path = std::env::var("CERBERUS_PARIDADE").expect("T-FEAT-04: defina CERBERUS_PARIDADE");
    let text = std::fs::read_to_string(&path).expect("T-FEAT-04: JSONL ilegível");
    let mut files = 0;
    let mut stale = 0;
    let mut bad_files = Vec::new();
    let mut by_group: std::collections::BTreeMap<&str, usize> = Default::default();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line).expect("T-FEAT-04: linha inválida");
        let file = row["path"].as_str().unwrap_or_default().to_string();
        let expected: Vec<f64> = row["vector"]
            .as_array()
            .expect("T-FEAT-04: sem vector")
            .iter()
            .map(|x| x.as_f64().unwrap_or(f64::NAN))
            .collect();
        assert_eq!(expected.len(), DIM, "T-FEAT-04: dimensão do oráculo");
        let Ok(bytes) = std::fs::read(&file) else {
            continue;
        };
        // Arquivo trocado desde o oráculo (atualização do Windows): o vetor antigo não vale.
        let sha = sha2::Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        if row["sha256"]
            .as_str()
            .is_some_and(|h| !h.eq_ignore_ascii_case(&sha))
        {
            stale += 1;
            continue;
        }
        files += 1;
        let got = match extract(&bytes) {
            Ok(v) => v,
            Err(e) => {
                bad_files.push(format!("{file}: Rust absteve ({e})"));
                continue;
            }
        };
        let mut diffs = Vec::new();
        for (col, (g, e)) in got.iter().zip(&expected).enumerate() {
            if is_missing(col) {
                continue;
            }
            let (g, e) = (f64::from(*g), *e as f32 as f64);
            if (g - e).abs() > 1e-5 * e.abs().max(1.0) {
                diffs.push(col);
            }
        }
        if !diffs.is_empty() {
            let mut groups: Vec<&str> = diffs.iter().map(|&c| group_of(c)).collect();
            groups.dedup();
            for g in &groups {
                *by_group.entry(g).or_default() += 1;
            }
            let first = diffs[0];
            bad_files.push(format!(
                "{file}: {} colunas em {groups:?}; ex. coluna {first} rust={} thrember={}",
                diffs.len(),
                got[first],
                expected[first]
            ));
        }
    }
    println!(
        "T-FEAT-04: {files} arquivos, {} divergentes, {stale} mudaram desde o oráculo",
        bad_files.len()
    );
    println!("arquivos divergentes por grupo: {by_group:?}");
    for b in bad_files.iter().take(40) {
        println!("  {b}");
    }
    assert!(files > 0, "T-FEAT-04: nenhum arquivo do JSONL encontrado");
    assert!(bad_files.is_empty(), "T-FEAT-04: paridade incompleta");
}

#[test]
fn t_feat_05_entrada_corrompida_nao_derruba() {
    // Só o começo do binário: cabeçalhos, tabelas e parte das seções, para o teste ser rápido.
    let mut base = own_binary();
    base.truncate(256 * 1024);
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for len in (0..base.len().min(4096))
        .step_by(7)
        .chain([base.len() / 2, base.len() - 1])
    {
        let _ = extract(&base[..len]);
    }
    // Bytes trocados nos cabeçalhos e nas tabelas, onde ficam os campos que viram índices.
    let hot = base.len().min(64 * 1024);
    for _ in 0..1500 {
        let mut bytes = base.clone();
        for _ in 0..1 + next() % 8 {
            let at = (next() as usize) % hot;
            bytes[at] = next() as u8;
        }
        if let Ok(v) = extract(&bytes) {
            assert_eq!(v.len(), DIM, "T-FEAT-05");
        }
    }
}
