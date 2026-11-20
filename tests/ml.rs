//! Área INF — classificador estático em shadow (ADR-015). Catálogo:
//! docs/06-Qualidade/Catalogo-de-Testes.md. O modelo em `tests/fixtures/ml` é sintético e não
//! detecta nada (gerado por `tools/ml/gerar_fixture_modelo.py`); só confere o avaliador.

mod common;

use std::path::{Path, PathBuf};

use cerberus::domain::budget::{Budget, Collected, Expansion, FeatureVector};
use cerberus::domain::contract::{Format, Indicator, PeInfo, ReadStatus, Subject};
use cerberus::engines::ml::Model;
use cerberus::parsers::analyze_object;
use cerberus::parsers::pe_features::{DIM, FEATURE_SCHEMA_VERSION, MISSING};
use cerberus::scan::{Engines, Isolation, load_engines, load_model, scan_paths_with};
use cerberus::worker::parse_response;
use common::{DEFLATED, minimal_pe64, own_binary, zip_of};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ml")
        .join(name)
}

fn base_vector() -> Vec<f32> {
    let mut x = vec![0f32; DIM];
    for &(a, b) in &MISSING {
        x[a..b].fill(f32::NAN);
    }
    x
}

/// Manifesto válido para um modelo em texto.
fn manifest(booster: &str) -> String {
    serde_json::json!({
        "format": "cerberus-lgbm/1",
        "name": "teste",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "threshold": 0.5,
        "booster_file": "m.txt",
        "booster_sha256": format!("{:x}", Sha256::digest(booster.as_bytes())),
    })
    .to_string()
}

/// Modelo LightGBM v4 em texto com uma árvore de 3 folhas: nó 0 em `f0`, nó 1 em `f1`.
fn booster(f0: usize, f1: usize, decision: &str, left: &str, right: &str) -> String {
    format!(
        "tree\nversion=v4\nnum_class=1\nnum_tree_per_iteration=1\nlabel_index=0\n\
         max_feature_idx={}\nobjective=binary sigmoid:1\n\nTree=0\nnum_leaves=3\nnum_cat=0\n\
         split_feature={f0} {f1}\nthreshold=1.5 -2.5\ndecision_type={decision}\n\
         left_child={left}\nright_child={right}\nleaf_value=-1 0.5 2\nis_linear=0\nshrinkage=1\n\n\n\
         end of trees\n",
        DIM - 1
    )
}

fn model(text: &str) -> Result<Model, String> {
    Model::parse(manifest(text).as_bytes(), text.as_bytes())
}

fn logit(p: f64) -> f64 {
    (p / (1.0 - p)).ln()
}

#[test]
fn t_inf_01_avaliador_reproduz_o_lightgbm() {
    let model = load_model(&fixture("modelo.json")).expect("T-INF-01: fixture carrega");
    let pred: Value =
        serde_json::from_slice(&std::fs::read(fixture("predicoes.json")).unwrap()).unwrap();
    let indices: Vec<usize> = pred["indices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as usize)
        .collect();
    let rows = pred["rows"].as_array().unwrap();
    let expected = pred["expected"].as_array().unwrap();
    assert_eq!(rows.len(), expected.len());
    for (i, (row, want)) in rows.iter().zip(expected).enumerate() {
        let mut x = base_vector();
        for (&col, v) in indices.iter().zip(row.as_array().unwrap()) {
            x[col] = v.as_f64().map_or(f32::NAN, |v| v as f32);
        }
        let got = model.score(&x).unwrap();
        let want = want.as_f64().unwrap();
        assert!(
            (got - want).abs() <= 1e-12,
            "T-INF-01: linha {i}: Rust {got} x LightGBM {want}"
        );
    }
    assert_eq!(model.score(&[0.0; 3]), None, "T-INF-01: dimensão errada");
}

#[test]
fn t_inf_02_modelo_invalido_e_recusado() {
    let good = booster(5, 7, "2 2", "1 -1", "-3 -2");
    assert!(model(&good).is_ok(), "T-INF-02: modelo de referência");
    let cases: Vec<(&str, String, String)> = vec![
        (
            "coluna ausente no extrator",
            manifest(&booster(MISSING[0].0, 7, "2 2", "1 -1", "-3 -2")),
            booster(MISSING[0].0, 7, "2 2", "1 -1", "-3 -2"),
        ),
        (
            "filho volta para o pai (ciclo)",
            manifest(&booster(5, 7, "2 2", "1 -1", "-3 0")),
            booster(5, 7, "2 2", "1 -1", "-3 0"),
        ),
        (
            "decisão categórica",
            manifest(&booster(5, 7, "1 2", "1 -1", "-3 -2")),
            booster(5, 7, "1 2", "1 -1", "-3 -2"),
        ),
        (
            "folha fora do intervalo",
            manifest(&booster(5, 7, "2 2", "1 -9", "-3 -2")),
            booster(5, 7, "2 2", "1 -9", "-3 -2"),
        ),
        (
            "hash divergente",
            manifest(&good),
            good.replace("leaf_value=-1", "leaf_value=-7"),
        ),
        (
            "esquema de features diferente",
            manifest(&good).replace(FEATURE_SCHEMA_VERSION, "ember-v2"),
            good.clone(),
        ),
        (
            "outra dimensão",
            manifest(&good.replace("max_feature_idx=2567", "max_feature_idx=2380")),
            good.replace("max_feature_idx=2567", "max_feature_idx=2380"),
        ),
        (
            "multiclasse",
            manifest(&good.replace("num_class=1", "num_class=3")),
            good.replace("num_class=1", "num_class=3"),
        ),
        (
            "truncado",
            manifest(&good.replace("end of trees", "")),
            good.replace("end of trees", ""),
        ),
    ];
    for (name, m, b) in cases {
        assert!(
            Model::parse(m.as_bytes(), b.as_bytes()).is_err(),
            "T-INF-02: {name} foi aceito"
        );
    }

    // O manifesto não pode apontar para fora da própria pasta.
    let dir = std::env::temp_dir().join(format!("cerberus-t-inf-02-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("m.json");
    std::fs::write(&path, manifest(&good).replace("\"m.txt\"", "\"../m.txt\"")).unwrap();
    assert!(
        load_model(&path).is_err(),
        "T-INF-02: booster_file com caminho"
    );
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn t_inf_03_valor_ausente_segue_a_regra_do_lightgbm() {
    // missing_type: bits 2-3 (0 None, 1 Zero, 2 NaN); bit 1 = default à esquerda.
    // Nó 0 (f5 <= 1.5): esquerda vai ao nó 1, direita à folha 2. Nó 1 (f7 <= -2.5): folhas 0 e 1.
    let leaf = |m: &Model, f5: f32, f7: f32| {
        let mut x = base_vector();
        x[5] = f5;
        x[7] = f7;
        logit(m.score(&x).unwrap())
    };
    let near = |a: f64, b: f64| (a - b).abs() < 1e-9;

    let none = model(&booster(5, 7, "0 0", "1 -1", "-3 -2")).unwrap();
    assert!(near(leaf(&none, f32::NAN, -9.0), -1.0), "None: NaN vira 0");
    assert!(near(leaf(&none, 3.0, 0.0), 2.0));

    // NaN com default à direita no nó 0 vai à folha 2, mesmo com 0 <= 1.5.
    let nan_right = model(&booster(5, 7, "8 8", "1 -1", "-3 -2")).unwrap();
    assert!(
        near(leaf(&nan_right, f32::NAN, 0.0), 2.0),
        "NaN: default à direita"
    );
    assert!(
        near(leaf(&nan_right, 0.0, f32::NAN), 0.5),
        "NaN no nó 1: direita"
    );

    // Zero com default à direita: 0 no nó 0 vai à direita; NaN vira 0 e também.
    let zero_right = model(&booster(5, 7, "4 4", "1 -1", "-3 -2")).unwrap();
    assert!(
        near(leaf(&zero_right, 0.0, -9.0), 2.0),
        "Zero: 0 segue o default"
    );
    assert!(
        near(leaf(&zero_right, f32::NAN, -9.0), 2.0),
        "Zero: NaN vira 0"
    );
    assert!(
        near(leaf(&zero_right, 1.0, -9.0), -1.0),
        "Zero: valor comum compara"
    );

    let zero_left = model(&booster(5, 7, "6 6", "1 -1", "-3 -2")).unwrap();
    assert!(
        near(leaf(&zero_left, 0.0, 0.0), -1.0),
        "Zero: default à esquerda"
    );
}

fn pe_subject(id: &str, is_64: bool) -> Subject {
    let mut s = Subject::new(id, None, id);
    s.format = Format::Pe;
    s.read_status = ReadStatus::Complete;
    s.pe = Some(PeInfo {
        parser: "teste".into(),
        machine: if is_64 { 0x8664 } else { 0x14c },
        is_64,
        is_dll: false,
        entry_point_rva: 0,
        has_certificate_table: false,
        ..PeInfo::default()
    });
    s
}

#[test]
fn t_inf_04_modelo_se_abstem_fora_do_dominio() {
    let model = load_model(&fixture("modelo.json")).unwrap();
    let vector = |id: &str| FeatureVector {
        subject_id: id.into(),
        values: base_vector()
            .into_iter()
            .map(|x| (!x.is_nan()).then_some(x))
            .collect(),
    };
    let mut unread = Subject::new("ilegivel", None, "x");
    unread.format = Format::Pe;
    let text = Subject::new("texto", None, "t.txt");
    let subjects = [
        pe_subject("pe64", true),
        pe_subject("pe32", false),
        pe_subject("sem-vetor", true),
        unread,
        text,
    ];
    let features = [vector("pe64"), vector("pe32"), vector("ilegivel")];
    let evidence = model.apply(&subjects, &features);
    assert_eq!(
        evidence.len(),
        4,
        "T-INF-04: uma evidência por PE, nenhuma para texto"
    );
    for e in &evidence {
        let scored = e.subject_id == "pe64";
        assert_eq!(
            e.indicator == Some(Indicator::MlScore),
            scored,
            "T-INF-04/{}: {}",
            e.subject_id,
            e.description
        );
        assert_eq!(e.origin, model.engine_id());
        if !scored {
            assert!(
                e.description.contains("absteve-se"),
                "T-INF-04/{}",
                e.subject_id
            );
        }
    }
}

#[test]
fn t_inf_05_worker_so_entrega_vetor_pedido_e_valido() {
    let pe = minimal_pe64();
    let bytes = zip_of(&[("tool.exe", &pe, DEFLATED)]);
    let budget = Budget::default();
    let mut sent = Subject::new("s0", None, "t.zip");
    sent.sha256 = Some("ab".repeat(32));
    let mut out = Collected::default();
    let mut expansion = Expansion {
        features: true,
        ..Expansion::default()
    };
    analyze_object(
        sent.clone(),
        "t.zip",
        &bytes,
        0,
        &budget,
        &mut expansion,
        &mut out,
    );
    assert_eq!(out.features.len(), 1, "T-INF-05: PE interno gera vetor");
    let valid = serde_json::to_vec(&out).unwrap();
    assert!(parse_response(&sent, &valid, &budget, None, true).is_ok());
    assert!(
        parse_response(&sent, &valid, &budget, None, false).is_err(),
        "T-INF-05: vetor não pedido foi aceito"
    );
    let forged = |f: &dyn Fn(&mut Value)| {
        let mut v: Value = serde_json::from_slice(&valid).unwrap();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    };
    let cases: [(&str, Vec<u8>); 3] = [
        (
            "dimensão errada",
            forged(&|v| {
                v["features"][0]["values"].as_array_mut().unwrap().pop();
            }),
        ),
        (
            "vetor do contêiner (não PE)",
            forged(&|v| v["features"][0]["subject_id"] = "s0".into()),
        ),
        (
            "vetor repetido",
            forged(&|v| {
                let f = v["features"][0].clone();
                v["features"].as_array_mut().unwrap().push(f);
            }),
        ),
    ];
    for (name, response) in cases {
        assert!(
            parse_response(&sent, &response, &budget, None, true).is_err(),
            "T-INF-05: {name} foi aceito"
        );
    }
}

#[test]
fn t_inf_06_score_no_worker_nao_muda_a_avaliacao() {
    let dir = std::env::temp_dir().join(format!("cerberus-t-inf-06-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pe = own_binary();
    let files = [
        ("cerberus.exe", pe.clone()),
        ("pacote.zip", zip_of(&[("bin/tool.exe", &pe, DEFLATED)])),
        ("leia.txt", b"texto inerte".to_vec()),
    ];
    let paths: Vec<PathBuf> = files
        .iter()
        .map(|(name, content)| {
            let p = dir.join(name);
            std::fs::write(&p, content).unwrap();
            p
        })
        .collect();
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    let worker = Isolation::Worker(PathBuf::from(env!("CARGO_BIN_EXE_cerberus")));
    let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules/cerberus-base.yar");
    let without = load_engines(&[], &[rules.as_path()]).unwrap();
    let with = Engines {
        model: Some(load_model(&fixture("modelo.json")).unwrap()),
        ..load_engines(&[], &[rules.as_path()]).unwrap()
    };
    let before = scan_paths_with(&refs, Budget::default(), &worker, &without);
    let after = scan_paths_with(&refs, Budget::default(), &worker, &with);
    std::fs::remove_dir_all(&dir).ok();

    let scored: Vec<&str> = after
        .evidence
        .iter()
        .filter(|e| {
            matches!(
                e.indicator,
                Some(Indicator::MlScore | Indicator::MlAboveThreshold)
            )
        })
        .map(|e| e.subject_id.as_str())
        .collect();
    assert_eq!(
        scored,
        ["s0", "s1/0"],
        "T-INF-06: score no PE e no PE dentro do ZIP"
    );
    assert!(!before.to_json().contains("ml_score"));
    assert!(
        !after.to_json().contains("\"features\""),
        "T-INF-06: vetor vazou no relatório"
    );
    for (b, a) in before.findings.iter().zip(&after.findings) {
        assert_eq!(
            b.assessment, a.assessment,
            "T-INF-06/{}: shadow mudou a avaliação",
            a.subject_id
        );
        assert_eq!(
            b.engines_applied, a.engines_applied,
            "T-INF-06/{}",
            a.subject_id
        );
    }
}

#[test]
fn t_inf_07_um_modelo_por_dominio_de_pe() {
    let text = std::fs::read_to_string(fixture("modelo.txt")).unwrap();
    let with_domain = |name: &str, domain: Option<&str>| {
        let mut m: Value = serde_json::from_str(&manifest(&text)).unwrap();
        m["name"] = name.into();
        if let Some(d) = domain {
            m["domain"] = d.into();
        }
        Model::parse(m.to_string().as_bytes(), text.as_bytes())
    };
    let vector = |id: &str| FeatureVector {
        subject_id: id.into(),
        values: base_vector()
            .into_iter()
            .map(|x| (!x.is_nan()).then_some(x))
            .collect(),
    };
    let dotnet = |id: &str, is_64: bool| {
        let mut s = pe_subject(id, is_64);
        s.pe.as_mut().unwrap().is_dotnet = true;
        s
    };
    let subjects = [
        pe_subject("pe64", true),
        pe_subject("pe32", false),
        dotnet("net32", false),
        dotnet("net64", true),
    ];
    let features = [
        vector("pe64"),
        vector("pe32"),
        vector("net32"),
        vector("net64"),
    ];
    let origin_of = |model: &Model, id: &str| {
        let e = model.apply(&subjects, &features);
        let e = e.into_iter().find(|e| e.subject_id == id).unwrap();
        (
            e.indicator == Some(Indicator::MlScore),
            e.origin,
            e.description,
        )
    };

    // pe64 por omissão + pe32: cada PE é pontuado pelo booster do seu domínio.
    let both = with_domain("win64", None)
        .unwrap()
        .merge(with_domain("win32", Some("pe32")).unwrap())
        .expect("T-INF-07/dois-dominios-juntam");
    let (scored64, origin64, _) = origin_of(&both, "pe64");
    let (scored32, origin32, _) = origin_of(&both, "pe32");
    assert!(
        scored64 && origin64.contains("win64"),
        "T-INF-07/pe64-pelo-win64: {origin64}"
    );
    assert!(
        scored32 && origin32.contains("win32"),
        "T-INF-07/pe32-pelo-win32: {origin32}"
    );

    // Só pe32: o PE de 64 bits se abstém, com o motivo.
    let only32 = with_domain("win32", Some("pe32")).unwrap();
    let (scored, _, why) = origin_of(&only32, "pe64");
    assert!(
        !scored && why.contains("PE de 64 bits fora"),
        "T-INF-07/so-pe32-abstem-pe64: {why}"
    );

    // PE .NET, de 32 ou 64 bits, só pelo booster dotnet; sem ele, abstenção com o motivo.
    let (scored, _, why) = origin_of(&both, "net32");
    assert!(
        !scored && why.contains("PE .NET fora"),
        "T-INF-07/net-sem-dotnet-abstem: {why}"
    );
    let all = both
        .merge(with_domain("net", Some("dotnet")).unwrap())
        .expect("T-INF-07/tres-dominios-juntam");
    for id in ["net32", "net64"] {
        let (scored, origin, _) = origin_of(&all, id);
        assert!(
            scored && origin.contains("net"),
            "T-INF-07/{id}-pelo-dotnet: {origin}"
        );
    }
    let (_, origin32, _) = origin_of(&all, "pe32");
    assert!(origin32.contains("win32"), "T-INF-07/pe32-continua-win32");

    // Mesmo domínio duas vezes e domínio desconhecido são recusados.
    let twice = with_domain("a", None)
        .unwrap()
        .merge(with_domain("b", Some("pe64")).unwrap());
    assert!(twice.is_err(), "T-INF-07/dominio-repetido-recusado");
    assert!(
        with_domain("c", Some("arm64")).is_err(),
        "T-INF-07/dominio-desconhecido-recusado"
    );
}

#[test]
fn t_inf_08_calibracao_e_faixa_de_revisao_do_manifesto() {
    use cerberus::engines::ml::Band;

    let text = std::fs::read_to_string(fixture("modelo.txt")).unwrap();
    let base = load_model(&fixture("modelo.json")).unwrap();
    let x = base_vector();
    let p = base.score(&x).unwrap();
    let parse = |edit: &dyn Fn(&mut Value)| {
        let mut m: Value = serde_json::from_str(&manifest(&text)).unwrap();
        edit(&mut m);
        Model::parse(m.to_string().as_bytes(), text.as_bytes())
    };
    let subject = [pe_subject("pe64", true)];
    let features = [FeatureVector {
        subject_id: "pe64".into(),
        values: x.iter().map(|v| (!v.is_nan()).then_some(*v)).collect(),
    }];
    let curve =
        serde_json::json!({ "method": "isotonic", "x": [0.0, 0.5, 1.0], "y": [0.0, 0.2, 1.0] });
    let expected_calibrated = if p <= 0.5 {
        p * 0.4
    } else {
        0.2 + (p - 0.5) * 1.6
    };

    // (caso, limiar, início da faixa, faixa esperada, trecho esperado na evidência)
    let cases = [
        (
            "na-faixa-de-revisao",
            (p + 0.01).min(0.999),
            Some(p - 0.01),
            Band::Review,
            "na faixa de revisão",
        ),
        (
            "acima-do-limiar",
            p - 0.001,
            Some(p - 0.01),
            Band::Above,
            "acima do limiar",
        ),
        (
            "abaixo-da-faixa",
            (p + 0.02).min(0.999),
            Some(p + 0.01),
            Band::Below,
            "abaixo do limiar",
        ),
        (
            "sem-faixa-no-manifesto",
            (p + 0.01).min(0.999),
            None,
            Band::Below,
            "abaixo do limiar",
        ),
    ];
    for (name, threshold, review, band, fragment) in cases {
        let model = parse(&|m: &mut Value| {
            m["threshold"] = threshold.into();
            m["calibration"] = curve.clone();
            if let Some(r) = review {
                m["review_threshold"] = r.into();
            }
        })
        .unwrap_or_else(|e| panic!("T-INF-08/{name}: {e}"));
        assert_eq!(
            model.band(&subject[0], &features),
            Some(band),
            "T-INF-08/{name}"
        );
        let e = &model.apply(&subject, &features)[0];
        assert!(
            e.description.contains(fragment),
            "T-INF-08/{name}: {}",
            e.description
        );
        let calibrated = format!("probabilidade calibrada {expected_calibrated:.3}");
        assert!(
            e.description.contains(&calibrated),
            "T-INF-08/{name}: {}",
            e.description
        );
    }

    // Manifestos com calibração ou faixa inválidas são recusados na carga.
    let invalid: [(&str, Value, Option<f64>); 6] = [
        (
            "x-nao-crescente",
            serde_json::json!({"method": "isotonic", "x": [0.0, 0.5, 0.5], "y": [0.0, 0.1, 1.0]}),
            None,
        ),
        (
            "y-decrescente",
            serde_json::json!({"method": "isotonic", "x": [0.0, 0.5, 1.0], "y": [0.0, 0.6, 0.5]}),
            None,
        ),
        (
            "fora-de-0-a-1",
            serde_json::json!({"method": "isotonic", "x": [0.0, 1.5], "y": [0.0, 1.0]}),
            None,
        ),
        (
            "metodo-desconhecido",
            serde_json::json!({"method": "platt", "x": [0.0, 1.0], "y": [0.0, 1.0]}),
            None,
        ),
        (
            "tamanhos-diferentes",
            serde_json::json!({"method": "isotonic", "x": [0.0, 1.0], "y": [0.0]}),
            None,
        ),
        ("faixa-acima-do-limiar", curve.clone(), Some(0.9)),
    ];
    for (name, calibration, review) in invalid {
        let got = parse(&|m: &mut Value| {
            m["threshold"] = 0.5.into();
            m["calibration"] = calibration.clone();
            if let Some(r) = review {
                m["review_threshold"] = r.into();
            }
        });
        assert!(got.is_err(), "T-INF-08/{name}: deveria recusar");
    }
}
