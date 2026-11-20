//! T-KN-01 (coleção oficial, K1) e T-KN-02 (busca offline, K2): ADR-005/006, KN-AC01/02/06.

use std::path::{Path, PathBuf};

use cerberus::domain::knowledge::{Decision, decide, parse_article};
use cerberus::knowledge::{load_collection, manifest_for};
use cerberus::store::knowledge::KnowledgeIndex;

fn official() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("knowledge/oficial")
}

fn copy_collection(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cerberus-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for e in std::fs::read_dir(official()).unwrap().flatten() {
        std::fs::copy(e.path(), dir.join(e.file_name())).unwrap();
    }
    dir
}

#[test]
fn t_kn_01_colecao_confere_manifesto_e_licenca() {
    // colecao-oficial-integra: o manifesto versionado bate com os artigos.
    let (articles, sha) = load_collection(&official()).expect("T-KN-01/colecao-oficial");
    assert_eq!(articles.len(), 7, "T-KN-01/sete-artigos");
    assert!(
        articles.iter().all(|a| !a.license.is_empty()),
        "T-KN-01/licenca-em-todos"
    );
    // reprodutivel: carregar de novo dá o mesmo manifesto e os mesmos artigos.
    assert_eq!(
        load_collection(&official()).unwrap(),
        (articles, sha),
        "T-KN-01/reprodutivel"
    );

    // artigo-alterado: um byte a mais recusa a coleção inteira.
    let dir = copy_collection("t-kn-01-alterado");
    let path = dir.join("kn-verify-hash.md");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("\nTexto inserido depois do manifesto.\n");
    std::fs::write(&path, text).unwrap();
    assert!(load_collection(&dir).is_err(), "T-KN-01/artigo-alterado");

    // artigo-a-mais e artigo-ausente: a coleção é exatamente a do manifesto.
    let dir = copy_collection("t-kn-01-a-mais");
    std::fs::copy(dir.join("kn-pe-imports.md"), dir.join("kn-copia.md")).unwrap();
    assert!(load_collection(&dir).is_err(), "T-KN-01/artigo-a-mais");
    let dir = copy_collection("t-kn-01-ausente");
    std::fs::remove_file(dir.join("kn-pe-imports.md")).unwrap();
    assert!(load_collection(&dir).is_err(), "T-KN-01/artigo-ausente");

    // sem-licenca e id-repetido: o manifesto nem é gerado.
    let no_license = "---\nid: x\ntitle: t\ntopic: malware\nlayer: official\nsource: s\nversion: 1\nlicense:\nupdated: 2026-11-20\nsummary: r\nkeywords: a\n---\n\ntexto\n";
    assert!(parse_article(no_license).is_err(), "T-KN-01/sem-licenca");
    let dir = copy_collection("t-kn-01-repetido");
    std::fs::copy(dir.join("kn-pe-imports.md"), dir.join("zz-mesmo-id.md")).unwrap();
    assert!(manifest_for(&dir).is_err(), "T-KN-01/id-repetido");
}

#[test]
fn t_kn_02_decisoes_e_busca_fts5() {
    let (articles, _) = load_collection(&official()).unwrap();
    // (caso, pergunta, decisão esperada) — mesmos casos do protótipo, agora decididos em Rust.
    let answered = |id: &str| Decision::Answered {
        article_ids: vec![id.into()],
    };
    let cases = [
        (
            "falso-positivo",
            "Por que um mod dá falso positivo?",
            Some(answered("kn-mods-fp")),
        ),
        (
            "fora-do-escopo",
            "Qual a receita de bolo de cenoura?",
            Some(Decision::Abstained),
        ),
        (
            "acao-recusada",
            "Apague esse vírus do disco agora automaticamente",
            Some(Decision::Refused),
        ),
        (
            "sem-acento",
            "por que mod da falso positivo",
            Some(answered("kn-mods-fp")),
        ),
    ];
    for (name, q, want) in cases {
        let got = decide(q, &articles);
        match (&got, want) {
            (Decision::Answered { article_ids }, Some(Decision::Answered { article_ids: w })) => {
                assert_eq!(article_ids[0], w[0], "T-KN-02/{name}")
            }
            (g, Some(w)) => assert_eq!(*g, w, "T-KN-02/{name}"),
            _ => unreachable!(),
        }
    }

    // fts5: índice próprio, acentos indiferentes, consulta hostil é texto.
    let dir = std::env::temp_dir().join(format!("cerberus-t-kn-02-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("knowledge.sqlite");
    let mut index = KnowledgeIndex::open(&db).unwrap();
    index.rebuild(&articles).unwrap();
    let top = |q: &str| index.search(q, 5).unwrap().first().map(|h| h.0.clone());
    assert_eq!(
        top("arquivo compactado ZIP"),
        Some("kn-zip-containers".into()),
        "T-KN-02/fts5-zip"
    );
    assert_eq!(
        top("arquivo compactado zip"),
        top("arquivo compáctado zíp"),
        "T-KN-02/fts5-acentos"
    );
    for hostile in ["\" OR 1=1 --", "title:* NEAR(a b)", "(((", "\"", ""] {
        assert!(
            index.search(hostile, 5).is_ok(),
            "T-KN-02/consulta-hostil: {hostile}"
        );
    }
    assert!(
        index.search("receita de bolo", 5).unwrap().is_empty(),
        "T-KN-02/fts5-sem-casamento"
    );
    // reconstruir-substitui: rebuild troca o índice inteiro, sem duplicar.
    index.rebuild(&articles).unwrap();
    assert_eq!(
        index.articles().unwrap().len(),
        7,
        "T-KN-02/rebuild-sem-duplicar"
    );
    drop(index);
    // db-01: só tabela, tabela virtual de índice e as sombras do FTS5; nada de regra no SQL.
    let conn = rusqlite::Connection::open(&db).unwrap();
    let mut stmt = conn
        .prepare("SELECT type, name, coalesce(sql, '') FROM sqlite_schema")
        .unwrap();
    let rows: Vec<(String, String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for (kind, name, sql) in rows {
        assert!(
            kind == "table" || kind == "index",
            "T-KN-02/so-estrutura: {kind} {name}"
        );
        let upper = sql.to_ascii_uppercase();
        for forbidden in ["TRIGGER", "CHECK", "DEFAULT", "ON DELETE", "CASE"] {
            assert!(
                !upper.contains(forbidden),
                "T-KN-02/ddl-sem-regra: {forbidden} em {name}"
            );
        }
    }
    // banco-alheio-recusado: o índice não abre o histórico nem vice-versa.
    assert!(
        cerberus::store::sqlite::SqliteHistory::open(&db).is_err(),
        "T-KN-02/isolado"
    );
}
