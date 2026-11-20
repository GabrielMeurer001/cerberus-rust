//! Rodada B9 do Experimento K0 (docs/11-Knowledge/Experimento-K0.md): mede os dois braços da
//! busca (referência em memória e SQLite FTS5) nas perguntas de `knowledge/perguntas-k0.json`.
//!
//! Uso: cargo run --release --example knowledge_k0 -- <dev|cego> <pasta-de-trabalho>
//! A configuração (limiar e pesos) está no código; o recorte `cego` deve ser aberto uma única vez.

use std::path::Path;
use std::time::Instant;

use cerberus::domain::knowledge::{
    Article, MIN_SCORE, MIN_TERM_SHARE_DIVISOR, covers, normalize, score, tokenize,
};
use cerberus::knowledge::load_collection;
use cerberus::store::knowledge::KnowledgeIndex;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Question {
    id: String,
    recorte: String,
    pergunta: String,
    artigo_esperado: Option<String>,
}

#[derive(Deserialize)]
struct Fixture {
    perguntas: Vec<Question>,
}

/// Ranking do braço em memória: artigos com pontuação mínima, do maior ao menor.
fn memory_rank(articles: &[Article], q: &str) -> Vec<String> {
    let tokens = tokenize(q);
    let query = normalize(q.trim());
    let mut ranked: Vec<(u32, &Article)> = articles
        .iter()
        .map(|a| (score(a, &tokens, &query), a))
        .filter(|(s, a)| *s >= MIN_SCORE && covers(a, &tokens))
        .collect();
    ranked.sort_by_key(|r| std::cmp::Reverse(r.0));
    ranked.into_iter().map(|(_, a)| a.id.clone()).collect()
}

fn p95(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v[((v.len() as f64 * 0.95).ceil() as usize).saturating_sub(1)]
}

fn metrics(name: &str, qs: &[&Question], rank: &dyn Fn(&str) -> Vec<String>) -> serde_json::Value {
    let (mut r1, mut r5, mut rr, mut wrong_abstain, mut answerable) = (0.0, 0.0, 0.0, 0.0, 0.0);
    let (mut right_abstain, mut out_of_scope) = (0.0, 0.0);
    let mut misses = Vec::new();
    for q in qs {
        let ranked = rank(&q.pergunta);
        match &q.artigo_esperado {
            Some(want) => {
                answerable += 1.0;
                let pos = ranked.iter().position(|id| id == want);
                if ranked.is_empty() {
                    wrong_abstain += 1.0;
                }
                if pos == Some(0) {
                    r1 += 1.0;
                } else {
                    misses.push(q.id.clone());
                }
                if pos.is_some_and(|p| p < 5) {
                    r5 += 1.0;
                }
                if let Some(p) = pos {
                    rr += 1.0 / (p as f64 + 1.0);
                }
            }
            None => {
                out_of_scope += 1.0;
                if ranked.is_empty() {
                    right_abstain += 1.0;
                } else {
                    misses.push(q.id.clone());
                }
            }
        }
    }
    json!({
        "braco": name,
        "respondiveis": answerable,
        "recall_1": r1 / answerable,
        "recall_5": r5 / answerable,
        "mrr": rr / answerable,
        "abstencao_indevida": wrong_abstain / answerable,
        "fora_do_escopo": out_of_scope,
        "abstencao_correta": if out_of_scope > 0.0 { right_abstain / out_of_scope } else { f64::NAN },
        "erros": misses,
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [cut, work] = args.as_slice() else {
        eprintln!("uso: knowledge_k0 <dev|cego> <pasta-de-trabalho>");
        std::process::exit(2);
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture: Fixture =
        serde_json::from_slice(&std::fs::read(root.join("knowledge/perguntas-k0.json")).unwrap())
            .unwrap();
    let qs: Vec<&Question> = fixture
        .perguntas
        .iter()
        .filter(|q| &q.recorte == cut)
        .collect();
    let (articles, manifest_sha) = load_collection(&root.join("knowledge/oficial")).unwrap();
    let db = Path::new(work).join("knowledge-k0.sqlite");
    let _ = std::fs::remove_file(&db);
    KnowledgeIndex::open(&db)
        .unwrap()
        .rebuild(&articles)
        .unwrap();
    let index = KnowledgeIndex::open(&db).unwrap();

    let memory = metrics("memoria", &qs, &|q| memory_rank(&articles, q));
    // Braço FTS5: o mesmo piso de cobertura decide se o candidato sustenta resposta.
    let fts = metrics("fts5", &qs, &|q| {
        let tokens = tokenize(q);
        index
            .search(q, 10)
            .unwrap()
            .into_iter()
            .filter(|(id, _)| articles.iter().any(|a| &a.id == id && covers(a, &tokens)))
            .map(|h| h.0)
            .collect()
    });

    // Latência na chamada à busca: quente (índice aberto) e fria (reabre o banco a cada consulta).
    let (mut warm, mut cold) = (Vec::new(), Vec::new());
    for _ in 0..5 {
        for q in &qs {
            let t = Instant::now();
            let _ = index.search(&q.pergunta, 10).unwrap();
            warm.push(t.elapsed().as_secs_f64() * 1000.0);
            let t = Instant::now();
            let fresh = KnowledgeIndex::open(&db).unwrap();
            let _ = fresh.search(&q.pergunta, 10).unwrap();
            cold.push(t.elapsed().as_secs_f64() * 1000.0);
        }
    }
    drop(index);
    let size = std::fs::metadata(&db).unwrap().len();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "recorte": cut,
            "perguntas": qs.len(),
            "manifesto_sha256": manifest_sha,
            "configuracao": { "min_score": MIN_SCORE, "piso_termos": format!("1/{MIN_TERM_SHARE_DIVISOR}"), "bm25": [0.0, 6.0, 4.0, 2.0, 1.0] },
            "bracos": [memory, fts],
            "latencia_fts5_ms": { "p95_quente": p95(warm), "p95_fria": p95(cold) },
            "indice_bytes": size,
        }))
        .unwrap()
    );
}
