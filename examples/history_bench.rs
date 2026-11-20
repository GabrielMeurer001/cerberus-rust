//! EXP-02, F3.5: carga sintética determinística sobre o histórico SQLite.
//! Uso: cargo run --release --example history_bench -- <pasta-de-trabalho> [relatorios-cenario-b]
//!     [repeticoes-cenario-a]   (padrão: 100000 e 5)
//! Imprime um JSON com as medições; a pasta recebe bancos descartáveis.

use std::path::Path;
use std::time::Instant;

use cerberus::domain::contract::{
    Assessment, Evidence, EvidenceCategory, Finding, Format, Indicator, ReadStatus, SCHEMA_VERSION,
    ScanReport, Subject,
};
use cerberus::domain::history::HistoryStore;
use cerberus::history;
use cerberus::store::sqlite::SqliteHistory;
use serde_json::json;

const SEED: u64 = 0x5EED_CE7B_E205;
const SHA_POOL: u64 = 50_000;
const QUERIES: usize = 1_000;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn sha(n: u64) -> String {
    format!("{n:064x}")
}

/// Objetos por relatório: 70% um, 25% de 2 a 50, 5% de 51 a 500 (forma do corpus de mods).
fn report(rng: &mut Rng, i: u64) -> ScanReport {
    let roll = rng.below(100);
    let objects = match roll {
        0..70 => 1,
        70..95 => 2 + rng.below(49),
        _ => 51 + rng.below(450),
    };
    let mut subjects = Vec::with_capacity(objects as usize);
    for k in 0..objects {
        let mut s = Subject::new(
            format!("s{k}"),
            (k > 0).then(|| "s0".to_string()),
            format!("C:\\Jogos\\mods\\pacote-{i}\\arquivo-{k}.dll"),
        );
        s.sha256 = Some(sha(rng.below(SHA_POOL)));
        s.size = Some(1024 + rng.below(4 << 20));
        s.format = if k == 0 && objects > 1 {
            Format::Zip
        } else {
            Format::Pe
        };
        s.read_status = ReadStatus::Complete;
        s.bytes_read = s.size.unwrap();
        subjects.push(s);
    }
    let flagged = rng.below(100) < 2;
    let evidence: Vec<Evidence> = if flagged {
        vec![Evidence {
            evidence_id: "e0".into(),
            subject_id: "s0".into(),
            origin: "yara-x:regras@bench".into(),
            origin_version: "bench".into(),
            category: EvidenceCategory::Observation,
            description: "regra sintética casou".into(),
            indicator: Some(Indicator::SuspiciousPattern),
        }]
    } else {
        Vec::new()
    };
    let findings = vec![Finding {
        finding_id: "f0".into(),
        subject_id: "s0".into(),
        policy_version: "0.3.0".into(),
        assessment: if flagged {
            Assessment::Suspicious
        } else {
            Assessment::NoEvidenceDetected
        },
        engines_applied: vec!["hash-list".into(), "yara-x:regras@bench".into()],
        evidence_refs: evidence.iter().map(|e| e.evidence_id.clone()).collect(),
        reason: "sintético".into(),
    }];
    ScanReport {
        schema_version: SCHEMA_VERSION.into(),
        profile: None,
        scan_id: format!("scan-{i:08}"),
        tool_version: "bench".into(),
        policy_version: "0.3.0".into(),
        started_unix_ms: 1_700_000_000_000 + i * 1_000,
        duration_ms: 40 + rng.below(80),
        subjects,
        evidence,
        findings,
    }
}

fn quantiles(mut us: Vec<u128>) -> serde_json::Value {
    us.sort_unstable();
    let q = |p: f64| us[((us.len() as f64 - 1.0) * p).round() as usize] as f64 / 1000.0;
    json!({"n": us.len(), "p50_ms": q(0.50), "p95_ms": q(0.95), "p99_ms": q(0.99), "max_ms": q(1.0)})
}

/// Grava `n` relatórios em banco novo; devolve latências por gravação (µs) e objetos gravados.
fn load(path: &Path, n: u64) -> (Vec<u128>, u64, f64) {
    let _ = std::fs::remove_file(path);
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    let mut store = SqliteHistory::open(path).unwrap();
    let mut rng = Rng(SEED);
    let mut lat = Vec::with_capacity(n as usize);
    let mut objects = 0;
    let start = Instant::now();
    for i in 0..n {
        let r = report(&mut rng, i);
        objects += r.subjects.len() as u64;
        let t = Instant::now();
        history::record_scan(&mut store, &r).unwrap();
        lat.push(t.elapsed().as_micros());
    }
    (lat, objects, start.elapsed().as_secs_f64())
}

fn file_size(path: &Path) -> u64 {
    ["", "-wal"]
        .iter()
        .filter_map(|s| std::fs::metadata(format!("{}{s}", path.display())).ok())
        .map(|m| m.len())
        .sum()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = Path::new(args.first().expect("uso: history_bench <pasta> [n]"));
    let n_b: u64 = args.get(1).map_or(100_000, |v| v.parse().unwrap());
    let reps_a: u64 = args.get(2).map_or(5, |v| v.parse().unwrap());
    std::fs::create_dir_all(dir).unwrap();

    // Cenário A: latência de gravação, repetições em banco novo.
    let mut a = Vec::new();
    for rep in 0..reps_a {
        let (lat, objects, secs) = load(&dir.join("a.sqlite"), 10_000);
        eprintln!("A{rep}: {secs:.1} s");
        a.push(
            json!({"rep": rep, "reports": 10_000, "objects": objects, "total_s": secs,
            "reports_per_s": 10_000.0 / secs, "record_scan": quantiles(lat)}),
        );
    }

    // Cenário B: escala, tamanho, reabertura e consultas.
    let path = dir.join("b.sqlite");
    let (lat, objects, secs) = load(&path, n_b);
    eprintln!("B carga: {secs:.1} s");
    let size = file_size(&path);
    let mut rounds = Vec::new();
    for round in 0..5 {
        let t = Instant::now();
        let store = SqliteHistory::open(&path).unwrap();
        let reopen_ms = t.elapsed().as_secs_f64() * 1000.0;
        let mut rng = Rng(SEED ^ (round + 1));
        let mut time = |f: &mut dyn FnMut(&mut Rng)| {
            (0..QUERIES)
                .map(|_| {
                    let t = Instant::now();
                    f(&mut rng);
                    t.elapsed().as_micros()
                })
                .collect::<Vec<_>>()
        };
        let show = time(&mut |rng| {
            let id = format!("scan-{:08}", rng.below(n_b));
            assert!(history::show(&store, &id).unwrap().is_some());
        });
        let mut hits = 0usize;
        let by_hash = time(&mut |rng| {
            hits += history::find_by_sha256(&store, &sha(rng.below(SHA_POOL)))
                .unwrap()
                .len();
        });
        let first_page = time(&mut |_| {
            assert_eq!(history::list(&store, 0, 20).unwrap().len(), 20);
        });
        let deep_page = time(&mut |rng| {
            history::list(&store, rng.below(n_b) as usize, 20).unwrap();
        });
        let graph_open = time(&mut |rng| {
            let id = format!("scan-{:08}", rng.below(n_b));
            let r = history::show(&store, &id).unwrap().unwrap();
            let page = cerberus::domain::graph::replay(&r, None);
            assert!(!page.graph.nodes.is_empty());
        });
        // Relatório grande (500 objetos, evidências e achados): abertura, projeção e vizinhança 1-hop.
        let mut big_rng = Rng(SEED ^ 0xB16);
        let mut big = report(&mut big_rng, 999_999);
        while big.subjects.len() < 500 {
            let k = big.subjects.len();
            let mut s = Subject::new(
                format!("s{k}"),
                Some("s0".to_string()),
                format!("C:\\Jogos\\mods\\grande\\arquivo-{k}.dll"),
            );
            s.sha256 = Some(sha(k as u64));
            s.size = Some(4096);
            s.format = Format::Pe;
            s.read_status = ReadStatus::Complete;
            s.bytes_read = 4096;
            big.subjects.push(s);
            big.evidence.push(Evidence {
                evidence_id: format!("e{k}"),
                subject_id: format!("s{k}"),
                origin: "yara-x:regras@bench".into(),
                origin_version: "bench".into(),
                category: EvidenceCategory::Observation,
                description: "sintética".into(),
                indicator: Some(Indicator::SuspiciousPattern),
            });
            big.findings.push(Finding {
                finding_id: format!("f{k}"),
                subject_id: format!("s{k}"),
                policy_version: "0.3.0".into(),
                assessment: Assessment::Suspicious,
                engines_applied: vec!["yara-x:regras@bench".into()],
                evidence_refs: vec![format!("e{k}")],
                reason: "sintético".into(),
            });
        }
        let big_graph = cerberus::domain::graph::project(&big);
        let big_project = time(&mut |_| {
            let g = cerberus::domain::graph::replay(&big, None);
            assert_eq!(g.graph.nodes.len(), big_graph.nodes.len());
        });
        let big_neighborhood = time(&mut |rng| {
            let target = format!("s{}", rng.below(500));
            let ids: std::collections::HashSet<&str> = big_graph
                .nodes
                .iter()
                .filter(|n| n.subject_id == target)
                .map(|n| n.id.as_str())
                .collect();
            let mut neighbors = ids.clone();
            for edge in &big_graph.relations {
                if ids.contains(edge.from.as_str()) || ids.contains(edge.to.as_str()) {
                    neighbors.insert(edge.from.as_str());
                    neighbors.insert(edge.to.as_str());
                }
            }
            let count = big_graph
                .nodes
                .iter()
                .filter(|n| neighbors.contains(n.id.as_str()))
                .count();
            assert!(count >= 1);
        });
        drop(store);
        rounds.push(json!({"round": round, "reopen_ms": reopen_ms,
            "show": quantiles(show), "find_by_sha256": quantiles(by_hash),
            "sightings_per_query": hits as f64 / QUERIES as f64,
            "list_first_page": quantiles(first_page), "list_random_offset": quantiles(deep_page),
            "graph_open": quantiles(graph_open), "big_graph_project_500": quantiles(big_project),
            "big_graph_neighborhood_500": quantiles(big_neighborhood)}));
    }
    // Sanidade: a porta devolve o mesmo que foi gravado.
    let check = SqliteHistory::open(&path).unwrap();
    assert_eq!(check.page(0, 1).unwrap().len(), 1);

    let my_pid = std::process::id();
    let working_set_bytes = cerberus::sentinel::capture_snapshot()
        .processes
        .into_iter()
        .find(|p| p.key.pid == my_pid)
        .and_then(|p| p.working_set_bytes)
        .unwrap_or(0);

    let out = json!({
        "experiment": "EXP-02",
        "slice": "F3.5",
        "engine": format!("SQLite {}", rusqlite::version()),
        "seed": SEED,
        "host": {"os": std::env::consts::OS, "arch": std::env::consts::ARCH},
        "working_set_bytes": working_set_bytes,
        "scenario_a": a,
        "scenario_b": {"reports": n_b, "objects": objects, "load_total_s": secs,
            "record_scan": quantiles(lat), "disk_bytes": size,
            "bytes_per_object": size as f64 / objects as f64, "rounds": rounds},
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
