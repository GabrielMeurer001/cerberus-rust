//! T-HIST: histórico de análises sobre a porta `HistoryStore` (F3, ADR-001, DB-01).

use std::cell::Cell;
use std::path::PathBuf;

use cerberus::domain::contract::{
    Assessment, Evidence, EvidenceCategory, Finding, Format, Indicator, ReadStatus, SCHEMA_VERSION,
    ScanReport, Subject,
};
use cerberus::domain::history::{HistoryStore, ScanFacts, ScanRecord, Sighting, StoreError};
use cerberus::history::{self, HistoryError, Recorded};
use cerberus::store::memory::MemoryHistory;
use cerberus::store::sqlite::{self as sqlite_store, SqliteHistory};

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn subject(id: &str, parent: Option<&str>, sha: &str) -> Subject {
    let mut s = Subject::new(id, parent.map(str::to_string), format!("C:\\mods\\{id}"));
    s.sha256 = Some(sha.into());
    s.format = Format::Zip;
    s.read_status = ReadStatus::Complete;
    s
}

/// Relatório sintético: um ZIP `s0` com um objeto interno `s1` de hash `inner`.
fn report(scan_id: &str, started: u64, inner: &str, assessment: Assessment) -> ScanReport {
    ScanReport {
        schema_version: SCHEMA_VERSION.into(),
        profile: None,
        scan_id: scan_id.into(),
        tool_version: "0.1.0".into(),
        policy_version: "0.3.0".into(),
        started_unix_ms: started,
        duration_ms: 5,
        subjects: vec![subject("s0", None, SHA_B), subject("s1", Some("s0"), inner)],
        evidence: vec![Evidence {
            evidence_id: "e1".into(),
            subject_id: "s1".into(),
            origin: "yara-x:regras@teste".into(),
            origin_version: "teste".into(),
            category: EvidenceCategory::Observation,
            description: "regra sintética".into(),
            indicator: Some(Indicator::SuspiciousPattern),
        }],
        findings: vec![Finding {
            finding_id: "f1".into(),
            subject_id: "s1".into(),
            policy_version: "0.3.0".into(),
            assessment,
            engines_applied: vec!["yara-x:regras@teste".into()],
            evidence_refs: vec!["e1".into()],
            reason: "sintético".into(),
        }],
    }
}

fn ids(reports: &[ScanReport]) -> Vec<&str> {
    reports.iter().map(|r| r.scan_id.as_str()).collect()
}

type Seen = (String, String, Option<Assessment>);

fn sightings(store: &impl HistoryStore, sha: &str) -> Vec<Seen> {
    history::find_by_sha256(store, sha)
        .unwrap()
        .into_iter()
        .map(|s| (s.scan_id, s.subject_id, s.assessment))
        .collect()
}

fn expect(rows: &[(&str, &str, Option<Assessment>)]) -> Vec<Seen> {
    rows.iter()
        .map(|&(scan, subject, a)| (scan.into(), subject.into(), a))
        .collect()
}

/// Simula outro escritor: a primeira leitura não vê o registro que a escrita encontra.
struct Racy {
    inner: MemoryHistory,
    hide_once: Cell<bool>,
}

impl HistoryStore for Racy {
    fn get(&self, scan_id: &str) -> Result<Option<ScanRecord>, StoreError> {
        if self.hide_once.replace(false) {
            return Ok(None);
        }
        self.inner.get(scan_id)
    }
    fn insert(&mut self, record: &ScanRecord) -> Result<(), StoreError> {
        self.inner.insert(record)
    }
    fn sightings(&self, sha256: &str) -> Result<Vec<Sighting>, StoreError> {
        self.inner.sightings(sha256)
    }
    fn page(&self, offset: usize, limit: usize) -> Result<Vec<ScanRecord>, StoreError> {
        self.inner.page(offset, limit)
    }
    fn page_facts(&self, offset: usize, limit: usize) -> Result<Vec<ScanFacts>, StoreError> {
        self.inner.page_facts(offset, limit)
    }
    fn clear(&mut self) -> Result<usize, StoreError> {
        self.inner.clear()
    }
}

/// Casos da porta. Recebe o adaptador para que a F3.2 rode a mesma tabela no SQLite (paridade).
fn t_hist_01_cases(store: &mut impl HistoryStore) {
    let r1 = report("scan-1", 1_000, SHA_A, Assessment::Suspicious);
    let r2 = report("scan-2", 3_000, SHA_A, Assessment::Suspicious);
    let r3 = report("scan-3", 2_000, SHA_B, Assessment::NoEvidenceDetected);

    // grava-e-rele
    assert_eq!(
        history::record_scan(store, &r1),
        Ok(Recorded::New),
        "T-HIST-01/grava-e-rele"
    );
    assert_eq!(
        history::show(store, "scan-1"),
        Ok(Some(r1.clone())),
        "T-HIST-01/grava-e-rele"
    );
    assert_eq!(
        history::show(store, "nao-existe"),
        Ok(None),
        "T-HIST-01/inexistente"
    );

    // mesmo-conteudo-idempotente
    assert_eq!(
        history::record_scan(store, &r1),
        Ok(Recorded::AlreadyPresent),
        "T-HIST-01/mesmo-conteudo-idempotente"
    );

    // mesmo-id-outro-conteudo
    let mut changed = r1.clone();
    changed.duration_ms = 99;
    assert_eq!(
        history::record_scan(store, &changed),
        Err(HistoryError::Conflict("scan-1".into())),
        "T-HIST-01/mesmo-id-outro-conteudo"
    );
    assert_eq!(
        history::show(store, "scan-1"),
        Ok(Some(r1.clone())),
        "T-HIST-01/conflito-preserva"
    );

    // Relatórios recusados pelo domínio: (caso, mutação). Nada pode ser gravado.
    type Mutation = fn(&mut ScanReport);
    let invalid: [(&str, Mutation); 9] = [
        ("versao-incompativel", |r| r.schema_version = "1.0.0".into()),
        ("scan-id-vazio", |r| r.scan_id = " ".into()),
        ("objeto-repetido", |r| {
            r.subjects[1].subject_id = "s0".into()
        }),
        ("pai-inexistente", |r| {
            r.subjects[1].parent_id = Some("s9".into())
        }),
        ("evidencia-sem-objeto", |r| {
            r.evidence[0].subject_id = "s9".into()
        }),
        ("evidencia-repetida", |r| {
            let copy = r.evidence[0].clone();
            r.evidence.push(copy)
        }),
        ("achado-sem-objeto", |r| {
            r.findings[0].subject_id = "s9".into()
        }),
        ("achado-com-referencia-quebrada", |r| {
            r.findings[0].evidence_refs = vec!["e9".into()]
        }),
        ("dois-achados-no-mesmo-objeto", |r| {
            let mut copy = r.findings[0].clone();
            copy.finding_id = "f2".into();
            r.findings.push(copy)
        }),
    ];
    for (name, mutate) in invalid {
        let mut bad = report(&format!("bad-{name}"), 500, SHA_A, Assessment::Suspicious);
        mutate(&mut bad);
        assert!(
            matches!(
                history::record_scan(store, &bad),
                Err(HistoryError::Invalid(_))
            ),
            "T-HIST-01/{name}"
        );
        assert_eq!(
            history::show(store, &bad.scan_id),
            Ok(None),
            "T-HIST-01/{name}: gravou"
        );
    }

    history::record_scan(store, &r2).unwrap();
    history::record_scan(store, &r3).unwrap();

    // busca-por-hash: objeto interno visto em duas análises, mais recente primeiro.
    assert_eq!(
        sightings(store, SHA_A),
        expect(&[
            ("scan-2", "s1", Some(Assessment::Suspicious)),
            ("scan-1", "s1", Some(Assessment::Suspicious)),
        ]),
        "T-HIST-01/busca-por-hash"
    );
    assert_eq!(
        sightings(store, &SHA_A.to_ascii_uppercase()),
        sightings(store, SHA_A),
        "T-HIST-01/busca-por-hash-maiusculas"
    );
    // Objeto sem achado próprio (o ZIP) aparece sem avaliação; em scan-3 o filho também casa.
    assert_eq!(
        sightings(store, SHA_B),
        expect(&[
            ("scan-2", "s0", None),
            ("scan-3", "s0", None),
            ("scan-3", "s1", Some(Assessment::NoEvidenceDetected)),
            ("scan-1", "s0", None),
        ]),
        "T-HIST-01/objeto-sem-achado"
    );
    assert!(
        matches!(
            history::find_by_sha256(store, "abc"),
            Err(HistoryError::Invalid(_))
        ),
        "T-HIST-01/hash-invalido"
    );

    // pagina-ordenada: horário decrescente, páginas sem sobreposição.
    assert_eq!(
        ids(&history::list(store, 0, 2).unwrap()),
        ["scan-2", "scan-3"],
        "T-HIST-01/pagina-ordenada"
    );
    assert_eq!(
        ids(&history::list(store, 2, 2).unwrap()),
        ["scan-1"],
        "T-HIST-01/pagina-ordenada"
    );
    for limit in [0, history::MAX_PAGE + 1] {
        assert!(
            matches!(
                history::list(store, 0, limit),
                Err(HistoryError::Invalid(_))
            ),
            "T-HIST-01/limite-de-pagina-{limit}"
        );
    }
}

fn temp_db(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cerberus-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("historico.sqlite")
}

#[test]
fn t_hist_01_porta_grava_rele_e_recusa_o_que_o_dominio_recusa() {
    let mut memory = MemoryHistory::default();
    t_hist_01_cases(&mut memory);

    // paridade-sqlite: a mesma tabela no adaptador durável, e o conteúdo final igual ao da memória.
    let path = temp_db("t-hist-01");
    t_hist_01_cases(&mut SqliteHistory::open(&path).unwrap());
    let reopened = SqliteHistory::open(&path).unwrap();
    assert_eq!(
        reopened.page(0, history::MAX_PAGE).unwrap(),
        memory.page(0, history::MAX_PAGE).unwrap(),
        "T-HIST-01/paridade-sqlite-apos-reabrir"
    );
    assert_eq!(
        history::list_facts(&reopened, 0, history::MAX_PAGE).unwrap(),
        history::list_facts(&memory, 0, history::MAX_PAGE).unwrap(),
        "T-HIST-01/paridade-fatos-estruturais"
    );

    // corrida-entre-escritores: a escrita acha o registro que a leitura não viu e decide de novo.
    let r = report("scan-r", 1, SHA_A, Assessment::Suspicious);
    let mut inner = MemoryHistory::default();
    history::record_scan(&mut inner, &r).unwrap();
    let mut racy = Racy {
        inner,
        hide_once: Cell::new(true),
    };
    assert_eq!(
        history::record_scan(&mut racy, &r),
        Ok(Recorded::AlreadyPresent),
        "T-HIST-01/corrida-entre-escritores"
    );
    let mut other = r.clone();
    other.duration_ms = 7;
    racy.hide_once.set(true);
    assert_eq!(
        history::record_scan(&mut racy, &other),
        Err(HistoryError::Conflict("scan-r".into())),
        "T-HIST-01/corrida-com-conflito"
    );
}

#[test]
fn t_hist_02_esquema_sqlite_so_estrutural_e_abertura_recusa_banco_alheio() {
    let path = temp_db("t-hist-02");
    drop(SqliteHistory::open(&path).unwrap());
    let conn = rusqlite::Connection::open(&path).unwrap();

    // objetos-instalados: só tabelas e índices; nada de trigger ou view no esquema efetivo.
    let mut stmt = conn
        .prepare("SELECT type, name, coalesce(sql, '') FROM sqlite_schema")
        .unwrap();
    let objects: Vec<(String, String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    drop(stmt);
    let mut tables: Vec<&str> = objects
        .iter()
        .filter(|o| o.0 == "table")
        .map(|o| o.1.as_str())
        .collect();
    tables.sort_unstable();
    assert_eq!(
        tables,
        ["evidence", "findings", "graph_cursors", "scans", "subjects"],
        "T-HIST-02/objetos-instalados"
    );
    for (kind, name, _) in &objects {
        assert!(
            kind == "table" || kind == "index",
            "T-HIST-02/objetos-instalados: {kind} {name}"
        );
    }

    // ddl-sem-regra: tokens que escondem decisão no banco (ADR-001). Revisão manual cobre o resto.
    for (_, name, sql) in &objects {
        let sql = sql.to_ascii_uppercase();
        for token in [
            "CHECK",
            "DEFAULT",
            "GENERATED",
            "CASE",
            "ON DELETE",
            "ON UPDATE",
            "ON CONFLICT",
            "TRIGGER",
        ] {
            assert!(
                !sql.contains(token),
                "T-HIST-02/ddl-sem-regra: {token} em {name}"
            );
        }
    }
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, sqlite_store::SCHEMA, "T-HIST-02/versao-gravada");

    // fk-rejeita: o DDL declara a FK; objeto de análise inexistente é recusado, não corrigido.
    conn.execute_batch("PRAGMA foreign_keys = ON").unwrap();
    assert!(
        conn.execute(
            "INSERT INTO subjects (scan_id, subject_id, locator, format, read_status)
             VALUES ('nao-existe', 's0', 'x', 'zip', 'complete')",
            [],
        )
        .is_err(),
        "T-HIST-02/fk-rejeita"
    );

    // registro-corrompido: JSON alterado por fora não volta como relatório.
    let mut store = SqliteHistory::open(&path).unwrap();
    history::record_scan(
        &mut store,
        &report("scan-c", 1, SHA_A, Assessment::Suspicious),
    )
    .unwrap();
    conn.execute(
        "UPDATE scans SET report_json = replace(report_json, 'sintético', 'adulterado')",
        [],
    )
    .unwrap();
    assert!(
        matches!(store.get("scan-c"), Err(StoreError::Backend(_))),
        "T-HIST-02/registro-corrompido"
    );
    drop(store);

    // versao-futura: banco gravado por versão mais nova é recusado sem tocar nele.
    conn.pragma_update(None, "user_version", sqlite_store::SCHEMA + 1)
        .unwrap();
    assert!(
        matches!(SqliteHistory::open(&path), Err(StoreError::Backend(_))),
        "T-HIST-02/versao-futura"
    );
    drop(conn);

    // banco-alheio: SQLite com tabelas e sem versão do Cerberus não é migrado por cima.
    let other = temp_db("t-hist-02-alheio");
    rusqlite::Connection::open(&other)
        .unwrap()
        .execute_batch("CREATE TABLE contatos (nome TEXT)")
        .unwrap();
    assert!(
        matches!(SqliteHistory::open(&other), Err(StoreError::Backend(_))),
        "T-HIST-02/banco-alheio"
    );
}

const T_HIST_03_DB: &str = "CERBERUS_T_HIST_03_DB";
const T_HIST_03_SUBJECTS: usize = 100_000;

/// Lote grande: um ZIP com muitos objetos internos, para a transação durar o bastante.
fn big_report(scan_id: &str) -> ScanReport {
    let mut r = report(scan_id, 10, SHA_A, Assessment::Suspicious);
    for i in 2..T_HIST_03_SUBJECTS {
        r.subjects
            .push(subject(&format!("s{i}"), Some("s0"), SHA_B));
    }
    r
}

/// Processo filho do T-HIST-03; sem a variável de ambiente, não faz nada.
#[test]
fn t_hist_03_auxiliar_processo_filho() {
    let Ok(path) = std::env::var(T_HIST_03_DB) else {
        return;
    };
    let record = history::to_record(&big_report("scan-grande")).unwrap();
    let mut store = SqliteHistory::open(std::path::Path::new(&path)).unwrap();
    println!("aberto");
    store.insert(&record).unwrap();
    println!("gravado");
    // Fica vivo para o pai matar depois do commit, como uma queda logo após gravar.
    std::thread::sleep(std::time::Duration::from_secs(60));
}

/// Inicia o filho, espera `aberto`, e mata quando `kill_after` disser; devolve o que ele imprimiu.
fn run_child_and_kill(path: &std::path::Path, wait_commit: bool) -> String {
    use std::io::{BufRead, BufReader};
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "t_hist_03_auxiliar_processo_filho",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(T_HIST_03_DB, path)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut seen = String::new();
    let target = if wait_commit { "gravado" } else { "aberto" };
    for line in lines.by_ref() {
        let line = line.unwrap();
        seen.push_str(&line);
        seen.push('\n');
        // O libtest pode prefixar a primeira linha com "test nome ... ".
        if line.trim_end().ends_with(target) {
            break;
        }
    }
    if !wait_commit {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // TerminateProcess: queda abrupta, sem destrutores nem rollback do processo.
    child.kill().unwrap();
    child.wait().unwrap();
    seen
}

fn count(conn: &rusqlite::Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[test]
fn t_hist_03_queda_do_processo_deixa_lote_inteiro_ou_nada() {
    for (name, wait_commit) in [
        ("morto-no-meio-do-lote", false),
        ("morto-depois-do-commit", true),
    ] {
        let path = temp_db(&format!("t-hist-03-{name}"));
        drop(SqliteHistory::open(&path).unwrap());
        let printed = run_child_and_kill(&path, wait_commit);
        assert_eq!(
            printed.contains("gravado"),
            wait_commit,
            "T-HIST-03/{name}: o filho terminou o lote antes da queda planejada; aumente o lote"
        );

        // Reabrir aplica ou descarta o WAL; o banco fica íntegro.
        let mut store = SqliteHistory::open(&path).unwrap();
        let conn = rusqlite::Connection::open(&path).unwrap();
        let check: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(check, "ok", "T-HIST-03/{name}: integridade");

        let expected_subjects = if wait_commit {
            T_HIST_03_SUBJECTS as i64
        } else {
            0
        };
        let expected_scans = i64::from(wait_commit);
        assert_eq!(
            count(&conn, "graph_cursors"),
            expected_scans,
            "T-HIST-03/cursor-atomico"
        );
        assert_eq!(
            count(&conn, "scans"),
            expected_scans,
            "T-HIST-03/{name}: análises"
        );
        assert_eq!(
            count(&conn, "subjects"),
            expected_subjects,
            "T-HIST-03/{name}: objetos órfãos ou faltando"
        );
        assert_eq!(
            count(&conn, "evidence"),
            expected_scans,
            "T-HIST-03/{name}: evidências"
        );
        assert_eq!(
            count(&conn, "findings"),
            expected_scans,
            "T-HIST-03/{name}: achados"
        );

        if wait_commit {
            // Recria a forma v1 apenas na fixture e verifica a migração com dados.
            drop(store);
            conn.execute_batch("DROP TABLE graph_cursors; PRAGMA user_version = 1")
                .unwrap();
            store = SqliteHistory::open(&path).unwrap();
            // projecao-confere-com-json: as colunas são cópia fiel dos campos do JSON gravado.
            let stored = store
                .get("scan-grande")
                .unwrap()
                .expect("lote confirmado sumiu");
            assert_eq!(
                stored.report,
                big_report("scan-grande"),
                "T-HIST-03/{name}: relatório"
            );
            let mut stmt = conn
                .prepare(
                    "SELECT subject_id, parent_id, locator, sha256, format, read_status, size
                     FROM subjects WHERE scan_id = 'scan-grande' ORDER BY subject_id",
                )
                .unwrap();
            type Row = (
                String,
                Option<String>,
                String,
                Option<String>,
                String,
                String,
                Option<i64>,
            );
            let columns: Vec<Row> = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let enum_name = |v: serde_json::Value| v.as_str().unwrap().to_string();
            let mut from_json: Vec<Row> = stored
                .report
                .subjects
                .iter()
                .map(|s| {
                    (
                        s.subject_id.clone(),
                        s.parent_id.clone(),
                        s.locator.clone(),
                        s.sha256.clone(),
                        enum_name(serde_json::to_value(s.format).unwrap()),
                        enum_name(serde_json::to_value(s.read_status).unwrap()),
                        s.size.map(|v| v as i64),
                    )
                })
                .collect();
            from_json.sort_by(|a, b| a.0.cmp(&b.0));
            assert!(columns == from_json, "T-HIST-03/projecao-confere-com-json");
        } else {
            // escreve-depois-da-queda: o lote perdido pode ser gravado de novo.
            assert_eq!(
                history::record_scan(&mut store, &big_report("scan-grande")),
                Ok(Recorded::New),
                "T-HIST-03/{name}: regravar"
            );
        }
    }
}

#[test]
fn t_hist_04_falta_de_espaco_recusa_o_lote_sem_estragar_o_banco() {
    let path = temp_db("t-hist-04");
    let mut store = SqliteHistory::open(&path).unwrap();
    let small = report("scan-pequeno", 1, SHA_A, Assessment::Suspicious);
    history::record_scan(&mut store, &small).unwrap();
    let pages: u64 = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))
        .unwrap() as u64;

    // lote-grande-recusado: o banco cheio devolve erro e não grava parte do lote.
    store.limit_pages(pages + 2).unwrap();
    let big = big_report("scan-sem-espaco");
    assert!(
        matches!(
            history::record_scan(&mut store, &big),
            Err(HistoryError::Store(StoreError::Backend(_)))
        ),
        "T-HIST-04/lote-grande-recusado"
    );
    assert_eq!(
        history::show(&store, "scan-sem-espaco"),
        Ok(None),
        "T-HIST-04/nada-parcial"
    );

    // dados-anteriores-intactos e integridade, lidos por outra conexão.
    assert_eq!(
        history::show(&store, "scan-pequeno"),
        Ok(Some(small)),
        "T-HIST-04/dados-anteriores-intactos"
    );
    let conn = rusqlite::Connection::open(&path).unwrap();
    let check: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok", "T-HIST-04/integridade");
    let orphans: i64 = conn
        .query_row(
            "SELECT count(*) FROM subjects WHERE scan_id = 'scan-sem-espaco'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(orphans, 0, "T-HIST-04/nada-parcial");

    // volta-a-gravar: com espaço de novo, o mesmo lote entra inteiro.
    store.limit_pages(1 << 30).unwrap();
    assert_eq!(
        history::record_scan(&mut store, &big),
        Ok(Recorded::New),
        "T-HIST-04/volta-a-gravar"
    );
}

#[test]
fn t_hist_05_apagar_tira_os_dados_do_disco() {
    // memoria-e-sqlite: a mesma operação nos dois adaptadores (paridade, DB-01).
    let mut memory = MemoryHistory::default();
    history::record_scan(
        &mut memory,
        &report("scan-m", 1, SHA_A, Assessment::Suspicious),
    )
    .unwrap();
    assert_eq!(
        history::clear(&mut memory),
        Ok(1),
        "T-HIST-05/memoria-conta"
    );
    assert_eq!(
        history::list(&memory, 0, 10),
        Ok(vec![]),
        "T-HIST-05/memoria-vazia"
    );

    let path = temp_db("t-hist-05");
    let mut store = SqliteHistory::open(&path).unwrap();
    let marker = "SENTINELA-T-HIST-05-caminho-pessoal";
    for i in 0..50u64 {
        let mut r = report(&format!("scan-{i}"), i, SHA_A, Assessment::Suspicious);
        r.subjects[0].locator = format!("C:/Users/{marker}/mod-{i}.zip");
        history::record_scan(&mut store, &r).unwrap();
    }
    assert_eq!(history::clear(&mut store), Ok(50), "T-HIST-05/sqlite-conta");
    assert_eq!(
        history::list(&store, 0, 10),
        Ok(vec![]),
        "T-HIST-05/sqlite-vazio"
    );
    assert_eq!(
        history::find_by_sha256(&store, SHA_A).map(|s| s.len()),
        Ok(0),
        "T-HIST-05/sem-ocorrencias"
    );
    // banco-integro-e-gravavel: continua aceitando análises depois de apagar.
    history::record_scan(
        &mut store,
        &report("scan-novo", 99, SHA_B, Assessment::Suspicious),
    )
    .unwrap();
    drop(store);
    let conn = rusqlite::Connection::open(&path).unwrap();
    let check: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok", "T-HIST-05/integridade");
    drop(conn);
    // sentinela-fora-do-disco: nem o arquivo nem o WAL guardam os caminhos apagados.
    for suffix in ["", "-wal"] {
        let file = PathBuf::from(format!("{}{suffix}", path.display()));
        if let Ok(bytes) = std::fs::read(&file) {
            assert!(
                !bytes.windows(marker.len()).any(|w| w == marker.as_bytes()),
                "T-HIST-05/sentinela-fora-do-disco{suffix}"
            );
        }
    }
}
