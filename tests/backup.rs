//! T-BKP: backup e restauração dos bancos SQLite (DB-02, ADR-011, ADR-020, ADR-008).

use std::path::{Path, PathBuf};

use cerberus::domain::contract::{
    Assessment, Evidence, EvidenceCategory, Finding, Format, Indicator, ReadStatus, SCHEMA_VERSION,
    ScanReport, Subject,
};
use cerberus::history;
use cerberus::store::backup::{self, Kind};
use cerberus::store::ledger::LedgerDb;
use cerberus::store::sentinel::SqliteSentinelStore;
use cerberus::store::sqlite::SqliteHistory;

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn report(scan_id: &str, started: u64) -> ScanReport {
    let mut s = Subject::new("s0", None, format!("C:\\mods\\{scan_id}"));
    s.sha256 = Some(SHA.into());
    s.format = Format::Zip;
    s.read_status = ReadStatus::Complete;
    ScanReport {
        schema_version: SCHEMA_VERSION.into(),
        profile: None,
        scan_id: scan_id.into(),
        tool_version: "0.1.0".into(),
        policy_version: "0.3.0".into(),
        started_unix_ms: started,
        duration_ms: 5,
        subjects: vec![s],
        evidence: vec![Evidence {
            evidence_id: "e1".into(),
            subject_id: "s0".into(),
            origin: "yara-x:regras@teste".into(),
            origin_version: "teste".into(),
            category: EvidenceCategory::Observation,
            description: "regra sintética".into(),
            indicator: Some(Indicator::SuspiciousPattern),
        }],
        findings: vec![Finding {
            finding_id: "f1".into(),
            subject_id: "s0".into(),
            policy_version: "0.3.0".into(),
            assessment: Assessment::Suspicious,
            engines_applied: vec!["yara-x:regras@teste".into()],
            evidence_refs: vec!["e1".into()],
            reason: "sintético".into(),
        }],
    }
}

fn temp_dir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cerberus-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn scan_ids(db: &Path) -> Vec<String> {
    let store = SqliteHistory::open(db).unwrap();
    let mut ids: Vec<String> = history::list(&store, 0, 100)
        .unwrap()
        .into_iter()
        .map(|r| r.scan_id)
        .collect();
    ids.sort();
    ids
}

#[test]
fn t_bkp_01_backup_e_restauracao_conferem_antes_de_trocar() {
    let dir = temp_dir("t-bkp-01");
    let db = dir.join("historico.sqlite");
    let mut store = SqliteHistory::open(&db).unwrap();
    history::record_scan(&mut store, &report("scan-1", 1)).unwrap();

    // ida-e-volta-historico: o restore devolve o estado do backup e guarda o atual em `.anterior`.
    let bak = dir.join("historico.bak");
    let digest = backup::backup(Kind::History, &db, &bak).unwrap();
    assert_eq!(digest.len(), 64, "T-BKP-01/sha-do-backup");
    assert!(
        std::fs::read_to_string(backup::sidecar(&bak))
            .unwrap()
            .starts_with(&digest),
        "T-BKP-01/arquivo-de-conferencia"
    );
    history::record_scan(&mut store, &report("scan-2", 2)).unwrap();
    // em-uso-recusado: com o banco aberto o Windows não renomeia; nada muda.
    let in_use = backup::restore(Kind::History, &bak, &db);
    assert!(in_use.is_err(), "T-BKP-01/em-uso-recusado");
    assert!(
        !dir.join("historico.sqlite.anterior").exists(),
        "T-BKP-01/em-uso-sem-anterior"
    );
    drop(store);
    assert_eq!(
        scan_ids(&db),
        ["scan-1", "scan-2"],
        "T-BKP-01/em-uso-intacto"
    );

    backup::restore(Kind::History, &bak, &db).unwrap();
    assert_eq!(scan_ids(&db), ["scan-1"], "T-BKP-01/ida-e-volta-historico");
    let previous = dir.join("historico.sqlite.anterior");
    assert_eq!(
        scan_ids(&previous),
        ["scan-1", "scan-2"],
        "T-BKP-01/anterior-completo"
    );

    // anterior-existente-recusado: não apaga a cópia de segurança anterior.
    assert!(
        backup::restore(Kind::History, &bak, &db).is_err(),
        "T-BKP-01/anterior-existente-recusado"
    );
    std::fs::remove_file(&previous).unwrap();

    // destino-existente-recusado: backup nunca sobrescreve.
    assert!(
        backup::backup(Kind::History, &db, &bak).is_err(),
        "T-BKP-01/destino-existente-recusado"
    );
    // destino-invalido: pasta inexistente falha sem deixar `.parcial`.
    let nowhere = dir.join("nao-existe").join("x.bak");
    assert!(
        backup::backup(Kind::History, &db, &nowhere).is_err(),
        "T-BKP-01/destino-invalido"
    );

    // sha-divergente-recusado: backup alterado depois de gravado.
    let tampered = dir.join("alterado.bak");
    backup::backup(Kind::History, &db, &tampered).unwrap();
    let mut bytes = std::fs::read(&tampered).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&tampered, bytes).unwrap();
    assert!(
        backup::restore(Kind::History, &tampered, &db).is_err(),
        "T-BKP-01/sha-divergente-recusado"
    );

    // corrompido-recusado, alheio-recusado, versao-futura-recusada e tipo-errado: o banco atual
    // continua igual e nenhum `.anterior` aparece.
    let garbage = dir.join("lixo.bak");
    std::fs::write(&garbage, b"isto nao e sqlite").unwrap();
    let alien = dir.join("alheio.bak");
    rusqlite::Connection::open(&alien)
        .unwrap()
        .execute_batch("CREATE TABLE x (a); PRAGMA user_version = 1;")
        .unwrap();
    let future = dir.join("futuro.bak");
    backup::backup(Kind::History, &db, &future).unwrap();
    std::fs::remove_file(backup::sidecar(&future)).unwrap();
    rusqlite::Connection::open(&future)
        .unwrap()
        .execute_batch("PRAGMA user_version = 99;")
        .unwrap();
    let ledger_db = dir.join("ledger.sqlite");
    LedgerDb::open(&ledger_db).unwrap();
    let ledger_bak = dir.join("ledger.bak");
    backup::backup(Kind::Ledger, &ledger_db, &ledger_bak).unwrap();
    for (case, src) in [
        ("corrompido-recusado", &garbage),
        ("alheio-recusado", &alien),
        ("versao-futura-recusada", &future),
        ("tipo-errado", &ledger_bak),
    ] {
        assert!(
            backup::restore(Kind::History, src, &db).is_err(),
            "T-BKP-01/{case}"
        );
        assert_eq!(scan_ids(&db), ["scan-1"], "T-BKP-01/{case}-intacto");
        assert!(!previous.exists(), "T-BKP-01/{case}-sem-anterior");
    }

    // ida-e-volta-sentinel e ida-e-volta-ledger: os outros bancos usam a mesma rotina.
    let sentinel_db = dir.join("sentinel.sqlite");
    SqliteSentinelStore::open(&sentinel_db).unwrap();
    let sentinel_bak = dir.join("sentinel.bak");
    backup::backup(Kind::Sentinel, &sentinel_db, &sentinel_bak).unwrap();
    backup::restore(Kind::Sentinel, &sentinel_bak, &sentinel_db).unwrap();
    SqliteSentinelStore::open(&sentinel_db).expect("T-BKP-01/ida-e-volta-sentinel");
    backup::restore(Kind::Ledger, &ledger_bak, &ledger_db).unwrap();
    LedgerDb::open(&ledger_db).expect("T-BKP-01/ida-e-volta-ledger");
}

#[test]
fn t_bkp_01_backup_durante_escrita_e_consistente() {
    let dir = temp_dir("t-bkp-01-concorrente");
    let db = dir.join("historico.sqlite");
    let mut store = SqliteHistory::open(&db).unwrap();
    history::record_scan(&mut store, &report("scan-0", 0)).unwrap();
    let writer = std::thread::spawn(move || {
        for i in 1..=200u64 {
            history::record_scan(&mut store, &report(&format!("scan-{i}"), i)).unwrap();
        }
    });
    let mut copies = Vec::new();
    for n in 0..5 {
        let bak = dir.join(format!("copia-{n}.bak"));
        backup::backup(Kind::History, &db, &bak).unwrap();
        copies.push(bak);
    }
    writer.join().unwrap();
    // Cada cópia é um banco íntegro em que toda análise gravada está inteira (nenhum lote parcial).
    for bak in copies {
        let conn = rusqlite::Connection::open(&bak).unwrap();
        let scans: i64 = conn
            .query_row("SELECT count(*) FROM scans", [], |r| r.get(0))
            .unwrap();
        let subjects: i64 = conn
            .query_row("SELECT count(*) FROM subjects", [], |r| r.get(0))
            .unwrap();
        assert!(scans >= 1, "T-BKP-01/backup-concorrente-nao-vazio");
        assert_eq!(
            subjects, scans,
            "T-BKP-01/backup-concorrente-sem-lote-parcial"
        );
    }
}

#[test]
fn t_bkp_01_cli_backup_e_restore() {
    let dir = temp_dir("t-bkp-01-cli");
    let db = dir.join("historico.sqlite");
    let mut store = SqliteHistory::open(&db).unwrap();
    history::record_scan(&mut store, &report("scan-cli", 1)).unwrap();
    drop(store);
    let bak = dir.join("cli.bak");
    let run = |args: &[&std::ffi::OsStr]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_cerberus"))
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&[
        "backup".as_ref(),
        "historico".as_ref(),
        db.as_os_str(),
        bak.as_os_str(),
    ]);
    assert!(out.status.success(), "T-BKP-01/cli-backup");
    let out = run(&[
        "restore".as_ref(),
        "historico".as_ref(),
        bak.as_os_str(),
        db.as_os_str(),
    ]);
    assert!(out.status.success(), "T-BKP-01/cli-restore");
    assert_eq!(scan_ids(&db), ["scan-cli"], "T-BKP-01/cli-ida-e-volta");
    let out = run(&[
        "backup".as_ref(),
        "outro".as_ref(),
        db.as_os_str(),
        bak.as_os_str(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "T-BKP-01/cli-banco-desconhecido"
    );
}
