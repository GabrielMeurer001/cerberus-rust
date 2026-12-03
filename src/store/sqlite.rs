//! Histórico em SQLite (F3, ADR-011). Só estrutura: o JSON canônico é a fonte da verdade e as
//! colunas são cópia dos campos para consulta. Sem CHECK, DEFAULT, trigger, view, UPSERT nem
//! ação referencial (ADR-001); as FKs só rejeitam.

use std::path::Path;

use rusqlite::{Connection, ErrorCode, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::domain::contract::{Assessment, ReadStatus, ScanReport};
use crate::domain::history::{HistoryStore, ScanFacts, ScanRecord, Sighting, StoreError};

/// Versão do esquema gravada em `PRAGMA user_version`.
pub const SCHEMA: i64 = 2;

const GRAPH_CURSORS: &str = "CREATE TABLE graph_cursors (
    scan_id TEXT NOT NULL PRIMARY KEY REFERENCES scans (scan_id),
    watermark INTEGER NOT NULL
) STRICT;";

fn insert_cursor(conn: &Connection, report: &ScanReport) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO graph_cursors (scan_id, watermark) VALUES (?1, ?2)",
        params![
            report.scan_id,
            crate::domain::graph::watermark(report) as i64
        ],
    )
    .map_err(backend)?;
    Ok(())
}

fn migrate_graph(conn: &Connection, _from: i64) -> Result<(), StoreError> {
    conn.execute_batch(GRAPH_CURSORS).map_err(backend)?;
    let mut stmt = conn
        .prepare("SELECT report_sha256, report_json FROM scans")
        .map_err(backend)?;
    let mut rows = stmt.query([]).map_err(backend)?;
    while let Some(row) = rows.next().map_err(backend)? {
        let record = decode(row.get(0).map_err(backend)?, row.get(1).map_err(backend)?)?;
        insert_cursor(conn, &record.report)?;
    }
    Ok(())
}

const MIGRATION_1: &str = "
CREATE TABLE scans (
    scan_id TEXT NOT NULL PRIMARY KEY,
    schema_version TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    started_unix_ms INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    report_sha256 TEXT NOT NULL,
    report_json TEXT NOT NULL
) STRICT;
CREATE INDEX scans_by_time ON scans (started_unix_ms DESC, scan_id);
CREATE TABLE subjects (
    scan_id TEXT NOT NULL REFERENCES scans (scan_id),
    subject_id TEXT NOT NULL,
    parent_id TEXT,
    locator TEXT NOT NULL,
    sha256 TEXT,
    format TEXT NOT NULL,
    read_status TEXT NOT NULL,
    size INTEGER,
    PRIMARY KEY (scan_id, subject_id)
) STRICT;
CREATE INDEX subjects_by_sha256 ON subjects (sha256);
CREATE TABLE evidence (
    scan_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    origin TEXT NOT NULL,
    indicator TEXT,
    PRIMARY KEY (scan_id, evidence_id),
    FOREIGN KEY (scan_id, subject_id) REFERENCES subjects (scan_id, subject_id)
) STRICT;
CREATE TABLE findings (
    scan_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    assessment TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    PRIMARY KEY (scan_id, finding_id),
    FOREIGN KEY (scan_id, subject_id) REFERENCES subjects (scan_id, subject_id)
) STRICT;
";

pub struct SqliteHistory {
    conn: Connection,
}

pub(crate) fn backend(e: impl std::fmt::Display) -> StoreError {
    StoreError::Backend(e.to_string())
}

/// Nome serde de um enum (`"complete"`, `"zip"`...): cópia de representação.
pub(crate) fn name<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        other => unreachable!("enum serializa como texto: {other:?}"),
    }
}

pub(crate) fn int(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| backend(format!("{value} não cabe em INTEGER")))
}

/// Abre ou cria um banco do Cerberus na versão `schema`. Recusa versão futura, arquivo SQLite
/// alheio e banco de outro tipo (a tabela `marker` identifica o tipo).
pub(crate) fn open_versioned(
    path: &Path,
    migration: &str,
    schema: i64,
    marker: &str,
    kind: &str,
) -> Result<Connection, StoreError> {
    open_migrating(path, migration, schema, marker, kind, None)
}

/// Leva o banco da versão `from` (a partir de 1, o `migration` inicial) até a atual, em passos.
pub(crate) type Migration = fn(&Connection, i64) -> Result<(), StoreError>;

pub(crate) fn open_migrating(
    path: &Path,
    migration: &str,
    schema: i64,
    marker: &str,
    kind: &str,
    upgrade: Option<Migration>,
) -> Result<Connection, StoreError> {
    let mut conn = Connection::open(path).map_err(backend)?;
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;",
    )
    .map_err(backend)?;
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(backend)?;
    let has_table = |conn: &Connection, table: &str| -> Result<bool, StoreError> {
        conn.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?1",
            [table],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n > 0)
        .map_err(backend)
    };
    if version == schema && has_table(&conn, marker)? {
        return Ok(conn);
    }
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(backend)?;
    let version: i64 = tx
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(backend)?;
    if version == 0 {
        let objects: i64 = tx
            .query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))
            .map_err(backend)?;
        if objects > 0 {
            return Err(backend("banco SQLite sem versão do Cerberus; recusado"));
        }
        tx.execute_batch(migration).map_err(backend)?;
        if let Some(migrate) = upgrade {
            migrate(&tx, 1)?;
        }
    } else {
        if !has_table(&tx, marker)? {
            return Err(backend(format!("o banco não é de {kind}; recusado")));
        }
        if version != schema {
            match upgrade {
                Some(migrate) if (1..schema).contains(&version) => migrate(&tx, version)?,
                _ => {
                    return Err(backend(format!(
                        "banco de {kind} na versão {version}; esta versão lê até {schema}"
                    )));
                }
            }
        }
    }
    tx.pragma_update(None, "user_version", schema)
        .map_err(backend)?;
    tx.commit().map_err(backend)?;
    Ok(conn)
}

impl SqliteHistory {
    /// Abre ou cria o banco. Recusa versão futura e arquivo SQLite que não é do histórico.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = open_migrating(
            path,
            MIGRATION_1,
            SCHEMA,
            "scans",
            "histórico de análises",
            Some(migrate_graph),
        )?;
        Ok(Self { conn })
    }

    /// Limita o tamanho do banco nesta conexão (`PRAGMA max_page_count`). Passado o limite, a
    /// gravação falha com o mesmo `SQLITE_FULL` de disco cheio e o lote não entra.
    pub fn limit_pages(&self, pages: u64) -> Result<(), StoreError> {
        self.conn
            .pragma_update(None, "max_page_count", int(pages)?)
            .map_err(backend)
    }

    fn records(
        &self,
        sql: &str,
        args: impl rusqlite::Params,
    ) -> Result<Vec<ScanRecord>, StoreError> {
        let mut stmt = self.conn.prepare(sql).map_err(backend)?;
        let rows = stmt
            .query_map(args, |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(backend)?;
        rows.map(|row| {
            let (sha, json) = row.map_err(backend)?;
            decode(sha, json)
        })
        .collect()
    }
}

/// Relê o JSON e confere o hash gravado: corrupção vira erro, nunca relatório adulterado.
fn decode(report_sha256: String, canonical_json: String) -> Result<ScanRecord, StoreError> {
    if format!("{:x}", Sha256::digest(canonical_json.as_bytes())) != report_sha256 {
        return Err(backend(
            "registro corrompido: hash do relatório não confere",
        ));
    }
    let report: ScanReport = serde_json::from_str(&canonical_json).map_err(backend)?;
    Ok(ScanRecord {
        report,
        report_sha256,
        canonical_json,
    })
}

impl HistoryStore for SqliteHistory {
    /// Apaga filhos antes dos pais numa transação (sem CASCADE: a ordem fica em Rust, ADR-001) e
    /// depois reescreve o arquivo com `secure_delete` e `VACUUM`, para os caminhos apagados não
    /// sobrarem em páginas livres nem no WAL (SEC-02).
    fn clear(&mut self) -> Result<usize, StoreError> {
        let tx = self.conn.transaction().map_err(backend)?;
        let n: i64 = tx
            .query_row("SELECT count(*) FROM scans", [], |r| r.get(0))
            .map_err(backend)?;
        tx.execute_batch(
            "DELETE FROM findings; DELETE FROM evidence; DELETE FROM subjects;
             DELETE FROM graph_cursors; DELETE FROM scans;",
        )
        .map_err(backend)?;
        tx.commit().map_err(backend)?;
        self.conn
            .execute_batch("PRAGMA secure_delete = ON; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(backend)?;
        Ok(n as usize)
    }

    fn get(&self, scan_id: &str) -> Result<Option<ScanRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT s.report_sha256, s.report_json, g.watermark FROM scans s
                 LEFT JOIN graph_cursors g ON g.scan_id = s.scan_id WHERE s.scan_id = ?1",
                [scan_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(backend)?
            .map(|(sha, json, watermark)| {
                let record = decode(sha, json)?;
                if crate::domain::graph::watermark(&record.report) as i64 != watermark {
                    return Err(backend("cursor incompatível com o relatório gravado"));
                }
                Ok(record)
            })
            .transpose()
    }

    fn insert(&mut self, record: &ScanRecord) -> Result<(), StoreError> {
        let r = &record.report;
        let tx = self.conn.transaction().map_err(backend)?;
        let inserted = tx.execute(
            "INSERT INTO scans (scan_id, schema_version, tool_version, policy_version,
                started_unix_ms, duration_ms, report_sha256, report_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                r.scan_id,
                r.schema_version,
                r.tool_version,
                r.policy_version,
                int(r.started_unix_ms)?,
                int(r.duration_ms)?,
                record.report_sha256,
                record.canonical_json
            ],
        );
        match inserted {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == ErrorCode::ConstraintViolation =>
            {
                return Err(StoreError::Duplicate(r.scan_id.clone()));
            }
            Err(e) => return Err(backend(e)),
        }
        insert_cursor(&tx, r)?;
        for s in &r.subjects {
            tx.execute(
                "INSERT INTO subjects (scan_id, subject_id, parent_id, locator, sha256, format,
                    read_status, size) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    r.scan_id,
                    s.subject_id,
                    s.parent_id,
                    s.locator,
                    s.sha256,
                    name(&s.format),
                    name(&s.read_status),
                    s.size.map(int).transpose()?
                ],
            )
            .map_err(backend)?;
        }
        for e in &r.evidence {
            tx.execute(
                "INSERT INTO evidence (scan_id, evidence_id, subject_id, origin, indicator)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    r.scan_id,
                    e.evidence_id,
                    e.subject_id,
                    e.origin,
                    e.indicator.as_ref().map(name)
                ],
            )
            .map_err(backend)?;
        }
        for f in &r.findings {
            tx.execute(
                "INSERT INTO findings (scan_id, finding_id, subject_id, assessment, policy_version)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    r.scan_id,
                    f.finding_id,
                    f.subject_id,
                    name(&f.assessment),
                    f.policy_version
                ],
            )
            .map_err(backend)?;
        }
        tx.commit().map_err(backend)
    }

    fn sightings(&self, sha256: &str) -> Result<Vec<Sighting>, StoreError> {
        // JOIN estrutural sobre fatos gravados (ADR-001): o achado volta como foi gravado.
        let mut stmt = self
            .conn
            .prepare(
                "SELECT s.scan_id, sc.started_unix_ms, s.subject_id, s.locator,
                        f.assessment, f.policy_version
                 FROM subjects s
                 JOIN scans sc ON sc.scan_id = s.scan_id
                 LEFT JOIN findings f ON f.scan_id = s.scan_id AND f.subject_id = s.subject_id
                 WHERE s.sha256 = ?1
                 ORDER BY sc.started_unix_ms DESC, s.scan_id ASC, s.subject_id ASC",
            )
            .map_err(backend)?;
        let rows = stmt
            .query_map([sha256], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                ))
            })
            .map_err(backend)?;
        rows.map(|row| {
            let (scan_id, started, subject_id, locator, assessment, policy_version) =
                row.map_err(backend)?;
            Ok(Sighting {
                scan_id,
                started_unix_ms: u64::try_from(started).map_err(backend)?,
                subject_id,
                locator,
                assessment: assessment
                    .map(|a| serde_json::from_value(serde_json::Value::String(a)))
                    .transpose()
                    .map_err(backend)?,
                policy_version,
            })
        })
        .collect()
    }

    fn page(&self, offset: usize, limit: usize) -> Result<Vec<ScanRecord>, StoreError> {
        self.records(
            "SELECT report_sha256, report_json FROM scans
             ORDER BY started_unix_ms DESC, scan_id ASC LIMIT ?1 OFFSET ?2",
            params![int(limit as u64)?, int(offset as u64)?],
        )
    }

    fn page_facts(&self, offset: usize, limit: usize) -> Result<Vec<ScanFacts>, StoreError> {
        // Leituras estruturais sem carregar report_json; agregações ficam na aplicação (ADR-001).
        let mut scan_stmt = self
            .conn
            .prepare(
                "SELECT scan_id, started_unix_ms, duration_ms FROM scans
                 ORDER BY started_unix_ms DESC, scan_id ASC LIMIT ?1 OFFSET ?2",
            )
            .map_err(backend)?;
        let mut subj_stmt = self
            .conn
            .prepare(
                "SELECT parent_id, locator, read_status FROM subjects
                 WHERE scan_id = ?1 ORDER BY rowid ASC",
            )
            .map_err(backend)?;
        let mut find_stmt = self
            .conn
            .prepare(
                "SELECT assessment FROM findings
                 WHERE scan_id = ?1 ORDER BY rowid ASC",
            )
            .map_err(backend)?;

        let headers = scan_stmt
            .query_map(params![int(limit as u64)?, int(offset as u64)?], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(backend)?;

        let mut out = Vec::new();
        for header in headers {
            let (scan_id, started, duration) = header.map_err(backend)?;
            let mut top_locators = Vec::new();
            let mut read_statuses = Vec::new();
            let subj_rows = subj_stmt
                .query_map([&scan_id], |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(backend)?;
            for row in subj_rows {
                let (parent_id, locator, status) = row.map_err(backend)?;
                if parent_id.is_none() {
                    top_locators.push(locator);
                }
                let parsed: ReadStatus =
                    serde_json::from_value(serde_json::Value::String(status)).map_err(backend)?;
                read_statuses.push(parsed);
            }

            let mut assessments = Vec::new();
            let find_rows = find_stmt
                .query_map([&scan_id], |r| r.get::<_, String>(0))
                .map_err(backend)?;
            for row in find_rows {
                let assessment = row.map_err(backend)?;
                let parsed: Assessment =
                    serde_json::from_value(serde_json::Value::String(assessment))
                        .map_err(backend)?;
                assessments.push(parsed);
            }

            out.push(ScanFacts {
                scan_id,
                started_unix_ms: u64::try_from(started).map_err(backend)?,
                duration_ms: u64::try_from(duration).map_err(backend)?,
                top_locators,
                read_statuses,
                assessments,
            });
        }
        Ok(out)
    }
}
