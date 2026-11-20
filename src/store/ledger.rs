//! Banco de engenharia com as rodadas do ledger de avaliação (F3.6, ADR-008). Separado do
//! histórico do produto. O JSON da rodada é a fonte da verdade; `run_cases` é cópia estrutural
//! para consulta. Mesmas proibições do ADR-001 que o histórico.

use std::path::Path;

use rusqlite::{Connection, ErrorCode, OptionalExtension, params};

use super::sqlite::{backend, int, name, open_versioned};
use crate::domain::history::StoreError;
use crate::eval::RunRecord;

pub const SCHEMA: i64 = 1;

const MIGRATION_1: &str = "
CREATE TABLE runs (
    run_id TEXT NOT NULL PRIMARY KEY,
    started_unix_ms INTEGER NOT NULL,
    git_commit TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    run_sha256 TEXT NOT NULL,
    run_json TEXT NOT NULL
) STRICT;
CREATE TABLE run_cases (
    run_id TEXT NOT NULL REFERENCES runs (run_id),
    case_id TEXT NOT NULL,
    label TEXT NOT NULL,
    matches INTEGER NOT NULL,
    read_status TEXT NOT NULL,
    format TEXT NOT NULL,
    assessment TEXT NOT NULL,
    duration_us INTEGER NOT NULL,
    PRIMARY KEY (run_id, case_id)
) STRICT;
CREATE INDEX run_cases_by_case ON run_cases (case_id);
";

pub struct LedgerDb {
    conn: Connection,
}

impl LedgerDb {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = open_versioned(path, MIGRATION_1, SCHEMA, "runs", "rodadas do ledger")?;
        Ok(Self { conn })
    }

    /// `(run_sha256, run_json)` da rodada, se gravada.
    pub fn get(&self, run_id: &str) -> Result<Option<(String, String)>, StoreError> {
        self.conn
            .query_row(
                "SELECT run_sha256, run_json FROM runs WHERE run_id = ?1",
                [run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(backend)
    }

    /// Grava a rodada inteira ou nada; `Duplicate` se o `run_id` já existe.
    pub fn insert(
        &mut self,
        record: &RunRecord,
        run_sha256: &str,
        run_json: &str,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(backend)?;
        let inserted = tx.execute(
            "INSERT INTO runs (run_id, started_unix_ms, git_commit, policy_version,
                manifest_sha256, run_sha256, run_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                record.run_id,
                int(record.started_unix_ms)?,
                record.git_commit,
                record.policy_version,
                record.manifest_sha256,
                run_sha256,
                run_json
            ],
        );
        match inserted {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == ErrorCode::ConstraintViolation =>
            {
                return Err(StoreError::Duplicate(record.run_id.clone()));
            }
            Err(e) => return Err(backend(e)),
        }
        for c in &record.cases {
            tx.execute(
                "INSERT INTO run_cases (run_id, case_id, label, matches, read_status, format,
                    assessment, duration_us) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    record.run_id,
                    c.id,
                    name(&c.label),
                    c.matches,
                    name(&c.actual.read_status),
                    name(&c.actual.format),
                    name(&c.actual.assessment),
                    int(c.duration_us)?
                ],
            )
            .map_err(backend)?;
        }
        tx.commit().map_err(backend)
    }

    /// Todas as rodadas, da mais antiga para a mais nova (`started_unix_ms`, depois `run_id`).
    pub fn runs(&self) -> Result<Vec<(String, String)>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT run_sha256, run_json FROM runs ORDER BY started_unix_ms, run_id")
            .map_err(backend)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(backend)?;
        rows.map(|r| r.map_err(backend)).collect()
    }
}
