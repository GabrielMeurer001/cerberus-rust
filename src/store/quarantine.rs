//! Registro da quarentena em banco próprio (`quarentena.sqlite`, ADR-022). Só estrutura: mover,
//! conferir e decidir ficam em `crate::quarantine` e `domain::quarantine` (ADR-001).

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use super::sqlite::{backend, int, name, open_versioned};
use crate::domain::history::StoreError;
use crate::domain::quarantine::{QuarantineRecord, QuarantineStatus};

pub const SCHEMA: i64 = 1;

const MIGRATION_1: &str = "
CREATE TABLE quarantine_items (
    item_id TEXT NOT NULL PRIMARY KEY,
    sha256 TEXT NOT NULL,
    original_path TEXT NOT NULL,
    size INTEGER NOT NULL,
    scan_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    quarantined_at_unix_ms INTEGER NOT NULL,
    updated_at_unix_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX quarantine_by_time ON quarantine_items (quarantined_at_unix_ms DESC, item_id);
";

pub struct QuarantineDb {
    conn: Connection,
}

fn status_of(text: &str) -> Result<QuarantineStatus, StoreError> {
    serde_json::from_value(serde_json::Value::String(text.to_string())).map_err(backend)
}

impl QuarantineDb {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = open_versioned(path, MIGRATION_1, SCHEMA, "quarantine_items", "quarentena")?;
        Ok(Self { conn })
    }

    pub fn insert(&mut self, r: &QuarantineRecord) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT INTO quarantine_items (item_id, sha256, original_path, size, scan_id, reason,
                    status, quarantined_at_unix_ms, updated_at_unix_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    r.item_id,
                    r.sha256,
                    r.original_path,
                    int(r.size)?,
                    r.scan_id,
                    r.reason,
                    name(&r.status),
                    int(r.quarantined_at_unix_ms)?,
                    int(r.updated_at_unix_ms)?,
                ],
            )
            .map_err(backend)?;
        Ok(())
    }

    pub fn set_status(
        &mut self,
        item_id: &str,
        status: QuarantineStatus,
        at_unix_ms: u64,
    ) -> Result<(), StoreError> {
        let changed = self
            .conn
            .execute(
                "UPDATE quarantine_items SET status = ?2, updated_at_unix_ms = ?3 WHERE item_id = ?1",
                params![item_id, name(&status), int(at_unix_ms)?],
            )
            .map_err(backend)?;
        if changed == 1 {
            Ok(())
        } else {
            Err(backend(format!(
                "item de quarentena desconhecido: {item_id}"
            )))
        }
    }

    fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(QuarantineRecord, String)> {
        Ok((
            QuarantineRecord {
                item_id: r.get(0)?,
                sha256: r.get(1)?,
                original_path: r.get(2)?,
                size: r.get::<_, i64>(3)? as u64,
                scan_id: r.get(4)?,
                reason: r.get(5)?,
                status: QuarantineStatus::Isolated,
                quarantined_at_unix_ms: r.get::<_, i64>(7)? as u64,
                updated_at_unix_ms: r.get::<_, i64>(8)? as u64,
            },
            r.get(6)?,
        ))
    }

    const COLUMNS: &str = "item_id, sha256, original_path, size, scan_id, reason, status,
        quarantined_at_unix_ms, updated_at_unix_ms";

    pub fn get(&self, item_id: &str) -> Result<Option<QuarantineRecord>, StoreError> {
        let found = self
            .conn
            .query_row(
                &format!(
                    "SELECT {} FROM quarantine_items WHERE item_id = ?1",
                    Self::COLUMNS
                ),
                [item_id],
                Self::row,
            )
            .optional()
            .map_err(backend)?;
        found
            .map(|(mut r, status)| {
                r.status = status_of(&status)?;
                Ok(r)
            })
            .transpose()
    }

    /// Todos os itens, do mais recente ao mais antigo.
    pub fn list(&self) -> Result<Vec<QuarantineRecord>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {} FROM quarantine_items ORDER BY quarantined_at_unix_ms DESC, item_id",
                Self::COLUMNS
            ))
            .map_err(backend)?;
        let rows = stmt.query_map([], Self::row).map_err(backend)?;
        rows.map(|row| {
            let (mut r, status) = row.map_err(backend)?;
            r.status = status_of(&status)?;
            Ok(r)
        })
        .collect()
    }
}
