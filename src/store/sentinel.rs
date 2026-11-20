//! Adaptadores em memória e SQLite para `SentinelStore` (ADR-001, ADR-020, DB-01).
//! Só estrutura: o JSON canônico é a fonte da verdade e as colunas são cópia para índice.
//! Sem CHECK, DEFAULT, trigger, view, UPSERT nem ação referencial.

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::{Connection, ErrorCode, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::domain::history::StoreError;
use crate::domain::sentinel::{
    BaselineFileState, EndpointSnapshot, EventEnvelope, EventRecord, IntegrityReport,
    SENTINEL_SCHEMA_VERSION, SentinelStore, SnapshotRecord, TimelineBookmark,
};
use crate::history::{HistoryError, Recorded};
use crate::store::sqlite::{backend, int, name, open_migrating};

/// Versão do esquema do banco `sentinel.sqlite` em `PRAGMA user_version`. A v2 acrescenta a
/// baseline de integridade de arquivos (FIM), que antes vivia só na memória da janela. A v3 guarda a
/// postura (`IntegrityReport`) de cada captura, para reabrir a última captura inteira.
pub const SCHEMA: i64 = 3;

/// Teto de arquivos na baseline; acima disso a gravação é recusada.
pub const MAX_BASELINE_FILES: usize = 32;

const BASELINE: &str = "CREATE TABLE sentinel_baseline (
    locator TEXT NOT NULL PRIMARY KEY,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    modified_unix_ms INTEGER NOT NULL
) STRICT;";

const INTEGRITY: &str = "CREATE TABLE sentinel_integrity (
    snapshot_id TEXT NOT NULL PRIMARY KEY REFERENCES sentinel_snapshots (snapshot_id),
    report_sha256 TEXT NOT NULL,
    report_json TEXT NOT NULL
) STRICT;";

fn migrate(conn: &Connection, from: i64) -> Result<(), StoreError> {
    if from < 2 {
        conn.execute_batch(BASELINE).map_err(backend)?;
    }
    if from < 3 {
        conn.execute_batch(INTEGRITY).map_err(backend)?;
    }
    Ok(())
}

const MIGRATION_1: &str = "
CREATE TABLE sentinel_snapshots (
    snapshot_id TEXT NOT NULL PRIMARY KEY,
    schema_version TEXT NOT NULL,
    observed_at_unix_ms INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    snapshot_sha256 TEXT NOT NULL,
    snapshot_json TEXT NOT NULL
) STRICT;
CREATE INDEX sentinel_snapshots_by_time ON sentinel_snapshots (observed_at_unix_ms DESC, snapshot_id);
CREATE TABLE sentinel_processes (
    snapshot_id TEXT NOT NULL REFERENCES sentinel_snapshots (snapshot_id),
    pid INTEGER NOT NULL,
    created_at_unix_ms INTEGER NOT NULL,
    name TEXT NOT NULL,
    image_path TEXT,
    access TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, pid, created_at_unix_ms)
) STRICT;
CREATE TABLE sentinel_flows (
    snapshot_id TEXT NOT NULL REFERENCES sentinel_snapshots (snapshot_id),
    flow_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    local_addr TEXT NOT NULL,
    local_port INTEGER NOT NULL,
    remote_addr TEXT,
    remote_port INTEGER,
    PRIMARY KEY (snapshot_id, flow_id)
) STRICT;
CREATE TABLE sentinel_events (
    event_id TEXT NOT NULL PRIMARY KEY,
    schema_version TEXT NOT NULL,
    channel TEXT NOT NULL,
    record_id INTEGER NOT NULL,
    event_code INTEGER NOT NULL,
    observed_at_unix_ms INTEGER NOT NULL,
    event_sha256 TEXT NOT NULL,
    event_json TEXT NOT NULL
) STRICT;
CREATE INDEX sentinel_events_by_time ON sentinel_events (observed_at_unix_ms DESC, event_id);
CREATE TABLE sentinel_bookmarks (
    channel TEXT NOT NULL PRIMARY KEY,
    last_record_id INTEGER NOT NULL,
    updated_at_unix_ms INTEGER NOT NULL
) STRICT;
";

/// Adaptador em memória de referência para testes de paridade (`DB-01`).
#[derive(Default)]
pub struct MemorySentinelStore {
    snapshots: BTreeMap<String, SnapshotRecord>,
    events: BTreeMap<String, EventRecord>,
    bookmarks: BTreeMap<String, TimelineBookmark>,
}

impl SentinelStore for MemorySentinelStore {
    fn get_snapshot(&self, snapshot_id: &str) -> Result<Option<SnapshotRecord>, StoreError> {
        Ok(self.snapshots.get(snapshot_id).cloned())
    }

    fn insert_snapshot(&mut self, record: &SnapshotRecord) -> Result<(), StoreError> {
        let id = &record.snapshot.snapshot_id;
        if self.snapshots.contains_key(id) {
            return Err(StoreError::Duplicate(id.clone()));
        }
        self.snapshots.insert(id.clone(), record.clone());
        Ok(())
    }

    fn list_snapshots(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<SnapshotRecord>, StoreError> {
        let mut all: Vec<SnapshotRecord> = self.snapshots.values().cloned().collect();
        all.sort_by(|a, b| {
            b.snapshot
                .observed_at_unix_ms
                .cmp(&a.snapshot.observed_at_unix_ms)
                .then_with(|| a.snapshot.snapshot_id.cmp(&b.snapshot.snapshot_id))
        });
        Ok(all.into_iter().skip(offset).take(limit).collect())
    }

    fn delete_snapshot(&mut self, snapshot_id: &str) -> Result<bool, StoreError> {
        Ok(self.snapshots.remove(snapshot_id).is_some())
    }

    fn insert_event(&mut self, record: &EventRecord) -> Result<(), StoreError> {
        let id = &record.event.event_id;
        if self.events.contains_key(id) {
            return Err(StoreError::Duplicate(id.clone()));
        }
        self.events.insert(id.clone(), record.clone());
        Ok(())
    }

    fn list_events(&self, offset: usize, limit: usize) -> Result<Vec<EventRecord>, StoreError> {
        let mut all: Vec<EventRecord> = self.events.values().cloned().collect();
        all.sort_by(|a, b| {
            b.event
                .observed_at_unix_ms
                .cmp(&a.event.observed_at_unix_ms)
                .then_with(|| a.event.event_id.cmp(&b.event.event_id))
        });
        Ok(all.into_iter().skip(offset).take(limit).collect())
    }

    fn get_bookmark(&self, channel: &str) -> Result<Option<TimelineBookmark>, StoreError> {
        Ok(self.bookmarks.get(channel).cloned())
    }

    fn put_bookmark(&mut self, bookmark: &TimelineBookmark) -> Result<(), StoreError> {
        self.bookmarks
            .insert(bookmark.channel.clone(), bookmark.clone());
        Ok(())
    }
}

/// Adaptador SQLite isolado para o Sentinel (`sentinel.sqlite`).
pub struct SqliteSentinelStore {
    conn: Connection,
}

impl SqliteSentinelStore {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = open_migrating(
            path,
            MIGRATION_1,
            SCHEMA,
            "sentinel_snapshots",
            "telemetria do Sentinel",
            Some(migrate),
        )?;
        Ok(Self { conn })
    }

    /// Troca a baseline inteira numa transação (tudo ou nada). O teto vem do domínio (Rust), não
    /// do SQL (ADR-001).
    pub fn save_baseline(&mut self, files: &[BaselineFileState]) -> Result<(), StoreError> {
        if files.len() > MAX_BASELINE_FILES {
            return Err(backend(format!(
                "baseline com {} arquivos; o teto é {MAX_BASELINE_FILES}",
                files.len()
            )));
        }
        let tx = self.conn.transaction().map_err(backend)?;
        tx.execute("DELETE FROM sentinel_baseline", [])
            .map_err(backend)?;
        for f in files {
            tx.execute(
                "INSERT INTO sentinel_baseline (locator, size, sha256, modified_unix_ms)
                 VALUES (?1, ?2, ?3, ?4)",
                params![f.locator, int(f.size)?, f.sha256, int(f.modified_unix_ms)?],
            )
            .map_err(backend)?;
        }
        tx.commit().map_err(backend)
    }

    /// Baseline gravada, por caminho.
    pub fn baseline(&self) -> Result<Vec<BaselineFileState>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT locator, size, sha256, modified_unix_ms FROM sentinel_baseline
                 ORDER BY locator",
            )
            .map_err(backend)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(BaselineFileState {
                    locator: r.get(0)?,
                    size: r.get::<_, i64>(1)? as u64,
                    sha256: r.get(2)?,
                    modified_unix_ms: r.get::<_, i64>(3)? as u64,
                })
            })
            .map_err(backend)?;
        rows.collect::<Result<_, _>>().map_err(backend)
    }

    /// Limita o número de páginas (`PRAGMA max_page_count`) para testar falha de espaço (`DB-02`).
    pub fn limit_pages(&self, pages: u64) -> Result<(), StoreError> {
        self.conn
            .pragma_update(None, "max_page_count", int(pages)?)
            .map_err(backend)
    }
}

fn decode_snapshot(
    snapshot_sha256: String,
    canonical_json: String,
) -> Result<SnapshotRecord, StoreError> {
    if format!("{:x}", Sha256::digest(canonical_json.as_bytes())) != snapshot_sha256 {
        return Err(backend(
            "registro corrompido: hash do snapshot do Sentinel não confere",
        ));
    }
    let snapshot: EndpointSnapshot = serde_json::from_str(&canonical_json).map_err(backend)?;
    Ok(SnapshotRecord {
        snapshot,
        snapshot_sha256,
        canonical_json,
    })
}

fn decode_event(event_sha256: String, canonical_json: String) -> Result<EventRecord, StoreError> {
    if format!("{:x}", Sha256::digest(canonical_json.as_bytes())) != event_sha256 {
        return Err(backend(
            "registro corrompido: hash do evento do Sentinel não confere",
        ));
    }
    let event: EventEnvelope = serde_json::from_str(&canonical_json).map_err(backend)?;
    Ok(EventRecord {
        event,
        event_sha256,
        canonical_json,
    })
}

impl SentinelStore for SqliteSentinelStore {
    fn get_snapshot(&self, snapshot_id: &str) -> Result<Option<SnapshotRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT snapshot_sha256, snapshot_json FROM sentinel_snapshots WHERE snapshot_id = ?1",
                [snapshot_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(backend)?
            .map(|(sha, json)| decode_snapshot(sha, json))
            .transpose()
    }

    fn insert_snapshot(&mut self, record: &SnapshotRecord) -> Result<(), StoreError> {
        let s = &record.snapshot;
        let tx = self.conn.transaction().map_err(backend)?;
        let inserted = tx.execute(
            "INSERT INTO sentinel_snapshots (snapshot_id, schema_version, observed_at_unix_ms,
                duration_ms, snapshot_sha256, snapshot_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                s.snapshot_id,
                s.schema_version,
                int(s.observed_at_unix_ms)?,
                int(s.duration_ms)?,
                record.snapshot_sha256,
                record.canonical_json
            ],
        );
        match inserted {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == ErrorCode::ConstraintViolation =>
            {
                return Err(StoreError::Duplicate(s.snapshot_id.clone()));
            }
            Err(e) => return Err(backend(e)),
        }
        for p in &s.processes {
            tx.execute(
                "INSERT INTO sentinel_processes (snapshot_id, pid, created_at_unix_ms, name,
                    image_path, access) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    s.snapshot_id,
                    int(u64::from(p.key.pid))?,
                    int(p.key.created_at_unix_ms)?,
                    p.name,
                    p.image_path,
                    name(&p.access)
                ],
            )
            .map_err(backend)?;
        }
        for f in &s.flows {
            tx.execute(
                "INSERT INTO sentinel_flows (snapshot_id, flow_id, pid, protocol, local_addr,
                    local_port, remote_addr, remote_port)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    s.snapshot_id,
                    f.flow_id,
                    int(u64::from(f.pid))?,
                    name(&f.protocol),
                    f.local_addr,
                    int(u64::from(f.local_port))?,
                    f.remote_addr,
                    f.remote_port.map(|p| int(u64::from(p))).transpose()?
                ],
            )
            .map_err(backend)?;
        }
        tx.commit().map_err(backend)
    }

    fn list_snapshots(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<SnapshotRecord>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT snapshot_sha256, snapshot_json FROM sentinel_snapshots
                 ORDER BY observed_at_unix_ms DESC, snapshot_id ASC LIMIT ?1 OFFSET ?2",
            )
            .map_err(backend)?;
        let rows = stmt
            .query_map(params![int(limit as u64)?, int(offset as u64)?], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(backend)?;
        rows.map(|row| {
            let (sha, json) = row.map_err(backend)?;
            decode_snapshot(sha, json)
        })
        .collect()
    }

    fn delete_snapshot(&mut self, snapshot_id: &str) -> Result<bool, StoreError> {
        let tx = self.conn.transaction().map_err(backend)?;
        tx.execute(
            "DELETE FROM sentinel_integrity WHERE snapshot_id = ?1",
            [snapshot_id],
        )
        .map_err(backend)?;
        tx.execute(
            "DELETE FROM sentinel_flows WHERE snapshot_id = ?1",
            [snapshot_id],
        )
        .map_err(backend)?;
        tx.execute(
            "DELETE FROM sentinel_processes WHERE snapshot_id = ?1",
            [snapshot_id],
        )
        .map_err(backend)?;
        let n = tx
            .execute(
                "DELETE FROM sentinel_snapshots WHERE snapshot_id = ?1",
                [snapshot_id],
            )
            .map_err(backend)?;
        tx.commit().map_err(backend)?;
        Ok(n > 0)
    }

    fn insert_event(&mut self, record: &EventRecord) -> Result<(), StoreError> {
        insert_event_row(&self.conn, record)
    }

    fn list_events(&self, offset: usize, limit: usize) -> Result<Vec<EventRecord>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT event_sha256, event_json FROM sentinel_events
                 ORDER BY observed_at_unix_ms DESC, event_id ASC LIMIT ?1 OFFSET ?2",
            )
            .map_err(backend)?;
        let rows = stmt
            .query_map(params![int(limit as u64)?, int(offset as u64)?], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(backend)?;
        rows.map(|row| {
            let (sha, json) = row.map_err(backend)?;
            decode_event(sha, json)
        })
        .collect()
    }

    fn get_bookmark(&self, channel: &str) -> Result<Option<TimelineBookmark>, StoreError> {
        self.conn
            .query_row(
                "SELECT channel, last_record_id, updated_at_unix_ms FROM sentinel_bookmarks WHERE channel = ?1",
                [channel],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(backend)?
            .map(|(ch, last, updated)| {
                Ok(TimelineBookmark {
                    channel: ch,
                    last_record_id: u64::try_from(last).map_err(backend)?,
                    updated_at_unix_ms: u64::try_from(updated).map_err(backend)?,
                })
            })
            .transpose()
    }

    fn put_bookmark(&mut self, bookmark: &TimelineBookmark) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(backend)?;
        write_bookmark(&tx, bookmark)?;
        tx.commit().map_err(backend)
    }
}

/// Valida e grava um `EndpointSnapshot` de forma idempotente (ADR-001).
pub fn record_snapshot(
    store: &mut impl SentinelStore,
    snapshot: &EndpointSnapshot,
) -> Result<Recorded, HistoryError> {
    if snapshot.snapshot_id.trim().is_empty() {
        return Err(HistoryError::Invalid("snapshot_id vazio".into()));
    }
    let canonical_json = snapshot.to_json();
    let validated = EndpointSnapshot::from_json(&canonical_json)
        .map_err(|e| HistoryError::Invalid(e.to_string()))?;
    if validated.schema_version != SENTINEL_SCHEMA_VERSION {
        // Mesma major é aceita, mas preservamos a validação estrutural.
    }
    let snapshot_sha256 = format!("{:x}", Sha256::digest(canonical_json.as_bytes()));
    if let Some(existing) = store
        .get_snapshot(&snapshot.snapshot_id)
        .map_err(HistoryError::Store)?
    {
        return if existing.snapshot_sha256 == snapshot_sha256 {
            Ok(Recorded::AlreadyPresent)
        } else {
            Err(HistoryError::Conflict(snapshot.snapshot_id.clone()))
        };
    }
    let record = SnapshotRecord {
        snapshot: snapshot.clone(),
        snapshot_sha256: snapshot_sha256.clone(),
        canonical_json,
    };
    match store.insert_snapshot(&record) {
        Ok(()) => Ok(Recorded::New),
        Err(StoreError::Duplicate(_)) => {
            let existing = store
                .get_snapshot(&snapshot.snapshot_id)
                .map_err(HistoryError::Store)?
                .ok_or_else(|| HistoryError::Conflict(snapshot.snapshot_id.clone()))?;
            if existing.snapshot_sha256 == snapshot_sha256 {
                Ok(Recorded::AlreadyPresent)
            } else {
                Err(HistoryError::Conflict(snapshot.snapshot_id.clone()))
            }
        }
        Err(e) => Err(HistoryError::Store(e)),
    }
}

/// Valida e grava um `EventEnvelope` de forma idempotente (ADR-001).
pub fn record_event(
    store: &mut impl SentinelStore,
    event: &EventEnvelope,
) -> Result<Recorded, HistoryError> {
    if event.event_id.trim().is_empty() {
        return Err(HistoryError::Invalid("event_id vazio".into()));
    }
    let canonical_json =
        serde_json::to_string_pretty(event).expect("EventEnvelope sempre serializa");
    let event_sha256 = format!("{:x}", Sha256::digest(canonical_json.as_bytes()));
    let record = EventRecord {
        event: event.clone(),
        event_sha256: event_sha256.clone(),
        canonical_json,
    };
    match store.insert_event(&record) {
        Ok(()) => Ok(Recorded::New),
        Err(StoreError::Duplicate(_)) => Ok(Recorded::AlreadyPresent),
        Err(e) => Err(HistoryError::Store(e)),
    }
}

/// Política de retenção decidida inteiramente em Rust (ADR-001): remove snapshots mais antigos que
/// `cutoff_unix_ms` ou que excedam `max_keep` registros mais recentes.
pub fn prune_snapshots(
    store: &mut impl SentinelStore,
    cutoff_unix_ms: u64,
    max_keep: usize,
) -> Result<usize, HistoryError> {
    let all = store
        .list_snapshots(0, 10_000)
        .map_err(HistoryError::Store)?;
    let mut removed = 0;
    for (idx, rec) in all.iter().enumerate() {
        if (idx >= max_keep || rec.snapshot.observed_at_unix_ms < cutoff_unix_ms)
            && store
                .delete_snapshot(&rec.snapshot.snapshot_id)
                .map_err(HistoryError::Store)?
        {
            removed += 1;
        }
    }
    Ok(removed)
}

fn insert_event_row(conn: &Connection, record: &EventRecord) -> Result<(), StoreError> {
    let e = &record.event;
    let inserted = conn.execute(
        "INSERT INTO sentinel_events (event_id, schema_version, channel, record_id,
                event_code, observed_at_unix_ms, event_sha256, event_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            e.event_id,
            e.schema_version,
            e.channel,
            int(e.record_id)?,
            int(u64::from(e.event_code))?,
            int(e.observed_at_unix_ms)?,
            record.event_sha256,
            record.canonical_json
        ],
    );
    match inserted {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(err, _))
            if err.code == ErrorCode::ConstraintViolation =>
        {
            Err(StoreError::Duplicate(e.event_id.clone()))
        }
        Err(err) => Err(backend(err)),
    }
}

fn write_bookmark(conn: &Connection, bookmark: &TimelineBookmark) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM sentinel_bookmarks WHERE channel = ?1",
        [&bookmark.channel],
    )
    .map_err(backend)?;
    conn.execute(
        "INSERT INTO sentinel_bookmarks (channel, last_record_id, updated_at_unix_ms)
             VALUES (?1, ?2, ?3)",
        params![
            bookmark.channel,
            int(bookmark.last_record_id)?,
            int(bookmark.updated_at_unix_ms)?
        ],
    )
    .map_err(backend)?;
    Ok(())
}

impl SqliteSentinelStore {
    /// Capturas mais recentes primeiro (id e horário), para o histórico da janela.
    pub fn recent_snapshots(&self) -> Result<Vec<(String, u64)>, StoreError> {
        let mut stmt = self.conn.prepare("SELECT snapshot_id, observed_at_unix_ms FROM sentinel_snapshots ORDER BY observed_at_unix_ms DESC, snapshot_id LIMIT 50").map_err(backend)?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))
            .map_err(backend)?
            .collect::<Result<_, _>>()
            .map_err(backend)
    }

    /// Guarda a postura da captura `snapshot_id`, que precisa já estar gravada.
    pub fn save_integrity(
        &mut self,
        snapshot_id: &str,
        report: &IntegrityReport,
    ) -> Result<(), StoreError> {
        let json = serde_json::to_string(report).map_err(backend)?;
        let sha = format!("{:x}", Sha256::digest(json.as_bytes()));
        let tx = self.conn.transaction().map_err(backend)?;
        tx.execute(
            "DELETE FROM sentinel_integrity WHERE snapshot_id = ?1",
            [snapshot_id],
        )
        .map_err(backend)?;
        tx.execute(
            "INSERT INTO sentinel_integrity (snapshot_id, report_sha256, report_json) VALUES (?1, ?2, ?3)",
            params![snapshot_id, sha, json],
        )
        .map_err(backend)?;
        tx.commit().map_err(backend)
    }

    /// Postura gravada com a captura; recusa registro cujo hash não confere.
    pub fn integrity(&self, snapshot_id: &str) -> Result<Option<IntegrityReport>, StoreError> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT report_sha256, report_json FROM sentinel_integrity WHERE snapshot_id = ?1",
                [snapshot_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(backend)?;
        let Some((sha, json)) = row else {
            return Ok(None);
        };
        if format!("{:x}", Sha256::digest(json.as_bytes())) != sha {
            return Err(backend(
                "registro corrompido: hash da postura do Sentinel não confere",
            ));
        }
        serde_json::from_str(&json).map(Some).map_err(backend)
    }

    /// Apaga todas as capturas, posturas, eventos e cursores numa transação e compacta o arquivo
    /// (`secure_delete` + `VACUUM`, como o histórico de análises). A baseline de FIM fica: é
    /// configuração do usuário, não captura. Devolve quantas capturas saíram.
    pub fn clear_captures(&mut self) -> Result<usize, StoreError> {
        self.conn
            .pragma_update(None, "secure_delete", true)
            .map_err(backend)?;
        let tx = self.conn.transaction().map_err(backend)?;
        for table in [
            "sentinel_integrity",
            "sentinel_flows",
            "sentinel_processes",
            "sentinel_events",
            "sentinel_bookmarks",
        ] {
            tx.execute(&format!("DELETE FROM {table}"), [])
                .map_err(backend)?;
        }
        let removed = tx
            .execute("DELETE FROM sentinel_snapshots", [])
            .map_err(backend)?;
        tx.commit().map_err(backend)?;
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
            .map_err(backend)?;
        Ok(removed)
    }

    /// Eventos e cursores do mesmo arquivo ficam visíveis em um só commit.
    pub fn import_replay(&mut self, events: &[EventEnvelope]) -> Result<Vec<String>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(backend)?;
        let mut gaps = Vec::new();
        let mut first_seen = BTreeMap::new();
        let mut bookmarks = BTreeMap::<String, TimelineBookmark>::new();
        for event in events {
            let stream = format!("{}:{}:{}", event.source.len(), event.source, event.channel);
            first_seen.entry(stream.clone()).or_insert(event.record_id);
            let stored: Option<(String, String)> = tx
                .query_row(
                    "SELECT event_sha256, event_json FROM sentinel_events WHERE event_id = ?1",
                    [&event.event_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(backend)?;
            if let Some((sha, json)) = stored {
                let mut old = decode_event(sha, json)?.event;
                old.ingested_at_unix_ms = event.ingested_at_unix_ms;
                // Lacunas dependem do recorte da exportação.
                old.quality = event.quality;
                if old != *event {
                    return Err(backend(format!(
                        "observações conflitantes para {}",
                        event.event_id
                    )));
                }
                continue;
            }
            let canonical_json = serde_json::to_string_pretty(event).map_err(backend)?;
            let record = EventRecord {
                event: event.clone(),
                event_sha256: format!("{:x}", Sha256::digest(canonical_json.as_bytes())),
                canonical_json,
            };
            insert_event_row(&tx, &record)?;
            let bookmark = bookmarks
                .entry(stream.clone())
                .or_insert_with(|| TimelineBookmark {
                    channel: stream,
                    last_record_id: 0,
                    updated_at_unix_ms: event.ingested_at_unix_ms,
                });
            bookmark.last_record_id = bookmark.last_record_id.max(event.record_id);
        }
        for (stream, bookmark) in bookmarks {
            let old: Option<i64> = tx
                .query_row(
                    "SELECT last_record_id FROM sentinel_bookmarks WHERE channel = ?1",
                    [&bookmark.channel],
                    |r| r.get(0),
                )
                .optional()
                .map_err(backend)?;
            if let Some(last) = old.and_then(|v| u64::try_from(v).ok())
                && let Some(first) = first_seen.get(&stream)
                && first.saturating_sub(last) > 1
            {
                gaps.push(format!(
                    "lacuna entre o cursor salvo {last} e o registro {first}"
                ));
            }
            if old.is_none_or(|id| bookmark.last_record_id > id as u64) {
                write_bookmark(&tx, &bookmark)?;
            }
        }
        tx.commit().map_err(backend)?;
        Ok(gaps)
    }
}
