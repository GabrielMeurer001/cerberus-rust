//! Backup e restauração dos bancos SQLite do Cerberus (DB-02). Infraestrutura única: histórico,
//! Sentinel, ledger e, no futuro, Studio e Knowledge usam estas duas funções. Sem regra de negócio
//! (ADR-001): só cópia consistente, conferência de tipo/versão/integridade e troca atômica.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};

use super::sqlite::backend;
use crate::domain::history::StoreError;

/// Banco a copiar ou restaurar. Cada um sabe abrir (e migrar) a si mesmo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    History,
    Sentinel,
    Ledger,
}

impl Kind {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "historico" => Some(Self::History),
            "sentinel" => Some(Self::Sentinel),
            "ledger" => Some(Self::Ledger),
            _ => None,
        }
    }

    /// Tabela que identifica o tipo, versão máxima lida e nome legível.
    fn identity(self) -> (&'static str, i64, &'static str) {
        match self {
            Self::History => ("scans", super::sqlite::SCHEMA, "histórico de análises"),
            Self::Sentinel => (
                "sentinel_snapshots",
                super::sentinel::SCHEMA,
                "telemetria do Sentinel",
            ),
            Self::Ledger => ("runs", super::ledger::SCHEMA, "rodadas do ledger"),
        }
    }

    /// Abre pelo adaptador do próprio banco: recusa alheio/versão futura e migra versão antiga.
    fn open(self, path: &Path) -> Result<(), StoreError> {
        match self {
            Self::History => super::sqlite::SqliteHistory::open(path).map(drop),
            Self::Sentinel => super::sentinel::SqliteSentinelStore::open(path).map(drop),
            Self::Ledger => super::ledger::LedgerDb::open(path).map(drop),
        }
    }
}

/// Confere, sem gravar nada, que `path` é um banco deste tipo numa versão legível.
fn check_readonly(kind: Kind, path: &Path) -> Result<Connection, StoreError> {
    let (marker, schema, label) = kind.identity();
    let conn =
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(backend)?;
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(backend)?;
    let has_marker: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?1",
            [marker],
            |r| r.get(0),
        )
        .map_err(backend)?;
    if version == 0 || has_marker == 0 {
        return Err(backend(format!(
            "o arquivo não é um banco de {label}; recusado"
        )));
    }
    if version > schema {
        return Err(backend(format!(
            "banco de {label} na versão {version}; esta versão lê até {schema}"
        )));
    }
    Ok(conn)
}

fn integrity_ok(conn: &Connection) -> Result<(), StoreError> {
    let check: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(backend)?;
    if check == "ok" {
        Ok(())
    } else {
        Err(backend(format!("integridade do banco falhou: {check}")))
    }
}

fn sha256_file(path: &Path) -> Result<String, StoreError> {
    let mut file = fs::File::open(path).map_err(backend)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf).map_err(backend)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Arquivo de conferência gravado ao lado do backup (`<backup>.sha256`, formato do `SHA256SUMS`).
pub fn sidecar(dest: &Path) -> PathBuf {
    with_suffix(dest, ".sha256")
}

/// Copia `db` para `dest` num instante consistente (`VACUUM INTO`, que lê um snapshot mesmo com
/// escritores no WAL). Nunca sobrescreve: `dest` não pode existir. Devolve o SHA-256 do backup.
pub fn backup(kind: Kind, db: &Path, dest: &Path) -> Result<String, StoreError> {
    if dest.exists() {
        return Err(backend(format!(
            "{} já existe; escolha outro destino",
            dest.display()
        )));
    }
    let source = check_readonly(kind, db)?;
    let partial = with_suffix(dest, ".parcial");
    let _ = fs::remove_file(&partial);
    let copied = source
        .execute("VACUUM INTO ?1", [partial.to_string_lossy()])
        .map_err(backend)
        .and_then(|_| {
            let copy = check_readonly(kind, &partial)?;
            integrity_ok(&copy)
        });
    drop(source);
    if let Err(e) = copied {
        let _ = fs::remove_file(&partial);
        return Err(e);
    }
    let digest = sha256_file(&partial)?;
    fs::rename(&partial, dest).map_err(backend)?;
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    fs::write(sidecar(dest), format!("{digest}  {name}\n")).map_err(backend)?;
    Ok(digest)
}

/// Troca `db` pelo conteúdo de `src`. O backup é conferido (SHA-256 do arquivo de conferência, se
/// existir; tipo, versão e integridade) numa cópia antes de tocar em `db`. O banco atual vira
/// `<db>.anterior`; se a troca falhar, ele volta. Recusa quando `db` está aberto por outro processo
/// (o Windows não renomeia arquivo em uso) ou quando já existe um `.anterior` a preservar.
pub fn restore(kind: Kind, src: &Path, db: &Path) -> Result<(), StoreError> {
    let expected = match fs::read_to_string(sidecar(src)) {
        Ok(text) => text.split_whitespace().next().map(str::to_lowercase),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(backend(e)),
    };
    if let Some(expected) = expected
        && sha256_file(src)? != expected
    {
        return Err(backend(
            "o backup não confere com o SHA-256 gravado; recusado",
        ));
    }
    let previous = with_suffix(db, ".anterior");
    if previous.exists() {
        return Err(backend(format!(
            "{} já existe; mova-o antes de restaurar de novo",
            previous.display()
        )));
    }

    let staged = with_suffix(db, ".restaurando");
    let _ = fs::remove_file(&staged);
    fs::copy(src, &staged).map_err(backend)?;
    let checked = check_readonly(kind, &staged)
        .and_then(|conn| integrity_ok(&conn))
        // Pelo adaptador: migra um backup de versão anterior e fecha limpando o WAL.
        .and_then(|()| kind.open(&staged))
        .and_then(|()| integrity_ok(&check_readonly(kind, &staged)?));
    if let Err(e) = checked {
        remove_with_wal(&staged);
        return Err(e);
    }

    if db.exists() {
        // Esvazia o WAL do banco atual para a cópia `.anterior` ficar completa.
        let conn = Connection::open(db).map_err(backend)?;
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .map_err(backend)?;
        drop(conn);
        if let Err(e) = fs::rename(db, &previous) {
            remove_with_wal(&staged);
            return Err(backend(format!(
                "o banco está em uso; feche o Cerberus ({e})"
            )));
        }
        remove_with_wal(db);
    }
    if let Err(e) = fs::rename(&staged, db) {
        let _ = fs::rename(&previous, db);
        return Err(backend(e));
    }
    Ok(())
}

/// Remove `path` e os arquivos `-wal`/`-shm` que o SQLite deixa ao lado.
fn remove_with_wal(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(with_suffix(path, suffix));
    }
}
