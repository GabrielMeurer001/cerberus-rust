//! Quarentena real (ADR-022): move o arquivo para o cofre do Cerberus, restaura e exclui. Cada
//! passo confere o SHA-256 e desfaz o que fez se algo falhar: o arquivo nunca some sem registro.
//! O cofre guarda cada item como `<id>.quarentena`, sem a extensão original, para não executar
//! com dois cliques.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::domain::quarantine::{QuarantineRecord, QuarantineStatus, Target};
use crate::store::quarantine::QuarantineDb;

pub struct Vault {
    blobs: PathBuf,
    db: PathBuf,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("{}: {}", path.display(), e.kind()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("{}: {}", path.display(), e.kind()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Move `from` para `to` e confere o SHA-256 no destino. Mesmo volume: renomeia. Volumes
/// diferentes: copia para `.parcial`, confere, renomeia e só então apaga a origem. Se a origem não
/// puder ser apagada (arquivo em uso), a cópia é removida e nada muda.
fn move_verified(from: &Path, to: &Path, sha256: &str) -> Result<(), String> {
    if fs::rename(from, to).is_ok() {
        if sha256_file(to)? == sha256 {
            return Ok(());
        }
        // Mudou entre a conferência e a troca: devolve e recusa.
        fs::rename(to, from).map_err(|e| format!("devolução falhou: {e}"))?;
        return Err("o arquivo mudou durante a operação; nada foi movido".into());
    }
    let partial = to.with_extension("parcial");
    fs::copy(from, &partial).map_err(|e| format!("cópia: {}", e.kind()))?;
    if sha256_file(&partial)? != sha256 {
        let _ = fs::remove_file(&partial);
        return Err("o arquivo mudou durante a cópia; nada foi movido".into());
    }
    fs::rename(&partial, to).map_err(|e| format!("cópia: {}", e.kind()))?;
    if let Err(e) = fs::remove_file(from) {
        let _ = fs::remove_file(to);
        return Err(format!(
            "o arquivo está em uso e ficou onde estava ({})",
            e.kind()
        ));
    }
    Ok(())
}

impl Vault {
    /// Cofre em `root` (no desktop, `%LOCALAPPDATA%\Cerberus`): arquivos em `quarentena\` e
    /// registro em `quarentena.sqlite`.
    pub fn at(root: &Path) -> Result<Self, String> {
        let blobs = root.join("quarentena");
        fs::create_dir_all(&blobs).map_err(|e| format!("{}: {}", blobs.display(), e.kind()))?;
        Ok(Self {
            blobs,
            db: root.join("quarentena.sqlite"),
        })
    }

    fn open(&self) -> Result<QuarantineDb, String> {
        QuarantineDb::open(&self.db).map_err(|e| e.to_string())
    }

    fn blob(&self, item_id: &str) -> PathBuf {
        self.blobs.join(format!("{item_id}.quarentena"))
    }

    pub fn list(&self) -> Result<Vec<QuarantineRecord>, String> {
        self.open()?.list().map_err(|e| e.to_string())
    }

    /// Move o alvo para o cofre se o arquivo ainda for o analisado (mesmo SHA-256).
    pub fn isolate(&self, target: &Target, scan_id: &str) -> Result<QuarantineRecord, String> {
        let path = Path::new(&target.path);
        let size = fs::metadata(path)
            .map_err(|e| format!("{}: {}", path.display(), e.kind()))?
            .len();
        if sha256_file(path)? != target.sha256 {
            return Err("o arquivo mudou desde a análise; não foi movido".into());
        }
        let now = now_ms();
        let record = QuarantineRecord {
            item_id: format!("q-{now}-{}", &target.sha256[..12]),
            sha256: target.sha256.clone(),
            original_path: target.path.clone(),
            size,
            scan_id: scan_id.to_string(),
            reason: target.reason.clone(),
            status: QuarantineStatus::Isolated,
            quarantined_at_unix_ms: now,
            updated_at_unix_ms: now,
        };
        let mut db = self.open()?;
        let blob = self.blob(&record.item_id);
        move_verified(path, &blob, &record.sha256)?;
        if let Err(e) = db.insert(&record) {
            // Sem registro, o arquivo volta: nada fica no cofre sem dono.
            move_verified(&blob, path, &record.sha256)?;
            return Err(format!(
                "registro da quarentena falhou; arquivo devolvido ({e})"
            ));
        }
        Ok(record)
    }

    fn isolated(&self, db: &QuarantineDb, item_id: &str) -> Result<QuarantineRecord, String> {
        let record = db
            .get(item_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("item de quarentena desconhecido: {item_id}"))?;
        if record.status != QuarantineStatus::Isolated {
            return Err("o item não está mais no cofre".into());
        }
        Ok(record)
    }

    /// Devolve ao caminho original. Recusa se já existir algo lá ou se o arquivo do cofre não
    /// conferir com o SHA-256 registrado.
    pub fn restore(&self, item_id: &str) -> Result<QuarantineRecord, String> {
        let mut db = self.open()?;
        let mut record = self.isolated(&db, item_id)?;
        let dest = Path::new(&record.original_path);
        if dest.exists() {
            return Err(format!(
                "já existe um arquivo em {}; mova-o antes de restaurar",
                dest.display()
            ));
        }
        let blob = self.blob(item_id);
        if sha256_file(&blob)? != record.sha256 {
            return Err("o arquivo no cofre não confere com o SHA-256 registrado".into());
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("{}: {}", parent.display(), e.kind()))?;
        }
        move_verified(&blob, dest, &record.sha256)?;
        let now = now_ms();
        if let Err(e) = db.set_status(item_id, QuarantineStatus::Restored, now) {
            move_verified(dest, &blob, &record.sha256)?;
            return Err(format!(
                "registro falhou; o arquivo continua no cofre ({e})"
            ));
        }
        record.status = QuarantineStatus::Restored;
        record.updated_at_unix_ms = now;
        Ok(record)
    }

    /// Exclui definitivamente o arquivo do cofre. Quem chama confirma com o usuário antes.
    pub fn delete(&self, item_id: &str) -> Result<QuarantineRecord, String> {
        let mut db = self.open()?;
        let mut record = self.isolated(&db, item_id)?;
        let now = now_ms();
        // Marca antes de apagar: se apagar falhar, o registro volta a "no cofre".
        db.set_status(item_id, QuarantineStatus::Deleted, now)
            .map_err(|e| e.to_string())?;
        if let Err(e) = fs::remove_file(self.blob(item_id)) {
            db.set_status(
                item_id,
                QuarantineStatus::Isolated,
                record.updated_at_unix_ms,
            )
            .map_err(|e| e.to_string())?;
            return Err(format!("não foi possível apagar ({})", e.kind()));
        }
        record.status = QuarantineStatus::Deleted;
        record.updated_at_unix_ms = now;
        Ok(record)
    }
}
