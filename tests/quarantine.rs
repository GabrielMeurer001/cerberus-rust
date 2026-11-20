//! T-QUAR-01: quarentena real (ADR-022), com arquivos inertes em pasta temporária.

use std::path::{Path, PathBuf};

use cerberus::domain::contract::{
    Assessment, Finding, ReadStatus, SCHEMA_VERSION, ScanReport, Subject,
};
use cerberus::domain::quarantine::{QuarantineStatus, Target, auto_targets};
use cerberus::quarantine::Vault;
use sha2::{Digest, Sha256};

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn dir(test: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cerberus-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn subject(id: &str, parent: Option<&str>, locator: &str, sha256: Option<&str>) -> Subject {
    let mut s = Subject::new(id, parent.map(str::to_string), locator);
    s.sha256 = sha256.map(str::to_string);
    s.read_status = ReadStatus::Complete;
    s
}

fn finding(id: &str, assessment: Assessment) -> Finding {
    Finding {
        finding_id: format!("f-{id}"),
        subject_id: id.into(),
        policy_version: "0".into(),
        assessment,
        engines_applied: vec![],
        evidence_refs: vec![],
        reason: format!("motivo de {id}"),
    }
}

#[test]
fn t_quar_01_alvos_automaticos_so_ameaca_no_topo() {
    let a = "a".repeat(64);
    let report = ScanReport {
        schema_version: SCHEMA_VERSION.into(),
        profile: None,
        scan_id: "scan-1".into(),
        tool_version: "0".into(),
        policy_version: "0".into(),
        started_unix_ms: 1,
        duration_ms: 1,
        subjects: vec![
            subject("s0", None, "C:/x/ameaca.exe", Some(&a)),
            subject("s1", None, "C:/x/suspeito.exe", Some(&a)),
            subject("s2", None, "C:/x/pacote.zip", Some(&a)),
            subject("s2/0", Some("s2"), "C:/x/pacote.zip!/dentro.exe", Some(&a)),
            subject("s3", None, "C:/x/sem-hash.bin", None),
        ],
        evidence: vec![],
        findings: vec![
            finding("s0", Assessment::ThreatIdentified),
            finding("s1", Assessment::Suspicious),
            finding("s2", Assessment::ThreatIdentified),
            finding("s2/0", Assessment::ThreatIdentified),
            finding("s3", Assessment::ThreatIdentified),
        ],
    };
    let paths: Vec<String> = auto_targets(&report).into_iter().map(|t| t.path).collect();
    // ameaca-e-conteiner: entram o arquivo com ameaça e o ZIP que contém ameaça (já propagada);
    // suspeito, objeto interno e objeto sem hash (não dá para conferir) ficam de fora.
    assert_eq!(
        paths,
        ["C:/x/ameaca.exe", "C:/x/pacote.zip"],
        "T-QUAR-01/alvos"
    );
}

fn target(path: &Path, bytes: &[u8]) -> Target {
    Target {
        path: path.to_string_lossy().into_owned(),
        sha256: sha(bytes),
        reason: "teste".into(),
    }
}

#[test]
fn t_quar_01_isola_restaura_e_exclui_conferindo_o_hash() {
    let root = dir("t-quar-01");
    let vault = Vault::at(&root.join("cofre")).unwrap();
    let work = root.join("trabalho");
    std::fs::create_dir_all(&work).unwrap();
    let bytes = b"conteudo inerte de teste";
    let file = work.join("mod.dll");
    std::fs::write(&file, bytes).unwrap();

    // isola: o original some, o cofre guarda sem a extensão original e registra "no cofre".
    let rec = vault
        .isolate(&target(&file, bytes), "scan-1")
        .expect("T-QUAR-01/isola");
    assert!(!file.exists(), "T-QUAR-01/original-saiu");
    let blob = root
        .join("cofre")
        .join("quarentena")
        .join(format!("{}.quarentena", rec.item_id));
    assert_eq!(
        std::fs::read(&blob).unwrap(),
        bytes,
        "T-QUAR-01/cofre-com-o-conteudo"
    );
    assert_eq!(
        vault.list().unwrap()[0].status,
        QuarantineStatus::Isolated,
        "T-QUAR-01/registrado"
    );

    // mudou-desde-a-analise: hash diferente do analisado, nada se move.
    let other = work.join("outro.dll");
    std::fs::write(&other, b"versao nova").unwrap();
    assert!(
        vault
            .isolate(&target(&other, b"versao antiga"), "scan-1")
            .is_err(),
        "T-QUAR-01/mudou"
    );
    assert!(other.exists(), "T-QUAR-01/mudou-fica-no-lugar");

    // conflito-no-destino: algo novo no caminho original impede a restauração.
    std::fs::write(&file, b"arquivo novo no mesmo lugar").unwrap();
    assert!(vault.restore(&rec.item_id).is_err(), "T-QUAR-01/conflito");
    assert!(blob.exists(), "T-QUAR-01/conflito-cofre-intacto");
    std::fs::remove_file(&file).unwrap();

    // cofre-adulterado: o arquivo do cofre não confere com o hash registrado.
    std::fs::write(&blob, b"adulterado").unwrap();
    assert!(vault.restore(&rec.item_id).is_err(), "T-QUAR-01/adulterado");
    std::fs::write(&blob, bytes).unwrap();

    // restaura: volta ao caminho original com o mesmo conteúdo; segunda vez é recusada.
    let back = vault.restore(&rec.item_id).expect("T-QUAR-01/restaura");
    assert_eq!(
        back.status,
        QuarantineStatus::Restored,
        "T-QUAR-01/restaurado"
    );
    assert_eq!(
        std::fs::read(&file).unwrap(),
        bytes,
        "T-QUAR-01/conteudo-de-volta"
    );
    assert!(
        vault.restore(&rec.item_id).is_err(),
        "T-QUAR-01/restaura-de-novo"
    );

    // exclui: apaga do cofre e registra; não exclui duas vezes nem item restaurado.
    let again = vault.isolate(&target(&file, bytes), "scan-2").unwrap();
    let gone = vault.delete(&again.item_id).expect("T-QUAR-01/exclui");
    assert_eq!(gone.status, QuarantineStatus::Deleted, "T-QUAR-01/excluido");
    assert!(!file.exists(), "T-QUAR-01/excluido-nao-volta");
    assert!(
        vault.delete(&again.item_id).is_err(),
        "T-QUAR-01/exclui-de-novo"
    );
    assert!(
        vault.delete(&rec.item_id).is_err(),
        "T-QUAR-01/nao-exclui-restaurado"
    );

    // db-01: só tabela e índice, nada de regra no SQL.
    let conn = rusqlite::Connection::open(root.join("cofre").join("quarentena.sqlite")).unwrap();
    let mut stmt = conn
        .prepare("SELECT type, coalesce(sql, '') FROM sqlite_schema")
        .unwrap();
    let rows: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for (kind, sql) in rows {
        assert!(
            kind == "table" || kind == "index",
            "T-QUAR-01/so-estrutura: {kind}"
        );
        for forbidden in ["TRIGGER", "CHECK", "DEFAULT", "CASE"] {
            assert!(
                !sql.to_ascii_uppercase().contains(forbidden),
                "T-QUAR-01/ddl-sem-regra"
            );
        }
    }
}
