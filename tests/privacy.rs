//! T-PRIV: redação de dados pessoais em relatórios exportados (SEC-02).

use cerberus::domain::contract::{
    Assessment, Evidence, EvidenceCategory, Finding, ReadStatus, SCHEMA_VERSION, ScanReport,
    Subject,
};
use cerberus::domain::privacy::{LocalIdentity, redact_report, redact_text};

fn identity() -> LocalIdentity {
    LocalIdentity {
        profile_dir: Some(r"C:\Users\Fulana Sentinela\".into()),
        user: Some("Fulana Sentinela".into()),
        host: Some("PC-SENTINELA".into()),
    }
}

#[test]
fn t_priv_01_exportacao_redige_perfil_usuario_e_maquina() {
    let id = identity();
    // (caso, entrada, esperado)
    let cases = [
        (
            "perfil-vira-variavel",
            r"C:\Users\Fulana Sentinela\Downloads\mod.zip",
            r"%USERPROFILE%\Downloads\mod.zip",
        ),
        (
            "maiusculas-diferentes",
            r"c:\users\FULANA SENTINELA\mod.zip",
            r"%USERPROFILE%\mod.zip",
        ),
        (
            "usuario-e-maquina-soltos",
            r"\PC-SENTINELA\share\Fulana Sentinela.txt",
            r"\[máquina]\share\[usuário].txt",
        ),
        (
            "barra-normal-no-caminho",
            r"C:/Users/Fulana Sentinela/Downloads/mod.zip",
            r"%USERPROFILE%/Downloads/mod.zip",
        ),
        (
            "sem-dados-pessoais",
            r"D:\Jogos\mod.zip",
            r"D:\Jogos\mod.zip",
        ),
        (
            "acentos-preservados",
            r"D:\Músicas\ação.zip",
            r"D:\Músicas\ação.zip",
        ),
    ];
    for (name, input, expected) in cases {
        assert_eq!(redact_text(input, &id), expected, "T-PRIV-01/{name}");
    }
    // valor-curto-ignorado: usuário de 2 letras não apaga pedaços do texto.
    let short = LocalIdentity {
        user: Some("ab".into()),
        ..Default::default()
    };
    assert_eq!(
        redact_text("tabela", &short),
        "tabela",
        "T-PRIV-01/valor-curto-ignorado"
    );

    // relatorio-inteiro: nenhum campo exportado guarda a sentinela; hash e avaliação intactos.
    let mut s = Subject::new("s0", None, r"C:\Users\Fulana Sentinela\mod.zip");
    s.sha256 = Some("a".repeat(64));
    s.read_status = ReadStatus::Partial;
    s.gaps = vec![r"entrada C:\Users\Fulana Sentinela\x ilegível".into()];
    let report = ScanReport {
        schema_version: SCHEMA_VERSION.into(),
        profile: None,
        scan_id: "scan-1".into(),
        tool_version: "0".into(),
        policy_version: "0".into(),
        started_unix_ms: 1,
        duration_ms: 1,
        subjects: vec![s],
        evidence: vec![Evidence {
            evidence_id: "e1".into(),
            subject_id: "s0".into(),
            origin: "teste".into(),
            origin_version: "1".into(),
            category: EvidenceCategory::Observation,
            description: "visto em PC-SENTINELA".into(),
            indicator: None,
        }],
        findings: vec![Finding {
            finding_id: "f1".into(),
            subject_id: "s0".into(),
            policy_version: "0".into(),
            assessment: Assessment::Suspicious,
            engines_applied: vec![],
            evidence_refs: vec!["e1".into()],
            reason: "Fulana Sentinela abriu".into(),
        }],
    };
    let out = redact_report(report.clone(), &id);
    let json = out.to_json();
    assert!(
        !json.contains("Sentinela") && !json.contains("SENTINELA"),
        "T-PRIV-01/relatorio-inteiro: {json}"
    );
    assert_eq!(
        out.subjects[0].sha256, report.subjects[0].sha256,
        "T-PRIV-01/hash-intacto"
    );
    assert_eq!(
        out.findings[0].assessment,
        Assessment::Suspicious,
        "T-PRIV-01/avaliacao-intacta"
    );
}
