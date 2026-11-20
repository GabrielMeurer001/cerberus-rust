//! Área CTR — contrato do relatório. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md

use cerberus::domain::contract::*;

fn subject(id: &str, status: ReadStatus, sha: Option<&str>) -> Subject {
    Subject {
        subject_id: id.into(),
        parent_id: None,
        locator: format!("C:/fixtures/{id}"),
        size: sha.map(|_| 2),
        sha256: sha.map(Into::into),
        format: Format::Pe,
        read_status: status,
        bytes_read: 2,
        gaps: vec!["lacuna sintética".into()],
        pe: None,
        worker: None,
        scanned_by: vec![],
        stages: vec![],
    }
}

fn report(subjects: Vec<Subject>, evidence: Vec<Evidence>) -> ScanReport {
    ScanReport {
        schema_version: SCHEMA_VERSION.into(),
        profile: None,
        scan_id: "scan-teste".into(),
        tool_version: "0.0.0".into(),
        policy_version: "0.0.0".into(),
        started_unix_ms: 1,
        duration_ms: 0,
        subjects,
        evidence,
        findings: vec![],
    }
}

#[test]
fn t_ctr_01_round_trip_preserva_campos() {
    let ev = Evidence {
        evidence_id: "e1".into(),
        subject_id: "s0".into(),
        origin: "sintetico".into(),
        origin_version: "1".into(),
        category: EvidenceCategory::Observation,
        description: "observação sintética".into(),
        indicator: None,
    };
    let mut with_pe = subject("s0", ReadStatus::Complete, Some("cd"));
    with_pe.pe = Some(PeInfo {
        parser: "sintetico".into(),
        machine: 0x8664,
        is_64: true,
        is_dll: false,
        entry_point_rva: 0x1000,
        has_certificate_table: false,
        sections: vec![SectionInfo {
            name: ".text".into(),
            virtual_size: 1,
            raw_size: 2,
            raw_offset: 3,
            characteristics: 4,
            entropy_milli: Some(7_950),
        }],
        imports: vec![ImportedLibrary {
            dll: "kernel32.dll".into(),
            functions: vec!["ExitProcess".into()],
        }],
        exports: vec!["Exportada".into()],
        exports_total: 2,
        overlay: Some(Overlay {
            offset: 0x400,
            size: 16,
            only_certificate: false,
        }),
        is_dotnet: true,
        has_rich_header: true,
        resource_types: 3,
        anomalies: vec![PeAnomaly::HighEntropySection, PeAnomaly::OverlayPresent],
    });
    with_pe.stages = vec![
        StageRecord {
            tool_version: None,
            duration_ms: None,
            stage: "ml".into(),
            status: StageStatus::NotApplicable,
            detail: Some("fora do domínio".into()),
        },
        StageRecord {
            tool_version: None,
            duration_ms: None,
            stage: "signature".into(),
            status: StageStatus::Completed,
            detail: None,
        },
    ];
    let cases = [
        ("relatorio-vazio", report(vec![], vec![])),
        ("pe-com-estrutura", report(vec![with_pe], vec![])),
        (
            "pe-com-evidencia",
            report(
                vec![subject("s0", ReadStatus::Partial, Some("ab"))],
                vec![ev],
            ),
        ),
        (
            "campos-opcionais-nulos",
            report(vec![subject("s0", ReadStatus::IoError, None)], vec![]),
        ),
        ("perfil-e-etapa-de-ferramenta", {
            let mut s = subject("s0", ReadStatus::Complete, Some("ab"));
            s.stages = vec![StageRecord {
                stage: "die".into(),
                status: StageStatus::Completed,
                detail: Some("1 detecção".into()),
                tool_version: Some("4.0.0".into()),
                duration_ms: Some(1100),
            }];
            let mut r = report(vec![s], vec![]);
            r.profile = Some("completo".into());
            r
        }),
    ];
    for (name, original) in cases {
        let back = ScanReport::from_json(&original.to_json())
            .unwrap_or_else(|e| panic!("T-CTR-01/{name}: {e}"));
        assert_eq!(back, original, "T-CTR-01/{name}");
    }
}

#[test]
fn t_ctr_02_versao_major_incompativel_recusada() {
    let json = report(vec![], vec![]).to_json();
    let minor_newer = json.replace(SCHEMA_VERSION, "0.99.0");
    let major_newer = json.replace(SCHEMA_VERSION, "1.0.0");
    // Relatório 0.1.0 não tinha o campo `pe`; continua legível.
    let older_minor = report(vec![subject("s0", ReadStatus::Partial, None)], vec![])
        .to_json()
        .replace(SCHEMA_VERSION, "0.1.0");
    assert!(!older_minor.contains("\"pe\":"));
    // Relatório 0.10.0: sem `profile` e com etapa sem `tool_version`/`duration_ms`.
    let v010 = r#"{"schema_version":"0.10.0","scan_id":"x","tool_version":"0","policy_version":"0",
        "started_unix_ms":1,"duration_ms":0,"subjects":[{"subject_id":"s0","parent_id":null,
        "locator":"a","size":null,"sha256":null,"format":"pe","read_status":"complete",
        "bytes_read":0,"gaps":[],"stages":[{"stage":"die","status":"completed"}]}],
        "evidence":[],"findings":[]}"#;
    assert_eq!(
        ScanReport::from_json(v010).ok().map(|r| r.profile),
        Some(None),
        "T-CTR-02/minor-0-10-perfil-ausente"
    );
    let cases: [(&str, &str, bool); 5] = [
        ("minor-mais-novo-aceito", &minor_newer, true),
        ("minor-anterior-sem-campo-pe", &older_minor, true),
        ("minor-0-10-sem-perfil-nem-versao-de-etapa", &v010, true),
        ("major-diferente", &major_newer, false),
        ("sem-schema-version", "{\"scan_id\":\"x\"}", false),
    ];
    for (name, source, accepted) in cases {
        let result = ScanReport::from_json(source);
        assert_eq!(result.is_ok(), accepted, "T-CTR-02/{name}: {result:?}");
    }
    assert!(
        matches!(
            ScanReport::from_json(&major_newer),
            Err(ContractError::IncompatibleVersion { .. })
        ),
        "T-CTR-02/major-diferente deve ser IncompatibleVersion"
    );
}
