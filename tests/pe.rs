//! Área PE — leitura estática de PE. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! Fixtures: PE mínimo sintético montado aqui (seção zerada, nada executável) e o próprio
//! binário benigno do Cerberus gerado pelo cargo. Nenhum arquivo de terceiros.

mod common;

use cerberus::domain::contract::{PeAnomaly, ReadStatus};
use cerberus::parsers::pe::{PeBudget, analyze};
use common::{COFF, OPT, SECTION, minimal_pe64, own_binary, put16, put32};

const BUDGET: PeBudget = PeBudget {
    max_imports: 10_000,
};

#[test]
fn t_pe_01_pe_valido_reconhecido() {
    let mut dll = minimal_pe64();
    put16(&mut dll, COFF + 18, 0x2022);
    // (caso, bytes, é DLL, seções mínimas, exige import de kernel32)
    // Exceções ou TLS fora das seções, como em executáveis protegidos de launchers (EXP-09).
    let mut pdata_fora = minimal_pe64();
    put32(&mut pdata_fora, OPT + 136, 0x5000);
    put32(&mut pdata_fora, OPT + 140, 12);
    let mut tls_fora = minimal_pe64();
    put32(&mut tls_fora, OPT + 112 + 9 * 8, 0x5000);
    put32(&mut tls_fora, OPT + 112 + 9 * 8 + 4, 40);
    let cases: [(&str, Vec<u8>, bool, usize, bool); 5] = [
        ("pe64-minimo-sintetico", minimal_pe64(), false, 1, false),
        ("dll-minima-sintetica", dll, true, 1, false),
        ("excecoes-fora-das-secoes", pdata_fora, false, 1, false),
        ("tls-fora-das-secoes", tls_fora, false, 1, false),
        ("binario-do-proprio-cerberus", own_binary(), false, 2, true),
    ];
    for (name, bytes, is_dll, min_sections, needs_kernel32) in cases {
        let out = analyze(&bytes, BUDGET);
        assert_eq!(
            out.read_status,
            ReadStatus::Complete,
            "T-PE-01/{name}: {:?}",
            out.gaps
        );
        assert!(
            out.gaps.is_empty(),
            "T-PE-01/{name}: lacunas {:?}",
            out.gaps
        );
        let info = out
            .info
            .unwrap_or_else(|| panic!("T-PE-01/{name}: sem PeInfo"));
        assert!(info.is_64, "T-PE-01/{name}: is_64");
        assert_eq!(info.machine, 0x8664, "T-PE-01/{name}: machine");
        assert_eq!(info.is_dll, is_dll, "T-PE-01/{name}: is_dll");
        assert!(
            info.sections.len() >= min_sections,
            "T-PE-01/{name}: seções"
        );
        assert!(
            !info.has_certificate_table,
            "T-PE-01/{name}: certificado inesperado"
        );
        let has_kernel32 = info
            .imports
            .iter()
            .any(|lib| lib.dll.eq_ignore_ascii_case("kernel32.dll") && !lib.functions.is_empty());
        assert_eq!(has_kernel32, needs_kernel32, "T-PE-01/{name}: imports");
    }
}

#[test]
fn t_pe_02_pe_quebrado_gera_status_e_lacuna() {
    let base = minimal_pe64();
    let mut far_lfanew = base.clone();
    put32(&mut far_lfanew, 0x3C, 0x7FFF_FFF0);
    let mut section_past_end = base.clone();
    put32(&mut section_past_end, SECTION + 20, 0x10_0000);
    // (caso, bytes, orçamento, status esperado, trecho esperado na lacuna)
    let cases: [(&str, Vec<u8>, PeBudget, ReadStatus, &str); 5] = [
        (
            "so-dos-header",
            base[..0x40].to_vec(),
            BUDGET,
            ReadStatus::ParserError,
            "PE inválido",
        ),
        (
            "e-lfanew-fora-do-arquivo",
            far_lfanew,
            BUDGET,
            ReadStatus::ParserError,
            "PE inválido",
        ),
        (
            "truncado-no-optional-header",
            base[..0x80].to_vec(),
            BUDGET,
            ReadStatus::ParserError,
            "PE inválido",
        ),
        (
            "secao-alem-do-fim",
            section_past_end,
            BUDGET,
            ReadStatus::Partial,
            ".text",
        ),
        (
            "imports-acima-do-orcamento",
            own_binary(),
            PeBudget { max_imports: 1 },
            ReadStatus::Partial,
            "orçamento",
        ),
    ];
    for (name, bytes, budget, status, gap_fragment) in cases {
        let out = analyze(&bytes, budget);
        assert_eq!(out.read_status, status, "T-PE-02/{name}: {:?}", out.gaps);
        assert!(
            out.gaps.iter().any(|g| g.contains(gap_fragment)),
            "T-PE-02/{name}: lacuna esperada com '{gap_fragment}', obtido {:?}",
            out.gaps
        );
        assert_eq!(
            out.info.is_some(),
            status == ReadStatus::Partial,
            "T-PE-02/{name}: PeInfo só quando a estrutura foi lida"
        );
    }
}

/// Bytes pseudoaleatórios determinísticos (LCG): entropia perto de 8 sem fixture externa.
fn noise(len: usize) -> Vec<u8> {
    let mut x: u32 = 0x1234_5678;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect()
}

#[test]
fn t_pe_03_estrutura_e_anomalias_no_relatorio() {
    const DATA_DIRS: usize = OPT + 112;
    let base = minimal_pe64();
    let mut high_entropy = base.clone();
    high_entropy[0x200..0x400].copy_from_slice(&noise(0x200));
    let mut writable_exec = base.clone();
    put32(&mut writable_exec, SECTION + 36, 0xE000_0020);
    let mut entry_outside = base.clone();
    put32(&mut entry_outside, OPT + 16, 0x9000);
    let mut overlay = base.clone();
    overlay.extend_from_slice(&[0xAB; 16]);
    // WIN_CERTIFICATE mínimo no fim, apontado pela tabela de certificados (índice 4).
    let mut signed = base.clone();
    signed.extend_from_slice(&[16, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    put32(&mut signed, DATA_DIRS + 4 * 8, 0x400);
    put32(&mut signed, DATA_DIRS + 4 * 8 + 4, 16);
    let mut past_end = base.clone();
    put32(&mut past_end, SECTION + 20, 0x10_0000);

    // (caso, bytes, anomalias esperadas, overlay esperado (tamanho, só certificado))
    type Case = (&'static str, Vec<u8>, Vec<PeAnomaly>, Option<(u64, bool)>);
    let cases: Vec<Case> = vec![
        ("pe-minimo-sem-anomalia", base, vec![], None),
        (
            "secao-de-entropia-alta",
            high_entropy,
            vec![PeAnomaly::HighEntropySection],
            None,
        ),
        (
            "secao-gravavel-e-executavel",
            writable_exec,
            vec![PeAnomaly::WritableExecutableSection],
            None,
        ),
        (
            "entrada-fora-das-secoes",
            entry_outside,
            vec![PeAnomaly::EntryOutsideSections],
            None,
        ),
        (
            "overlay-com-dados",
            overlay,
            vec![PeAnomaly::OverlayPresent],
            Some((16, false)),
        ),
        ("overlay-so-assinatura", signed, vec![], Some((16, true))),
        (
            "secao-alem-do-fim",
            past_end,
            vec![PeAnomaly::SectionBeyondEof],
            None,
        ),
    ];
    for (name, bytes, anomalies, overlay) in cases {
        let info = analyze(&bytes, BUDGET)
            .info
            .unwrap_or_else(|| panic!("T-PE-03/{name}: sem PeInfo"));
        assert_eq!(info.anomalies, anomalies, "T-PE-03/{name}: anomalias");
        assert_eq!(
            info.overlay.as_ref().map(|o| (o.size, o.only_certificate)),
            overlay,
            "T-PE-03/{name}: overlay"
        );
        assert!(!info.is_dotnet, "T-PE-03/{name}: .NET inesperado");
    }

    // Diretório CLR (índice 14) presente: assembly .NET, como os mods BepInEx.
    let mut dotnet = minimal_pe64();
    put32(&mut dotnet, DATA_DIRS + 14 * 8, 0x1000);
    put32(&mut dotnet, DATA_DIRS + 14 * 8 + 4, 0x48);
    // IMAGE_COR20_HEADER mínimo no início da `.text` (RVA 0x1000, offset 0x200): cb e versão 2.5.
    put32(&mut dotnet, 0x200, 0x48);
    put16(&mut dotnet, 0x204, 2);
    put16(&mut dotnet, 0x206, 5);
    // Diretório de metadados logo depois, com a assinatura `BSJB`.
    put32(&mut dotnet, 0x208, 0x1048);
    put32(&mut dotnet, 0x20C, 0x20);
    dotnet[0x248..0x24C].copy_from_slice(b"BSJB");
    let out = analyze(&dotnet, BUDGET);
    assert!(
        out.info.as_ref().is_some_and(|i| i.is_dotnet),
        "T-PE-03/assembly-dotnet: {:?} {:?}",
        out.read_status,
        out.gaps
    );

    // Entropia em milésimos: seção zerada vale 0; ruído passa do limiar.
    let zero = analyze(&minimal_pe64(), BUDGET).info.unwrap();
    assert_eq!(
        zero.sections[0].entropy_milli,
        Some(0),
        "T-PE-03/entropia-zero"
    );

    // Binário benigno real do Cerberus: MSVC grava cabeçalho Rich e a entrada fica numa seção.
    let own = analyze(&own_binary(), BUDGET).info.unwrap();
    assert!(own.has_rich_header, "T-PE-03/binario-proprio: Rich");
    assert!(
        own.sections
            .iter()
            .all(|s| s.raw_size == 0 || s.entropy_milli.is_some()),
        "T-PE-03/binario-proprio: entropia por seção"
    );
    assert!(
        !own.anomalies.contains(&PeAnomaly::EntryOutsideSections),
        "T-PE-03/binario-proprio: entrada"
    );
}
