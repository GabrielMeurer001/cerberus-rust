//! Área PE — leitura estática de PE. Catálogo: docs/06-Qualidade/Catalogo-de-Testes.md
//! Fixtures: PE mínimo sintético montado aqui (seção zerada, nada executável) e o próprio
//! binário benigno do Cerberus gerado pelo cargo. Nenhum arquivo de terceiros.

use cerberus::domain::contract::ReadStatus;
use cerberus::parsers::pe::{PeBudget, analyze};

const BUDGET: PeBudget = PeBudget {
    max_imports: 10_000,
};
const COFF: usize = 0x44;
const OPT: usize = COFF + 20;
const SECTION: usize = OPT + 0xF0;

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// PE32+ com uma seção `.text` zerada, sem imports e sem tabela de certificados.
fn minimal_pe64() -> Vec<u8> {
    let mut b = vec![0u8; 0x400];
    b[0..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3C, 0x40);
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    put16(&mut b, COFF, 0x8664);
    put16(&mut b, COFF + 2, 1);
    put16(&mut b, COFF + 16, 0xF0);
    put16(&mut b, COFF + 18, 0x0022);
    put16(&mut b, OPT, 0x20B);
    put32(&mut b, OPT + 4, 0x200);
    put32(&mut b, OPT + 16, 0x1000);
    put32(&mut b, OPT + 20, 0x1000);
    put64(&mut b, OPT + 24, 0x1_4000_0000);
    put32(&mut b, OPT + 32, 0x1000);
    put32(&mut b, OPT + 36, 0x200);
    put16(&mut b, OPT + 40, 6);
    put16(&mut b, OPT + 48, 6);
    put32(&mut b, OPT + 56, 0x2000);
    put32(&mut b, OPT + 60, 0x200);
    put16(&mut b, OPT + 68, 3);
    for (i, v) in [0x10_0000u64, 0x1000, 0x10_0000, 0x1000]
        .into_iter()
        .enumerate()
    {
        put64(&mut b, OPT + 72 + i * 8, v);
    }
    put32(&mut b, OPT + 108, 16);
    b[SECTION..SECTION + 5].copy_from_slice(b".text");
    put32(&mut b, SECTION + 8, 0x200);
    put32(&mut b, SECTION + 12, 0x1000);
    put32(&mut b, SECTION + 16, 0x200);
    put32(&mut b, SECTION + 20, 0x200);
    put32(&mut b, SECTION + 36, 0x6000_0020);
    b
}

fn own_binary() -> Vec<u8> {
    std::fs::read(env!("CARGO_BIN_EXE_cerberus")).expect("binário do cerberus gerado pelo cargo")
}

#[test]
fn t_pe_01_pe_valido_reconhecido() {
    let mut dll = minimal_pe64();
    put16(&mut dll, COFF + 18, 0x2022);
    // (caso, bytes, é DLL, seções mínimas, exige import de kernel32)
    let cases: [(&str, Vec<u8>, bool, usize, bool); 3] = [
        ("pe64-minimo-sintetico", minimal_pe64(), false, 1, false),
        ("dll-minima-sintetica", dll, true, 1, false),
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
