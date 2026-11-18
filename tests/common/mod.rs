//! Construtores de fixtures sintéticas compartilhados pelos testes de integração.
//! Cada arquivo de teste usa uma parte; o restante não é código morto de produção.
#![allow(dead_code)]

use std::io::{Cursor, Write};

use cerberus::domain::budget::{Budget, Collected, Expansion};
use cerberus::domain::contract::Subject;
use cerberus::parsers::analyze_object;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

pub const COFF: usize = 0x44;
pub const OPT: usize = COFF + 20;
pub const SECTION: usize = OPT + 0xF0;

pub fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
pub fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
pub fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// PE32+ com uma seção `.text` zerada, sem imports e sem tabela de certificados.
pub fn minimal_pe64() -> Vec<u8> {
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

pub const STORED: CompressionMethod = CompressionMethod::Stored;
pub const DEFLATED: CompressionMethod = CompressionMethod::Deflated;

pub fn zip_of(entries: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content, method) in entries {
        if name.ends_with('/') {
            w.add_directory(*name, SimpleFileOptions::default())
                .unwrap();
            continue;
        }
        w.start_file(
            *name,
            SimpleFileOptions::default().compression_method(*method),
        )
        .unwrap();
        w.write_all(content).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Substitui todas as ocorrências de `from` (mesmo tamanho) por `to`.
pub fn patch(bytes: &mut [u8], from: &[u8], to: &[u8]) {
    assert_eq!(from.len(), to.len());
    let mut i = 0;
    while i + from.len() <= bytes.len() {
        if &bytes[i..i + from.len()] == from {
            bytes[i..i + from.len()].copy_from_slice(to);
        }
        i += 1;
    }
}

/// Altera um campo u16 nos cabeçalhos local (`PK\x03\x04`) e central (`PK\x01\x02`) de um ZIP
/// de uma entrada. `local`/`central` são offsets do campo após a assinatura.
pub fn patch_header_u16(bytes: &mut [u8], local: usize, central: usize, f: impl Fn(u16) -> u16) {
    for (sig, offset) in [(b"PK\x03\x04", local), (b"PK\x01\x02", central)] {
        let at = bytes.windows(4).position(|w| w == sig).unwrap() + offset;
        let v = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        bytes[at..at + 2].copy_from_slice(&f(v).to_le_bytes());
    }
}

pub fn run(bytes: &[u8], budget: Budget) -> Collected {
    let mut out = Collected::default();
    let root = Subject::new("s0", None, "t.zip");
    analyze_object(
        root,
        "t.zip",
        bytes,
        0,
        &budget,
        &mut Expansion::default(),
        &mut out,
    );
    out
}

pub fn own_binary() -> Vec<u8> {
    std::fs::read(env!("CARGO_BIN_EXE_cerberus")).expect("binário do cerberus gerado pelo cargo")
}
