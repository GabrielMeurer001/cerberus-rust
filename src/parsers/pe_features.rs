//! Vetor de features estáticas no layout EMBER v3 ("thrember", EMBER2024) sobre bytes inertes.
//!
//! Reproduz a semântica do pefile 2024.8.26 usada pelo extrator de referência, lendo os
//! cabeçalhos direto dos bytes (sem goblin) para seguir as mesmas regras de alinhamento,
//! busca de seção e limites. Colunas ainda não reproduzidas saem como `NaN`, que o LightGBM
//! trata como ausente; o modelo é treinado sem elas (ver `MISSING`). A paridade com o extrator
//! oficial é medida por `tools/ml/paridade_features.py` e pelo teste ignorado em
//! `tests/pe_features.rs`. Nada é carregado, mapeado como código ou executado.

use super::pe_ordinals;

/// Muda sempre que o significado de qualquer coluna mudar.
pub const FEATURE_SCHEMA_VERSION: &str = "ember-v3/cerberus-1";
pub const DIM: usize = 2568;

const GENERAL: usize = 0;
const HISTOGRAM: usize = GENERAL + 7;
const BYTEENTROPY: usize = HISTOGRAM + 256;
const STRINGS: usize = BYTEENTROPY + 256;
const HEADER: usize = STRINGS + 177;
const SECTION: usize = HEADER + 74;
const IMPORTS: usize = SECTION + 224;
const EXPORTS: usize = IMPORTS + 1282;
const DATADIR: usize = EXPORTS + 129;
const RICH: usize = DATADIR + 34;
const AUTHENTICODE: usize = RICH + 33;
const WARNINGS: usize = AUTHENTICODE + 8;
const _: () = assert!(WARNINGS + 88 == DIM);

/// Grupos do layout EMBER v3 como `(nome, início)`; cada grupo vai até o início do seguinte.
pub const GROUPS: [(&str, usize); 12] = [
    ("general", GENERAL),
    ("histogram", HISTOGRAM),
    ("byteentropy", BYTEENTROPY),
    ("strings", STRINGS),
    ("header", HEADER),
    ("section", SECTION),
    ("imports", IMPORTS),
    ("exports", EXPORTS),
    ("datadirectories", DATADIR),
    ("richheader", RICH),
    ("authenticode", AUTHENTICODE),
    ("pefilewarnings", WARNINGS),
];

/// Faixas `[início, fim)` sem reprodução em Rust: contagens de regex das strings, relocações
/// dinâmicas, Authenticode (signify) e avisos do pefile. Saem como `NaN`.
pub const MISSING: [(usize, usize); 3] = [
    (STRINGS + 100, STRINGS + 177),
    (DATADIR + 33, DATADIR + 34),
    (AUTHENTICODE, DIM),
];

/// Extrai o vetor de um PE. `Err` quando o pefile também recusaria o arquivo (sem MZ, sem
/// assinatura PE ou cabeçalho truncado): o chamador deve se abster, nunca pontuar.
pub fn extract(data: &[u8]) -> Result<Vec<f32>, String> {
    let pe = Pe::parse(data)?;
    let mut v = vec![0f32; DIM];
    let counts = byte_counts(data);
    general(data, &counts, &mut v[GENERAL..HISTOGRAM]);
    histogram(&counts, &mut v[HISTOGRAM..BYTEENTROPY]);
    byteentropy(data, &mut v[BYTEENTROPY..STRINGS]);
    strings(data, &mut v[STRINGS..HEADER]);
    pe.header(&mut v[HEADER..SECTION]);
    pe.section_features(&mut v[SECTION..IMPORTS]);
    pe.import_features(&mut v[IMPORTS..EXPORTS]);
    pe.export_features(&mut v[EXPORTS..DATADIR]);
    pe.datadir_features(&mut v[DATADIR..RICH]);
    pe.rich_features(&mut v[RICH..AUTHENTICODE]);
    for (start, end) in MISSING {
        v[start..end].fill(f32::NAN);
    }
    Ok(v)
}

// ---------------------------------------------------------------- grupos sem PE

fn general(data: &[u8], counts: &[u64; 256], out: &mut [f32]) {
    out[0] = data.len() as f32;
    out[1] = entropy_from_counts(data, counts) as f32;
    out[2] = 1.0;
    for i in 0..4 {
        out[3 + i] = data.get(i).copied().unwrap_or(0) as f32;
    }
}

/// Contagem inteira convertida para f32 no fim, como `np.bincount(...).astype(float32)`: acumular
/// em f32 saturaria em 2^24 ocorrências do mesmo byte.
fn histogram(counts: &[u64; 256], out: &mut [f32]) {
    let counts = counts.map(|n| n as f32);
    normalize(&counts, out);
}

fn byteentropy(data: &[u8], out: &mut [f32]) {
    const WINDOW: usize = 2048;
    const STEP: usize = 1024;
    let mut hist = [0u64; 256];
    let mut add_block = |c: [u64; 16]| {
        // p usa a janela inteira mesmo quando o bloco é menor, como no extrator de referência.
        let mut terms = [0f32; 16];
        let mut m = 0;
        for &n in c.iter().filter(|&&n| n > 0) {
            let p = n as f32 / WINDOW as f32;
            terms[m] = -p * p.log2();
            m += 1;
        }
        let h = np_sum(&terms[..m]) * 2.0;
        let bin = ((h * 2.0) as usize).min(15);
        for (j, n) in c.iter().enumerate() {
            hist[bin * 16 + j] += n;
        }
    };
    if data.len() < WINDOW {
        add_block(nibble_counts(data));
    } else {
        // Janela de 2 passos: cada janela soma as contagens de dois blocos de `STEP` bytes.
        let blocks: Vec<[u64; 16]> = data
            .as_chunks::<STEP>()
            .0
            .iter()
            .map(|b| nibble_counts(b))
            .collect();
        for k in 0..=(data.len() - WINDOW) / STEP {
            add_block(std::array::from_fn(|j| blocks[k][j] + blocks[k + 1][j]));
        }
    }
    let counts: Vec<f32> = hist.iter().map(|&n| n as f32).collect();
    normalize(&counts, out);
}

fn strings(data: &[u8], out: &mut [f32]) {
    let mut c = [0u64; 96];
    let (mut count, mut total) = (0u64, 0u64);
    let mut run = 0usize;
    let mut flush = |run: usize, end: usize, c: &mut [u64; 96]| {
        if run >= 5 {
            count += 1;
            total += run as u64;
            for &b in &data[end - run..end] {
                c[(b - 0x20) as usize] += 1;
            }
        }
    };
    for (i, &b) in data.iter().enumerate() {
        if (0x20..=0x7f).contains(&b) {
            run += 1;
        } else {
            flush(run, i, &mut c);
            run = 0;
        }
    }
    flush(run, data.len(), &mut c);

    out[0] = count as f32;
    out[1] = if count > 0 {
        (total as f64 / count as f64) as f32
    } else {
        0.0
    };
    out[2] = total as f32;
    let divisor = if total > 0 { total as f64 } else { 1.0 };
    for i in 0..96 {
        out[3 + i] = (c[i] as f64 / divisor) as f32;
    }
    out[99] = if total > 0 {
        let terms: Vec<f32> = c
            .iter()
            .filter(|&&n| n > 0)
            .map(|&n| {
                let p = n as f32 / total as f32;
                -p * p.log2()
            })
            .collect();
        np_sum(&terms)
    } else {
        0.0
    };
}

// ---------------------------------------------------------------- PE no estilo do pefile

struct Section {
    name: String,
    vsize: u32,
    va: u32,
    raw: u32,
    ptr: u32,
    characteristics: u32,
    ptr_adj: u64,
    va_adj: u64,
    /// `[min, max)` de `contains_rva`, já com o corte pela próxima seção.
    rva_range: (i64, i64),
}

struct Pe<'a> {
    data: &'a [u8],
    lfanew: usize,
    pe_plus: bool,
    opt: usize,
    size_of_optional_header: u16,
    sections: Vec<Section>,
    /// (virtual_address, size) de cada diretório lido, na ordem do cabeçalho.
    dirs: Vec<(u32, u32)>,
}

fn rd16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}
fn rd32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}
fn rd64(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(at..at + 8)?.try_into().ok()?))
}

impl<'a> Pe<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, String> {
        let bad = |what: &str| format!("PE recusado pelo extrator de features: {what}");
        if rd16(data, 0) != Some(0x5A4D) {
            return Err(bad("sem assinatura MZ"));
        }
        let lfanew = rd32(data, 0x3c).ok_or_else(|| bad("cabeçalho DOS truncado"))? as usize;
        if data.get(lfanew..lfanew + 4) != Some(b"PE\0\0") {
            return Err(bad("sem assinatura PE"));
        }
        let coff = lfanew + 4;
        let opt = coff + 20;
        let n_sections = rd16(data, coff + 2).ok_or_else(|| bad("COFF truncado"))?;
        let size_of_optional_header = rd16(data, coff + 16).ok_or_else(|| bad("COFF truncado"))?;
        let pe_plus = match rd16(data, opt) {
            Some(0x20b) => true,
            Some(0x10b) => false,
            _ => return Err(bad("magic do optional header desconhecido")),
        };
        let dirs_at = opt + if pe_plus { 112 } else { 96 };
        if data.len() < dirs_at {
            return Err(bad("optional header truncado"));
        }

        let n_dirs = rd32(data, dirs_at - 4).unwrap_or(0) & 0x7fff_ffff;
        let mut dirs = Vec::new();
        for i in 0..n_dirs.min(16) as usize {
            let at = dirs_at + 8 * i;
            if at >= data.len() {
                break;
            }
            // Entrada truncada é completada com zeros, como no pefile.
            let mut entry = [0u8; 8];
            let avail = &data[at..data.len().min(at + 8)];
            entry[..avail.len()].copy_from_slice(avail);
            dirs.push((rd32(&entry, 0).unwrap_or(0), rd32(&entry, 4).unwrap_or(0)));
        }

        let mut pe = Pe {
            data,
            lfanew,
            pe_plus,
            opt,
            size_of_optional_header,
            sections: Vec::new(),
            dirs,
        };
        let sa = pe.opt32(32);
        let fa = pe.opt32(36);
        let table = opt + size_of_optional_header as usize;
        for i in 0..n_sections as usize {
            let at = table + 40 * i;
            let Some(h) = data.get(at..at + 40) else {
                break;
            };
            let raw_name = &h[..8];
            let first = raw_name.iter().position(|&b| b != 0).unwrap_or(8);
            let last = raw_name
                .iter()
                .rposition(|&b| b != 0)
                .map_or(first, |p| p + 1);
            let name = String::from_utf8_lossy(&raw_name[first..last])
                .replace('\u{FFFD}', "")
                .to_lowercase();
            let (vsize, va, raw, ptr) = (
                rd32(h, 8).unwrap_or(0),
                rd32(h, 12).unwrap_or(0),
                rd32(h, 16).unwrap_or(0),
                rd32(h, 20).unwrap_or(0),
            );
            let mut ptr_adj = u64::from(ptr & !0x1ff);
            if sa < 0x1000 && ptr == va {
                ptr_adj = u64::from(va);
            }
            let align = if sa < 0x1000 { fa } else { sa };
            let va_adj = if align != 0 && va % align != 0 {
                u64::from(align * (va / align))
            } else {
                u64::from(va)
            };
            pe.sections.push(Section {
                name,
                vsize,
                va,
                raw,
                ptr,
                characteristics: rd32(h, 36).unwrap_or(0),
                ptr_adj,
                va_adj,
                rva_range: (0, 0),
            });
        }
        // O pefile ordena por endereço virtual (ordenação estável) e corta cada seção na próxima.
        pe.sections.sort_by_key(|s| s.va);
        let len = data.len() as i64;
        let next_vas: Vec<Option<u32>> = (0..pe.sections.len())
            .map(|i| pe.sections.get(i + 1).map(|s| s.va))
            .collect();
        for (s, next) in pe.sections.iter_mut().zip(next_vas) {
            let start = s.va_adj as i64;
            let mut size = if len - (s.ptr_adj as i64) < i64::from(s.raw) {
                i64::from(s.vsize)
            } else {
                i64::from(s.raw.max(s.vsize))
            };
            if let Some(next) = next
                && next > s.va
                && start + size > i64::from(next)
            {
                size = i64::from(next) - start;
            }
            s.rva_range = (start, start + size);
        }
        Ok(pe)
    }

    fn opt16(&self, at: usize) -> u16 {
        rd16(self.data, self.opt + at).unwrap_or(0)
    }
    fn opt32(&self, at: usize) -> u32 {
        rd32(self.data, self.opt + at).unwrap_or(0)
    }
    /// Campos que viram u64 no PE32+ (`at32` no PE32, `at64` no PE32+).
    fn opt_wide(&self, at32: usize, at64: usize) -> u64 {
        if self.pe_plus {
            rd64(self.data, self.opt + at64).unwrap_or(0)
        } else {
            u64::from(self.opt32(at32))
        }
    }

    fn section_by_rva(&self, rva: u64) -> Option<&Section> {
        let rva = rva as i64;
        self.sections
            .iter()
            .find(|s| s.rva_range.0 <= rva && rva < s.rva_range.1)
    }

    /// `SectionStructure.get_data` do pefile.
    fn section_data(&self, s: &Section, start: Option<u64>, length: Option<u64>) -> &'a [u8] {
        let offset = match start {
            Some(rva) => rva as i64 - s.va_adj as i64 + s.ptr_adj as i64,
            None => s.ptr_adj as i64,
        };
        let mut end = offset + length.unwrap_or(u64::from(s.raw)) as i64;
        let cap = i64::from(s.ptr) + i64::from(s.raw);
        if end > cap {
            end = cap;
        }
        py_slice(self.data, offset, Some(end))
    }

    /// `PE.get_data(rva, length)` do pefile; `None` onde ele levantaria `PEFormatError`.
    fn data_at_rva(&self, rva: u64, length: u64) -> Option<&'a [u8]> {
        let end = (length > 0).then(|| (rva + length) as i64);
        match self.section_by_rva(rva) {
            Some(s) => Some(self.section_data(s, Some(rva), (length > 0).then_some(length))),
            None if (rva as usize) < self.data.len() => Some(py_slice(self.data, rva as i64, end)),
            None => None,
        }
    }

    fn offset_from_rva(&self, rva: u64) -> Option<i64> {
        match self.section_by_rva(rva) {
            Some(s) => Some(rva as i64 - s.va_adj as i64 + s.ptr_adj as i64),
            None if (rva as usize) < self.data.len() => Some(rva as i64),
            None => None,
        }
    }

    fn string_at_rva(&self, rva: u64, max: u64) -> &'a [u8] {
        let raw = match self.section_by_rva(rva) {
            Some(s) => self.section_data(s, Some(rva), Some(max)),
            None => py_slice(self.data, rva as i64, Some((rva + max) as i64)),
        };
        raw.split(|&b| b == 0).next().unwrap_or(&[])
    }

    fn header(&self, out: &mut [f32]) {
        let d = self.data;
        let coff = self.lfanew + 4;
        let c16 = |at| f64::from(rd16(d, coff + at).unwrap_or(0));
        let c32 = |at| f64::from(rd32(d, coff + at).unwrap_or(0));
        let o16 = |at| f64::from(self.opt16(at));
        let o32 = |at| f64::from(self.opt32(at));
        let wide = |a, b| self.opt_wide(a, b) as f64;
        let (stack_reserve, stack_commit, heap_reserve, heap_commit, rvas) = if self.pe_plus {
            (wide(0, 72), wide(0, 80), wide(0, 88), wide(0, 96), o32(108))
        } else {
            (o32(72), o32(76), o32(80), o32(84), o32(92))
        };
        let image_base = if self.pe_plus { wide(0, 24) } else { o32(28) };
        let values = [
            c32(4),                                           // timestamp
            c16(2),                                           // number_of_sections
            c32(12),                                          // number_of_symbols
            c16(16),                                          // sizeof_optional_header
            c32(8),                                           // pointer_to_symbol_table
            machine_index(rd16(d, coff).unwrap_or(0)) as f64, // categórica
            subsystem_index(self.opt16(68)) as f64,           // categórica
            o16(44),
            o16(46),
            f64::from(d.get(self.opt + 2).copied().unwrap_or(0)),
            f64::from(d.get(self.opt + 3).copied().unwrap_or(0)),
            o16(40),
            o16(42),
            o16(48),
            o16(50),
            o32(4),  // sizeof_code
            o32(60), // sizeof_headers
            o32(56), // sizeof_image
            o32(8),  // sizeof_initialized_data
            o32(12), // sizeof_uninitialized_data
            stack_reserve,
            stack_commit,
            heap_reserve,
            heap_commit,
            o32(16), // address_of_entrypoint
            o32(20), // base_of_code
            image_base,
            o32(32), // section_alignment
            o32(64), // checksum
            rvas,
        ];
        for (o, v) in out.iter_mut().zip(values) {
            *o = v as f32;
        }
        let characteristics = rd16(d, coff + 18).unwrap_or(0);
        for bit in 0..16 {
            out[30 + bit] = f32::from(u8::from(characteristics & (1 << bit) != 0));
        }
        let dll = self.opt16(70);
        for (i, bit) in (5..16).enumerate() {
            out[46 + i] = f32::from(u8::from(dll & (1 << bit) != 0));
        }
        // e_magic … e_ovno, e_oemid, e_oeminfo, e_lfanew.
        let dos: [usize; 17] = [
            0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 36, 38, 60,
        ];
        for (i, at) in dos.iter().enumerate() {
            let v = if *at == 60 {
                rd32(d, 60).unwrap_or(0) as f32
            } else {
                f32::from(rd16(d, *at).unwrap_or(0))
            };
            out[57 + i] = v;
        }
    }

    fn section_features(&self, out: &mut [f32]) {
        let len = self.data.len() as f64;
        let entries: Vec<(f64, f64, Vec<&str>)> = self
            .sections
            .iter()
            .map(|s| {
                let entropy = entropy_h(self.section_data(s, None, None));
                let props = SECTION_FLAGS
                    .iter()
                    .filter(|(_, v)| v & s.characteristics != 0)
                    .map(|(n, _)| *n)
                    .collect();
                (entropy, f64::from(s.raw) / len, props)
            })
            .collect();

        let aoep = i64::from(self.opt32(16));
        let mut entry = self
            .sections
            .iter()
            .rev()
            .find(|s| s.rva_range.0 <= aoep && aoep < s.rva_range.1)
            .map(|s| s.name.as_str())
            .unwrap_or("");
        if entry.is_empty() {
            entry = self
                .sections
                .iter()
                .map(|s| (s.name.as_str(), s.characteristics & 0x2000_0000 != 0))
                .find(|(name, exec)| *exec && !name.is_empty())
                .map_or("", |(n, _)| n);
        }

        let (o_size, o_ratio, o_entropy) = match self.overlay() {
            Some(o) => (o.len() as f64, o.len() as f64 / len, entropy_h(o)),
            None => (0.0, 0.0, 0.0),
        };

        let has = |p: &Vec<&str>, f: &str| p.contains(&f);
        let mut entropies: Vec<f64> = entries.iter().map(|e| e.0).collect();
        entropies.extend([o_entropy, 0.0]);
        let mut size_ratios: Vec<f64> = entries.iter().map(|e| e.1).collect();
        size_ratios.extend([o_ratio, 0.0]);
        let mut vsize_ratios: Vec<f64> = self
            .sections
            .iter()
            .map(|s| f64::from(s.raw) / f64::from(s.vsize.max(1)))
            .collect();
        vsize_ratios.push(0.0);
        let max = |v: &[f64]| v.iter().copied().fold(f64::MIN, f64::max);
        let min = |v: &[f64]| v.iter().copied().fold(f64::MAX, f64::min);
        let general = [
            self.sections.len() as f64,
            self.sections.iter().filter(|s| s.raw == 0).count() as f64,
            self.sections.iter().filter(|s| s.name.is_empty()).count() as f64,
            entries
                .iter()
                .filter(|e| has(&e.2, "MEM_READ") && has(&e.2, "MEM_EXECUTE"))
                .count() as f64,
            entries.iter().filter(|e| has(&e.2, "MEM_WRITE")).count() as f64,
            max(&entropies),
            min(&entropies),
            max(&size_ratios),
            min(&size_ratios),
            max(&vsize_ratios),
            min(&vsize_ratios),
        ];

        let mut sizes = Hashed::new(50, true);
        let mut vsizes = Hashed::new(50, true);
        let mut entropy = Hashed::new(50, true);
        let mut chars = Hashed::new(50, true);
        let mut entry_name = Hashed::new(10, true);
        for (s, e) in self.sections.iter().zip(&entries) {
            sizes.add(&s.name, f64::from(s.raw));
            vsizes.add(&s.name, f64::from(s.vsize));
            entropy.add(&s.name, e.0);
            for p in &e.2 {
                chars.add(&format!("{}:{p}", s.name), 1.0);
            }
        }
        entry_name.add(entry, 1.0);

        let values = general
            .into_iter()
            .chain(sizes.bins)
            .chain(vsizes.bins)
            .chain(entropy.bins)
            .chain(chars.bins)
            .chain(entry_name.bins)
            .chain([o_size, o_ratio, o_entropy]);
        for (o, v) in out.iter_mut().zip(values) {
            *o = v as f32;
        }
    }

    /// `get_overlay_data_start_offset` do pefile.
    fn overlay(&self) -> Option<&'a [u8]> {
        let file = self.data.len() as i64;
        let mut largest: (i64, i64) = (0, 0);
        let mut update = |cand: (i64, i64)| {
            let sum = cand.0 + cand.1;
            if largest.0 + largest.1 < sum && sum <= file {
                largest = cand;
            }
        };
        update((self.opt as i64, i64::from(self.size_of_optional_header)));
        for s in &self.sections {
            update((i64::from(s.ptr), i64::from(s.raw)));
        }
        for (i, &(va, size)) in self.dirs.iter().enumerate() {
            if i == 4 {
                continue; // SECURITY: a assinatura conta como overlay.
            }
            if let Some(off) = self.offset_from_rva(u64::from(va)) {
                update((off, i64::from(size)));
            }
        }
        let start = largest.0 + largest.1;
        (file > start).then(|| &self.data[start as usize..])
    }

    /// Imports como `{dll: [nomes]}` do extrator de referência, em ordem de inserção.
    fn imports(&self) -> Vec<(String, Vec<String>)> {
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        let Some(&(rva, _)) = self.dirs.get(1) else {
            return out;
        };
        if rva == 0 {
            return out;
        }
        let mut rva = u64::from(rva);
        let thunk = if self.pe_plus { 8 } else { 4 };
        let mut total_symbols = 0usize;
        let mut errors = 0;
        while let Some(desc) = self.data_at_rva(rva, 20) {
            if desc.len() < 20 || desc.iter().all(|&b| b == 0) {
                break;
            }
            let oft = u64::from(rd32(desc, 0).unwrap_or(0));
            let name_rva = u64::from(rd32(desc, 12).unwrap_or(0));
            let ft = u64::from(rd32(desc, 16).unwrap_or(0));
            let file_offset = self.offset_from_rva(rva).unwrap_or(0);
            rva += 20;
            let mut max_len = self.data.len() as i64 - file_offset;
            if rva > oft || rva > ft {
                max_len = (rva as i64 - oft as i64).max(rva as i64 - ft as i64);
            }
            let symbols = self.import_symbols(oft, ft, max_len, thunk, &mut total_symbols);
            if errors > 5 {
                break;
            }
            let Some(symbols) = symbols.filter(|s| !s.is_empty()) else {
                errors += 1;
                continue;
            };
            let mut dll = self.string_at_rva(name_rva, 0x200).to_vec();
            if !dll
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || DOS_EXTRA.contains(b))
            {
                dll = b"*invalid*".to_vec();
            }
            if dll.is_empty() {
                continue;
            }
            let dll = String::from_utf8_lossy(&dll).into_owned();
            let names = symbols
                .into_iter()
                .map(|s| match s {
                    Symbol::Name(n) => n,
                    Symbol::Ordinal(o) => pe_ordinals::lookup(&dll.to_lowercase(), o)
                        .map_or_else(|| format!("{dll}:ordinal{o}"), str::to_string),
                })
                .collect();
            match out.iter_mut().find(|(k, _)| *k == dll) {
                Some(entry) => entry.1 = names,
                None => out.push((dll, names)),
            }
        }
        out
    }

    /// `parse_imports` do pefile; `None` onde ele abortaria o descritor.
    fn import_symbols(
        &self,
        oft: u64,
        ft: u64,
        max_len: i64,
        thunk: u64,
        total: &mut usize,
    ) -> Option<Vec<Symbol>> {
        let ilt = self
            .import_table(oft, max_len, thunk, total)
            .unwrap_or_default();
        let iat = self
            .import_table(ft, max_len, thunk, total)
            .unwrap_or_default();
        let table = if !ilt.is_empty() { ilt } else { iat };
        let flag = if self.pe_plus { 1u64 << 63 } else { 1u64 << 31 };
        let mask = if self.pe_plus {
            (1u64 << 63) - 1
        } else {
            0x7fff_ffff
        };
        let mut symbols = Vec::new();
        for value in table {
            if value & flag != 0 {
                let ordinal = (value & 0xffff) as u16;
                if ordinal != 0 {
                    symbols.push(Symbol::Ordinal(ordinal));
                }
                continue;
            }
            let hint_rva = value & mask;
            self.data_at_rva(hint_rva, 2)?;
            let name = self.string_at_rva(hint_rva + 2, 0x200);
            if !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || FUNC_EXTRA.contains(b))
            {
                continue; // "*invalid*" é descartado pelo pefile.
            }
            if !name.is_empty() {
                symbols.push(Symbol::Name(String::from_utf8_lossy(name).into_owned()));
            }
        }
        Some(symbols)
    }

    /// `get_import_table` do pefile, sem a heurística de endereços repetidos.
    fn import_table(
        &self,
        start: u64,
        max_len: i64,
        size: u64,
        total: &mut usize,
    ) -> Option<Vec<u64>> {
        let flag = if self.pe_plus { 1u64 << 63 } else { 1u64 << 31 };
        let mut table = Vec::new();
        let mut rva = start;
        while rva != 0 {
            if rva as i64 >= start as i64 + max_len || *total > 0x2000 {
                break;
            }
            *total += 1;
            let chunk = self.data_at_rva(rva, size)?;
            if chunk.len() as u64 != size {
                return None;
            }
            let value = if size == 8 {
                rd64(chunk, 0)?
            } else {
                u64::from(rd32(chunk, 0)?)
            };
            if value >= start && value <= rva {
                break;
            }
            if value & flag != 0 && value & 0x7fff_ffff > 0xffff {
                return Some(Vec::new());
            }
            if value == 0 {
                break;
            }
            table.push(value);
            rva += size;
        }
        Some(table)
    }

    fn import_features(&self, out: &mut [f32]) {
        let imports = self.imports();
        if imports.is_empty() {
            return;
        }
        let mut libraries: Vec<String> = imports.iter().map(|(l, _)| l.to_lowercase()).collect();
        libraries.sort();
        libraries.dedup();
        let mut libs = Hashed::new(256, false);
        for l in &libraries {
            libs.add(l, 1.0);
        }
        let mut funcs = Hashed::new(1024, false);
        let mut n_funcs = 0;
        for (lib, names) in &imports {
            let lib = lib.to_lowercase();
            for n in names {
                let n: String = n.chars().take(10_000).collect();
                funcs.add(&format!("{lib}:{n}"), 1.0);
                n_funcs += 1;
            }
        }
        let values = [n_funcs as f64, libraries.len() as f64]
            .into_iter()
            .chain(libs.bins)
            .chain(funcs.bins);
        for (o, v) in out.iter_mut().zip(values) {
            *o = v as f32;
        }
    }

    /// `parse_export_directory` do pefile, só o necessário para nomes e ordinais.
    fn exports(&self) -> Vec<String> {
        let mut out = Vec::new();
        let Some(&(rva, size)) = self.dirs.first() else {
            return out;
        };
        if rva == 0 {
            return out;
        }
        let (rva, size) = (u64::from(rva), u64::from(size));
        let Some(dir) = self.data_at_rva(rva, 40).filter(|d| d.len() == 40) else {
            return out;
        };
        let field = |at| u64::from(rd32(dir, at).unwrap_or(0));
        let (base, n_funcs, n_names) = (field(16), field(20), field(24));
        let (at_funcs, at_names, at_ords) = (field(28), field(32), field(36));
        let until_eof = |r: u64| {
            self.offset_from_rva(r)
                .map(|off| (self.data.len() as i64 - off).max(0) as u64)
        };
        let (Some(eof_names), Some(eof_ords), Some(eof_funcs)) =
            (until_eof(at_names), until_eof(at_ords), until_eof(at_funcs))
        else {
            return out;
        };
        let (Some(names), Some(ords), Some(funcs)) = (
            self.data_at_rva(at_names, eof_names.min(n_names * 4)),
            self.data_at_rva(at_ords, eof_ords.min(n_names * 4)),
            self.data_at_rva(at_funcs, eof_funcs.min(n_funcs * 4)),
        ) else {
            return out;
        };
        let boundary = |r: u64| match self.section_by_rva(r) {
            Some(s) => i64::from(s.va) + self.section_data(s, None, None).len() as i64 - r as i64,
            None => self.data.len() as i64,
        };

        let mut named = std::collections::HashSet::new();
        let mut named_counts = std::collections::HashMap::new();
        let limit = (n_names as i64).min(boundary(at_names) / 4).max(0) as usize;
        for i in 0..limit {
            let Some(ordinal) = rd16(ords, i * 2) else {
                return Vec::new();
            };
            if (ordinal as usize) * 4 >= funcs.len() {
                return Vec::new();
            }
            let address = u64::from(rd32(funcs, ordinal as usize * 4).unwrap_or(0));
            if address == 0 {
                continue;
            }
            if address >= rva && address < rva + size && self.offset_from_rva(address).is_none() {
                continue;
            }
            let Some(name_rva) = rd32(names, i * 4) else {
                continue;
            };
            let name = self.string_at_rva(u64::from(name_rva), 0x200);
            if !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || RELAXED_EXTRA.contains(b))
            {
                break;
            }
            // Mesmos cortes do pefile: par (nome, endereço) repetido > 10 ou > 0x2000 entradas.
            let count = named_counts.entry((name, address)).or_insert(0);
            *count += 1;
            if *count > 10 || named_counts.len() > 0x2000 {
                break;
            }
            named.insert(base + u64::from(ordinal));
            out.push(if name.is_empty() {
                format!("ordinal{}", base + u64::from(ordinal))
            } else {
                String::from_utf8_lossy(name).chars().take(10_000).collect()
            });
        }

        let mut seen = std::collections::HashMap::new();
        let limit = (n_funcs as i64).min(boundary(at_funcs) / 4).max(0) as u64;
        for idx in 0..limit {
            if named.contains(&(idx + base)) {
                continue;
            }
            let Some(address) = rd32(funcs, idx as usize * 4) else {
                continue;
            };
            if address == 0 {
                continue;
            }
            let count = seen.entry(address).or_insert(0);
            *count += 1;
            if *count > 120 || seen.len() > 0x2000 {
                break;
            }
            out.push(format!("ordinal{}", base + idx));
        }
        out
    }

    fn export_features(&self, out: &mut [f32]) {
        let exports = self.exports();
        if exports.is_empty() {
            return;
        }
        let mut h = Hashed::new(128, true);
        for e in &exports {
            h.add(e, 1.0);
        }
        // O extrator de referência grava len(vetor hasheado) = 128, não o número de exports.
        out[0] = 128.0;
        for (o, v) in out[1..].iter_mut().zip(h.bins) {
            *o = v as f32;
        }
    }

    fn datadir_features(&self, out: &mut [f32]) {
        // O laço do extrator de referência pula o último diretório lido.
        for (i, &(va, size)) in self
            .dirs
            .iter()
            .enumerate()
            .take(self.dirs.len().saturating_sub(1))
        {
            out[2 * i] = size as f32;
            out[2 * i + 1] = va as f32;
        }
        out[32] = f32::from(u8::from(self.has_relocs()));
    }

    /// shortcut: aproxima `hasattr(pe, "DIRECTORY_ENTRY_BASERELOC")` pelo primeiro bloco legível;
    /// trocar por leitura completa dos blocos se a paridade apontar divergência.
    fn has_relocs(&self) -> bool {
        let Some(&(va, size)) = self.dirs.get(5) else {
            return false;
        };
        if va == 0 || size < 8 {
            return false;
        }
        self.data_at_rva(u64::from(va), 8)
            .and_then(|b| rd32(b, 4))
            .is_some_and(|block| block >= 8)
    }

    /// `parse_rich_header` do pefile.
    fn rich_values(&self) -> Vec<u32> {
        const RICH: u32 = 0x6863_6952;
        let d = self.data;
        let end = self.opt.min(d.len());
        if end <= 0x80 {
            return Vec::new();
        }
        let Some(idx) = d[0x80..end]
            .windows(4)
            .position(|w| w == b"Rich")
            .map(|p| p + 0x80)
        else {
            return Vec::new();
        };
        let block = &d[0x80..d.len().min(idx + 8)];
        let words: Vec<u32> = block
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect();
        let Some(pos) = words.iter().position(|&w| w == RICH) else {
            return Vec::new();
        };
        let Some(&key) = words.get(pos + 1) else {
            return Vec::new();
        };
        let mut values = Vec::new();
        for pair in words.get(4..).unwrap_or(&[]).as_chunks::<2>().0 {
            if pair[0] == RICH {
                break;
            }
            values.extend([pair[0] ^ key, pair[1] ^ key]);
        }
        values
    }

    fn rich_features(&self, out: &mut [f32]) {
        let values = self.rich_values();
        if values.is_empty() {
            return;
        }
        let mut h = Hashed::new(32, true);
        for pair in values.as_chunks::<2>().0 {
            h.add(&pair[0].to_string(), f64::from(pair[1]));
        }
        out[0] = (values.len() / 2) as f32;
        for (o, v) in out[1..].iter_mut().zip(h.bins) {
            *o = v as f32;
        }
    }
}

enum Symbol {
    Name(String),
    Ordinal(u16),
}

const DOS_EXTRA: &[u8] = b"!#$%&'()-@^_`{}~+,.;=[]:\\/";
const FUNC_EXTRA: &[u8] = b"._?@$()<>";
const RELAXED_EXTRA: &[u8] = b"!\"#$%&'()*+,-./:<>?[\\]^_`{|}~@";

/// `pefile.section_characteristics`, na mesma ordem e com o mesmo teste `valor & campo != 0`.
const SECTION_FLAGS: &[(&str, u32)] = &[
    ("TYPE_REG", 0x0),
    ("TYPE_DSECT", 0x1),
    ("TYPE_NOLOAD", 0x2),
    ("TYPE_GROUP", 0x4),
    ("TYPE_NO_PAD", 0x8),
    ("TYPE_COPY", 0x10),
    ("CNT_CODE", 0x20),
    ("CNT_INITIALIZED_DATA", 0x40),
    ("CNT_UNINITIALIZED_DATA", 0x80),
    ("LNK_OTHER", 0x100),
    ("LNK_INFO", 0x200),
    ("LNK_OVER", 0x400),
    ("LNK_REMOVE", 0x800),
    ("LNK_COMDAT", 0x1000),
    ("MEM_PROTECTED", 0x4000),
    ("NO_DEFER_SPEC_EXC", 0x4000),
    ("GPREL", 0x8000),
    ("MEM_FARDATA", 0x8000),
    ("MEM_SYSHEAP", 0x10000),
    ("MEM_PURGEABLE", 0x20000),
    ("MEM_16BIT", 0x20000),
    ("MEM_LOCKED", 0x40000),
    ("MEM_PRELOAD", 0x80000),
    ("ALIGN_1BYTES", 0x100000),
    ("ALIGN_2BYTES", 0x200000),
    ("ALIGN_4BYTES", 0x300000),
    ("ALIGN_8BYTES", 0x400000),
    ("ALIGN_16BYTES", 0x500000),
    ("ALIGN_32BYTES", 0x600000),
    ("ALIGN_64BYTES", 0x700000),
    ("ALIGN_128BYTES", 0x800000),
    ("ALIGN_256BYTES", 0x900000),
    ("ALIGN_512BYTES", 0xA00000),
    ("ALIGN_1024BYTES", 0xB00000),
    ("ALIGN_2048BYTES", 0xC00000),
    ("ALIGN_4096BYTES", 0xD00000),
    ("ALIGN_8192BYTES", 0xE00000),
    ("ALIGN_MASK", 0xF00000),
    ("LNK_NRELOC_OVFL", 0x1000000),
    ("MEM_DISCARDABLE", 0x2000000),
    ("MEM_NOT_CACHED", 0x4000000),
    ("MEM_NOT_PAGED", 0x8000000),
    ("MEM_SHARED", 0x10000000),
    ("MEM_EXECUTE", 0x20000000),
    ("MEM_READ", 0x40000000),
    ("MEM_WRITE", 0x80000000),
];

/// Posição do nome da máquina na lista do extrator de referência (0 = desconhecida).
fn machine_index(machine: u16) -> usize {
    const CODES: [u16; 36] = [
        0x0, 0x14C, 0x162, 0x166, 0x168, 0x169, 0x184, 0x1A2, 0x1A3, 0x1A4, 0x1A6, 0x1A8, 0x1C0,
        0x1C2, 0x1C4, 0x1D3, 0x1F0, 0x1F1, 0x200, 0x266, 0xFFFF, 0x284, 0x366, 0x466, 0x520, 0xCEF,
        0xEBC, 0x5032, 0x5064, 0x5128, 0x6232, 0x6264, 0x8664, 0x9041, 0xAA64, 0xC0EE,
    ];
    // 0x284 resolve para AXP64 (posição 21): no pefile o último nome do mesmo código vence.
    CODES.iter().position(|&c| c == machine).unwrap_or(0)
}

fn subsystem_index(subsystem: u16) -> usize {
    const CODES: [u16; 14] = [0, 1, 2, 3, 5, 7, 8, 9, 10, 11, 12, 13, 14, 16];
    CODES.iter().position(|&c| c == subsystem).unwrap_or(0)
}

// ---------------------------------------------------------------- utilitários numéricos

/// `entropy_H` do pefile: f64, `math.log(p, 2)` e soma na ordem da primeira ocorrência.
/// Contagem de bytes em quatro tabelas, para incrementos do mesmo valor não esperarem um ao outro.
fn byte_counts(data: &[u8]) -> [u64; 256] {
    let mut t = [[0u64; 256]; 4];
    let (chunks, tail) = data.as_chunks::<4>();
    for c in chunks {
        t[0][c[0] as usize] += 1;
        t[1][c[1] as usize] += 1;
        t[2][c[2] as usize] += 1;
        t[3][c[3] as usize] += 1;
    }
    for &b in tail {
        t[0][b as usize] += 1;
    }
    std::array::from_fn(|i| t[0][i] + t[1][i] + t[2][i] + t[3][i])
}

/// Contagem dos nibbles altos (`byte >> 4`), também em quatro tabelas.
fn nibble_counts(data: &[u8]) -> [u64; 16] {
    let mut t = [[0u64; 16]; 4];
    let (chunks, tail) = data.as_chunks::<4>();
    for c in chunks {
        t[0][(c[0] >> 4) as usize] += 1;
        t[1][(c[1] >> 4) as usize] += 1;
        t[2][(c[2] >> 4) as usize] += 1;
        t[3][(c[3] >> 4) as usize] += 1;
    }
    for &b in tail {
        t[0][(b >> 4) as usize] += 1;
    }
    std::array::from_fn(|i| t[0][i] + t[1][i] + t[2][i] + t[3][i])
}

pub(super) fn entropy_h(data: &[u8]) -> f64 {
    entropy_from_counts(data, &byte_counts(data))
}

/// Entropia somada na ordem da primeira ocorrência de cada byte, como o pefile.
fn entropy_from_counts(data: &[u8], counts: &[u64; 256]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let distinct = counts.iter().filter(|&&n| n > 0).count();
    let mut seen = [false; 256];
    let mut order = Vec::with_capacity(distinct);
    for &b in data {
        if !seen[b as usize] {
            seen[b as usize] = true;
            order.push(b);
            if order.len() == distinct {
                break;
            }
        }
    }
    let len = data.len() as f64;
    let ln2 = 2f64.ln();
    let mut entropy = 0.0;
    for b in order {
        let p = counts[b as usize] as f64 / len;
        entropy -= p * (p.ln() / ln2);
    }
    entropy
}

fn normalize(counts: &[f32], out: &mut [f32]) {
    let sum = np_sum(counts);
    for (o, c) in out.iter_mut().zip(counts) {
        *o = c / sum;
    }
}

/// Soma f32 do `np.sum` (NumPy 2.x): idêntica bit a bit até 128 elementos, medido contra o NumPy.
/// shortcut: acima de 128 a divisão recursiva do NumPy difere no último bit; só a normalização
/// de histogramas passa disso, abaixo da tolerância da paridade. Reproduzir se um grupo divergir.
fn np_sum(a: &[f32]) -> f32 {
    let n = a.len();
    if n < 8 {
        let mut res = -0.0f32;
        for x in a {
            res += x;
        }
        res
    } else if n <= 128 {
        let mut r: [f32; 8] = a[..8].try_into().unwrap_or([0.0; 8]);
        let full = n - n % 8;
        for chunk in a[8..full].as_chunks::<8>().0 {
            for j in 0..8 {
                r[j] += chunk[j];
            }
        }
        let mut res = ((r[0] + r[1]) + (r[2] + r[3])) + ((r[4] + r[5]) + (r[6] + r[7]));
        for x in &a[full..] {
            res += x;
        }
        res
    } else {
        let mut n2 = n / 2;
        n2 -= n2 % 8;
        np_sum(&a[..n2]) + np_sum(&a[n2..])
    }
}

/// Fatia com a semântica de `data[a:b]` do Python para índices não negativos ou negativos
/// vindos de aritmética de RVA (negativo vira vazio aqui: o pefile nunca fatia assim de propósito).
fn py_slice(data: &[u8], start: i64, end: Option<i64>) -> &[u8] {
    let len = data.len() as i64;
    let s = start.clamp(0, len);
    let e = end.unwrap_or(len).clamp(0, len);
    if s >= e {
        &[]
    } else {
        &data[s as usize..e as usize]
    }
}

/// `sklearn.feature_extraction.FeatureHasher` para uma única amostra.
struct Hashed {
    bins: Vec<f64>,
    alternate_sign: bool,
}

impl Hashed {
    fn new(n: usize, alternate_sign: bool) -> Self {
        Self {
            bins: vec![0.0; n],
            alternate_sign,
        }
    }

    fn add(&mut self, key: &str, value: f64) {
        let h = murmur3_32(key.as_bytes(), 0) as i32;
        let n = self.bins.len();
        let index = if h == i32::MIN {
            (2_147_483_647 - (n - 1)) % n
        } else {
            h.unsigned_abs() as usize % n
        };
        let sign = if self.alternate_sign && h < 0 {
            -1.0
        } else {
            1.0
        };
        self.bins[index] += sign * value;
    }
}

pub(crate) fn murmur3_32(key: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let (chunks, tail) = key.as_chunks::<4>();
    for c in chunks {
        let mut k = u32::from_le_bytes(*c);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    if !tail.is_empty() {
        let mut k = 0u32;
        for (i, &b) in tail.iter().enumerate() {
            k |= u32::from(b) << (8 * i);
        }
        h ^= k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
    }
    h ^= key.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^ (h >> 16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn murmur_bate_com_vetores_conhecidos() {
        // Vetores públicos do MurmurHash3_x86_32.
        assert_eq!(murmur3_32(b"", 0), 0);
        assert_eq!(murmur3_32(b"", 1), 0x514E_28B7);
        assert_eq!(murmur3_32(b"hello", 0), 0x248B_FA47);
        assert_eq!(
            murmur3_32(b"The quick brown fox jumps over the lazy dog", 0),
            0x2E4F_F723
        );
    }

    #[test]
    fn t_feat_06_contagens_rapidas_batem_com_a_contagem_simples() {
        let data: Vec<u8> = (0..10_007u32).map(|i| (i * 7919 % 251) as u8).collect();
        let mut simple = [0u64; 256];
        let mut nib = [0u64; 16];
        for &b in &data {
            simple[b as usize] += 1;
            nib[(b >> 4) as usize] += 1;
        }
        assert_eq!(byte_counts(&data), simple);
        assert_eq!(nibble_counts(&data), nib);
        assert_eq!(entropy_h(&[]), 0.0);
        // Mais de 2^24 do mesmo byte: a contagem inteira não satura como um acumulador f32.
        let mut big = vec![0u8; (1 << 24) + 3];
        big[0] = 1;
        let mut out = [0f32; 256];
        histogram(&byte_counts(&big), &mut out);
        let total = big.len() as f32;
        assert_eq!(out[0], ((1u64 << 24) + 2) as f32 / total);
        assert_eq!(out[1], 1.0 / total);
    }

    #[test]
    fn soma_pareada_cobre_os_tres_ramos() {
        for n in [0usize, 3, 8, 17, 128, 300] {
            let a: Vec<f32> = (0..n).map(|i| i as f32).collect();
            let expected = (n * n.saturating_sub(1) / 2) as f32;
            assert_eq!(np_sum(&a), expected, "n={n}");
        }
    }
}
