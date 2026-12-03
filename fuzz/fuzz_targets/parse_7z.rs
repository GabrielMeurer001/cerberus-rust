//! Alvo de fuzzing do leitor de 7z (`sevenz-rust2`, ADR-013): só entradas com a assinatura de 7z,
//! para a mutação ficar dentro do formato. Usa a cópia sem `cdylib` em `fuzz/vendor`.
#![no_main]

#[path = "common.rs"]
mod common;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if data.starts_with(b"7z\xBC\xAF\x27\x1C") {
        common::run(data);
    }
});
