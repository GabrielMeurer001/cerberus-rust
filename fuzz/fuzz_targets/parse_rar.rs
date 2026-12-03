//! Alvo de fuzzing do RAR pelo UnRAR de verdade (ADR-013): só entradas com a assinatura de RAR
//! (4.x ou 5), para a mutação ficar dentro do formato.
#![no_main]

#[path = "common.rs"]
mod common;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if data.starts_with(b"Rar!\x1A\x07") {
        common::run(data);
    }
});
