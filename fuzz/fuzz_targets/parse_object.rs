//! Alvo de fuzzing do parser sem formato fixo: o libFuzzer escolhe entre PE, ZIP, 7z, RAR e texto.
#![no_main]

#[path = "common.rs"]
mod common;

libfuzzer_sys::fuzz_target!(|data: &[u8]| common::run(data));
