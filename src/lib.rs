//! Núcleo modular do Cerberus para análise estática local sob demanda no Windows.

pub mod domain;
/// Motores de detecção sobre objetos já lidos (F2).
pub mod engines;
/// Ledger de avaliação: orquestra rodadas sobre um corpus e compara resultados (ADR-008).
pub mod eval;
pub mod parsers;
pub mod scan;
/// Worker isolado para interpretar bytes não confiáveis (F1b).
pub mod worker;

pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
