//! Núcleo modular do Cerberus para análise estática local sob demanda no Windows.

pub mod domain;
/// Motores de detecção sobre objetos já lidos (F2).
pub mod engines;
/// Ledger de avaliação: orquestra rodadas sobre um corpus e compara resultados (ADR-008).
pub mod eval;
/// Histórico de análises: casos de uso sobre a porta `domain::history` (F3).
pub mod history;
/// Coleção oficial e busca offline do Knowledge (K1/K2).
pub mod knowledge;
/// Modelos de ML instalados pelo usuário, fora do pacote (ADR-015).
pub mod models;
pub mod parsers;
/// Quarentena real: cofre local, restauração e exclusão conferidas por SHA-256 (ADR-022).
pub mod quarantine;
/// Extração de RAR com o UnRAR numa pasta de rascunho (ADR-013).
pub mod rar;
pub mod scan;
/// Monitoramento local de processos, conexões, integridade e timeline (Vol. 05, ADR-020).
pub mod sentinel;
/// Assinatura Authenticode do arquivo selecionado, verificada no núcleo (ADR-012).
pub mod signature;
/// Adaptadores de persistência do histórico (F3, ADR-001).
pub mod store;
/// Catálogo do Studio em leitura, a partir dos arquivos reais (ADR-019, etapa Fundação).
pub mod studio;
/// Ferramentas externas contidas, instaladas pelo usuário (ADR-016).
pub mod tools;
/// Worker isolado para interpretar bytes não confiáveis (F1b).
pub mod worker;

pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
