//! Orçamentos de leitura/expansão e acumulador de objetos e evidências da sessão.

use super::contract::{Evidence, Subject};

#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Maior arquivo lido por inteiro. Acima disso o objeto fica `budget_exceeded`.
    pub max_file_bytes: u64,
    /// Maior objeto mantido em memória para análise estrutural. Acima disso só há hash e formato.
    pub max_parse_bytes: u64,
    pub max_imports: usize,
    /// Níveis de contêiner abertos abaixo do arquivo selecionado.
    pub max_depth: u32,
    /// Bytes descomprimidos somados por arquivo selecionado.
    pub max_expanded_bytes: u64,
    /// Entradas de contêiner enumeradas por arquivo selecionado.
    pub max_entries: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_file_bytes: 512 * 1024 * 1024,
            max_parse_bytes: 64 * 1024 * 1024,
            max_imports: 10_000,
            max_depth: 3,
            max_expanded_bytes: 256 * 1024 * 1024,
            max_entries: 10_000,
        }
    }
}

/// Orçamento já consumido ao expandir contêineres de um arquivo selecionado.
#[derive(Debug, Default)]
pub struct Expansion {
    pub expanded_bytes: u64,
    pub entries: usize,
}

/// Objetos e evidências acumulados; o pai sempre antecede os filhos.
#[derive(Debug, Default)]
pub struct Collected {
    pub subjects: Vec<Subject>,
    pub evidence: Vec<Evidence>,
}
