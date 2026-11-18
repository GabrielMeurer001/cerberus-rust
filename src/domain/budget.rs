//! Orçamentos de leitura/expansão e acumulador de objetos e evidências da sessão.

use serde::{Deserialize, Serialize};

use super::contract::{Evidence, Subject};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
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
    /// Tempo de parede por arquivo selecionado analisado no worker.
    pub max_item_ms: u64,
    /// Memória comprometida máxima do processo worker.
    pub max_worker_memory: u64,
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
            max_item_ms: 30_000,
            max_worker_memory: 1024 * 1024 * 1024,
        }
    }
}

/// Inspeção do conteúdo de cada objeto lido (ex.: motor de regras). Recebe só bytes em memória.
pub trait ContentScanner {
    fn scan(&mut self, subject: &mut Subject, bytes: &[u8], out: &mut Collected);
}

/// Estado de um percurso sobre um arquivo selecionado: orçamento já consumido ao expandir
/// contêineres e o inspetor de conteúdo opcional aplicado a cada objeto.
#[derive(Default)]
pub struct Expansion<'s> {
    pub expanded_bytes: u64,
    pub entries: usize,
    pub scanner: Option<&'s mut dyn ContentScanner>,
}

/// Objetos e evidências acumulados; o pai sempre antecede os filhos.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Collected {
    pub subjects: Vec<Subject>,
    pub evidence: Vec<Evidence>,
}
