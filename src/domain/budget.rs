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

/// Entrada de RAR já extraída pela orquestração: conteúdo ou lacuna.
pub struct ExtractedEntry {
    pub name: String,
    pub content: Result<Vec<u8>, (super::contract::ReadStatus, String)>,
}

/// Extração de RAR fornecida pela orquestração (ADR-013): o UnRAR só lê de arquivo, então quem
/// implementa grava os bytes numa pasta privada do worker. A camada de parsers segue sem disco.
pub trait RarExtractor {
    /// Até `max_entries` entradas, cada uma com no máximo `per_entry` bytes e todas somando no
    /// máximo `total`; entrada acima do limite volta como `BudgetExceeded` sem ser descomprimida.
    /// Devolve as entradas e quantos arquivos o RAR declara.
    fn extract(
        &mut self,
        bytes: &[u8],
        max_entries: usize,
        per_entry: u64,
        total: u64,
    ) -> Result<(Vec<ExtractedEntry>, usize), (super::contract::ReadStatus, String)>;
}

/// Estado de um percurso sobre um arquivo selecionado: orçamento já consumido ao expandir
/// contêineres, o inspetor de conteúdo opcional aplicado a cada objeto e o extrator de RAR.
#[derive(Default)]
pub struct Expansion<'s> {
    pub expanded_bytes: u64,
    pub entries: usize,
    pub scanner: Option<&'s mut dyn ContentScanner>,
    pub rar: Option<&'s mut dyn RarExtractor>,
    /// Extrai o vetor EMBER v3 de cada PE (só quando o núcleo tem um modelo carregado).
    pub features: bool,
}

/// Vetores de features por arquivo selecionado; PE além disso fica sem score (abstenção).
pub const MAX_FEATURE_VECTORS: usize = 64;

/// Vetor EMBER v3 de um PE (`parsers::pe_features`). `None` é coluna ausente (NaN).
/// Vai do worker ao núcleo e nunca entra no relatório.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureVector {
    pub subject_id: String,
    pub values: Vec<Option<f32>>,
}

/// Objetos e evidências acumulados; o pai sempre antecede os filhos.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Collected {
    pub subjects: Vec<Subject>,
    pub evidence: Vec<Evidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<FeatureVector>,
}
