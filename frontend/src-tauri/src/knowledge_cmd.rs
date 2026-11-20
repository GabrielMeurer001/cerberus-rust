//! Knowledge na janela (K2, ADR-005): coleção oficial embutida, conferida pelo manifesto, e índice
//! FTS5 em memória, montado no primeiro uso. Nada é gravado em disco; as decisões são do núcleo.

use std::path::Path;
use std::sync::{Mutex, OnceLock};

use cerberus::domain::knowledge::{Article, AskContext, Decision, decide_with};
use cerberus::store::knowledge::KnowledgeIndex;

struct Library {
    articles: Vec<Article>,
    index: KnowledgeIndex,
}

static LIBRARY: OnceLock<Result<Mutex<Library>, String>> = OnceLock::new();

fn library() -> Result<&'static Mutex<Library>, String> {
    LIBRARY
        .get_or_init(|| {
            let (articles, _) = cerberus::knowledge::load_official()?;
            let mut index =
                KnowledgeIndex::open(Path::new(":memory:")).map_err(|e| e.to_string())?;
            index.rebuild(&articles).map_err(|e| e.to_string())?;
            Ok(Mutex::new(Library { articles, index }))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Artigos da biblioteca: todos, ou os que a busca FTS5 acha, em ordem de relevância; o tema
/// filtra depois.
pub fn list(query: &str, topic: &str) -> Result<Vec<Article>, String> {
    let lib = library()?.lock().map_err(|_| "biblioteca indisponível")?;
    let found: Vec<Article> = if query.trim().is_empty() {
        lib.articles.clone()
    } else {
        lib.index
            .search(query, 50)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter_map(|(id, _)| lib.articles.iter().find(|a| a.id == id).cloned())
            .collect()
    };
    Ok(found
        .into_iter()
        .filter(|a| topic.is_empty() || a.topic == topic)
        .collect())
}

#[derive(serde::Serialize)]
pub struct Answer {
    pub decision: Decision,
    /// Artigos citados, na ordem da decisão.
    pub articles: Vec<Article>,
}

pub fn ask(question: &str, context: Option<AskContext>) -> Result<Answer, String> {
    let lib = library()?.lock().map_err(|_| "biblioteca indisponível")?;
    let decision = decide_with(question, &lib.articles, context.as_ref());
    let articles = match &decision {
        Decision::Answered { article_ids } => article_ids
            .iter()
            .filter_map(|id| lib.articles.iter().find(|a| &a.id == id).cloned())
            .collect(),
        _ => Vec::new(),
    };
    Ok(Answer { decision, articles })
}

#[tauri::command]
pub async fn knowledge_list(query: String, topic: String) -> Result<Vec<Article>, String> {
    tauri::async_runtime::spawn_blocking(move || list(&query, &topic))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn knowledge_ask(
    question: String,
    context: Option<AskContext>,
) -> Result<Answer, String> {
    tauri::async_runtime::spawn_blocking(move || ask(&question, context))
        .await
        .map_err(|e| e.to_string())?
}
