//! Índice offline do Knowledge em SQLite FTS5 (K2, ADR-005), num banco próprio
//! (`knowledge.sqlite`). Só estrutura: a tabela virtual é índice; quem decide responder ou
//! abster-se é `domain::knowledge` (ADR-001). A consulta do usuário nunca vira sintaxe MATCH.

use std::path::Path;

use rusqlite::{Connection, params};

use super::sqlite::{backend, open_versioned};
use crate::domain::history::StoreError;
use crate::domain::knowledge::{Article, tokenize};

pub const SCHEMA: i64 = 1;

const MIGRATION_1: &str = "
CREATE TABLE knowledge_articles (
    article_id TEXT NOT NULL PRIMARY KEY,
    article_json TEXT NOT NULL
) STRICT;
CREATE VIRTUAL TABLE knowledge_fts USING fts5(
    article_id UNINDEXED, title, keywords, summary, body,
    tokenize = 'unicode61 remove_diacritics 2'
);
";

/// Termos usados numa consulta; o resto é descartado.
pub const MAX_QUERY_TERMS: usize = 16;

pub struct KnowledgeIndex {
    conn: Connection,
}

impl KnowledgeIndex {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = open_versioned(path, MIGRATION_1, SCHEMA, "knowledge_articles", "Knowledge")?;
        Ok(Self { conn })
    }

    /// Troca o índice inteiro pela coleção dada, numa transação.
    pub fn rebuild(&mut self, articles: &[Article]) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(backend)?;
        tx.execute_batch("DELETE FROM knowledge_fts; DELETE FROM knowledge_articles;")
            .map_err(backend)?;
        for a in articles {
            let json = serde_json::to_string(a).map_err(backend)?;
            tx.execute(
                "INSERT INTO knowledge_articles (article_id, article_json) VALUES (?1, ?2)",
                params![a.id, json],
            )
            .map_err(backend)?;
            tx.execute(
                "INSERT INTO knowledge_fts (article_id, title, keywords, summary, body)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    a.id,
                    a.title,
                    a.keywords.join(" "),
                    a.summary,
                    a.paragraphs.join("\n")
                ],
            )
            .map_err(backend)?;
        }
        tx.commit().map_err(backend)
    }

    /// Artigos que casam com algum termo da pergunta, do mais ao menos relevante (BM25 com
    /// título e palavras-chave pesando mais). Cada termo vai entre aspas: operador, coluna ou
    /// parêntese digitado pelo usuário é texto, não sintaxe.
    pub fn search(&self, question: &str, limit: usize) -> Result<Vec<(String, f64)>, StoreError> {
        let terms: Vec<String> = tokenize(question)
            .into_iter()
            .take(MAX_QUERY_TERMS)
            .map(|t| format!("\"{}\"", t.replace('"', "")))
            .collect();
        if terms.is_empty() {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT article_id, bm25(knowledge_fts, 0.0, 6.0, 4.0, 2.0, 1.0) AS rank
                 FROM knowledge_fts WHERE knowledge_fts MATCH ?1 ORDER BY rank LIMIT ?2",
            )
            .map_err(backend)?;
        let rows = stmt
            .query_map(params![terms.join(" OR "), limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, -r.get::<_, f64>(1)?))
            })
            .map_err(backend)?;
        rows.collect::<Result<_, _>>().map_err(backend)
    }

    pub fn articles(&self) -> Result<Vec<Article>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT article_json FROM knowledge_articles ORDER BY article_id")
            .map_err(backend)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(backend)?;
        rows.map(|json| {
            let json = json.map_err(backend)?;
            serde_json::from_str(&json).map_err(backend)
        })
        .collect()
    }
}
