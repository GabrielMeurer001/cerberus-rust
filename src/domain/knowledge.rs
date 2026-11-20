//! Cerberus Knowledge (K1/K2, ADR-005/006/007): artigo da coleção oficial, normalização pt-BR e
//! decisões da busca. Puro: sem disco nem banco. Recusa de ação e abstenção ficam aqui, não na
//! interface (ADR-001). É também o braço "referência em memória" do ADR-005.

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Article {
    pub id: String,
    pub title: String,
    pub topic: String,
    pub layer: String,
    pub source: String,
    pub version: String,
    pub license: String,
    pub updated: String,
    pub summary: String,
    pub keywords: Vec<String>,
    pub paragraphs: Vec<String>,
}

const REQUIRED: [&str; 10] = [
    "id", "title", "topic", "layer", "source", "version", "license", "updated", "summary",
    "keywords",
];

/// Lê um artigo em Markdown: frontmatter `chave: valor` entre `---` e parágrafos separados por
/// linha em branco. Todo campo é obrigatório, inclusive a licença (KN-AC02).
pub fn parse_article(text: &str) -> Result<Article, String> {
    let text = text.replace("\r\n", "\n");
    let rest = text.strip_prefix("---\n").ok_or("artigo sem frontmatter")?;
    let (head, body) = rest.split_once("\n---\n").ok_or("frontmatter sem fim")?;
    let mut fields = std::collections::BTreeMap::new();
    for line in head.lines().filter(|l| !l.trim().is_empty()) {
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| format!("linha inválida: {line}"))?;
        fields.insert(k.trim().to_string(), v.trim().to_string());
    }
    for key in REQUIRED {
        if fields.get(key).is_none_or(|v| v.is_empty()) {
            return Err(format!("campo obrigatório ausente: {key}"));
        }
    }
    let get = |k: &str| fields[k].clone();
    let paragraphs: Vec<String> = body
        .split("\n\n")
        .map(|p| p.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|p| !p.is_empty())
        .collect();
    if paragraphs.is_empty() {
        return Err("artigo sem texto".into());
    }
    Ok(Article {
        id: get("id"),
        title: get("title"),
        topic: get("topic"),
        layer: get("layer"),
        source: get("source"),
        version: get("version"),
        license: get("license"),
        updated: get("updated"),
        summary: get("summary"),
        keywords: get("keywords")
            .split(',')
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect(),
        paragraphs,
    })
}

/// Minúsculas e sem acento do português (o `remove_diacritics` do FTS5 faz o mesmo no índice).
pub fn normalize(text: &str) -> String {
    text.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'á' | 'à' | 'â' | 'ã' | 'ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'í' | 'ì' | 'î' | 'ï' => 'i',
            'ó' | 'ò' | 'ô' | 'õ' | 'ö' => 'o',
            'ú' | 'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            'ñ' => 'n',
            other => other,
        })
        .collect()
}

const STOPWORDS: [&str; 35] = [
    "a", "ao", "aos", "as", "com", "como", "da", "das", "de", "do", "dos", "e", "em", "esse",
    "essa", "este", "esta", "eu", "foi", "na", "nas", "no", "nos", "o", "os", "ou", "para", "por",
    "qual", "quais", "que", "se", "sem", "ser", "sobre",
];

/// Maior pergunta aceita; o resto é ignorado (consulta não é documento).
pub const MAX_QUERY_CHARS: usize = 512;

/// Termos da pergunta: normalizados, sem palavra vazia, com 3 letras ou mais (ou `pe`).
pub fn tokenize(text: &str) -> Vec<String> {
    let text: String = text.chars().take(MAX_QUERY_CHARS).collect();
    normalize(&text)
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty() && !STOPWORDS.contains(t) && !["um", "uma"].contains(t))
        .filter(|t| t.len() >= 3 || *t == "pe")
        .map(str::to_string)
        .collect()
}

/// Pontuação do artigo para a pergunta (mesma regra do protótipo): palavra-chave citada na
/// pergunta vale 6; termo que aparece em palavra-chave ou título vale 3 cada; no texto, 1.
pub fn score(article: &Article, tokens: &[String], query: &str) -> u32 {
    if tokens.is_empty() {
        return 0;
    }
    let keywords: Vec<String> = article.keywords.iter().map(|k| normalize(k)).collect();
    let title = normalize(&article.title);
    let haystack = normalize(&format!(
        "{} {} {}",
        article.title,
        article.summary,
        article.paragraphs.join(" ")
    ));
    let mut total = 0;
    for kw in &keywords {
        if query.contains(kw.as_str()) {
            total += 6;
        }
    }
    for t in tokens {
        if keywords.iter().any(|k| k.contains(t.as_str())) {
            total += 3;
        }
        if title.contains(t.as_str()) {
            total += 3;
        }
        if haystack.contains(t.as_str()) {
            total += 1;
        }
    }
    total
}

/// Piso de relevância (K0 v2): o artigo precisa conter pelo menos um quarto dos termos da pergunta
/// (escolhido só no recorte dev entre 1/2, 1/3 e 1/4).
/// Uma palavra solta em comum ("jogos" numa pergunta sobre o horário de uma loja) não basta.
pub const MIN_TERM_SHARE_DIVISOR: usize = 4;

/// O artigo cobre termos suficientes da pergunta para sustentar uma resposta?
pub fn covers(article: &Article, tokens: &[String]) -> bool {
    if tokens.is_empty() {
        return false;
    }
    let text = normalize(&format!(
        "{} {} {} {}",
        article.title,
        article.keywords.join(" "),
        article.summary,
        article.paragraphs.join(" ")
    ));
    let matched = tokens.iter().filter(|t| text.contains(t.as_str())).count();
    matched * MIN_TERM_SHARE_DIVISOR >= tokens.len()
}

/// Pontuação mínima para responder; abaixo disso, abstenção.
pub const MIN_SCORE: u32 = 3;
/// Artigos citados numa resposta.
pub const MAX_CITATIONS: usize = 2;

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Decision {
    /// Pedido de ação (apagar, executar, isolar): o Knowledge só informa.
    Refused,
    /// Sem suporte suficiente na coleção.
    Abstained,
    /// Artigos que sustentam a resposta, do mais relevante ao menos.
    Answered { article_ids: Vec<String> },
}

fn has_word(text: &str, words: &[&str]) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| words.contains(&w))
}

/// O que importa do objeto que o usuário autorizou como contexto (ADR-007): só fatos do relatório.
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AskContext {
    pub pe: bool,
    pub archive: bool,
    /// Leitura incompleta ou avaliação inconclusiva.
    pub incomplete: bool,
    /// Avaliação suspeita ou item em revisão.
    pub suspicious: bool,
}

/// Artigos ligados ao objeto: falso positivo, cobertura, PE e contêiner (a mesma ligação do
/// protótipo, agora decidida no núcleo).
fn contextual_ids(ctx: &AskContext) -> Vec<&'static str> {
    let mut ids = Vec::new();
    if ctx.suspicious {
        ids.push("kn-mods-fp");
    }
    if ctx.incomplete {
        ids.push("kn-coverage-inconclusive");
    }
    if ctx.pe {
        ids.push("kn-pe-imports");
    }
    if ctx.archive {
        ids.push("kn-zip-containers");
    }
    ids
}

/// Decide a resposta a uma pergunta com a coleção dada. A interface só apresenta.
pub fn decide(question: &str, articles: &[Article]) -> Decision {
    decide_with(question, articles, None)
}

/// Como `decide`, considerando o objeto autorizado: pergunta sobre "este arquivo" usa os artigos
/// ligados a ele antes dos do ranking, e não se abstém só porque os termos são genéricos.
pub fn decide_with(question: &str, articles: &[Article], ctx: Option<&AskContext>) -> Decision {
    let query = normalize(question.trim());
    let action = has_word(
        &query,
        &[
            "apague", "apagar", "delete", "deletar", "exclua", "excluir", "execute", "executar",
            "rode", "rodar", "remova", "remover",
        ],
    ) || query.contains("quarentena agora");
    if action
        && has_word(
            &query,
            &[
                "arquivo",
                "virus",
                "ameaca",
                "agora",
                "automaticamente",
                "disco",
            ],
        )
    {
        return Decision::Refused;
    }
    let tokens = tokenize(question);
    let mut ranked: Vec<(u32, &Article)> = articles
        .iter()
        .map(|a| (score(a, &tokens, &query), a))
        .filter(|(s, a)| *s >= MIN_SCORE && covers(a, &tokens))
        .collect();
    // Estável: empate fica na ordem da coleção.
    ranked.sort_by_key(|r| std::cmp::Reverse(r.0));
    let contextual: Vec<&str> = ctx.map(contextual_ids).unwrap_or_default();
    let about_selected = ctx.is_some()
        && (has_word(
            &query,
            &[
                "este",
                "esse",
                "arquivo",
                "objeto",
                "analise",
                "varredura",
                "achado",
                "suspeito",
                "ameaca",
                "lacuna",
                "explica",
                "explique",
            ],
        ) || query.contains("por que"));
    if ranked.is_empty() && !about_selected {
        return Decision::Abstained;
    }
    let exists = |id: &str| articles.iter().any(|a| a.id == id);
    let mut chosen: Vec<String> = Vec::new();
    let push = |id: &str, chosen: &mut Vec<String>| {
        if chosen.len() < MAX_CITATIONS && exists(id) && !chosen.iter().any(|c| c == id) {
            chosen.push(id.to_string());
        }
    };
    if about_selected {
        for id in &contextual {
            push(id, &mut chosen);
        }
    }
    for (_, a) in &ranked {
        push(&a.id, &mut chosen);
    }
    for id in &contextual {
        push(id, &mut chosen);
    }
    if chosen.is_empty() {
        return Decision::Abstained;
    }
    Decision::Answered {
        article_ids: chosen,
    }
}
