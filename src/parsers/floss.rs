//! Saída JSON do FLOSS (`floss -j`, ADR-016, H5). As strings vêm do binário analisado e podem
//! trazer qualquer coisa, inclusive instruções para quem lê (LLM-01): o relatório guarda só as
//! contagens por tipo, nunca o conteúdo.

use serde::Deserialize;

/// Teto por tipo de string; acima disso a contagem é recusada como saída anormal.
pub const MAX_STRINGS_PER_KIND: usize = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StringCounts {
    pub static_strings: usize,
    pub stack_strings: usize,
    pub tight_strings: usize,
    pub decoded_strings: usize,
}

#[derive(Deserialize)]
struct Output {
    strings: Strings,
}

#[derive(Deserialize)]
struct Strings {
    #[serde(default)]
    static_strings: Vec<serde::de::IgnoredAny>,
    #[serde(default)]
    stack_strings: Vec<serde::de::IgnoredAny>,
    #[serde(default)]
    tight_strings: Vec<serde::de::IgnoredAny>,
    #[serde(default)]
    decoded_strings: Vec<serde::de::IgnoredAny>,
}

pub fn parse(stdout: &[u8]) -> Result<StringCounts, String> {
    let output: Output = serde_json::from_slice(stdout)
        .map_err(|e| format!("saída do FLOSS fora do esquema esperado: {e}"))?;
    let s = output.strings;
    let counts = StringCounts {
        static_strings: s.static_strings.len(),
        stack_strings: s.stack_strings.len(),
        tight_strings: s.tight_strings.len(),
        decoded_strings: s.decoded_strings.len(),
    };
    let largest = [
        counts.static_strings,
        counts.stack_strings,
        counts.tight_strings,
        counts.decoded_strings,
    ]
    .into_iter()
    .max()
    .unwrap_or(0);
    if largest > MAX_STRINGS_PER_KIND {
        return Err(format!(
            "saída do FLOSS com mais de {MAX_STRINGS_PER_KIND} strings num tipo; descartada"
        ));
    }
    Ok(counts)
}

impl StringCounts {
    pub fn describe(&self) -> String {
        format!(
            "{} strings decodificadas, {} de pilha, {} apertadas, {} estáticas",
            self.decoded_strings, self.stack_strings, self.tight_strings, self.static_strings
        )
    }
}
