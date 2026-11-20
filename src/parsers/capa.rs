//! Saída JSON do capa (`capa -j`, ADR-016, H5). Vem de processo contido que leu bytes hostis:
//! texto não confiável, validado aqui. Aproveita só nome da regra, namespace e IDs ATT&CK.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::die::{MAX_FIELD_CHARS, clean};

/// Teto de capacidades aceitas numa execução (cota de artefatos da H5); acima disso, recusa.
pub const MAX_CAPABILITIES: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub rule: String,
    pub namespace: String,
    pub attack: Vec<String>,
}

#[derive(Deserialize)]
struct Output {
    rules: BTreeMap<String, Rule>,
}

#[derive(Deserialize)]
struct Rule {
    #[serde(default)]
    meta: Meta,
}

#[derive(Deserialize, Default)]
struct Meta {
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    attack: Vec<Attack>,
}

#[derive(Deserialize)]
struct Attack {
    #[serde(default)]
    id: String,
}

/// JSON inválido, sem `rules` ou com capacidades demais vira falha, nunca "sem evidência".
pub fn parse(stdout: &[u8]) -> Result<Vec<Capability>, String> {
    let output: Output = serde_json::from_slice(stdout)
        .map_err(|e| format!("saída do capa fora do esquema esperado: {e}"))?;
    if output.rules.len() > MAX_CAPABILITIES {
        return Err(format!(
            "saída do capa com mais de {MAX_CAPABILITIES} capacidades; descartada"
        ));
    }
    Ok(output
        .rules
        .iter()
        .map(|(name, rule)| Capability {
            rule: clean(name),
            namespace: clean(&rule.meta.namespace),
            attack: rule
                .meta
                .attack
                .iter()
                .map(|a| clean(&a.id))
                .filter(|id| !id.is_empty())
                .take(8)
                .collect(),
        })
        .filter(|c| !c.rule.is_empty())
        .collect())
}

impl Capability {
    /// `regra [namespace] (T1059, ...)`, limitado ao tamanho de campo de sempre.
    pub fn describe(&self) -> String {
        let mut text = self.rule.clone();
        if !self.namespace.is_empty() {
            text.push_str(&format!(" [{}]", self.namespace));
        }
        if !self.attack.is_empty() {
            text.push_str(&format!(" ({})", self.attack.join(", ")));
        }
        text.chars().take(MAX_FIELD_CHARS * 2).collect()
    }
}
