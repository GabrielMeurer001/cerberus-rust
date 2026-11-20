//! Saída JSON do Detect It Easy (`diec -j`, ADR-016). A saída vem de um processo contido que
//! leu bytes hostis: é texto não confiável, validado aqui antes de virar evidência. O esquema não
//! é documentado pelo projeto e muda entre versões; a versão aceita fica no manifesto.

use serde::Deserialize;

/// Máximo de detecções aceitas de uma execução; acima disso a saída é recusada.
pub const MAX_DETECTIONS: usize = 256;
/// Máximo de caracteres de cada campo de texto aproveitado.
pub const MAX_FIELD_CHARS: usize = 200;

/// Uma linha de detecção do DiE: tipo (Compiler, Packer, Protector, Installer…), nome e versão.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub kind: String,
    pub name: String,
    pub version: String,
    pub info: String,
}

#[derive(Deserialize)]
struct Output {
    detects: Vec<Detect>,
}

#[derive(Deserialize)]
struct Detect {
    #[serde(default)]
    values: Vec<Value>,
}

#[derive(Deserialize)]
struct Value {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    info: String,
}

pub(crate) fn clean(text: &str) -> String {
    // Sem controle nem quebra de linha: o texto vai para o relatório e para a interface.
    text.chars()
        .filter(|c| !c.is_control())
        .take(MAX_FIELD_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Interpreta a saída inteira. JSON inválido, sem `detects` ou com detecções demais é recusado:
/// o estágio vira falha, nunca "sem evidência".
pub fn parse(stdout: &[u8]) -> Result<Vec<Detection>, String> {
    let output: Output = serde_json::from_slice(stdout)
        .map_err(|e| format!("saída do DiE fora do esquema esperado: {e}"))?;
    let detections: Vec<Detection> = output
        .detects
        .iter()
        .flat_map(|d| &d.values)
        .map(|v| Detection {
            kind: clean(&v.kind),
            name: clean(&v.name),
            version: clean(&v.version),
            info: clean(&v.info),
        })
        .filter(|d| !d.name.is_empty())
        .collect();
    if detections.len() > MAX_DETECTIONS {
        return Err(format!(
            "saída do DiE com mais de {MAX_DETECTIONS} detecções; descartada"
        ));
    }
    Ok(detections)
}

impl Detection {
    /// Texto da evidência: `Tipo: Nome(versão)[info]`, como o próprio DiE apresenta.
    pub fn describe(&self) -> String {
        let mut text = if self.kind.is_empty() {
            self.name.clone()
        } else {
            format!("{}: {}", self.kind, self.name)
        };
        if !self.version.is_empty() {
            text.push_str(&format!("({})", self.version));
        }
        if !self.info.is_empty() {
            text.push_str(&format!("[{}]", self.info));
        }
        text
    }
}
