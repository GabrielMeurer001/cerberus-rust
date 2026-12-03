//! Classificador estático LightGBM (ADR-015). Avalia, no núcleo, o vetor EMBER v3 que o worker
//! extraiu de cada PE. O score vira evidência de inferência; a política decide se ela pesa
//! (`policy::ml_decides`) e, fora do recorte validado, só a registra (shadow). Puro: quem lê os arquivos do modelo é `scan::load_model`.
//!
//! O modelo é o formato texto do LightGBM (`booster.save_model`) mais um manifesto JSON com nome,
//! limiar, versão do esquema de features e SHA-256 do arquivo do modelo.

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::TOOL_VERSION;
use crate::domain::budget::FeatureVector;
use crate::domain::contract::{Evidence, EvidenceCategory, Format, Indicator, Subject};
use crate::domain::policy::ml_decides;
use crate::parsers::pe_features::{DIM, FEATURE_SCHEMA_VERSION, MISSING};

pub const ENGINE: &str = "lightgbm";
const MANIFEST_FORMAT: &str = "cerberus-lgbm/1";
const MAX_TREES: usize = 20_000;
const MAX_LEAVES: usize = 1 << 17;
/// `kZeroThreshold` do LightGBM (float promovido a double).
const ZERO_THRESHOLD: f64 = 1e-35_f32 as f64;

/// Domínio de PE que um booster cobre. Manifesto sem `domain` é `pe64` (G1, EMBER2024 Win64).
/// PE .NET é sempre `dotnet`, de 32 ou 64 bits: o EMBER2024 separa .NET de Win32 e Win64.
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Domain {
    #[default]
    Pe64,
    Pe32,
    Dotnet,
}

#[derive(Deserialize)]
struct Manifest {
    format: String,
    name: String,
    feature_schema_version: String,
    threshold: f64,
    booster_file: String,
    booster_sha256: String,
    #[serde(default)]
    domain: Domain,
    /// Tabela isotônica ajustada no split de calibração (`x` crescente, `y` não decrescente).
    #[serde(default)]
    calibration: Option<Calibration>,
    /// Início da faixa de revisão, em score cru; a faixa vai até `threshold`.
    #[serde(default)]
    review_threshold: Option<f64>,
}

#[derive(Deserialize)]
struct Calibration {
    method: String,
    x: Vec<f64>,
    y: Vec<f64>,
}

/// Maior tabela de calibração aceita.
const MAX_CALIBRATION_POINTS: usize = 10_000;

/// Onde o score cai em relação à faixa de revisão e ao limiar operacional.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Band {
    Below,
    Review,
    Above,
}

/// Recusa tabela que não seja uma função monótona de [0, 1] em [0, 1].
fn check_calibration(c: &Calibration) -> Result<(), String> {
    let bad = |why: &str| Err(format!("manifesto do modelo: calibração {why}"));
    if c.method != "isotonic" {
        return bad("com método diferente de isotonic");
    }
    if c.x.len() != c.y.len() || !(2..=MAX_CALIBRATION_POINTS).contains(&c.x.len()) {
        return bad("com tamanho inválido");
    }
    let unit = |v: &f64| v.is_finite() && (0.0..=1.0).contains(v);
    if !c.x.iter().all(unit) || !c.y.iter().all(unit) {
        return bad("fora de [0, 1]");
    }
    if c.x.windows(2).any(|w| w[0] >= w[1]) || c.y.windows(2).any(|w| w[0] > w[1]) {
        return bad("não monótona");
    }
    Ok(())
}

/// Interpolação linear com saturação nas pontas, como `IsotonicRegression.predict`.
fn interpolate(x: &[f64], y: &[f64], p: f64) -> f64 {
    let i = x.partition_point(|&v| v < p);
    if i == 0 {
        return y[0];
    }
    if i == x.len() {
        return y[x.len() - 1];
    }
    let t = (p - x[i - 1]) / (x[i] - x[i - 1]);
    y[i - 1] + t * (y[i] - y[i - 1])
}

/// Uma árvore em vetores, como no formato texto: filho negativo `c` aponta a folha `!c`.
struct Tree {
    feature: Vec<usize>,
    threshold: Vec<f64>,
    decision: Vec<u8>,
    left: Vec<i32>,
    right: Vec<i32>,
    leaf: Vec<f64>,
}

impl Tree {
    /// Mesma regra de `Tree::NumericalDecision` do LightGBM 4.
    fn leaf_value(&self, x: &[f32]) -> f64 {
        if self.feature.is_empty() {
            return self.leaf[0];
        }
        let mut node = 0usize;
        loop {
            let decision = self.decision[node];
            let missing = (decision >> 2) & 3;
            let mut v = f64::from(x[self.feature[node]]);
            if v.is_nan() && missing != 2 {
                v = 0.0;
            }
            let use_default =
                (missing == 1 && v.abs() <= ZERO_THRESHOLD) || (missing == 2 && v.is_nan());
            let go_left = if use_default {
                decision & 2 != 0
            } else {
                v <= self.threshold[node]
            };
            let next = if go_left {
                self.left[node]
            } else {
                self.right[node]
            };
            if next < 0 {
                return self.leaf[!next as usize];
            }
            node = next as usize;
        }
    }
}

struct Booster {
    id: String,
    threshold: f64,
    sigmoid: f64,
    trees: Vec<Tree>,
    domain: Domain,
    calibration: Option<(Vec<f64>, Vec<f64>)>,
    review_threshold: Option<f64>,
}

impl Booster {
    fn band(&self, p: f64) -> Band {
        if p >= self.threshold {
            Band::Above
        } else if self.review_threshold.is_some_and(|r| p >= r) {
            Band::Review
        } else {
            Band::Below
        }
    }

    fn calibrated(&self, p: f64) -> Option<f64> {
        self.calibration.as_ref().map(|(x, y)| interpolate(x, y, p))
    }

    fn score(&self, x: &[f32]) -> Option<f64> {
        if x.len() != DIM {
            return None;
        }
        let raw: f64 = self.trees.iter().map(|t| t.leaf_value(x)).sum();
        Some(1.0 / (1.0 + (-self.sigmoid * raw).exp()))
    }
}

/// Um booster por domínio de PE (PE32+ e PE32), carregados de manifestos separados.
pub struct Model {
    boosters: Vec<Booster>,
}

impl Model {
    /// Valida manifesto e modelo. Recusa esquema de features diferente, hash divergente, árvore
    /// malformada e nó que use coluna não reproduzida em Rust (`MISSING`).
    pub fn parse(manifest: &[u8], booster: &[u8]) -> Result<Self, String> {
        let m: Manifest =
            serde_json::from_slice(manifest).map_err(|e| format!("manifesto do modelo: {e}"))?;
        if m.format != MANIFEST_FORMAT {
            return Err(format!(
                "manifesto do modelo: formato {} não suportado",
                m.format
            ));
        }
        if m.feature_schema_version != FEATURE_SCHEMA_VERSION {
            return Err(format!(
                "modelo treinado para o esquema {}, extrator gera {FEATURE_SCHEMA_VERSION}",
                m.feature_schema_version
            ));
        }
        if !(m.threshold > 0.0 && m.threshold < 1.0) {
            return Err("manifesto do modelo: limiar fora de (0, 1)".into());
        }
        if m.review_threshold
            .is_some_and(|r| !(r > 0.0 && r < m.threshold))
        {
            return Err(
                "manifesto do modelo: início da faixa de revisão fora de (0, limiar)".into(),
            );
        }
        if let Some(c) = &m.calibration {
            check_calibration(c)?;
        }
        if m.name.is_empty()
            || m.name.len() > 64
            || !m
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return Err(
                "manifesto do modelo: nome deve ter até 64 caracteres [A-Za-z0-9._-]".into(),
            );
        }
        let hash = format!("{:x}", Sha256::digest(booster));
        if !hash.eq_ignore_ascii_case(&m.booster_sha256) {
            return Err(format!(
                "arquivo {} não confere com o SHA-256 do manifesto",
                m.booster_file
            ));
        }
        let text = std::str::from_utf8(booster).map_err(|_| "modelo LightGBM não é UTF-8")?;
        let (sigmoid, trees) = parse_booster(text)?;
        Ok(Self {
            boosters: vec![Booster {
                id: format!("{ENGINE}:{}@{}", m.name, &hash[..12]),
                threshold: m.threshold,
                sigmoid,
                trees,
                domain: m.domain,
                calibration: m.calibration.map(|c| (c.x, c.y)),
                review_threshold: m.review_threshold,
            }],
        })
    }

    /// Junta modelos de domínios diferentes; dois boosters para o mesmo domínio são recusados.
    pub fn merge(mut self, other: Model) -> Result<Self, String> {
        for b in other.boosters {
            if self.boosters.iter().any(|a| a.domain == b.domain) {
                return Err(format!("dois modelos para o domínio {:?}", b.domain));
            }
            self.boosters.push(b);
        }
        Ok(self)
    }

    /// `(domínio, engine_id)` de cada booster, na ordem de carga.
    pub fn boosters(&self) -> Vec<(String, String)> {
        self.boosters
            .iter()
            .map(|b| (format!("{:?}", b.domain).to_lowercase(), b.id.clone()))
            .collect()
    }

    /// `lightgbm:<nome>@<12 hex do SHA-256 do modelo>` do primeiro booster.
    pub fn engine_id(&self) -> &str {
        &self.boosters[0].id
    }

    /// Probabilidade da classe maliciosa pelo primeiro booster; `None` se o vetor não tiver a
    /// dimensão do esquema.
    pub fn score(&self, x: &[f32]) -> Option<f64> {
        self.boosters[0].score(x)
    }

    /// Booster do domínio do PE e o score, ou o motivo da abstenção.
    fn outcome(
        &self,
        s: &Subject,
        features: &[FeatureVector],
    ) -> Result<(&Booster, f64), &'static str> {
        let Some(pe) = &s.pe else {
            return Err("estrutura PE não lida");
        };
        let (domain, outside) = if pe.is_dotnet {
            (
                Domain::Dotnet,
                "PE .NET fora do domínio dos modelos carregados",
            )
        } else if pe.is_64 {
            (
                Domain::Pe64,
                "PE de 64 bits fora do domínio dos modelos carregados",
            )
        } else {
            (
                Domain::Pe32,
                "PE de 32 bits fora do domínio dos modelos carregados",
            )
        };
        let booster = self
            .boosters
            .iter()
            .find(|b| b.domain == domain)
            .ok_or(outside)?;
        let f = features
            .iter()
            .find(|f| f.subject_id == s.subject_id)
            .ok_or("vetor de features indisponível para este PE")?;
        let x: Vec<f32> = f.values.iter().map(|v| v.unwrap_or(f32::NAN)).collect();
        booster
            .score(&x)
            .map(|p| (booster, p))
            .ok_or("vetor de features com dimensão inesperada")
    }

    /// Faixa do score em relação à revisão e ao limiar; `None` quando o modelo se absteve
    /// (ADR-018).
    pub fn band(&self, s: &Subject, features: &[FeatureVector]) -> Option<Band> {
        self.outcome(s, features).ok().map(|(b, p)| b.band(p))
    }

    /// Uma evidência por PE: score (inferência com `ml_score`) ou abstenção (observação sem
    /// indicador).
    pub fn apply(&self, subjects: &[Subject], features: &[FeatureVector]) -> Vec<Evidence> {
        subjects
            .iter()
            .filter(|s| s.format == Format::Pe)
            .map(|s| {
                let (origin, category, description, indicator) = match self.outcome(s, features) {
                    Err(why) => (
                        self.boosters[0].id.clone(),
                        EvidenceCategory::Observation,
                        format!("classificador estático absteve-se: {why}"),
                        None,
                    ),
                    Ok((b, p)) => (
                        b.id.clone(),
                        EvidenceCategory::Inference,
                        format!(
                            "classificador estático{}: score {p:.3}{}, {}{}",
                            if ml_decides(s, &b.id) {
                                ""
                            } else {
                                " (shadow)"
                            },
                            b.calibrated(p)
                                .map(|c| format!(" (probabilidade calibrada {c:.3})"))
                                .unwrap_or_default(),
                            match (b.band(p), b.review_threshold) {
                                (Band::Above, _) => format!("acima do limiar {:.3}", b.threshold),
                                (Band::Review, Some(r)) =>
                                    format!("na faixa de revisão ({r:.3} a {:.3})", b.threshold),
                                _ => format!("abaixo do limiar {:.3}", b.threshold),
                            },
                            if ml_decides(s, &b.id) {
                                "; modelo validado para DLL .NET (GAME-01)"
                            } else {
                                "; não entra na avaliação"
                            }
                        ),
                        Some(if b.band(p) == Band::Above {
                            Indicator::MlAboveThreshold
                        } else {
                            Indicator::MlScore
                        }),
                    ),
                };
                Evidence {
                    evidence_id: format!("e-{}-ml", s.subject_id),
                    subject_id: s.subject_id.clone(),
                    origin,
                    origin_version: TOOL_VERSION.to_string(),
                    category,
                    description,
                    indicator,
                }
            })
            .collect()
    }
}

fn numbers<T: std::str::FromStr>(field: &str, value: Option<&str>) -> Result<Vec<T>, String> {
    value
        .ok_or_else(|| format!("modelo LightGBM: campo {field} ausente"))?
        .split_ascii_whitespace()
        .map(|v| {
            v.parse()
                .map_err(|_| format!("modelo LightGBM: {field} inválido"))
        })
        .collect()
}

/// Lê o cabeçalho e as árvores do formato texto do LightGBM 4 (`version=v4`).
fn parse_booster(text: &str) -> Result<(f64, Vec<Tree>), String> {
    let body = text
        .split("end of trees")
        .next()
        .filter(|_| text.contains("end of trees"))
        .ok_or("modelo LightGBM incompleto: falta 'end of trees'")?;
    let mut blocks = body.split("\nTree=");
    let header = blocks.next().unwrap_or_default();
    let get = |block: &str, key: &str| -> Option<String> {
        block.lines().find_map(|l| {
            l.trim_end()
                .strip_prefix(key)
                .and_then(|r| r.strip_prefix('='))
                .map(str::to_string)
        })
    };
    if get(header, "version").as_deref() != Some("v4") {
        return Err("modelo LightGBM: só o formato texto v4 é suportado".into());
    }
    for (key, want) in [("num_class", "1"), ("num_tree_per_iteration", "1")] {
        if get(header, key).as_deref() != Some(want) {
            return Err(format!("modelo LightGBM: {key} deve ser {want}"));
        }
    }
    if get(header, "max_feature_idx").as_deref() != Some(&(DIM - 1).to_string()) {
        return Err(format!("modelo LightGBM: esperava {DIM} features"));
    }
    let objective = get(header, "objective").unwrap_or_default();
    let mut parts = objective.split_ascii_whitespace();
    if parts.next() != Some("binary") {
        return Err(format!(
            "modelo LightGBM: objetivo {objective} não é binário"
        ));
    }
    let sigmoid = parts
        .find_map(|p| p.strip_prefix("sigmoid:"))
        .map_or(Ok(1.0), str::parse::<f64>)
        .map_err(|_| "modelo LightGBM: sigmoid inválido")?;

    let mut trees = Vec::new();
    let mut leaves_total = 0usize;
    for block in blocks {
        if trees.len() >= MAX_TREES {
            return Err(format!("modelo LightGBM acima de {MAX_TREES} árvores"));
        }
        let field = |key: &str| get(block, key);
        if field("num_cat").as_deref() != Some("0") || field("is_linear").as_deref() == Some("1") {
            return Err("modelo LightGBM: árvore categórica ou linear não suportada".into());
        }
        let n: usize = field("num_leaves")
            .and_then(|v| v.parse().ok())
            .filter(|&n| n >= 1)
            .ok_or("modelo LightGBM: num_leaves inválido")?;
        leaves_total = leaves_total.saturating_add(n);
        if leaves_total > MAX_LEAVES * 16 || n > MAX_LEAVES {
            return Err("modelo LightGBM grande demais".into());
        }
        let leaf: Vec<f64> = numbers("leaf_value", field("leaf_value").as_deref())?;
        let tree = if n == 1 {
            Tree {
                feature: Vec::new(),
                threshold: Vec::new(),
                decision: Vec::new(),
                left: Vec::new(),
                right: Vec::new(),
                leaf,
            }
        } else {
            Tree {
                feature: numbers("split_feature", field("split_feature").as_deref())?,
                threshold: numbers("threshold", field("threshold").as_deref())?,
                decision: numbers("decision_type", field("decision_type").as_deref())?,
                left: numbers("left_child", field("left_child").as_deref())?,
                right: numbers("right_child", field("right_child").as_deref())?,
                leaf,
            }
        };
        check_tree(&tree, n)?;
        trees.push(tree);
    }
    if trees.is_empty() {
        return Err("modelo LightGBM sem árvores".into());
    }
    Ok((sigmoid, trees))
}

/// Garante que a avaliação termina e só lê índices válidos: filho interno sempre depois do pai.
fn check_tree(t: &Tree, leaves: usize) -> Result<(), String> {
    let fail = |why: &str| Err(format!("modelo LightGBM: árvore inválida ({why})"));
    let internal = leaves - 1;
    if t.leaf.len() != leaves
        || [
            t.feature.len(),
            t.threshold.len(),
            t.decision.len(),
            t.left.len(),
            t.right.len(),
        ]
        .iter()
        .any(|&l| l != internal)
    {
        return fail("tamanhos divergentes");
    }
    if t.leaf.iter().chain(&t.threshold).any(|v| !v.is_finite()) {
        return fail("valor não finito");
    }
    for i in 0..internal {
        let f = t.feature[i];
        if f >= DIM || MISSING.iter().any(|&(a, b)| (a..b).contains(&f)) {
            return fail("nó usa coluna que o extrator em Rust não reproduz");
        }
        if t.decision[i] & 1 != 0 || (t.decision[i] >> 2) & 3 > 2 {
            return fail("tipo de decisão não suportado");
        }
        for c in [t.left[i], t.right[i]] {
            let ok = if c < 0 {
                (!c as usize) < leaves
            } else {
                (c as usize) > i && (c as usize) < internal
            };
            if !ok {
                return fail("filho fora da ordem");
            }
        }
    }
    Ok(())
}
