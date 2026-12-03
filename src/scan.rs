//! Varredura sequencial de arquivos selecionados. Lê bytes como dados inertes; nunca executa.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::TOOL_VERSION;
use crate::domain::budget::{Budget, Collected, Expansion};
use crate::domain::contract::{
    EvidenceCategory, Format, ReadStatus, SCHEMA_VERSION, ScanReport, StageRecord, StageStatus,
    Subject,
};
use crate::domain::policy::{
    MlSignal, POLICY_VERSION, assess, deep_analysis_trigger, propagate_to_containers,
};
use crate::engines::hash::HashIndex;
use crate::engines::ml::{Band, Model};
use crate::engines::yara::{MAX_RULES_BYTES, RuleSet};
use crate::parsers::{analyze_object, classify_format};
use crate::signature;
use crate::worker::analyze_in_worker;

/// Onde os bytes não confiáveis são interpretados.
#[derive(Debug, Clone)]
pub enum Isolation {
    /// No próprio processo: só para testes de parser e fixtures próprias.
    InProcess,
    /// Em `<exe> worker`, sob Job Object e prazo (padrão da CLI).
    Worker(PathBuf),
}

/// Motores de detecção configurados para a sessão.
#[derive(Default)]
pub struct Engines {
    pub hashes: HashIndex,
    /// Regras YARA-X compiladas no núcleo; o casamento roda onde os bytes são interpretados.
    pub rules: Option<RuleSet>,
    /// Classificador estático em shadow (ADR-015): pede vetores ao worker e registra o score.
    pub model: Option<Model>,
}

/// Ferramentas externas pedidas pelos perfis inteligente, completo e personalizado (ADR-016,
/// ADR-018). O perfil rápido não monta um `ToolSet`.
pub struct ToolSet {
    /// Perfil que montou o conjunto (`inteligente`, `completo` ou `personalizado`); vai no relatório.
    pub profile: &'static str,
    /// Pasta onde o usuário instalou as ferramentas.
    pub root: PathBuf,
    pub specs: Vec<crate::tools::ToolSpec>,
    /// Perfil inteligente: a ferramenta só roda onde a política vê um gatilho.
    pub smart: bool,
    /// Teto de arquivos aprofundados pelo perfil inteligente numa análise; acima disso a etapa
    /// vira `budget_exceeded`.
    pub max_routed: usize,
}

/// Teto padrão do perfil inteligente.
/// shortcut: valor fixo provisório, medir a taxa de escalonamento nos corpora.
pub const MAX_ROUTED_PER_SCAN: usize = 100;

/// Perfis aceitos pela CLI e pelo desktop (ADR-018). `rapido` é o padrão.
pub const PROFILES: [&str; 4] = ["rapido", "inteligente", "completo", "personalizado"];

/// Monta as ferramentas de um perfil. Única tradução perfil → ferramentas, usada pela CLI e pelo
/// desktop: `rapido` não monta nada; `--tools` (em `chosen`) só vale com `personalizado` e só
/// com ids do manifesto embutido.
pub fn tool_set_for(profile: &str, chosen: &[&str]) -> Result<Option<ToolSet>, String> {
    let manifest = crate::tools::manifest();
    if let Some(bad) = chosen
        .iter()
        .find(|id| !manifest.iter().any(|t| t.tool_id == **id))
    {
        return Err(format!("ferramenta fora do manifesto: {bad}"));
    }
    let Some(profile) = PROFILES.into_iter().find(|p| *p == profile) else {
        return Err(format!("perfil desconhecido: {profile}"));
    };
    if !chosen.is_empty() && profile != "personalizado" {
        return Err("--tools só vale com --profile personalizado".to_string());
    }
    if profile == "rapido" {
        return Ok(None);
    }
    Ok(Some(ToolSet {
        profile,
        root: crate::tools::default_root()?,
        specs: manifest
            .into_iter()
            .filter(|t| profile != "personalizado" || chosen.contains(&t.tool_id.as_str()))
            .collect(),
        smart: profile == "inteligente",
        max_routed: MAX_ROUTED_PER_SCAN,
    }))
}

/// Maior lista de hashes aceita; acima disso a configuração é recusada.
const MAX_HASH_LIST_BYTES: u64 = 512 * 1024 * 1024;

/// Lê e valida listas de hashes e arquivos de regras locais. Qualquer falha recusa a
/// configuração inteira.
pub fn load_engines(hash_lists: &[&Path], rule_files: &[&Path]) -> Result<Engines, String> {
    let mut sources = Vec::with_capacity(hash_lists.len());
    for path in hash_lists {
        let label = path.display().to_string();
        let len = std::fs::metadata(path)
            .map_err(|e| format!("lista de hashes {label}: {}", e.kind()))?
            .len();
        if len > MAX_HASH_LIST_BYTES {
            return Err(format!(
                "lista de hashes {label}: {len} bytes acima do limite de {MAX_HASH_LIST_BYTES}"
            ));
        }
        let bytes =
            std::fs::read(path).map_err(|e| format!("lista de hashes {label}: {}", e.kind()))?;
        sources.push((label, bytes));
    }
    let mut rule_sources = Vec::with_capacity(rule_files.len());
    for path in rule_files {
        let label = path.display().to_string();
        let len = std::fs::metadata(path)
            .map_err(|e| format!("regras {label}: {}", e.kind()))?
            .len();
        if len > MAX_RULES_BYTES as u64 {
            return Err(format!("regras {label}: acima de {MAX_RULES_BYTES} bytes"));
        }
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("regras {label}: {}", e.kind()))?;
        rule_sources.push((label, text));
    }
    let rules = if rule_sources.is_empty() {
        None
    } else {
        Some(RuleSet::compile(&rule_sources)?)
    };
    Ok(Engines {
        hashes: HashIndex::from_sources(&sources)?,
        rules,
        model: None,
    })
}

/// Maior arquivo de modelo aceito.
const MAX_MODEL_BYTES: u64 = 256 * 1024 * 1024;

/// Lê o manifesto do modelo e o arquivo LightGBM que ele aponta, na mesma pasta.
pub fn load_model(manifest: &Path) -> Result<Model, String> {
    let label = manifest.display();
    let read = |path: &Path| -> Result<Vec<u8>, String> {
        let len = std::fs::metadata(path)
            .map_err(|e| format!("modelo {}: {}", path.display(), e.kind()))?
            .len();
        if len > MAX_MODEL_BYTES {
            return Err(format!(
                "modelo {}: acima de {MAX_MODEL_BYTES} bytes",
                path.display()
            ));
        }
        std::fs::read(path).map_err(|e| format!("modelo {}: {}", path.display(), e.kind()))
    };
    let text = read(manifest)?;
    #[derive(serde::Deserialize)]
    struct Pointer {
        booster_file: String,
    }
    let pointer: Pointer =
        serde_json::from_slice(&text).map_err(|e| format!("manifesto {label}: {e}"))?;
    // Só um nome de arquivo: o manifesto não pode apontar para fora da própria pasta.
    let file = Path::new(&pointer.booster_file);
    if file.components().count() != 1 || file.file_name().is_none() {
        return Err(format!(
            "manifesto {label}: booster_file deve ser só um nome de arquivo"
        ));
    }
    let dir = manifest.parent().unwrap_or(Path::new("."));
    Model::parse(&text, &read(&dir.join(file))?).map_err(|e| format!("{label}: {e}"))
}

/// Maior seleção depois de abrir as pastas; acima disso a análise é recusada.
pub const MAX_SELECTED_FILES: usize = 10_000;
/// Níveis de subpasta percorridos a partir de cada pasta escolhida.
const MAX_FOLDER_DEPTH: usize = 32;

/// Troca cada pasta da seleção pelos arquivos dentro dela, em ordem estável (CLI e desktop).
/// Links e junções são ignorados: podem apontar para fora da pasta escolhida. Pasta que não abre
/// entra como está, e a análise registra a lacuna dela em vez de sumir com ela.
pub fn expand_selection(paths: &[&Path]) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for root in paths {
        match root.symlink_metadata() {
            Ok(m) if m.is_dir() => {
                let mut pending = vec![(root.to_path_buf(), 0usize)];
                while let Some((dir, depth)) = pending.pop() {
                    let Ok(entries) = std::fs::read_dir(&dir) else {
                        files.push(dir);
                        continue;
                    };
                    let mut children: Vec<PathBuf> =
                        entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
                    children.sort();
                    // Pilha: subpastas entram ao contrário para sair na ordem alfabética.
                    let mut subdirs = Vec::new();
                    for child in children {
                        match child.symlink_metadata() {
                            Ok(m) if m.file_type().is_symlink() => {}
                            Ok(m) if m.is_dir() => {
                                if depth < MAX_FOLDER_DEPTH {
                                    subdirs.push((child, depth + 1));
                                }
                            }
                            _ => files.push(child),
                        }
                    }
                    pending.extend(subdirs.into_iter().rev());
                }
            }
            _ => files.push(root.to_path_buf()),
        }
        if files.len() > MAX_SELECTED_FILES {
            return Err(format!(
                "a seleção passa de {MAX_SELECTED_FILES} arquivos; escolha pastas menores"
            ));
        }
    }
    Ok(files)
}

pub fn scan_paths(paths: &[&Path], budget: Budget) -> ScanReport {
    scan_paths_with(paths, budget, &Isolation::InProcess, &Engines::default())
}

pub fn scan_paths_with(
    paths: &[&Path],
    budget: Budget,
    isolation: &Isolation,
    engines: &Engines,
) -> ScanReport {
    scan_paths_with_tools(paths, budget, isolation, engines, None)
}

/// Como `scan_paths_with`, com as ferramentas externas do perfil completo quando houver.
pub fn scan_paths_with_tools(
    paths: &[&Path],
    budget: Budget,
    isolation: &Isolation,
    engines: &Engines,
    tools: Option<&ToolSet>,
) -> ScanReport {
    let never = AtomicBool::new(false);
    scan_paths_cancellable(paths, budget, isolation, engines, tools, &never)
        .expect("sem pedido de cancelamento a análise sempre termina")
}

/// A análise foi cancelada a pedido; não há relatório parcial (AR-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("análise cancelada a pedido do usuário")
    }
}

/// Andamento da análise, para a janela mostrar o arquivo atual e encher a barra. Só observa: não
/// muda o relatório.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress<'a> {
    /// O arquivo `index` (a partir de 0) de `total` vai ser lido agora.
    File {
        index: usize,
        total: usize,
        path: &'a Path,
    },
    /// Todos os arquivos lidos; começam os modelos instalados.
    Models,
    /// Começam as ferramentas externas do perfil.
    Tools,
    /// A política decide cada objeto.
    Policy,
}

/// Como `scan_paths_with_tools`, parando quando `cancel` vira `true`. O pedido é conferido antes de
/// cada arquivo e de cada ferramenta: a espera máxima é o arquivo ou a ferramenta em andamento, que
/// já têm prazo próprio. Cancelada, a análise não devolve relatório parcial, e nada vai ao histórico.
pub fn scan_paths_cancellable(
    paths: &[&Path],
    budget: Budget,
    isolation: &Isolation,
    engines: &Engines,
    tools: Option<&ToolSet>,
    cancel: &AtomicBool,
) -> Result<ScanReport, Cancelled> {
    scan_paths_observed(paths, budget, isolation, engines, tools, cancel, &|_| {})
}

/// Como `scan_paths_cancellable`, avisando `progress` antes de cada arquivo e de cada etapa.
pub fn scan_paths_observed(
    paths: &[&Path],
    budget: Budget,
    isolation: &Isolation,
    engines: &Engines,
    tools: Option<&ToolSet>,
    cancel: &AtomicBool,
    progress: &dyn Fn(Progress),
) -> Result<ScanReport, Cancelled> {
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let clock = Instant::now();
    let mut out = Collected::default();
    for (index, path) in paths.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err(Cancelled);
        }
        progress(Progress::File {
            index,
            total: paths.len(),
            path,
        });
        scan_file(
            path,
            &format!("s{index}"),
            &budget,
            isolation,
            engines,
            &mut out,
        );
    }
    progress(Progress::Models);
    // Motores rodam no núcleo sobre objetos já validados; a política decide em Rust.
    out.evidence.extend(engines.hashes.apply(&out.subjects));
    if let Some(model) = &engines.model {
        out.evidence
            .extend(model.apply(&out.subjects, &out.features));
    }
    record_ml_stage(&mut out, engines.model.as_ref().map(Model::engine_id));
    // Depois do ML: o score é um dos gatilhos do perfil inteligente.
    if let Some(tools) = tools {
        progress(Progress::Tools);
        run_tools(
            paths,
            &budget,
            engines.model.as_ref(),
            tools,
            &mut out,
            cancel,
        );
    }
    if cancel.load(Ordering::Relaxed) {
        return Err(Cancelled);
    }
    progress(Progress::Policy);
    let hash_engines = engines.hashes.engine_ids();
    let mut findings: Vec<_> = out
        .subjects
        .iter()
        .map(|s| {
            // Hash só se aplica a objeto com conteúdo lido; regras, onde o worker as aplicou.
            let mut applied = if s.sha256.is_some() {
                hash_engines.clone()
            } else {
                Vec::new()
            };
            applied.extend(s.scanned_by.iter().cloned());
            assess(s, &applied, &out.evidence)
        })
        .collect();
    propagate_to_containers(&out.subjects, &mut findings);
    Ok(ScanReport {
        schema_version: SCHEMA_VERSION.to_string(),
        profile: Some(tools.map_or("rapido", |t| t.profile).to_string()),
        scan_id: format!("scan-{started}"),
        tool_version: TOOL_VERSION.to_string(),
        policy_version: POLICY_VERSION.to_string(),
        started_unix_ms: started,
        duration_ms: clock.elapsed().as_millis() as u64,
        subjects: out.subjects,
        evidence: out.evidence,
        findings,
    })
}

fn scan_file(
    path: &Path,
    subject_id: &str,
    budget: &Budget,
    isolation: &Isolation,
    engines: &Engines,
    out: &mut Collected,
) {
    let mut subject = Subject::new(subject_id, None, path.display().to_string());

    let opened = File::open(path).and_then(|f| f.metadata().map(|m| (f, m)));
    let (mut file, meta) = match opened {
        Ok(pair) if pair.1.is_file() => pair,
        Ok(_) => {
            subject.gaps.push("não é um arquivo regular".to_string());
            return out.subjects.push(subject);
        }
        Err(e) => {
            subject.gaps.push(format!("falha ao abrir: {}", e.kind()));
            return out.subjects.push(subject);
        }
    };
    subject.size = Some(meta.len());
    if meta.len() > budget.max_file_bytes {
        subject.read_status = ReadStatus::BudgetExceeded;
        subject.gaps.push(format!(
            "tamanho {} acima do orçamento de {} bytes; conteúdo não lido",
            meta.len(),
            budget.max_file_bytes
        ));
        return out.subjects.push(subject);
    }

    let mut hasher = Sha256::new();
    let mut prefix = Vec::with_capacity(8);
    // Conteúdo mantido para o parser; descartado se passar do orçamento de parsing.
    let mut kept = (meta.len() <= budget.max_parse_bytes).then(Vec::new);
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if prefix.len() < 8 {
                    let take = (8 - prefix.len()).min(n);
                    prefix.extend_from_slice(&buf[..take]);
                }
                hasher.update(&buf[..n]);
                if let Some(k) = &mut kept {
                    if (k.len() + n) as u64 <= budget.max_parse_bytes {
                        k.extend_from_slice(&buf[..n]);
                    } else {
                        kept = None;
                    }
                }
                subject.bytes_read = subject.bytes_read.saturating_add(n as u64);
                // O arquivo pode crescer durante a leitura; o orçamento vale para o que foi lido.
                if subject.bytes_read > budget.max_file_bytes {
                    subject.read_status = ReadStatus::BudgetExceeded;
                    subject
                        .gaps
                        .push("arquivo cresceu além do orçamento durante a leitura".into());
                    return out.subjects.push(subject);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                subject.gaps.push(format!("falha de leitura: {}", e.kind()));
                return out.subjects.push(subject);
            }
        }
    }
    subject.sha256 = Some(format!("{:x}", hasher.finalize()));
    let name = path.to_string_lossy();

    match kept {
        Some(bytes) => {
            match isolation {
                Isolation::InProcess => {
                    let mut scanner = engines
                        .rules
                        .as_ref()
                        .map(|r| r.scanner(std::time::Duration::from_millis(budget.max_item_ms)));
                    // Só para testes e fixtures próprias: o rascunho do RAR fica na pasta temporária.
                    let mut rar = crate::rar::UnrarExtractor::new(std::env::temp_dir());
                    let mut expansion = Expansion {
                        scanner: scanner
                            .as_mut()
                            .map(|s| s as &mut dyn crate::domain::budget::ContentScanner),
                        rar: Some(&mut rar),
                        features: engines.model.is_some(),
                        ..Expansion::default()
                    };
                    analyze_object(subject, &name, &bytes, 0, budget, &mut expansion, out);
                }
                Isolation::Worker(exe) => analyze_in_worker(
                    exe,
                    subject,
                    &name,
                    &bytes,
                    budget,
                    engines.rules.as_ref(),
                    engines.model.is_some(),
                    out,
                ),
            }
        }
        None => {
            classify_format(&mut subject, &name, &prefix, out);
            subject.read_status = if subject.format == Format::Unknown {
                subject.gaps.push("formato não suportado".to_string());
                ReadStatus::Unsupported
            } else {
                subject.gaps.push(format!(
                    "estrutura {:?} não analisada: acima do orçamento de parsing de {} bytes",
                    subject.format, budget.max_parse_bytes
                ));
                ReadStatus::Partial
            };
            out.subjects.push(subject);
        }
    }
    // Assinatura só no arquivo selecionado, pelo handle já aberto e hasheado, e só quando a
    // política vai usá-la: há padrão de empacotamento nele. Verificar todo PE dobrava o p95 (ADR-012).
    let is_pe = out
        .subjects
        .iter()
        .any(|s| s.subject_id == subject_id && s.format == Format::Pe);
    let packed = out.evidence.iter().any(|e| {
        e.subject_id == subject_id
            && e.indicator == Some(crate::domain::contract::Indicator::PackingPattern)
    });
    if is_pe && packed {
        out.evidence
            .push(signature::evidence(subject_id, &signature::verify(&file)));
    }
    if let Some(subject) = out
        .subjects
        .iter_mut()
        .find(|s| s.subject_id == subject_id && is_pe)
    {
        subject.stages.push(if packed {
            stage("signature", StageStatus::Completed, None)
        } else {
            stage(
                "signature",
                StageStatus::NotApplicable,
                Some("verificada só quando há padrão de empacotamento no arquivo (ADR-012)"),
            )
        });
    }
}

/// Bytes do arquivo selecionado de novo, só se ainda forem os mesmos já analisados (mesmo
/// SHA-256): a ferramenta nunca descreve um conteúdo diferente do relatório.
fn reread_same(path: &Path, sha256: Option<&str>, budget: &Budget) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(budget.max_parse_bytes + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    let same = bytes.len() as u64 <= budget.max_parse_bytes
        && sha256 == Some(format!("{:x}", Sha256::digest(&bytes)).as_str());
    same.then_some(bytes)
}

/// Ferramentas do perfil no arquivo selecionado (ADR-016, ADR-018). PE dentro de contêiner
/// fica `not_applicable`. shortcut: só o arquivo selecionado; filhos de contêiner ficam para
/// quando capa e FLOSS reais forem medidos nos corpora (H5).
fn run_tools(
    paths: &[&Path],
    budget: &Budget,
    model: Option<&Model>,
    tools: &ToolSet,
    out: &mut Collected,
    cancel: &AtomicBool,
) {
    let mut routed = 0usize;
    for (index, path) in paths.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let id = format!("s{index}");
        let Some(subject) = out.subjects.iter().find(|s| s.subject_id == id) else {
            continue;
        };
        let reason = if tools.smart {
            let ml = match model {
                None => MlSignal::Absent,
                Some(m) => match m.band(subject, &out.features) {
                    None => MlSignal::Abstained,
                    Some(Band::Above) => MlSignal::Above,
                    Some(Band::Review) => MlSignal::Review,
                    Some(Band::Below) => MlSignal::Below,
                },
            };
            deep_analysis_trigger(subject, &out.evidence, ml)
        } else {
            Some("perfil completo")
        };
        let is_pe = subject.format == Format::Pe;
        let sha256 = subject.sha256.clone();
        let too_large = subject.size.is_none_or(|n| n > budget.max_parse_bytes);
        let over_budget = tools.smart && routed >= tools.max_routed;
        if reason.is_some() && is_pe && !over_budget {
            routed += 1;
        }
        let mut bytes = None;
        for spec in &tools.specs {
            let skip = |detail: &str| {
                (
                    stage(&spec.tool_id, StageStatus::NotApplicable, Some(detail)),
                    Vec::new(),
                )
            };
            let (mut record, evidence) = if !is_pe
                || !spec.supported_formats.iter().any(|f| f == "pe")
            {
                skip("formato fora do suporte da ferramenta")
            } else if !crate::tools::ADAPTERS.contains(&spec.adapter()) {
                skip("sem adaptador nesta versão")
            } else if reason.is_none() {
                skip("nenhum gatilho do perfil inteligente")
            } else if over_budget {
                (
                    stage(
                        &spec.tool_id,
                        StageStatus::BudgetExceeded,
                        Some(&format!(
                            "orçamento de {} arquivos do perfil inteligente esgotado",
                            tools.max_routed
                        )),
                    ),
                    Vec::new(),
                )
            } else if too_large {
                (
                    stage(
                        &spec.tool_id,
                        StageStatus::BudgetExceeded,
                        Some(&format!(
                            "arquivo acima do orçamento de {} bytes entregue a ferramentas",
                            budget.max_parse_bytes
                        )),
                    ),
                    Vec::new(),
                )
            } else {
                if bytes.is_none() {
                    bytes = reread_same(path, sha256.as_deref(), budget);
                }
                match &bytes {
                    None => (
                        stage(
                            &spec.tool_id,
                            StageStatus::Failed,
                            Some("arquivo mudou ou ficou ilegível desde a leitura; não analisado"),
                        ),
                        Vec::new(),
                    ),
                    Some(b) => crate::tools::tool_findings(spec, &tools.root, &id, b),
                }
            };
            if let Some(why) = reason.filter(|_| record.status != StageStatus::NotApplicable) {
                record.detail = Some(match record.detail {
                    Some(d) => format!("acionada por {why}; {d}"),
                    None => format!("acionada por {why}"),
                });
            }
            out.evidence.extend(evidence);
            let child_prefix = format!("{id}/");
            for s in out.subjects.iter_mut() {
                if s.subject_id == id {
                    s.stages.push(record.clone());
                } else if s.subject_id.starts_with(&child_prefix) && s.format == Format::Pe {
                    s.stages.push(stage(
                        &spec.tool_id,
                        StageStatus::NotApplicable,
                        Some("objeto interno: ferramentas só no arquivo selecionado nesta versão"),
                    ));
                }
            }
        }
    }
}

fn stage(name: &str, status: StageStatus, detail: Option<&str>) -> StageRecord {
    StageRecord {
        tool_version: None,
        duration_ms: None,
        stage: name.to_string(),
        status,
        detail: detail.map(str::to_string),
    }
}

/// Estágio do classificador em cada PE (ADR-017): sem modelo, desligado; abstenção, não aplicável.
fn record_ml_stage(out: &mut Collected, model: Option<&str>) {
    for s in out.subjects.iter_mut().filter(|s| s.format == Format::Pe) {
        let record = match model {
            None => stage("ml", StageStatus::Disabled, Some("nenhum modelo carregado")),
            Some(_) => match out
                .evidence
                .iter()
                .find(|e| e.evidence_id == format!("e-{}-ml", s.subject_id))
            {
                Some(e) if e.category == EvidenceCategory::Inference => {
                    stage("ml", StageStatus::Completed, None)
                }
                Some(e) => stage("ml", StageStatus::NotApplicable, Some(&e.description)),
                None => stage(
                    "ml",
                    StageStatus::Failed,
                    Some("modelo carregado sem resultado"),
                ),
            },
        };
        s.stages.push(record);
    }
}
