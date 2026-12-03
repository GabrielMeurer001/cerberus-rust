use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cerberus::domain::budget::Budget;
use cerberus::domain::contract::ScanReport;
use cerberus::eval::{self, Label};
use cerberus::history::{self, Recorded};
use cerberus::scan::{Engines, Isolation, load_engines, scan_paths_with_tools};
use cerberus::sentinel;
use cerberus::store::backup;
use cerberus::store::ledger::LedgerDb;
use cerberus::store::sentinel::{SqliteSentinelStore, record_snapshot};
use cerberus::store::sqlite::SqliteHistory;

const USAGE: &str = "uso:
  cerberus scan [--hashes <lista.json>]... [--rules <regras.yar>]... [--model <modelo.json>]... [--history <banco.sqlite>] [--profile rapido|inteligente|completo|personalizado] [--tools <id,...>] <arquivo ou pasta>...
      (padrão: rapido. inteligente roda as ferramentas externas só onde a política vê um gatilho;
       completo roda todas; personalizado roda só as de --tools. Ferramentas ficam em shadow)
  cerberus history list <banco.sqlite> [--offset <n>] [--limit <n>]   (padrão: 0, 20)
  cerberus history graph <banco.sqlite> <scan_id> [--after <seq>]
  cerberus history show <banco.sqlite> <scan_id>
  cerberus history hash <banco.sqlite> <sha256>
  cerberus history clear <banco.sqlite> --yes   (apaga todas as análises e regrava o arquivo)
  cerberus eval <manifesto.json> [--out <pasta>] [--hashes <lista.json>]... [--rules <regras.yar>]... [--model <modelo.json>] [--history <banco.sqlite>]   (padrão: runs/; --history mede a gravação no histórico junto)
  cerberus eval compare <rodada-antes.json> <rodada-depois.json>
  cerberus eval import <banco-de-engenharia.sqlite> <rodada.json>...   (separado do histórico)
  cerberus corpus init <pasta> [--label benign|malicious|synthetic] [--origin <texto>] [--out <manifesto.json>] [--depth <n>]
      (padrão: benign, corpus/local/manifest.json)
  cerberus models install <manifest.json>   (confere o SHA-256 do booster; um modelo por domínio)
  cerberus models list
  cerberus knowledge manifest <pasta>   (manifesto.json da coleção, com SHA-256 de cada artigo)
  cerberus knowledge build <pasta> <knowledge.sqlite>   (confere o manifesto e reconstrói o índice FTS5)
  cerberus knowledge search|ask <knowledge.sqlite> <pergunta>
  cerberus studio catalog [--models <pasta>]   (documentos studio-v1 dos modelos e ferramentas; só leitura)
  cerberus tools list
  cerberus tools install <ferramenta> <pacote-oficial.zip>   (confere o SHA-256 do manifesto)
  cerberus sentinel snapshot [--db <sentinel.sqlite>] [--profile completo|leve]   (leve: Gaming Mode, sem drivers nem cache DNS)
  cerberus sentinel inspect <pid>
  cerberus sentinel scan <pid> [--hashes <lista.json>]... [--rules <regras.yar>]... [--model <modelo.json>]
  cerberus sentinel integrity
  cerberus sentinel replay <eventos.xml|arquivo.evtx> [--db <sentinel.sqlite>]
  cerberus sentinel eventlog [--channel <canal>] [--limit <n>] [--db <sentinel.sqlite>]
  cerberus backup historico|sentinel|ledger <banco.sqlite> <destino>   (cópia consistente; nunca sobrescreve)
  cerberus restore historico|sentinel|ledger <backup> <banco.sqlite>   (confere antes; o atual vira .anterior)
  cerberus sandbox-reset   (remove os perfis AppContainer do worker e das ferramentas)";

fn fail(message: &str) -> ExitCode {
    eprintln!("{message}");
    ExitCode::from(2)
}

/// Bytes não confiáveis são interpretados no próprio binário em modo `worker`.
fn isolation() -> Result<Isolation, String> {
    std::env::current_exe()
        .map(Isolation::Worker)
        .map_err(|e| format!("não foi possível localizar o executável do worker: {e}"))
}

/// Argumentos posicionais e pares `--opção valor`.
type Parsed<'a> = (Vec<&'a str>, Vec<(&'a str, &'a str)>);

/// Separa `--opção valor` (repetíveis) dos argumentos posicionais.
fn split_options<'a>(args: &[&'a str], allowed: &[&str]) -> Result<Parsed<'a>, String> {
    let mut positional = Vec::new();
    let mut options = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg.starts_with("--") {
            if !allowed.contains(arg) {
                return Err(format!("opção desconhecida: {arg}\n{USAGE}"));
            }
            let value = it.next().ok_or_else(|| format!("{arg} sem valor"))?;
            options.push((*arg, *value));
        } else {
            positional.push(*arg);
        }
    }
    Ok((positional, options))
}

fn values<'a>(options: &[(&str, &'a str)], name: &str) -> Vec<&'a str> {
    options
        .iter()
        .filter(|(k, _)| *k == name)
        .map(|(_, v)| *v)
        .collect()
}

fn engines(options: &[(&str, &str)]) -> Result<Engines, String> {
    let paths = |name| -> Vec<&Path> { values(options, name).into_iter().map(Path::new).collect() };
    let mut engines = load_engines(&paths("--hashes"), &paths("--rules"))?;
    // Um --model por domínio (pe64, pe32, dotnet); o mesmo domínio duas vezes é recusado.
    for manifest in values(options, "--model") {
        let loaded = cerberus::scan::load_model(Path::new(manifest))?;
        engines.model = Some(match engines.model.take() {
            None => loaded,
            Some(model) => model.merge(loaded)?,
        });
    }
    Ok(engines)
}

fn pretty(value: &impl serde::Serialize) -> String {
    serde_json::to_string_pretty(value).expect("tipos do histórico sempre serializam")
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["worker"] => cerberus::worker::serve(),
        [verb @ ("backup" | "restore"), kind, from, to] => {
            let Some(kind) = backup::Kind::parse(kind) else {
                return fail(&format!("banco desconhecido: {kind}\n{USAGE}"));
            };
            let (from, to) = (Path::new(from), Path::new(to));
            let done = if *verb == "backup" {
                backup::backup(kind, from, to).map(|sha| println!("{sha}  {}", to.display()))
            } else {
                backup::restore(kind, from, to)
            };
            match done {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(&e.to_string()),
            }
        }
        ["sandbox-reset"] => match cerberus::worker::remove_profile()
            .and_then(|()| cerberus::tools::remove_profiles(&cerberus::tools::manifest()))
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(&e),
        },
        ["scan", rest @ ..] => {
            let run = || -> Result<(ScanReport, Option<&str>), String> {
                let (files, options) = split_options(
                    rest,
                    &[
                        "--hashes",
                        "--rules",
                        "--model",
                        "--history",
                        "--profile",
                        "--tools",
                    ],
                )?;
                if files.is_empty() {
                    return Err(USAGE.to_string());
                }
                let engines = engines(&options)?;
                let selected: Vec<&Path> = files.iter().map(Path::new).collect();
                let expanded = cerberus::scan::expand_selection(&selected)?;
                let paths: Vec<&Path> = expanded.iter().map(PathBuf::as_path).collect();
                let chosen: Vec<&str> = values(&options, "--tools")
                    .iter()
                    .flat_map(|v| v.split(','))
                    .collect();
                let profile = values(&options, "--profile")
                    .last()
                    .copied()
                    .unwrap_or("rapido");
                let tools = cerberus::scan::tool_set_for(profile, &chosen)?;
                let report = scan_paths_with_tools(
                    &paths,
                    Budget::default(),
                    &isolation()?,
                    &engines,
                    tools.as_ref(),
                );
                Ok((report, values(&options, "--history").last().copied()))
            };
            match run() {
                Ok((report, db)) => {
                    // O relatório sai mesmo se o histórico falhar; a falha só muda o código de saída.
                    println!("{}", report.to_json());
                    let Some(db) = db else {
                        return ExitCode::SUCCESS;
                    };
                    let recorded = SqliteHistory::open(Path::new(db))
                        .map_err(|e| e.to_string())
                        .and_then(|mut store| {
                            history::record_scan(&mut store, &report).map_err(|e| e.to_string())
                        });
                    match recorded {
                        Ok(Recorded::New) => {
                            eprintln!("registrado no histórico: {}", report.scan_id)
                        }
                        Ok(Recorded::AlreadyPresent) => {
                            eprintln!("já estava no histórico: {}", report.scan_id)
                        }
                        Err(e) => return fail(&format!("histórico: {e}")),
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        ["models", "install", manifest] => {
            let done = cerberus::models::default_root()
                .and_then(|root| cerberus::models::install(Path::new(manifest), &root));
            match done {
                Ok(dir) => {
                    println!("instalado em {}", dir.display());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        ["knowledge", "manifest", dir] => match cerberus::knowledge::manifest_for(Path::new(dir)) {
            Ok(m) => {
                println!("{}", pretty(&m));
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        ["knowledge", "build", dir, db] => {
            let built =
                cerberus::knowledge::load_collection(Path::new(dir)).and_then(|(articles, sha)| {
                    let mut index = cerberus::store::knowledge::KnowledgeIndex::open(Path::new(db))
                        .map_err(|e| e.to_string())?;
                    index.rebuild(&articles).map_err(|e| e.to_string())?;
                    Ok((articles.len(), sha))
                });
            match built {
                Ok((n, sha)) => {
                    println!("{n} artigos; manifesto {sha}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        ["knowledge", cmd @ ("search" | "ask"), db, question] => {
            let index = match cerberus::store::knowledge::KnowledgeIndex::open(Path::new(db)) {
                Ok(i) => i,
                Err(e) => return fail(&e.to_string()),
            };
            let out = if *cmd == "search" {
                index.search(question, 10).map(|hits| pretty(&hits))
            } else {
                index
                    .articles()
                    .map(|a| pretty(&cerberus::domain::knowledge::decide(question, &a)))
            };
            match out {
                Ok(text) => {
                    println!("{text}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e.to_string()),
            }
        }
        ["studio", "catalog", rest @ ..] => {
            let root = match rest {
                [] => cerberus::models::default_root(),
                ["--models", dir] => Ok(PathBuf::from(dir)),
                _ => return fail(USAGE),
            };
            let root = match root {
                Ok(r) => r,
                Err(e) => return fail(&e),
            };
            let (docs, errors) = cerberus::studio::catalog(
                &root,
                &cerberus::tools::manifest(),
                cerberus::tools::MANIFEST,
            );
            println!("{}", pretty(&docs));
            for e in &errors {
                eprintln!("ignorado: {e}");
            }
            ExitCode::SUCCESS
        }
        ["models", "list"] => {
            let loaded = cerberus::models::default_root()
                .and_then(|root| cerberus::models::installed(&root));
            match loaded {
                Ok(model) => {
                    for (domain, id) in model.map(|m| m.boosters()).unwrap_or_default() {
                        let effect =
                            if cerberus::domain::policy::VALIDATED_ML.contains(&id.as_str()) {
                                "decide até suspeito em DLL .NET"
                            } else {
                                "shadow"
                            };
                        println!("{domain}	{id}	{effect}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        ["tools", "list"] => {
            let root = match cerberus::tools::default_root() {
                Ok(r) => r,
                Err(e) => return fail(&e),
            };
            for spec in cerberus::tools::manifest() {
                let state = match cerberus::tools::installed(&root, &spec) {
                    cerberus::tools::Installed::Ready => "instalada",
                    cerberus::tools::Installed::Missing => "não instalada",
                    cerberus::tools::Installed::HashMismatch => "executável diverge do manifesto",
                };
                println!(
                    "{} {} ({}, {}): {state}
  pacote: {}
  sha256: {}",
                    spec.tool_id,
                    spec.version,
                    spec.name,
                    spec.license,
                    spec.source_url,
                    spec.package_sha256
                );
            }
            ExitCode::SUCCESS
        }
        ["tools", "install", id, package] => {
            let run = || -> Result<PathBuf, String> {
                let spec = cerberus::tools::manifest()
                    .into_iter()
                    .find(|s| s.tool_id == *id)
                    .ok_or_else(|| format!("ferramenta fora do manifesto: {id}"))?;
                let root = cerberus::tools::default_root()?;
                std::fs::create_dir_all(&root)
                    .map_err(|e| format!("{}: {}", root.display(), e.kind()))?;
                cerberus::tools::install(&root, &spec, Path::new(package))
            };
            match run() {
                Ok(dir) => {
                    eprintln!("instalada em {}", dir.display());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        ["history", command, db, rest @ ..] => {
            let path = Path::new(db);
            // Consulta nunca cria banco: caminho errado não pode virar histórico vazio.
            if !path.is_file() {
                return fail(&format!("histórico inexistente: {db}"));
            }
            let mut store = match SqliteHistory::open(path) {
                Ok(store) => store,
                Err(e) => return fail(&format!("histórico: {e}")),
            };
            let out = match (*command, rest) {
                ("list", rest) => (|| {
                    let (positional, options) = split_options(rest, &["--offset", "--limit"])?;
                    if !positional.is_empty() {
                        return Err(USAGE.to_string());
                    }
                    let number = |name: &str, default: usize| -> Result<usize, String> {
                        match values(&options, name).last() {
                            Some(v) => v.parse().map_err(|_| format!("{name} inválido: {v}")),
                            None => Ok(default),
                        }
                    };
                    let reports =
                        history::list(&store, number("--offset", 0)?, number("--limit", 20)?)
                            .map_err(|e| e.to_string())?;
                    let rows: Vec<_> = reports.iter().map(history::summarize).collect();
                    Ok(Some(pretty(&rows)))
                })(),
                ("graph", [scan_id, tail @ ..]) => (|| {
                    let after = match tail {
                        [] => None,
                        ["--after", seq] => {
                            Some(seq.parse::<usize>().map_err(|_| "cursor inválido")?)
                        }
                        _ => return Err(USAGE.into()),
                    };
                    history::show(&store, scan_id)
                        .map(|r| r.map(|r| pretty(&cerberus::domain::graph::replay(&r, after))))
                        .map_err(|e| e.to_string())
                })(),
                ("show", [scan_id]) => history::show(&store, scan_id)
                    .map(|r| r.map(|r| r.to_json()))
                    .map_err(|e| e.to_string()),
                // Irreversível: exige --yes explícito.
                ("clear", ["--yes"]) => history::clear(&mut store)
                    .map(|n| Some(format!("{n} análises apagadas")))
                    .map_err(|e| e.to_string()),
                ("hash", [sha256]) => history::find_by_sha256(&store, sha256)
                    .map(|s| Some(pretty(&s)))
                    .map_err(|e| e.to_string()),
                _ => Err(USAGE.to_string()),
            };
            match out {
                Ok(Some(text)) => {
                    println!("{text}");
                    ExitCode::SUCCESS
                }
                Ok(None) => {
                    eprintln!("análise não encontrada no histórico");
                    ExitCode::FAILURE
                }
                Err(e) => fail(&e),
            }
        }
        ["eval", "compare", before, after] => {
            let (a, b) = match (eval::load(Path::new(before)), eval::load(Path::new(after))) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => return fail(&e),
            };
            let cmp = eval::compare(&a, &b);
            print!("{}", eval::render(&a, &b, &cmp));
            if cmp.has_regression() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        ["eval", "import", db, runs @ ..] if !runs.is_empty() => {
            let run = || -> Result<(usize, usize), String> {
                let mut ledger = LedgerDb::open(Path::new(db)).map_err(|e| e.to_string())?;
                let (mut new, mut present) = (0, 0);
                for path in runs {
                    match eval::import_run(&mut ledger, &eval::load(Path::new(path))?)? {
                        Recorded::New => new += 1,
                        Recorded::AlreadyPresent => present += 1,
                    }
                }
                Ok((new, present))
            };
            match run() {
                Ok((new, present)) => {
                    eprintln!("{new} rodadas importadas, {present} já estavam no banco");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        ["eval", rest @ ..] => {
            let run = || -> Result<(eval::RunRecord, std::path::PathBuf), String> {
                let (positional, options) = split_options(
                    rest,
                    &["--out", "--hashes", "--rules", "--model", "--history"],
                )?;
                let [manifest] = positional.as_slice() else {
                    return Err(USAGE.to_string());
                };
                let out = values(&options, "--out").last().copied().unwrap_or("runs");
                let mut store = match values(&options, "--history").last() {
                    Some(db) => {
                        Some(SqliteHistory::open(Path::new(db)).map_err(|e| e.to_string())?)
                    }
                    None => None,
                };
                let record = eval::run(
                    Path::new(manifest),
                    Budget::default(),
                    &isolation()?,
                    &engines(&options)?,
                    store.as_mut(),
                )?;
                let path = eval::save(&record, Path::new(out))?;
                Ok((record, path))
            };
            match run() {
                Ok((record, path)) => {
                    let s = &record.summary;
                    eprintln!(
                        "{}/{} casos batem com o esperado, cobertura {:.1}%, falsos positivos {}, p95 {} µs",
                        s.matches,
                        s.cases,
                        s.coverage_rate * 100.0,
                        s.false_positives,
                        s.p95_us
                    );
                    println!("{}", path.display());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        ["corpus", "init", rest @ ..] => {
            let run = || -> Result<eval::CorpusInit, String> {
                let (positional, options) =
                    split_options(rest, &["--label", "--origin", "--out", "--depth"])?;
                let [root] = positional.as_slice() else {
                    return Err(USAGE.to_string());
                };
                let label = values(&options, "--label")
                    .last()
                    .copied()
                    .unwrap_or("benign");
                let label: Label = serde_json::from_value(label.into())
                    .map_err(|_| format!("rótulo inválido: {label}"))?;
                let origin = values(&options, "--origin")
                    .last()
                    .copied()
                    .unwrap_or("arquivo local do usuário");
                let out = values(&options, "--out")
                    .last()
                    .copied()
                    .unwrap_or("corpus/local/manifest.json");
                let depth = match values(&options, "--depth").last() {
                    Some(d) => Some(
                        d.parse::<usize>()
                            .map_err(|_| format!("profundidade inválida: {d}"))?,
                    ),
                    None => None,
                };
                eval::corpus_init(Path::new(root), Path::new(out), label, origin, depth)
            };
            match run() {
                Ok(r) => {
                    eprintln!(
                        "{} casos novos, {} cópias de hash já registrado, {} ignorados (links ou ilegíveis)",
                        r.added, r.duplicates, r.skipped
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        ["sentinel", "snapshot", rest @ ..] => {
            let run = || -> Result<ExitCode, String> {
                let (positional, options) = split_options(rest, &["--db", "--profile"])?;
                if !positional.is_empty() {
                    return Err(USAGE.to_string());
                }
                let profile = match values(&options, "--profile").last().copied() {
                    None | Some("completo") => cerberus::domain::sentinel::CaptureProfile::Full,
                    Some("leve") => cerberus::domain::sentinel::CaptureProfile::Light,
                    Some(other) => return Err(format!("perfil de captura desconhecido: {other}")),
                };
                let snap = sentinel::capture_snapshot_with(profile);
                println!("{}", snap.to_json());
                if let Some(db) = values(&options, "--db").last() {
                    let mut store =
                        SqliteSentinelStore::open(Path::new(db)).map_err(|e| e.to_string())?;
                    record_snapshot(&mut store, &snap).map_err(|e| e.to_string())?;
                    eprintln!("snapshot gravado em {db}: {}", snap.snapshot_id);
                }
                Ok(ExitCode::SUCCESS)
            };
            match run() {
                Ok(code) => code,
                Err(e) => fail(&e),
            }
        }
        ["sentinel", "inspect", pid_str] => {
            let Ok(pid) = pid_str.parse::<u32>() else {
                return fail(&format!("PID inválido: {pid_str}"));
            };
            match sentinel::inspect_pid(pid) {
                Ok((proc, flows)) => {
                    println!(
                        "{}",
                        pretty(&serde_json::json!({
                            "process": proc,
                            "flows": flows,
                        }))
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        ["sentinel", "scan", pid_str, rest @ ..] => {
            let run = || -> Result<ScanReport, String> {
                let pid = pid_str
                    .parse::<u32>()
                    .map_err(|_| format!("PID inválido: {pid_str}"))?;
                let (positional, options) =
                    split_options(rest, &["--hashes", "--rules", "--model"])?;
                if !positional.is_empty() {
                    return Err(USAGE.to_string());
                }
                let engines = engines(&options)?;
                let (_, report) =
                    sentinel::scan_pid_with(pid, Budget::default(), &isolation()?, &engines, None)?;
                Ok(report)
            };
            match run() {
                Ok(report) => {
                    println!("{}", report.to_json());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        ["sentinel", "integrity"] => {
            let report = sentinel::integrity::collect_integrity_posture();
            println!("{}", pretty(&report));
            ExitCode::SUCCESS
        }
        ["sentinel", "replay", xml_path, rest @ ..] => {
            let run = || -> Result<String, String> {
                let db = match rest {
                    [] => None,
                    ["--db", db] => Some(Path::new(db)),
                    _ => return Err(USAGE.into()),
                };
                let case = sentinel::replay_export(Path::new(xml_path), db)?;
                Ok(case.to_json())
            };
            match run() {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        ["sentinel", "eventlog", rest @ ..] => {
            let run = || -> Result<String, String> {
                let (positional, options) = split_options(rest, &["--channel", "--limit", "--db"])?;
                if !positional.is_empty() {
                    return Err(USAGE.into());
                }
                let channel = values(&options, "--channel")
                    .last()
                    .copied()
                    .unwrap_or("System");
                let limit = match values(&options, "--limit").last() {
                    Some(s) => s
                        .parse::<usize>()
                        .map_err(|_| format!("limite inválido: {s}"))?,
                    None => 100,
                };
                let db_vals = values(&options, "--db");
                let db = db_vals.last().copied().map(Path::new);
                let (_, case) = sentinel::query_eventlog_channel(channel, limit, db)?;
                Ok(case.to_json())
            };
            match run() {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        _ => fail(USAGE),
    }
}
