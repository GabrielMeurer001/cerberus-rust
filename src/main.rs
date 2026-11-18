use std::path::Path;
use std::process::ExitCode;

use cerberus::domain::budget::Budget;
use cerberus::eval::{self, Label};
use cerberus::scan::{Engines, Isolation, load_engines, scan_paths_with};

const USAGE: &str = "uso:
  cerberus scan [--hashes <lista.json>]... [--rules <regras.yar>]... <arquivo>...
  cerberus eval <manifesto.json> [--out <pasta>] [--hashes <lista.json>]... [--rules <regras.yar>]...   (padrão: runs/)
  cerberus eval compare <rodada-antes.json> <rodada-depois.json>
  cerberus corpus init <pasta> [--label benign|malicious|synthetic] [--origin <texto>] [--out <manifesto.json>] [--depth <n>]
      (padrão: benign, corpus/local/manifest.json)
  cerberus sandbox-reset   (remove o perfil AppContainer do worker)";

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
    load_engines(&paths("--hashes"), &paths("--rules"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["worker"] => cerberus::worker::serve(),
        ["sandbox-reset"] => match cerberus::worker::remove_profile() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(&e),
        },
        ["scan", rest @ ..] => {
            let run = || -> Result<String, String> {
                let (files, options) = split_options(rest, &["--hashes", "--rules"])?;
                if files.is_empty() {
                    return Err(USAGE.to_string());
                }
                let engines = engines(&options)?;
                let paths: Vec<&Path> = files.iter().map(Path::new).collect();
                Ok(scan_paths_with(&paths, Budget::default(), &isolation()?, &engines).to_json())
            };
            match run() {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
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
        ["eval", rest @ ..] => {
            let run = || -> Result<(eval::RunRecord, std::path::PathBuf), String> {
                let (positional, options) = split_options(rest, &["--out", "--hashes", "--rules"])?;
                let [manifest] = positional.as_slice() else {
                    return Err(USAGE.to_string());
                };
                let out = values(&options, "--out").last().copied().unwrap_or("runs");
                let record = eval::run(
                    Path::new(manifest),
                    Budget::default(),
                    &isolation()?,
                    &engines(&options)?,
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
        _ => fail(USAGE),
    }
}
