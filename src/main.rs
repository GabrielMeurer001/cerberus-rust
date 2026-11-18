use std::path::Path;
use std::process::ExitCode;

use cerberus::domain::budget::Budget;
use cerberus::eval;
use cerberus::scan::{Isolation, scan_paths_with};

const USAGE: &str = "uso:
  cerberus scan <arquivo>...
  cerberus eval <manifesto.json> [--out <pasta>]   (padrão: runs/)
  cerberus eval compare <rodada-antes.json> <rodada-depois.json>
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["worker"] => cerberus::worker::serve(),
        ["sandbox-reset"] => match cerberus::worker::remove_profile() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(&e),
        },
        ["scan", files @ ..] if !files.is_empty() => {
            let isolation = match isolation() {
                Ok(i) => i,
                Err(e) => return fail(&e),
            };
            let paths: Vec<&Path> = files.iter().map(Path::new).collect();
            println!(
                "{}",
                scan_paths_with(&paths, Budget::default(), &isolation).to_json()
            );
            ExitCode::SUCCESS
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
        ["eval", manifest, rest @ ..] if *manifest != "compare" => {
            let out = match rest {
                [] => "runs",
                ["--out", dir] => dir,
                _ => return fail(USAGE),
            };
            let isolation = match isolation() {
                Ok(i) => i,
                Err(e) => return fail(&e),
            };
            let record = match eval::run(Path::new(manifest), Budget::default(), &isolation) {
                Ok(r) => r,
                Err(e) => return fail(&e),
            };
            match eval::save(&record, Path::new(out)) {
                Ok(path) => {
                    let s = &record.summary;
                    eprintln!(
                        "{}/{} casos batem com o esperado, cobertura {:.1}%, p95 {} µs",
                        s.matches,
                        s.cases,
                        s.coverage_rate * 100.0,
                        s.p95_us
                    );
                    println!("{}", path.display());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        _ => fail(USAGE),
    }
}
