use std::path::Path;
use std::process::ExitCode;

use cerberus::domain::budget::Budget;
use cerberus::eval;
use cerberus::scan::scan_paths;

const USAGE: &str = "uso:
  cerberus scan <arquivo>...
  cerberus eval <manifesto.json> [--out <pasta>]   (padrão: runs/)
  cerberus eval compare <rodada-antes.json> <rodada-depois.json>";

fn fail(message: &str) -> ExitCode {
    eprintln!("{message}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["scan", files @ ..] if !files.is_empty() => {
            let paths: Vec<&Path> = files.iter().map(Path::new).collect();
            println!("{}", scan_paths(&paths, Budget::default()).to_json());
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
            let record = match eval::run(Path::new(manifest), Budget::default()) {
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
