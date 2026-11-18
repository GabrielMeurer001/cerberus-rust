use std::path::Path;
use std::process::ExitCode;

use cerberus::scan::{Budget, scan_paths};

const USAGE: &str = "uso: cerberus scan <arquivo>...";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((cmd, files)) if cmd == "scan" && !files.is_empty() => {
            let paths: Vec<&Path> = files.iter().map(Path::new).collect();
            println!("{}", scan_paths(&paths, Budget::default()).to_json());
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
