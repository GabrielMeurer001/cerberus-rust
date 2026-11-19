//! Ferramenta externa falsa para os testes de contenção (T-TOOL-01). Benigna: cada modo tenta um
//! único acesso e informa o resultado pelo código de saída. Nunca é distribuída.
//!
//! Modos: `eco <entrada>` imprime saída no formato do DiE; `le <entrada> <arquivo>` tenta ler um
//! arquivo do usuário (código 6 se conseguir); `rede <entrada> <porta>` tenta conectar no loopback
//! (código 7 se conseguir); `filho <entrada>` tenta criar processo (código 8 se conseguir);
//! `dorme <entrada>` não termina; `inunda <entrada>` escreve saída sem fim.

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mode, input) = match args.as_slice() {
        [mode, input, ..] => (mode.as_str(), input.as_str()),
        _ => return ExitCode::from(2),
    };
    let extra = args.get(2).map(String::as_str).unwrap_or_default();
    match mode {
        "eco" => {
            let Ok(bytes) = std::fs::read(input) else {
                return ExitCode::from(3);
            };
            println!(
                r#"{{"detects":[{{"filetype":"PE64","values":[{{"type":"Packer","name":"Falso","version":"{}","info":"teste"}}]}}]}}"#,
                bytes.len()
            );
            ExitCode::SUCCESS
        }
        "le" => match std::fs::read(extra) {
            Ok(_) => ExitCode::from(6),
            Err(_) => {
                println!(r#"{{"detects":[]}}"#);
                ExitCode::SUCCESS
            }
        },
        // O AppContainer descarta o pacote no loopback: sem prazo, a conexão ficaria pendurada.
        "rede" => match std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], extra.parse().unwrap_or(1))),
            std::time::Duration::from_secs(1),
        ) {
            Ok(_) => ExitCode::from(7),
            Err(_) => {
                println!(r#"{{"detects":[]}}"#);
                ExitCode::SUCCESS
            }
        },
        "filho" => {
            let system = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
            match std::process::Command::new(format!("{system}\\System32\\whoami.exe")).spawn() {
                Ok(_) => ExitCode::from(8),
                Err(_) => {
                    println!(r#"{{"detects":[]}}"#);
                    ExitCode::SUCCESS
                }
            }
        }
        "dorme" => loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
        },
        "inunda" => {
            let chunk = [b'x'; 64 * 1024];
            let mut out = std::io::stdout().lock();
            while out.write_all(&chunk).is_ok() {}
            ExitCode::SUCCESS
        }
        _ => ExitCode::from(2),
    }
}
