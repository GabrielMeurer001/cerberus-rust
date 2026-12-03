//! No Windows, `cerberus.exe` cumpre dois papéis: processo host e worker contido em LPAC
//! (`cerberus worker`, ADR-009). As DLLs de sistema usadas apenas pelo host (assinatura
//! Authenticode, gerenciamento de perfis AppContainer e ACLs) entram com `/DELAYLOAD` para que o
//! loader não execute seus `DllMain` dentro do contêiner LPAC antes de `main()`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        println!("cargo:rustc-link-arg-bin=cerberus=delayimp.lib");
        for dll in ["ole32.dll", "oleaut32.dll", "user32.dll"] {
            println!("cargo:rustc-link-arg-bin=cerberus=/DELAYLOAD:{dll}");
        }
    }
}
