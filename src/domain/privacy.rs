//! Redação de dados pessoais em relatórios exportados (`SEC-02`). Puro: quem chama informa a
//! identidade local (pasta do perfil, usuário, máquina); aqui só se troca texto. A linha de comando
//! do Sentinel tem a própria redação (`domain::sentinel::redact_command_line`).

use super::contract::ScanReport;

/// Identidade local a esconder. Valores com menos de 3 caracteres são ignorados: trocar "a" ou
/// "pc" em todo o texto destruiria o relatório sem proteger nada.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalIdentity {
    /// Pasta do perfil (`C:\Users\fulano`), trocada por `%USERPROFILE%`.
    pub profile_dir: Option<String>,
    pub user: Option<String>,
    pub host: Option<String>,
}

const MIN_LEN: usize = 3;

/// Forma de comparação: minúsculas ASCII e `/` como `\` (o Windows aceita os dois separadores).
/// Troca só bytes ASCII por bytes ASCII, então o tamanho e as posições batem com o original.
fn fold(text: &str) -> String {
    text.to_ascii_lowercase().replace('/', "\\")
}

/// Troca toda ocorrência de `needle`, sem diferenciar maiúsculas ASCII nem o separador de pasta.
fn replace_ci(text: &str, needle: &str, with: &str) -> String {
    if needle.len() < MIN_LEN {
        return text.to_string();
    }
    let hay = fold(text);
    let needle = fold(needle);
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for (at, _) in hay.match_indices(&needle) {
        out.push_str(&text[last..at]);
        out.push_str(with);
        last = at + needle.len();
    }
    out.push_str(&text[last..]);
    out
}

/// Redige um texto: perfil primeiro (para o caminho virar `%USERPROFILE%\...` inteiro), depois
/// usuário e máquina soltos.
pub fn redact_text(text: &str, id: &LocalIdentity) -> String {
    let mut out = text.to_string();
    if let Some(dir) = &id.profile_dir {
        out = replace_ci(&out, dir.trim_end_matches(['\\', '/']), "%USERPROFILE%");
    }
    if let Some(user) = &id.user {
        out = replace_ci(&out, user, "[usuário]");
    }
    if let Some(host) = &id.host {
        out = replace_ci(&out, host, "[máquina]");
    }
    out
}

/// Cópia do relatório para exportar: caminhos, lacunas, descrições de evidência e motivos dos
/// achados redigidos. Hashes, avaliações e contagens ficam iguais.
pub fn redact_report(mut report: ScanReport, id: &LocalIdentity) -> ScanReport {
    for s in &mut report.subjects {
        s.locator = redact_text(&s.locator, id);
        for gap in &mut s.gaps {
            *gap = redact_text(gap, id);
        }
    }
    for e in &mut report.evidence {
        e.description = redact_text(&e.description, id);
    }
    for f in &mut report.findings {
        f.reason = redact_text(&f.reason, id);
    }
    report
}
