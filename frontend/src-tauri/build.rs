fn main() {
    // Comandos do app declarados: cada um vira uma permissão (`allow-scan-files`...) e a janela só
    // chama o que a capacidade dela libera (F4.4, ADR-014).
    let manifest = tauri_build::AppManifest::new().commands(&[
        "scan_files",
        "history_list",
        "history_show",
        "history_graph",
        "history_find_hash",
        "history_clear",
        "history_export",
        "studio_catalog",
        "knowledge_list",
        "knowledge_ask",
        "quarantine_list",
        "quarantine_restore",
        "quarantine_delete",
        "scan_options",
        "scan_cancel",
        "sentinel_capture",
        "sentinel_load",
        "sentinel_delete",
        "sentinel_clear",
        "sentinel_case",
        "sentinel_list",
        "sentinel_replay",
        "sentinel_verify",
        "sentinel_baseline",
        "sentinel_inspect_pid",
        "sentinel_scan_pid",
        "sentinel_integrity",
        "sentinel_eventlog",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        .expect("falha ao gerar as permissões do app");
}
