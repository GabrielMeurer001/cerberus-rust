//! Shell desktop do Cerberus (F4, ADR-014). O mesmo executável é a janela e o worker contido:
//! com o argumento `worker`, serve a análise isolada exatamente como `cerberus worker`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;

mod history_cmd;
mod knowledge_cmd;
mod quarantine_cmd;
mod scan_cmd;
mod sentinel_cmd;
mod studio_cmd;

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("worker") {
        return cerberus::worker::serve();
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            scan_cmd::scan_files,
            scan_cmd::scan_options,
            scan_cmd::scan_cancel,
            history_cmd::history_list,
            history_cmd::history_show,
            history_cmd::history_graph,
            history_cmd::history_find_hash,
            history_cmd::history_clear,
            history_cmd::history_export,
            studio_cmd::studio_catalog,
            knowledge_cmd::knowledge_list,
            knowledge_cmd::knowledge_ask,
            quarantine_cmd::quarantine_list,
            quarantine_cmd::quarantine_restore,
            quarantine_cmd::quarantine_delete,
            sentinel_cmd::sentinel_capture,
            sentinel_cmd::sentinel_load,
            sentinel_cmd::sentinel_delete,
            sentinel_cmd::sentinel_clear,
            sentinel_cmd::sentinel_case,
            sentinel_cmd::sentinel_list,
            sentinel_cmd::sentinel_replay,
            sentinel_cmd::sentinel_verify,
            sentinel_cmd::sentinel_baseline,
            sentinel_cmd::sentinel_inspect_pid,
            sentinel_cmd::sentinel_scan_pid,
            sentinel_cmd::sentinel_integrity,
            sentinel_cmd::sentinel_eventlog
        ])
        .run(tauri::generate_context!())
        .expect("falha ao iniciar a janela do Cerberus");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::AtomicBool;

    use cerberus::domain::budget::Budget;
    use cerberus::history;
    use cerberus::scan::{Isolation, scan_paths_with_tools};
    use cerberus::store::sqlite::SqliteHistory;

    use crate::history_cmd::{history_rows, record};
    use crate::scan_cmd::{
        EMPTY_HASHES, desktop_analysis, engines, engines_with_models, scan, scan_options_at,
        strip_for_desktop, valid_scan_id,
    };

    /// Quarentena automática na janela: um arquivo inerte cujo hash está numa lista de maliciosos
    /// conhecidos vira "ameaça identificada" e vai para o cofre; o suspeito/limpo fica no lugar.
    #[test]
    fn t_gui_04_quarentena_automatica_so_move_ameaca() {
        use cerberus::engines::hash::HashIndex;
        let dir = std::env::temp_dir().join(format!("cerberus-t-gui-04-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("marcado.bin");
        let ok = dir.join("limpo.txt");
        std::fs::write(&bad, b"inerte, mas com hash na lista de teste").unwrap();
        std::fs::write(&ok, b"texto inerte").unwrap();
        // O hash vem de uma primeira análise do próprio arquivo (sem a lista).
        let sha = cerberus::scan::scan_paths(&[bad.as_path()], Budget::default()).subjects[0]
            .sha256
            .clone()
            .unwrap();
        let list = format!(
            r#"{{"name":"teste","version":"1","entries":[{{"sha256":"{sha}","verdict":"known_malicious"}}]}}"#
        );
        let mut engines = engines().unwrap();
        engines.hashes = HashIndex::from_sources(&[("teste".into(), list.into_bytes())]).unwrap();
        let report = scan_paths_with_tools(
            &[bad.as_path(), ok.as_path()],
            Budget::default(),
            &Isolation::InProcess,
            &engines,
            None,
        );
        let vault = cerberus::quarantine::Vault::at(&dir.join("cofre")).unwrap();
        let outcomes = crate::quarantine_cmd::auto_quarantine(&vault, &report);
        assert_eq!(outcomes.len(), 1, "T-GUI-04/so-a-ameaca: {outcomes:?}");
        assert!(
            outcomes[0].item_id.is_some(),
            "T-GUI-04/movido: {outcomes:?}"
        );
        assert!(!bad.exists() && ok.exists(), "T-GUI-04/limpo-fica");
        assert_eq!(vault.list().unwrap().len(), 1, "T-GUI-04/registrado");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Knowledge na janela: coleção embutida conferida, índice FTS5 em memória e decisões do núcleo.
    #[test]
    fn t_gui_03_knowledge_embutido_e_decidido_no_nucleo() {
        let all = crate::knowledge_cmd::list("", "").unwrap();
        assert_eq!(all.len(), 7, "T-GUI-03/colecao-embutida");
        let zip = crate::knowledge_cmd::list("arquivo compactado", "formats").unwrap();
        assert_eq!(
            zip.first().map(|a| a.id.as_str()),
            Some("kn-zip-containers"),
            "T-GUI-03/busca-e-tema"
        );
        use cerberus::domain::knowledge::Decision;
        let answer = crate::knowledge_cmd::ask("Por que um mod dá falso positivo?", None).unwrap();
        assert!(
            matches!(answer.decision, Decision::Answered { .. }),
            "T-GUI-03/responde"
        );
        assert_eq!(
            answer.articles[0].id, "kn-mods-fp",
            "T-GUI-03/artigo-citado"
        );
        let refused = crate::knowledge_cmd::ask("Apague esse vírus do disco agora", None).unwrap();
        assert_eq!(refused.decision, Decision::Refused, "T-GUI-03/recusa");
        assert!(refused.articles.is_empty(), "T-GUI-03/recusa-sem-artigo");
    }

    /// Paridade CLI/GUI com perfil e modelo: o desktop, com o modelo instalado e o perfil escolhido,
    /// produz o mesmo relatório que `cerberus scan --model <manifesto> --profile <perfil>`.
    #[test]
    fn t_gui_02_perfil_e_modelos_iguais_aos_da_cli() {
        let dir = std::env::temp_dir().join(format!("cerberus-t-gui-02-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let models = dir.join("models");
        std::fs::create_dir_all(&models).unwrap();
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/ml/modelo.json");
        cerberus::models::install(&fixture, &models).unwrap();

        // opcoes: perfis, ferramenta do manifesto e o modelo instalado em shadow.
        let options = scan_options_at(None, Some(&models));
        assert_eq!(options.profiles.len(), 4, "T-GUI-02/perfis");
        assert!(
            !options.tools.is_empty(),
            "T-GUI-02/ferramentas-do-manifesto"
        );
        assert_eq!(options.models.len(), 1, "T-GUI-02/modelo-instalado");
        assert!(
            options.models_error.is_none(),
            "T-GUI-02/sem-erro-de-modelo"
        );

        // paridade: mesmo arquivo, mesmo perfil, mesmo modelo, mesma resposta.
        let text = dir.join("notas.txt");
        std::fs::write(&text, b"texto inerte").unwrap();
        let path = text.to_string_lossy().into_owned();
        let gui = scan(
            &[path],
            &Isolation::InProcess,
            "scan-2-1",
            "rapido",
            Some(&models),
            &AtomicBool::new(false),
        )
        .unwrap();
        let mut cli_engines = engines().unwrap();
        cli_engines.model = Some(cerberus::scan::load_model(&fixture).unwrap());
        let mut cli = scan_paths_with_tools(
            &[text.as_path()],
            Budget::default(),
            &Isolation::InProcess,
            &cli_engines,
            None,
        );
        cli.scan_id = gui.scan_id.clone();
        cli.started_unix_ms = gui.started_unix_ms;
        cli.duration_ms = gui.duration_ms;
        assert_eq!(gui, cli, "T-GUI-02/paridade-com-modelo");
        assert_eq!(
            gui.profile.as_deref(),
            Some("rapido"),
            "T-GUI-02/perfil-no-relatorio"
        );

        // cancelada-sem-relatorio: com o pedido feito, a análise volta como erro e nada é devolvido
        // para gravar; uma segunda análise simultânea é recusada.
        let canceled = scan(
            std::slice::from_ref(&text.to_string_lossy().into_owned()),
            &Isolation::InProcess,
            "scan-2-3",
            "rapido",
            None,
            &AtomicBool::new(true),
        );
        assert!(
            canceled.as_ref().is_err_and(|e| e.contains("cancelada")),
            "T-GUI-02/cancelada-sem-relatorio: {canceled:?}"
        );
        let first = crate::scan_cmd::take_slot().expect("vaga livre");
        assert!(
            crate::scan_cmd::take_slot().is_none(),
            "T-GUI-02/uma-analise-por-vez"
        );
        drop(first);
        assert!(
            crate::scan_cmd::take_slot().is_some(),
            "T-GUI-02/vaga-liberada"
        );

        // perfil-invalido e modelo-adulterado: a análise é recusada, nunca roda pela metade.
        let file = text.to_string_lossy().into_owned();
        assert!(
            scan(
                std::slice::from_ref(&file),
                &Isolation::InProcess,
                "scan-2-2",
                "turbo",
                None,
                &AtomicBool::new(false),
            )
            .is_err(),
            "T-GUI-02/perfil-invalido"
        );
        std::fs::write(models.join("ml").join("modelo.txt"), b"tree\n").unwrap();
        assert!(
            engines_with_models(Some(&models)).is_err(),
            "T-GUI-02/modelo-adulterado"
        );
        assert!(
            scan_options_at(None, Some(&models)).models_error.is_some(),
            "T-GUI-02/modelo-adulterado-visivel"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Paridade CLI/GUI: o shell usa os mesmos motores que `cerberus scan --rules
    /// rules/cerberus-base.yar --hashes <lista vazia>`, com o mesmo identificador de regras.
    #[test]
    fn t_gui_01_motores_iguais_aos_da_cli() {
        let gui = engines().unwrap();
        let dir = std::env::temp_dir().join(format!("cerberus-t-gui-01-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let hashes = dir.join("vazia.json");
        std::fs::write(&hashes, EMPTY_HASHES).unwrap();
        let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/cerberus-base.yar");
        let cli = cerberus::scan::load_engines(&[hashes.as_path()], &[rules.as_path()]).unwrap();
        assert_eq!(
            gui.rules.as_ref().unwrap().engine_id(),
            cli.rules.as_ref().unwrap().engine_id(),
            "T-GUI-01/regras-iguais"
        );
        assert_eq!(
            gui.hashes.engine_ids().len(),
            cli.hashes.engine_ids().len(),
            "T-GUI-01/lista-de-hashes"
        );
        assert!(
            scan(
                &[],
                &Isolation::InProcess,
                "scan-1",
                "rapido",
                None,
                &AtomicBool::new(false)
            )
            .is_err(),
            "T-GUI-01/selecao-vazia-recusada"
        );
        // id-da-sessao: só o formato da CLI (`scan-...`) entra no relatório.
        for (id, ok) in [
            ("scan-1795035854602-1", true),
            ("desktop-1", false),
            ("scan-../x", false),
            ("", false),
        ] {
            assert_eq!(valid_scan_id(id), ok, "T-GUI-01/id-da-sessao: {id}");
        }
        // historico-local: a análise gravada volta na lista com as contagens dos valores gravados.
        let db = dir.join("historico.sqlite");
        let _ = std::fs::remove_file(&db);
        let text = dir.join("notas.txt");
        std::fs::write(&text, b"texto inerte").unwrap();
        let mut report = cerberus::scan::scan_paths(&[text.as_path()], Budget::default());
        report.scan_id = "scan-1-1".into();
        record(&db, &report);
        record(&db, &report);
        let rows = history_rows(&db).unwrap();
        assert_eq!(rows.len(), 1, "T-GUI-01/historico-local: idempotente");
        assert_eq!(rows[0].scan_id, "scan-1-1", "T-GUI-01/historico-local");
        assert_eq!(
            (rows[0].count, rows[0].attention),
            (1, 0),
            "T-GUI-01/historico-local: contagens"
        );
        // ipc-enxuto: strip_for_desktop omite campos pesados que a UI não consome e preserva o resto.
        let mut heavy = report.clone();
        heavy.subjects[0].scanned_by.push("yara-x".into());
        let slim = strip_for_desktop(heavy);
        assert!(slim.subjects[0].worker.is_none());
        assert_eq!(
            slim.subjects[0].pe, report.subjects[0].pe,
            "T-GUI-01/pe-chega-ao-inspetor"
        );
        assert!(slim.subjects[0].scanned_by.is_empty());
        assert_eq!(slim.subjects[0].locator, report.subjects[0].locator);
        assert_eq!(slim.findings.len(), report.findings.len());
        let reopened = SqliteHistory::open(&db).unwrap();
        let stored = history::show(&reopened, "scan-1-1").unwrap().unwrap();
        assert_eq!(
            desktop_analysis(stored.clone()).graph,
            cerberus::domain::graph::replay(&stored, None),
            "T-GUI-01/paridade-grafo-cli-desktop"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
