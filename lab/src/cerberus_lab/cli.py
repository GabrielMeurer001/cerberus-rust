"""Interface de linha de comando do Cerberus Lab."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from cerberus_lab.contract import LAB_ROOT, REPO_ROOT, load_contract
from cerberus_lab.data.ingest import DEFAULT_STORAGE_DIR, download_ember2024_win64, verify_local_zips
from cerberus_lab.data.materialize import materialize_ember2024_win64
from cerberus_lab.evaluation.external import fetch_external, run_external_comparison
from cerberus_lab.training.baselines import run_synthetic_smoke
from cerberus_lab.training.g1_real import run_g1_baselines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cerberus-lab", description="Laboratório ML do Cerberus")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("check-contract", help="Valida o contrato de features ember-v3/cerberus-1")

    ingest_p = sub.add_parser("ingest", help="Verifica ou baixa os zips EMBER2024 Win64")
    ingest_p.add_argument(
        "--download",
        action="store_true",
        help="Baixa os arquivos ausentes (~7 GB) da revisão fixada no manifesto",
    )
    ingest_p.add_argument("--subset", action="append", choices=["Win64", "Win32", "Dot_Net"], help="Subconjunto (padrão: Win64)")

    smoke_p = sub.add_parser("smoke", help="Roda smoke test sintético (LogReg, RF, LightGBM + MLflow)")
    smoke_p.add_argument(
        "--mlflow-uri",
        default=f"sqlite:///{(LAB_ROOT / 'mlflow.db').as_posix()}",
        help="URI de rastreio MLflow local",
    )
    smoke_p.add_argument(
        "--out",
        type=Path,
        default=LAB_ROOT / "artifacts" / "smoke",
        help="Pasta para o pacote nativo cerberus-lgbm/1 exportado",
    )

    mat_p = sub.add_parser("materialize", help="Materializa splits temporais congelados do EMBER2024 Win64")
    mat_p.add_argument("--storage-dir", type=Path, default=DEFAULT_STORAGE_DIR)
    mat_p.add_argument("--out-dir", type=Path, default=None)
    mat_p.add_argument("--workers", type=int, default=None)
    mat_p.add_argument("--max-per-week", type=int, default=None)
    mat_p.add_argument("--unmasked", action="store_true", help="Mantém as 174 colunas MISSING (só ablação A3)")
    mat_p.add_argument("--splits", default=None, help="Splits a vetorizar, separados por vírgula")
    mat_p.add_argument("--subset", default="Win64", choices=["Win64", "Win32", "Dot_Net"])

    g1_p = sub.add_parser("train-g1", help="Treina baselines G1 (LogReg, RF, LightGBM) nos splits congelados")
    g1_p.add_argument("--splits-dir", type=Path, default=DEFAULT_STORAGE_DIR / "splits_v1")
    g1_p.add_argument(
        "--mlflow-uri",
        default=f"sqlite:///{(LAB_ROOT / 'mlflow.db').as_posix()}",
    )
    g1_p.add_argument("--export-dir", type=Path, default=REPO_ROOT / "models" / "lgbm-ember2024-g1")
    g1_p.add_argument("--models", default="logreg,rf,lgbm", help="Lista separada por vírgula: logreg,rf,lgbm")
    g1_p.add_argument("--max-train", type=int, default=None)
    g1_p.add_argument("--max-val", type=int, default=None)
    g1_p.add_argument("--seed", type=int, default=42)
    g1_p.add_argument("--name", default=None, help="Nome no manifesto exportado")
    g1_p.add_argument("--domain", default="pe64", choices=["pe64", "pe32", "dotnet"], help="Domínio de PE do modelo")

    fetch_p = sub.add_parser("fetch-external", help="Baixa um modelo externo do registry na revisão e SHA-256 fixados")
    fetch_p.add_argument("model_id", nargs="?", default="ember2024-win64")

    cmp_p = sub.add_parser("compare-external", help="E01: modelo externo só em conjuntos sem interseção com seu treino")
    cmp_p.add_argument("model_id", nargs="?", default="ember2024-win64")
    cmp_p.add_argument("--mlflow-uri", default=f"sqlite:///{(LAB_ROOT / 'mlflow.db').as_posix()}")

    var_p = sub.add_parser("train-variants", help="A3/A4: variantes do G1 contra a base no mesmo val, com bootstrap pareado")
    var_p.add_argument("--variants", default="full-columns,official-params")
    var_p.add_argument("--seed", type=int, default=42)
    var_p.add_argument("--mlflow-uri", default=f"sqlite:///{(LAB_ROOT / 'mlflow.db').as_posix()}")

    col_p = sub.add_parser("collect-benign", help="EXP-09: vetores EMBER v3 de PEs benignos por origem (só leitura)")
    col_p.add_argument("--source", action="append", required=True, metavar="CATEGORIA=CAMINHO[@PROFUNDIDADE]")
    col_p.add_argument("--out-dir", type=Path, default=REPO_ROOT / "corpus" / "local" / "benign_gaming")
    col_p.add_argument("--workers", type=int, default=None)

    ev_p = sub.add_parser("eval-benign", help="EXP-09: FP do G1 e do oficial nos benignos coletados, sem vazamento")
    ev_p.add_argument("--benign-dir", type=Path, default=REPO_ROOT / "corpus" / "local" / "benign_gaming")
    ev_p.add_argument("--mlflow-uri", default=f"sqlite:///{(LAB_ROOT / 'mlflow.db').as_posix()}")

    calib_p = sub.add_parser("calibrate", help="H4: calibração isotônica e faixa de revisão no manifesto, sem retreinar")
    calib_p.add_argument("manifest", type=Path)
    calib_p.add_argument("--splits-dir", type=Path, required=True)
    calib_p.add_argument("--training-scope", required=True)
    calib_p.add_argument("--low-fnr", type=float, default=0.01, help="Fração de maliciosos abaixo da faixa")

    game_p = sub.add_parser("eval-game", help="GAME-01: FP do ML roteado por domínio, por categoria e grupo")
    game_p.add_argument("--benign-dir", type=Path, action="append", required=True)

    sealed_p = sub.add_parser("eval-sealed", help="ML-02: avaliação única do teste selado (protocolo pré-registrado)")
    sealed_p.add_argument("--unseal-test", action="store_true", help="Abre o teste selado uma única vez")

    sim_p = sub.add_parser("audit-similarity", help="ML-01: grupos proibidos, famílias e TLSH entre splits")
    sim_p.add_argument("--splits-dir", type=Path, required=True)

    dom_p = sub.add_parser("eval-domain", help="H4: FP nos benignos do EXP-09 e recall no challenge, por domínio")
    dom_p.add_argument("manifest", type=Path)
    dom_p.add_argument("--pe-kind", default="PE32", choices=["PE32", "PE64", "DOTNET"])
    dom_p.add_argument("--training-scope", default="ember2024/Win32_train")
    dom_p.add_argument("--challenge-type", default="Win32")
    dom_p.add_argument("--benign-dir", type=Path, default=REPO_ROOT / "corpus" / "local" / "benign_gaming")

    sw_p = sub.add_parser("sentinel-windows", help="S5: janelas agregadas de uma cópia do sentinel.sqlite (sem treino)")
    sw_p.add_argument("db", type=Path)
    sw_p.add_argument("--window-ms", type=int, default=5 * 60 * 1000)

    args = parser.parse_args(argv)
    if args.cmd == "sentinel-windows":
        from cerberus_lab.sentinel import read_events, windows

        for row in windows(read_events(args.db), window_ms=args.window_ms):
            print(json.dumps(row, ensure_ascii=False))
        return 0

    if args.cmd == "check-contract":
        ctr = load_contract()
        print(
            json.dumps(
                {
                    "feature_schema_version": ctr.feature_schema_version,
                    "dim": ctr.dim,
                    "reproduced": int(len(ctr.reproduced_indices)),
                    "missing": int(len(ctr.missing_indices)),
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "ingest":
        subsets = tuple(args.subset or ["Win64"])
        status = download_ember2024_win64(subsets=subsets) if args.download else verify_local_zips(subsets=subsets)
        print(json.dumps(status, indent=2))
        return 0 if all(item["status"] == "ok" for item in status) else 1

    if args.cmd == "smoke":
        results = run_synthetic_smoke(mlflow_uri=args.mlflow_uri, export_dir=args.out)
        for r in results:
            print(
                f"{r.model_name:20s} pr_auc={r.val_metrics.pr_auc:.4f} "
                f"tpr@0.1%={r.val_metrics.tpr_at_fpr_0_1pct:.4f} "
                f"train={r.train_seconds:.2f}s manifest={r.exported_manifest}"
            )
        return 0

    if args.cmd == "materialize":
        materialize_ember2024_win64(
            storage_dir=args.storage_dir,
            out_dir=args.out_dir,
            workers=args.workers,
            max_per_week=args.max_per_week,
            unmasked=args.unmasked,
            subset=args.subset,
            **({"splits": tuple(x.strip() for x in args.splits.split(","))} if args.splits else {}),
        )
        return 0

    if args.cmd == "fetch-external":
        print(fetch_external(args.model_id))
        return 0

    if args.cmd == "compare-external":
        report = run_external_comparison(args.model_id, mlflow_uri=args.mlflow_uri)
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd == "collect-benign":
        from cerberus_lab.data.benign import Source, collect

        sources = []
        for spec in args.source:
            category, _, rest = spec.partition("=")
            path, _, depth = rest.rpartition("@") if "@" in rest else (rest, "", "1")
            sources.append(Source(category, Path(path), int(depth)))
        print(json.dumps(collect(sources, args.out_dir, workers=args.workers), indent=2))
        return 0

    if args.cmd == "calibrate":
        from cerberus_lab.export.calibration import calibrate_manifest

        report = calibrate_manifest(
            args.manifest, args.splits_dir, training_scope=args.training_scope, low_fnr_target=args.low_fnr
        )
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd == "eval-game":
        from cerberus_lab.evaluation.game_eval import run_game_eval

        report = run_game_eval(args.benign_dir)
        for cat, st in report["by_category"].items():
            print(f"{cat:16s} arq {st['n_files']:6d} fp {st['fp_files']:3d} | grupos {st['n_groups']:5d} fp {st['fp_groups']:2d} "
                  f"lim {st['upper95_groups'] * 100:6.3f}% | autores {st['n_authors']:5d} lim {st['upper95_authors'] * 100:6.3f}% | {st['verdict']}")
        print(json.dumps(report["false_positives"], indent=1, ensure_ascii=False))
        return 0

    if args.cmd == "eval-sealed":
        from cerberus_lab.evaluation.sealed_eval import run_sealed_eval

        reports = run_sealed_eval(unseal_test=args.unseal_test)
        summary = {
            k: {"passed": r["passed"], "checks": r["checks"], "recall": r["recall_gain"]["rate"],
                "recall_ci95": r["recall_gain"]["ci95_week_bootstrap"], "fpr": r["fpr"]["rate"]}
            for k, r in reports.items()
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "audit-similarity":
        from cerberus_lab.evaluation.similarity_audit import run_similarity_audit

        report = run_similarity_audit(args.splits_dir)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["passed"] else 1

    if args.cmd == "eval-domain":
        from cerberus_lab.evaluation.domain_eval import run_domain_eval

        report = run_domain_eval(
            args.manifest,
            pe_kind=args.pe_kind,
            training_scope=args.training_scope,
            challenge_type=args.challenge_type,
            benign_dir=args.benign_dir,
        )
        print(json.dumps({k: report[k] for k in ("model", "challenge")}, indent=2, ensure_ascii=False))
        print(json.dumps(report["benign"]["strata"], indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "eval-benign":
        from cerberus_lab.evaluation.benign_eval import run_benign_eval

        report = run_benign_eval(benign_dir=args.benign_dir, mlflow_uri=args.mlflow_uri)
        print(json.dumps({k: report[k] for k in ("n_collected", "removed_in_ember2024", "n_evaluated", "strata")}, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "train-variants":
        from cerberus_lab.training.variants import run_variants

        variants = tuple(v.strip() for v in args.variants.split(",") if v.strip())
        report = run_variants(variants, seed=args.seed, mlflow_uri=args.mlflow_uri)
        print(json.dumps({k: v["delta_vs_base"] for k, v in report["variants"].items()}, indent=2))
        return 0

    if args.cmd == "train-g1":
        models = tuple(m.strip() for m in args.models.split(",") if m.strip())
        run_g1_baselines(
            splits_dir=args.splits_dir,
            mlflow_uri=args.mlflow_uri,
            export_dir=args.export_dir,
            models=models,
            max_train=args.max_train,
            max_val=args.max_val,
            seed=args.seed,
            name=args.name,
            domain=args.domain,
        )
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
