"""Command line of the ML engine.

Examples (from the project root)::

    python -m aegis.ml hardware
    python -m aegis.ml list
    python -m aegis.ml study --dataset nsl_kdd --profile quick
    python -m aegis.ml study --dataset aegis_lab_http --profile standard --export-plane http
    python -m aegis.ml study --dataset cicids2017 --models xgboost,lightgbm,mlp --unsupervised autoencoder --no-hpo
    python -m aegis.ml study --dataset cic_combined --models lightgbm --unsupervised ocsvm \
        --params-from reports/ml/cic_combined --export-plane network --out reports/ml/cic_combined_export
    python -m aegis.ml cross --train cicids2017 --test csecicids2018 --models xgboost,random_forest
"""
from __future__ import annotations

import argparse
import json
import sys

from aegis.ml.common import ensure_console_logging


def _split(value: str | None) -> list[str] | None:
    if value is None:
        return None
    if value.strip().lower() in ("", "none"):
        return []
    return [v.strip() for v in value.split(",") if v.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m aegis.ml", description="AEGIS machine-learning engine")
    sub = parser.add_subparsers(dest="command", required=True)

    study = sub.add_parser("study", help="train, tune, evaluate and compare every model on one dataset")
    study.add_argument("--dataset", required=True, help="prepared dataset name (see 'list')")
    study.add_argument("--profile", choices=["quick", "standard", "full"], default="standard")
    study.add_argument("--models", help="comma-separated supervised models (default: all)")
    study.add_argument("--unsupervised", help="comma-separated anomaly detectors (default: all, 'none' = skip)")
    study.add_argument("--no-hpo", action="store_true", help="skip the hyper-parameter search (use defaults)")
    study.add_argument("--export-plane", choices=["http", "network", "benchmark"],
                       help="export the selected models to models/<plane>/ for the IDPS")
    study.add_argument("--out", help="output folder (default reports/ml/<dataset>)")
    study.add_argument("--seed", type=int, default=42)
    study.add_argument("--target-fpr", type=float, default=0.01, help="false-positive-rate target (default 0.01)")
    study.add_argument("--max-latency-ms", type=float, default=5.0, help="p99 latency constraint (default 5 ms)")
    study.add_argument("--keep-models", action="store_true", help="keep every trained model in <out>/_models")
    study.add_argument("--params-from", help="results.json (or folder) of an earlier study on the same dataset: "
                                             "reuse its tuned hyper-parameters instead of a new search")

    cross = sub.add_parser("cross", help="train on dataset A, evaluate on dataset B (reliability across environments)")
    cross.add_argument("--train", required=True)
    cross.add_argument("--test", required=True)
    cross.add_argument("--models", help="comma-separated supervised models")
    cross.add_argument("--unsupervised", help="comma-separated anomaly detectors ('none' = skip)")
    cross.add_argument("--profile", choices=["quick", "standard", "full"], default="standard")
    cross.add_argument("--hpo", action="store_true", help="tune hyper-parameters on A first")
    cross.add_argument("--test-split", default="test")
    cross.add_argument("--seed", type=int, default=42)
    cross.add_argument("--out", help="output folder (default reports/ml/cross)")

    sub.add_parser("hardware", help="show the CPU/GPU resources the engine will use")
    sub.add_parser("list", help="list the models and the prepared datasets")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    ensure_console_logging()
    try:
        return _run(args)
    except (FileNotFoundError, ValueError, KeyError) as exc:     # user errors: clear message, no traceback
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _run(args: argparse.Namespace) -> int:
    if args.command == "hardware":
        from aegis.ml.hardware import hardware_summary

        print(hardware_summary())
        return 0
    if args.command == "list":
        from aegis.datasets import list_prepared
        from aegis.ml.zoo import MODELS

        print("Supervised models:")
        for name, spec in MODELS.items():
            if spec.kind == "supervised":
                print(f"  {name:20s} {spec.display_name:26s} {'GPU' if spec.uses_gpu else 'CPU'}  {spec.summary}")
        print("Anomaly detectors:")
        for name, spec in MODELS.items():
            if spec.kind == "anomaly":
                print(f"  {name:20s} {spec.display_name:26s} {'GPU' if spec.uses_gpu else 'CPU'}  {spec.summary}")
        print("Prepared datasets:", ", ".join(list_prepared()) or "(none yet)")
        return 0
    if args.command == "study":
        from aegis.ml.study import run_study

        results = run_study(args.dataset, profile=args.profile, models=_split(args.models),
                            unsupervised=_split(args.unsupervised), hpo=not args.no_hpo,
                            export_plane=args.export_plane, out_dir=args.out, seed=args.seed,
                            target_fpr=args.target_fpr, max_latency_ms=args.max_latency_ms,
                            keep_models=args.keep_models, params_from=args.params_from)
        sel = results["selection"]
        print(json.dumps({"supervised": sel["supervised"].get("selected"),
                          "anomaly": sel["anomaly"].get("selected"),
                          "justification": sel["supervised"].get("justification"),
                          "errors": results.get("errors"), "export": results.get("export")}, indent=2))
        return 0 if sel["supervised"].get("selected") else 1
    if args.command == "cross":
        from aegis.ml.cross import cross_evaluate

        result = cross_evaluate(args.train, args.test, models=_split(args.models), profile=args.profile,
                                unsupervised=_split(args.unsupervised), hpo=args.hpo, out_dir=args.out,
                                seed=args.seed, test_split=args.test_split)
        print(json.dumps([{"model": r["name"], "status": r["status"],
                           "in_domain_dr": (r.get("in_domain") or {}).get("detection_rate"),
                           "cross_dr": (r.get("cross_domain") or {}).get("detection_rate"),
                           "cross_fpr": (r.get("cross_domain") or {}).get("fpr")} for r in result["models"]],
                         indent=2))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
