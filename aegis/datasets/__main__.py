"""Command line of the dataset layer: ``python -m aegis.datasets <command>``.

Commands::

    cicids2017   [--zip PATH] [--benign-cap N|none] [--class-cap N|none] [--workers N] ...
    csecicids2018 [same options]           (defaults: benign cap 2.5 M, class cap 800 k)
    combined     [--parts cicids2017,csecicids2018] [--per-source-cap N]
    nsl_kdd      [--train PATH] [--test PATH]
    lab-http     CAPTURE.jsonl [...]       (captures written by the IDPS gateway)
    lab-flows    FLOWS.jsonl [...]         (FlowEvent lines written by the live flow sensor)
    real         [FLOWS.jsonl ...]         (this PC's real traffic baseline, label "unlabeled")
    report       NAME                      (Markdown + chart in reports/datasets/)

CIC preparations also apply the AEGIS "attempted" policy (aegis/datasets/attempted.py):
"... - Attempted" flows are never relabelled benign, they go to their own split.
    list                                   (prepared datasets and their sizes)

Every ``prepare`` command also writes the dataset report unless ``--no-report`` is given.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from aegis.datasets.base import PREPARED_ROOT, list_prepared
from aegis.datasets.report import REPORTS_ROOT, write_dataset_report


def _cap(value: str) -> int | None | str:
    """Parse a cap option: a positive integer, 'none' / 'all' for no cap, 'auto' for the dataset default."""
    text = str(value).strip().lower()
    if text == "auto":
        return "auto"
    if text in ("none", "all", "no"):
        return None
    cap = int(text.replace("_", ""))
    if cap <= 0:
        raise argparse.ArgumentTypeError("a cap must be a positive integer, 'none' or 'auto'")
    return cap


def _summary(folder: Path) -> str:
    card = json.loads((folder / "card.json").read_text(encoding="utf-8"))
    lines = [f"{card['name']} ({card['plane']}, {len(card['feature_names'])} features, classes: "
             f"{', '.join(card['classes'])})"]
    for split, counts in card.get("counts", {}).items():
        total = sum(counts.values())
        detail = ", ".join(f"{k}={v:,}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1]))
        lines.append(f"  {split:8s} {total:>10,}  {detail}")
    timing = card.get("timing", {})
    mem = card.get("memory", {})
    if timing or mem:
        lines.append(f"  time {timing.get('total_s', '?')} s, peak RAM {mem.get('peak_rss_total_mb', '?')} MB "
                     f"(all processes)")
    return "\n".join(lines)


def _after_prepare(folder: Path, args: argparse.Namespace) -> None:
    print(_summary(folder), flush=True)
    if not args.no_report:
        md = write_dataset_report(folder.name, root=args.root, out_dir=args.reports_dir)
        print(f"report: {md}", flush=True)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m aegis.datasets", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=PREPARED_ROOT, help="folder of prepared datasets")
    ap.add_argument("--reports-dir", type=Path, default=REPORTS_ROOT, help="folder of the dataset reports")
    sub = ap.add_subparsers(dest="command", required=True)

    for kind in ("cicids2017", "csecicids2018"):
        p = sub.add_parser(kind, help=f"prepare {kind} (improved) from its zip")
        p.add_argument("--zip", type=Path, default=None, help="zip path (default: data/public/...)")
        p.add_argument("--out-name", default=None)
        p.add_argument("--benign-cap", type=_cap, default="auto", help="max benign rows (int or 'none')")
        p.add_argument("--class-cap", type=_cap, default="auto", help="max rows per attack class (int or 'none')")
        p.add_argument("--seed", type=int, default=42)
        p.add_argument("--workers", type=int, default=None)
        p.add_argument("--chunksize", type=int, default=500_000)
        p.add_argument("--rare-min-rows", type=int, default=300,
                       help="classes with fewer rows after cleaning go to the zeroday split")
        p.add_argument("--no-report", action="store_true")

    p = sub.add_parser("combined", help="concatenate the prepared CIC datasets")
    p.add_argument("--out-name", default="cic_combined")
    p.add_argument("--parts", default="cicids2017,csecicids2018")
    p.add_argument("--per-source-cap", type=_cap, default=None)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--no-report", action="store_true")

    p = sub.add_parser("nsl_kdd", aliases=["nsl-kdd"], help="prepare NSL-KDD")
    p.add_argument("--train", type=Path, default=None)
    p.add_argument("--test", type=Path, default=None)
    p.add_argument("--out-name", default="nsl_kdd")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--no-report", action="store_true")

    p = sub.add_parser("lab-http", help="prepare the AEGIS-Lab HTTP dataset from gateway captures")
    p.add_argument("paths", nargs="+", type=Path)
    p.add_argument("--out-name", default="aegis_lab_http")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--class-cap", type=_cap, default=60_000)
    p.add_argument("--benign-cap", type=_cap, default=None)
    p.add_argument("--unknown-labels", choices=["error", "zeroday", "drop"], default="error")
    p.add_argument("--no-report", action="store_true")

    p = sub.add_parser("lab-flows", help="prepare the AEGIS-Lab flow dataset from flow-sensor JSONL")
    p.add_argument("paths", nargs="+", type=Path)
    p.add_argument("--out-name", default="aegis_lab_flows")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--no-report", action="store_true")

    p = sub.add_parser("real", help="prepare this PC's real-traffic baseline (pc_real_flows, UNLABELED)")
    p.add_argument("paths", nargs="*", help="flow JSONL files (default: data/raw/real/flows_*.jsonl)")
    p.add_argument("--no-report", action="store_true")

    p = sub.add_parser("report", help="write the Markdown report (+ chart) of a prepared dataset")
    p.add_argument("name")

    sub.add_parser("list", help="list the prepared datasets")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    t0 = time.perf_counter()
    cmd = args.command
    if cmd in ("cicids2017", "csecicids2018"):
        from aegis.datasets.cic import prepare_cic

        out = prepare_cic(cmd, args.zip, out_name=args.out_name, benign_cap=args.benign_cap,
                          class_cap=args.class_cap, seed=args.seed, workers=args.workers,
                          chunksize=args.chunksize, root=args.root, rare_min_rows=args.rare_min_rows)
        # AEGIS policy: attempted attacks are never relabelled benign (see aegis/datasets/attempted.py)
        from aegis.datasets.attempted import isolate_attempted
        print(f"[aegis.datasets] attempted attacks isolated: {isolate_attempted(Path(out).name, root=args.root)}",
              flush=True)
        _after_prepare(out, args)
    elif cmd == "combined":
        from aegis.datasets.cic import prepare_cic_combined

        parts = tuple(p.strip() for p in args.parts.split(",") if p.strip())
        out = prepare_cic_combined(args.out_name, parts, args.per_source_cap, seed=args.seed, root=args.root)
        _after_prepare(out, args)
    elif cmd in ("nsl_kdd", "nsl-kdd"):
        from aegis.datasets.nslkdd import prepare_nsl_kdd

        out = prepare_nsl_kdd(args.train, args.test, out_name=args.out_name, seed=args.seed, root=args.root)
        _after_prepare(out, args)
    elif cmd == "lab-http":
        from aegis.datasets.lab import prepare_lab_http

        out = prepare_lab_http(args.paths, out_name=args.out_name, seed=args.seed, class_cap=args.class_cap,
                               benign_cap=args.benign_cap, unknown_labels=args.unknown_labels, root=args.root)
        _after_prepare(out, args)
    elif cmd == "lab-flows":
        from aegis.datasets.lab import prepare_lab_flows

        out = prepare_lab_flows(args.paths, out_name=args.out_name, seed=args.seed, root=args.root)
        _after_prepare(out, args)
    elif cmd == "real":
        from aegis.datasets.real import prepare_real_flows

        out = prepare_real_flows(args.paths or None)
        _after_prepare(out, args)
    elif cmd == "report":
        md = write_dataset_report(args.name, root=args.root, out_dir=args.reports_dir)
        print(f"report: {md}")
    elif cmd == "list":
        names = list_prepared(args.root)
        if not names:
            print(f"no prepared dataset in {args.root}")
        for name in names:
            print(_summary(Path(args.root) / name))
        return 0
    print(f"[aegis.datasets] {cmd} finished in {time.perf_counter() - t0:.1f} s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
