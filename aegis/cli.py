"""AEGIS command line: ``python -m aegis <command> ...``

    lab        run the deliberately vulnerable web shop (the protected server)
    idps       run the IDPS (gateway + honeyports + flow sensor + SOC dashboard)
    benign     generate legitimate traffic (simulated users)
    attack     launch one attack simulation against the lab (loopback only)
    attacks    list the available attack simulations
    capture    build the AEGIS-Lab dataset (lab + IDPS capture + benign + attack campaigns)
    dataset    prepare / report datasets          (python -m aegis dataset --help)
    ml         train, compare and export models   (python -m aegis ml --help)
    demo       end-to-end IDS vs IPS demonstration with a scored report
    status     print the status of a running IDPS
"""
from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import sys
import urllib.request

from aegis import __version__


def _call_module_main(module: str, argv: list[str]) -> int:
    mod = importlib.import_module(module)
    main = getattr(mod, "main", None)
    if main is None:
        raise SystemExit(f"{module} has no main()")
    rc = main(argv)
    return int(rc or 0)


def _cmd_lab(args: argparse.Namespace) -> int:
    from aegis.lab.target_app import run
    run(host=args.host, port=args.port)
    return 0


def _cmd_idps(args: argparse.Namespace) -> int:
    from aegis.config import load_config
    from aegis.idps.service import run
    cfg = load_config(args.config)
    run(config=cfg, mode=args.mode, capture_path=args.capture, load_models=not args.no_ml,
        dashboard=not args.no_dashboard, honeyports=not args.no_honeyports,
        flow_sensor=True if args.flows else None, flow_capture_path=args.flow_capture,
        real_traffic=True if args.real else None, real_iface=args.real_iface, real_capture_path=args.real_capture)
    return 0


def _cmd_attack(args: argparse.Namespace) -> int:
    from aegis.attacks import run_attack
    kwargs = {k: v for k, v in {"count": args.count, "duration": args.duration, "rate": args.rate,
                                "variant": args.variant, "campaign": args.campaign, "seed": args.seed}.items()
              if v is not None}
    if args.label:
        kwargs["label"] = True
    if args.ips:
        from aegis.attacks import ATTACKS
        from aegis.core.net import attacker_ips, botnet_ips
        family = ATTACKS[args.name].family
        kwargs["src_ips"] = botnet_ips(args.ips) if args.variant == "ddos" else attacker_ips(family, args.ips)
    result = asyncio.run(run_attack(args.name, args.target, **kwargs))
    summary = result.summary() if hasattr(result, "summary") else str(result)
    print(summary)
    if args.json:
        print(json.dumps(result.__dict__, default=str, indent=2))
    return 0


def _cmd_attacks(_args: argparse.Namespace) -> int:
    from aegis.attacks import ATTACKS
    for name, spec in ATTACKS.items():
        print(f"{name:12s} [{spec.family}]  {spec.description}")
    return 0


def _cmd_capture(args: argparse.Namespace) -> int:
    from aegis.lab.scenario import build_capture
    asyncio.run(build_capture(duration=args.duration, users=args.users, seed=args.seed, out_dir=args.out,
                              intensity=args.intensity, flows=not args.no_flows))
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    from aegis.demo import run_demo
    asyncio.run(run_demo(fast=args.fast, out_dir=args.out, flows=args.flows, real=args.real,
                         screenshots=args.screenshots, lang=args.lang, benign_users=args.users))
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    with urllib.request.urlopen(args.url.rstrip("/") + "/api/status", timeout=5) as resp:  # noqa: S310 - loopback
        print(json.dumps(json.loads(resp.read()), indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aegis", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"AEGIS {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("lab", help="run the vulnerable lab web shop")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.set_defaults(func=_cmd_lab)

    s = sub.add_parser("idps", help="run the IDPS + SOC")
    s.add_argument("--mode", choices=["ids", "ips"], default=None)
    s.add_argument("--config", default=None)
    s.add_argument("--capture", default=None, help="write a JSONL capture of every request (dataset building)")
    s.add_argument("--no-ml", action="store_true", help="signatures only (no ML models)")
    s.add_argument("--no-dashboard", action="store_true")
    s.add_argument("--no-honeyports", action="store_true")
    s.add_argument("--flows", action="store_true", help="enable the lab (loopback) flow sensor (Npcap)")
    s.add_argument("--flow-capture", default=None, help="write observed lab flows to this JSONL file")
    s.add_argument("--real", action="store_true", help="also analyse this PC's REAL traffic (Wi-Fi/Ethernet)")
    s.add_argument("--real-iface", default=None, help="adapter name for --real (default: the active one)")
    s.add_argument("--real-capture", default=None, help="write real flows (metadata) to this JSONL file")
    s.set_defaults(func=_cmd_idps)

    s = sub.add_parser("real", help="record this PC's real traffic (flow metadata) to build a baseline",
                       add_help=False)
    s.set_defaults(passthrough="aegis.idps.realtraffic")

    s = sub.add_parser("benign", help="generate legitimate traffic", add_help=False)
    s.set_defaults(passthrough="aegis.lab.benign")

    s = sub.add_parser("attack", help="run one attack simulation (loopback only)")
    s.add_argument("name")
    s.add_argument("--target", default="http://127.0.0.1:8000")
    s.add_argument("--count", type=int)
    s.add_argument("--duration", type=float)
    s.add_argument("--rate", type=float)
    s.add_argument("--variant")
    s.add_argument("--campaign")
    s.add_argument("--seed", type=int)
    s.add_argument("--ips", type=int, help="number of attacker source IPs")
    s.add_argument("--label", action="store_true", help="add lab ground-truth headers")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=_cmd_attack)

    s = sub.add_parser("attacks", help="list attack simulations")
    s.set_defaults(func=_cmd_attacks)

    s = sub.add_parser("capture", help="build the AEGIS-Lab dataset by capturing labelled lab traffic")
    s.add_argument("--duration", type=float, default=900)
    s.add_argument("--users", type=int, default=60)
    s.add_argument("--seed", type=int, default=42)
    s.add_argument("--intensity", type=float, default=1.0)
    s.add_argument("--out", default="data/raw")
    s.add_argument("--no-flows", action="store_true", help="do not run the flow sensor during capture")
    s.set_defaults(func=_cmd_capture)

    s = sub.add_parser("dataset", help="prepare datasets", add_help=False)
    s.set_defaults(passthrough="aegis.datasets.__main__")
    s = sub.add_parser("ml", help="train / evaluate / export models", add_help=False)
    s.set_defaults(passthrough="aegis.ml.__main__")

    s = sub.add_parser("demo", help="IDS vs IPS demonstration")
    s.add_argument("--fast", action="store_true")
    s.add_argument("--flows", action="store_true", help="also run the live network flow sensor")
    s.add_argument("--real", action="store_true", help="also analyse this PC's real traffic during the demo")
    s.add_argument("--screenshots", action="store_true", help="capture every dashboard view at the end (Edge)")
    s.add_argument("--lang", choices=["en", "fr"], default=None, help="dashboard language of the screenshots")
    s.add_argument("--users", type=int, default=25, help="number of simulated benign users")
    s.add_argument("--out", default="reports/demo")
    s.set_defaults(func=_cmd_demo)

    s = sub.add_parser("status", help="status of a running IDPS")
    s.add_argument("--url", default="http://127.0.0.1:8800")
    s.set_defaults(func=_cmd_status)
    return p


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    # pass-through commands keep their own argument parsers
    passthrough = {"benign": "aegis.lab.benign", "dataset": "aegis.datasets.__main__", "ml": "aegis.ml.__main__",
                   "real": "aegis.idps.realtraffic"}
    if argv and argv[0] in passthrough:
        return _call_module_main(passthrough[argv[0]], argv[1:])
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
