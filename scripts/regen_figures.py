"""Redraw the summary figures of finished ML studies from their ``results.json`` (no retraining).

    python scripts/regen_figures.py                 # every study in reports/ml/
    python scripts/regen_figures.py aegis_lab_http  # one study

Use it after changing a plotting function in ``aegis/ml/plots.py``. Only figures that can be drawn
from the saved results are redrawn (metric bars, detection-vs-false-positive, latency, unsupervised
bars); curves and confusion matrices need the raw predictions and are left as they are.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegis.ml import plots  # noqa: E402


def regen(study_dir: Path) -> list[str]:
    res = json.loads((study_dir / "results.json").read_text(encoding="utf-8"))
    sup = [r for r in res.get("supervised") or [] if isinstance(r, dict)]
    ano = [r for r in res.get("unsupervised") or [] if isinstance(r, dict)]
    sel = res.get("selection") or {}
    cfg = res.get("config") or {}
    max_fpr = float(cfg.get("target_fpr", 0.01) or 0.01)
    max_lat = float(cfg.get("max_latency_ms", 5.0) or 5.0)
    fig = study_dir / "figures"
    done = []
    for name, call in (
        ("supervised_metrics", lambda p: plots.plot_supervised_metrics(
            sup, path=p, selected=(sel.get("supervised") or {}).get("selected"), max_fpr=max_fpr)),
        ("dr_vs_fpr", lambda p: plots.plot_dr_vs_fpr(sup, ano, path=p, max_fpr=max_fpr)),
        ("latency", lambda p: plots.plot_latency(sup + ano, path=p, max_latency_ms=max_lat)),
        ("unsupervised_metrics", lambda p: plots.plot_unsupervised_metrics(
            ano, path=p, selected=(sel.get("anomaly") or {}).get("selected"), target_fpr=max_fpr) if ano else None),
    ):
        try:
            if call(fig / f"{name}.png"):
                done.append(name)
        except Exception as exc:  # noqa: BLE001
            print(f"  {study_dir.name}/{name}: {type(exc).__name__}: {exc}")
    return done


def main(argv: list[str]) -> int:
    base = ROOT / "reports" / "ml"
    dirs = [base / a for a in argv] if argv else sorted(p for p in base.iterdir() if (p / "results.json").exists())
    for d in dirs:
        print(f"{d.name}: {', '.join(regen(d)) or 'nothing'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
