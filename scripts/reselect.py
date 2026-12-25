"""Re-apply the model-selection rule to a finished ML study, from its ``results.json`` (no retraining).

    python scripts/reselect.py cic_combined         # one study in reports/ml/
    python scripts/reselect.py                      # every study in reports/ml/
    python scripts/reselect.py aegis_lab_http cic_combined --update-cards   # + the deployed model cards

Why: studies run before 2026-12-19 picked the supervised model on the TEST split. The rule now
selects on the VALIDATION split (test only reports). Every trained model already stored its
validation metrics in ``details.val``; this script copies them to the ``val_*`` columns, re-runs
:func:`aegis.ml.selection.select_supervised`, keeps the previous choice under
``selection.supervised_before_reselect``, rewrites ``results.json`` and ``metrics_supervised.csv``,
appends a note to ``report.md`` and redraws the summary figures.

It does NOT re-export a model: if the choice changed, re-fit the new model with its tuned
hyper-parameters and export it, e.g.::

    python -m aegis.ml study --dataset cic_combined --models lightgbm --unsupervised ocsvm \\
        --params-from reports/ml/cic_combined --export-plane network --out reports/ml/cic_combined_export
"""
from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegis.ml.common import write_json  # noqa: E402
from aegis.ml.selection import select_supervised  # noqa: E402
from aegis.ml.study import SUPERVISED_CSV_COLUMNS, _write_csv  # noqa: E402

sys.path.insert(0, str(ROOT / "scripts"))
from regen_figures import regen  # noqa: E402

NOTE_TITLE = "## Selection re-applied on the validation split"


def update_cards(study_dir: Path, res: dict, models_root: Path = ROOT / "models") -> list[str]:
    """Copy the study's (validation-based) selection and full comparison into the model card of the plane
    that deploys its chosen models. Only the card text changes: model files and their SHA-256 do not."""
    rows = [r for r in res.get("supervised") or [] if isinstance(r, dict)]
    if len(rows) < 2:                     # a re-fit run compares nothing: keep the card of the full study
        return []
    sel = res.get("selection") or {}
    name = (res.get("dataset") or {}).get("name")
    done = []
    for card_path in sorted(models_root.glob("*/model_card.json")):
        card = json.loads(card_path.read_text(encoding="utf-8"))
        if (card.get("dataset") or {}).get("name") != name:
            continue
        deployed = (card.get("supervised") or {}).get("name")
        chosen = (sel.get("supervised") or {}).get("selected")
        if deployed != chosen:
            print(f"  {card_path.parent.name}: deploys {deployed} but the study selects {chosen}: card unchanged "
                  f"(re-fit and export {chosen} first)")
            continue
        strip = lambda rs: [{k: v for k, v in r.items() if k != "details"} for r in rs if isinstance(r, dict)]  # noqa: E731
        sup_sel = {k: v for k, v in sel["supervised"].items() if k != "ranking"}
        # the deployed copy may come from a re-fit (--params-from): say so when its test scores differ
        study_row = next((r for r in rows if r.get("name") == chosen), {})
        metrics = (card.get("supervised") or {}).get("metrics") or {}
        dep_f1 = ((metrics.get("multiclass") or {}).get("macro_f1_attacks"))
        dep_fpr = ((metrics.get("binary") or {}).get("fpr"))
        if dep_f1 is not None and study_row.get("macro_f1_attacks") is not None \
                and abs(dep_f1 - study_row["macro_f1_attacks"]) > 1e-9:
            sup_sel["refit"] = {"test_macro_f1_attacks": dep_f1, "test_fpr": dep_fpr,
                                "study_test_macro_f1_attacks": study_row["macro_f1_attacks"]}
            sup_sel["justification"] = (sup_sel.get("justification", "") + f" The deployed copy was re-fitted with "
                                        f"the same tuned hyper-parameters (GPU training is not bit-for-bit "
                                        f"deterministic): test macro-F1 {dep_f1:.4f}, FPR {100 * (dep_fpr or 0):.2f} %.")
        new_sel = {"supervised": sup_sel,
                   "supervised_ranking": sel["supervised"].get("ranking"),
                   "weighted_scores": sel.get("weighted_scores"),
                   "source_study": f"reports/ml/{study_dir.name}"}
        ano_sel = sel.get("anomaly") or {}
        if ano_sel.get("selected") == (card.get("anomaly") or {}).get("name"):
            new_sel.update(anomaly={k: v for k, v in ano_sel.items() if k != "ranking"},
                           anomaly_ranking=ano_sel.get("ranking"))
        else:
            new_sel.update(anomaly=(card.get("selection") or {}).get("anomaly"),
                           anomaly_ranking=(card.get("selection") or {}).get("anomaly_ranking"))
        card["selection"] = new_sel
        card["comparison"] = {"supervised": strip(rows), "anomaly": strip(res.get("unsupervised") or [])}
        write_json(card_path, card)
        done.append(card_path.parent.name)
        print(f"  model card of plane '{card_path.parent.name}' now carries the selection of {study_dir.name}")
    return done


def reselect(study_dir: Path, cards: bool = False) -> dict:
    path = study_dir / "results.json"
    res = json.loads(path.read_text(encoding="utf-8"))
    rows = [r for r in res.get("supervised") or [] if isinstance(r, dict)]
    for r in rows:
        val = (r.get("details") or {}).get("val") or {}
        for key in ("macro_f1_attacks", "detection_rate", "fpr"):
            if r.get(f"val_{key}") is None and val.get(key) is not None:
                r[f"val_{key}"] = val[key]
    cfg = res.get("config") or {}
    flat = [{k: v for k, v in r.items() if k != "details"} for r in rows]
    new = select_supervised(flat, max_fpr=float(cfg.get("target_fpr", 0.01) or 0.01),
                            max_latency_ms=float(cfg.get("max_latency_ms", 5.0) or 5.0))
    sel = res.setdefault("selection", {})
    old = sel.get("supervised") or {}
    if old.get("selection_split") == new.get("selection_split") and old.get("selected") == new.get("selected"):
        print(f"{study_dir.name}: unchanged ({new.get('selected')} on the {new.get('selection_split')} split)")
        if cards:
            update_cards(study_dir, res)
        return {"study": study_dir.name, "changed": False, "selected": new.get("selected")}
    sel.setdefault("supervised_before_reselect", old)
    old = sel["supervised_before_reselect"]                 # the ORIGINAL (test-based) choice, even on a re-run
    sel["supervised"] = new
    sel["reselected_at"] = datetime.now().isoformat(timespec="seconds")
    write_json(path, res)
    _write_csv(study_dir / "metrics_supervised.csv", flat, SUPERVISED_CSV_COLUMNS)

    changed = old.get("selected") != new.get("selected")
    report = study_dir / "report.md"
    if report.exists():
        text = report.read_text(encoding="utf-8").split("\n" + NOTE_TITLE)[0].rstrip() + "\n"
        text += (f"\n{NOTE_TITLE}\n\n_Added {sel['reselected_at']} by `scripts/reselect.py`._ This study first chose "
                 f"**{old.get('selected')}** using test metrics. The rule now selects on the validation split and "
                 f"only reports test. New choice: **{new.get('selected')}**. {new.get('justification', '')}\n")
        if changed:
            text += ("\nThe choice changed: the deployed model must be re-fitted with its tuned hyper-parameters "
                     "(`--params-from`) and exported again.\n")
        report.write_text(text, encoding="utf-8")
    figs = regen(study_dir)
    print(f"{study_dir.name}: {old.get('selected')} (test) -> {new.get('selected')} ({new.get('selection_split')})"
          f"{'  CHANGED' if changed else ''}; figures redrawn: {', '.join(figs) or 'none'}")
    if cards:
        update_cards(study_dir, res)
    return {"study": study_dir.name, "changed": changed, "before": old.get("selected"), "selected": new.get("selected")}


def main(argv: list[str]) -> int:
    cards = "--update-cards" in argv
    names = [a for a in argv if not a.startswith("--")]
    base = ROOT / "reports" / "ml"
    dirs = [base / a for a in names] if names else sorted(p for p in base.iterdir() if (p / "results.json").exists())
    for d in dirs:
        reselect(d, cards=cards)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
