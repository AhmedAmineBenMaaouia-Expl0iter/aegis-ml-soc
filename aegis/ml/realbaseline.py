"""Learn what is NORMAL for this PC from its real traffic, and measure real-world false alarms.

Two questions a SOC must answer before trusting a network IDS on a real machine:

1. **How many alerts would the models raise on this PC's ordinary traffic?** The public
   datasets were recorded on other networks, years ago; a model can be excellent on its test
   set and still flood a real SOC with false alarms (domain shift).
2. **Can we learn this machine's own normal behaviour?** Unsupervised anomaly detectors are
   trained on the PC's real traffic (dataset ``pc_real_flows``, deliberately UNLABELED - we
   do not claim it is benign; detectors are robust to a small share of bad flows in it). They
   flag what is unusual *for this machine*.

Protocol (time-aware, no leakage):
* fit on the first 70 % of the recording, calibrate the alert threshold on the next 15 %
  (target: ``target_alert_rate``, default 1 %), measure on the last 15 % (later traffic);
* detection is measured on attack flows the detectors never saw: CIC-IDS2017/2018 test
  attacks (per class), their "attempted" and zero-day flows, and the AEGIS lab attack flows;
* the deployed supervised network model (models/network) is also run on the real test
  flows: the share it flags is its real-world false-alarm rate on this PC.

Selection: among detectors whose real alert rate stays within 2x the target, the one with
the best mean detection over attack classes is exported to ``models/real/`` and used by the
IDPS for flows of the real-traffic sensor.

    python -m aegis.ml.realbaseline [--profile standard] [--target 0.01]
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import numpy as np

from aegis.config import resolve_path
from aegis.features.flow_schema import FLOW_FEATURES, SENTINEL_FEATURES

LOWER = np.array([-np.inf if f in SENTINEL_FEATURES else 0.0 for f in FLOW_FEATURES], dtype=np.float32)


def _clean(X: np.ndarray) -> np.ndarray:
    X = np.nan_to_num(np.asarray(X, dtype=np.float32), nan=0.0, posinf=0.0, neginf=0.0)
    return np.maximum(X, LOWER)


def _sample(X: np.ndarray, n: int, seed: int) -> np.ndarray:
    if len(X) <= n:
        return X
    idx = np.random.default_rng(seed).choice(len(X), n, replace=False)
    return X[np.sort(idx)]


def _attack_sets(names: tuple[str, ...], per_class: int, seed: int) -> dict[str, np.ndarray]:
    """{'<dataset>/<split>/<class>': X} for attack rows of other datasets (never seen by the detectors)."""
    from aegis.datasets.base import list_prepared
    from aegis.ml.data import load_dataset_arrays

    out: dict[str, np.ndarray] = {}
    available = set(list_prepared())
    for name in names:
        if name not in available:
            continue
        arrays = load_dataset_arrays(name)
        if list(arrays.feature_names) != list(FLOW_FEATURES):
            continue
        for split_name, sp in arrays.splits.items():
            if name != "aegis_lab_flows" and split_name in ("train", "val"):
                continue                                   # CIC: only data never used anywhere for fitting
            labels = sp.labels
            for lab in sorted(set(labels.tolist()) - {"benign"}):
                X = sp.X[labels == lab]
                if len(X):
                    out[f"{name}/{split_name}/{lab}"] = _clean(_sample(X, per_class, seed))
    return out


def run_real_baseline(*, real: str = "pc_real_flows", attacks: tuple[str, ...] = ("cic_combined", "aegis_lab_flows"),
                      profile: str = "standard", target_alert_rate: float = 0.01, models: list[str] | None = None,
                      export: bool = True, out_dir: str | Path | None = None, seed: int = 42,
                      per_class: int = 20_000) -> dict[str, Any]:
    from aegis.ml.data import load_dataset_arrays
    from aegis.ml.evaluate import anomaly_scores, calibrate_anomaly_threshold, measure_single_latency
    from aegis.ml.export import build_artifact, compute_baseline, export_plane, load_plane, predict_proba
    from aegis.ml.zoo import ANOMALY_MODELS, ModelContext, fit_anomaly, get_spec

    t_all = time.time()
    out = resolve_path(out_dir or f"reports/ml/{real}")
    out.mkdir(parents=True, exist_ok=True)
    arrays = load_dataset_arrays(real)
    Xtr, Xva, Xte = (_clean(arrays.splits[s].X) for s in ("train", "val", "test"))
    attack_sets = _attack_sets(attacks, per_class, seed)
    print(f"[real] {real}: train {len(Xtr):,} / val {len(Xva):,} / test {len(Xte):,} real flows; "
          f"{len(attack_sets)} attack sets ({sum(len(v) for v in attack_sets.values()):,} flows)", flush=True)

    ctx = ModelContext.create(len(FLOW_FEATURES), 2, profile=profile, seed=seed, n_train=len(Xtr))
    results: list[dict[str, Any]] = []
    fitted: dict[str, Any] = {}
    for name in models or ANOMALY_MODELS:
        spec = get_spec(name)
        cap = spec.cap("train", profile)
        X_fit = _sample(Xtr, cap, seed) if cap else Xtr
        t0 = time.time()
        try:
            fit = fit_anomaly(spec, spec.default_params(profile), X_fit, Xva, ctx)
        except Exception as exc:  # noqa: BLE001 - one detector failing must not stop the study
            print(f"[real] {name}: FAILED {exc}", flush=True)
            results.append({"model": name, "display_name": spec.display_name, "error": str(exc)})
            continue
        est = fit.estimator
        s_val = anomaly_scores(est, Xva)
        cal = calibrate_anomaly_threshold(s_val, target_alert_rate)
        thr = float(cal["threshold"] if isinstance(cal, dict) else cal)
        s_test = anomaly_scores(est, Xte)
        real_rate = float(np.mean(s_test >= thr))
        det = {k: float(np.mean(anomaly_scores(est, X) >= thr)) for k, X in attack_sets.items()}
        macro = float(np.mean(list(det.values()))) if det else None
        try:
            lat = measure_single_latency(est, Xte[:500] if len(Xte) else Xtr[:500], method="score_samples", n_calls=300)
        except Exception:  # noqa: BLE001
            lat = {}
        row = {"model": name, "display_name": spec.display_name, "train_rows": int(len(X_fit)),
               "fit_seconds": round(time.time() - t0, 2), "device": fit.device, "threshold": thr,
               "val_alert_rate": float(np.mean(s_val >= thr)), "real_test_alert_rate": real_rate,
               "attack_detection": det, "attack_detection_macro": macro, "latency": lat}
        results.append(row)
        fitted[name] = (est, thr)
        print(f"[real] {spec.display_name:24s} real alert rate {real_rate:6.2%} | mean attack detection "
              f"{(macro or 0):6.2%} | {row['fit_seconds']:.1f}s on {fit.device}", flush=True)

    ok = [r for r in results if "error" not in r]
    eligible = [r for r in ok if r["real_test_alert_rate"] <= 2 * target_alert_rate] or ok
    best = max(eligible, key=lambda r: ((r["attack_detection_macro"] or 0), -r["real_test_alert_rate"])) if eligible else None

    # the deployed supervised network model, applied to this PC's real traffic
    supervised_real = None
    try:
        plane = load_plane("network", verify=True)
        sup = plane.get("supervised")
        if sup is not None and len(Xte):
            proba = predict_proba(sup, Xte)
            from aegis.ml.evaluate import attack_probability
            p_att = attack_probability(proba)
            flagged = p_att >= float(sup["threshold"])
            classes = list(sup["classes"])
            pred = np.argmax(proba[:, 1:], axis=1) + 1
            per_class_flags = {classes[c]: int(np.sum(flagged & (pred == c))) for c in range(1, len(classes))}
            supervised_real = {"model": sup.get("display_name"), "real_flows": int(len(Xte)),
                               "flagged_rate": float(flagged.mean()), "flagged_by_class": per_class_flags}
            print(f"[real] deployed network model {sup.get('display_name')}: flags {flagged.mean():.2%} of this PC's "
                  f"real flows as attacks", flush=True)
    except Exception as exc:  # noqa: BLE001
        supervised_real = {"error": str(exc)}

    summary = {"dataset": real, "profile": profile, "target_alert_rate": target_alert_rate, "results": results,
               "selected": best["model"] if best else None, "supervised_model_on_real_traffic": supervised_real,
               "attack_sets": {k: int(len(v)) for k, v in attack_sets.items()},
               "split_sizes": {"train": int(len(Xtr)), "val": int(len(Xva)), "test": int(len(Xte))},
               "seconds": round(time.time() - t_all, 1)}

    if export and best is not None:
        est, thr = fitted[best["model"]]
        spec = get_spec(best["model"])
        art = build_artifact(kind="anomaly", plane="real", name=best["model"], display_name=spec.display_name,
                             estimator=est, feature_names=FLOW_FEATURES, threshold=thr,
                             baseline=compute_baseline(Xtr, FLOW_FEATURES, seed=seed),
                             threshold_info={"method": "quantile of anomaly scores on later real traffic (val)",
                                             "target_alert_rate": target_alert_rate},
                             metrics={k: best[k] for k in ("real_test_alert_rate", "attack_detection_macro",
                                                           "val_alert_rate")},
                             dataset={"name": real, "rows": summary["split_sizes"]})
        card = {"format": "aegis-model-card/1", "plane": "real", "description":
                "Normal behaviour of THIS PC, learnt without labels from its real traffic; used for flows of the "
                "real-traffic sensor.", "anomaly": {k: v for k, v in best.items() if k != "latency"},
                "comparison": {"anomaly": [{k: v for k, v in r.items() if k not in ("attack_detection",)} for r in ok]},
                "supervised_model_on_real_traffic": supervised_real, "dataset": {"name": real}}
        summary["export"] = export_plane("real", None, art, card)

    (out / "results.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    lines = [f"# Real-traffic baseline of this PC ({real})", "",
             f"Detectors fitted on the first 70 % of the recording ({len(Xtr):,} flows), threshold calibrated on the "
             f"next 15 % for a {target_alert_rate:.0%} alert rate, measured on the last 15 % ({len(Xte):,} flows).", "",
             "| Detector | Real-traffic alert rate | Mean attack detection | Fit (s) | Device |", "|---|---|---|---|---|"]
    for r in sorted(ok, key=lambda r: -(r["attack_detection_macro"] or 0)):
        lines.append(f"| {r['display_name']}{' **(selected)**' if best and r['model'] == best['model'] else ''} | "
                     f"{r['real_test_alert_rate']:.2%} | {(r['attack_detection_macro'] or 0):.2%} | {r['fit_seconds']} | "
                     f"{r['device']} |")
    if best:
        lines += ["", f"### Detection by attack set — {best['display_name']}", "", "| Attack set | Detected |", "|---|---|"]
        for k, v in sorted(best["attack_detection"].items()):
            lines.append(f"| {k} | {v:.1%} |")
    if supervised_real and "flagged_rate" in supervised_real:
        lines += ["", "### Deployed supervised network model on this PC's real traffic", "",
                  f"{supervised_real['model']} flags **{supervised_real['flagged_rate']:.2%}** of {supervised_real['real_flows']:,} "
                  f"real flows as attacks: {supervised_real['flagged_by_class']}."]
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[real] report: {out / 'report.md'}", flush=True)
    return summary


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Learn this PC's normal traffic (unsupervised) and measure false alarms")
    ap.add_argument("--dataset", default="pc_real_flows")
    ap.add_argument("--profile", default="standard", choices=["quick", "standard", "full"])
    ap.add_argument("--target", type=float, default=0.01, help="target alert rate on real traffic")
    ap.add_argument("--models", default=None, help="comma-separated anomaly models")
    ap.add_argument("--no-export", action="store_true")
    args = ap.parse_args(argv)
    run_real_baseline(real=args.dataset, profile=args.profile, target_alert_rate=args.target,
                      models=args.models.split(",") if args.models else None, export=not args.no_export)
    return 0


if __name__ == "__main__":
    import sys

    from aegis.ml.realbaseline import main as _main      # real module name (picklable classes)
    sys.exit(_main())
