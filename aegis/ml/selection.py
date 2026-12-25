"""Cyber-aware model selection.

The cahier des charges warns that *the most accurate model is not necessarily
the best security model*. An IDPS model must also:

* keep false positives rare - every false positive is an alert a SOC analyst
  must triage, and in IPS mode a legitimate user who gets blocked;
* decide fast - the IPS sits inline: every request waits for the verdict.

Supervised selection = constrained optimisation on the VALIDATION split (the test
split is only used to report the chosen model's performance: choosing on test would
make the reported score optimistic):

1. hard constraints: binary FPR <= ``max_fpr`` (default 1 %) and p99 single-sample
   CPU latency <= ``max_latency_ms`` (default 5 ms);
2. among the models meeting both: highest **macro-F1 over attack classes**
   (finds every attack family, not only the frequent ones);
3. tie-breakers: higher detection rate, then lower latency;
4. if no model meets the constraints, the best macro-F1 is selected anyway and
   the result is *flagged* so the report and the SOC dashboard show it.

Rows without validation metrics (older results) fall back to their test metrics; the
justification says which split was used.

A weighted score table (detection rate, 1-FPR, macro-F1, latency) is also
produced for the report: it shows the trade-offs at a glance but does not drive
the choice (weights are always somewhat arbitrary; constraints are explicit).

Anomaly selection: highest detection rate on the zero-day split (attack families
never seen in training) - or on test attacks when there is no zero-day split -
at the threshold calibrated on benign validation traffic; tie-breakers: lower
test FPR, then latency. Detectors whose test FPR drifted above ``max_fpr``
(calibration did not transfer) are excluded unless none is left.
"""
from __future__ import annotations

import math
from typing import Any

DEFAULT_WEIGHTS = {"detection_rate": 0.35, "one_minus_fpr": 0.25, "macro_f1_attacks": 0.30, "latency": 0.10}


def _num(value: Any) -> float | None:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    return v if math.isfinite(v) else None


def _fmt_pct(v: float | None) -> str:
    return "n/a" if v is None else f"{100 * v:.2f} %"


def _fmt_ms(v: float | None) -> str:
    return "n/a" if v is None else f"{v:.3f} ms"


def _sel(row: dict[str, Any], metric: str) -> float | None:
    """Selection metric: the validation value when the row has one, else the test value."""
    v = _num(row.get(f"val_{metric}"))
    return v if v is not None else _num(row.get(metric))


def _uses_val(rows: list[dict[str, Any]]) -> bool:
    return bool(rows) and all(_num(r.get("val_macro_f1_attacks")) is not None for r in rows)


def check_constraints(row: dict[str, Any], max_fpr: float, max_latency_ms: float) -> list[str]:
    """Return the list of violated constraints (empty = eligible)."""
    reasons = []
    fpr = _sel(row, "fpr")
    lat = _num(row.get("latency_p99_ms"))
    split = "val" if _num(row.get("val_fpr")) is not None else "test"
    if fpr is None:
        reasons.append("FPR unknown")
    elif fpr > max_fpr:
        reasons.append(f"{split} FPR {_fmt_pct(fpr)} > {_fmt_pct(max_fpr)}")
    if lat is None:
        reasons.append("latency unknown")
    elif lat > max_latency_ms:
        reasons.append(f"p99 latency {_fmt_ms(lat)} > {max_latency_ms:g} ms")
    return reasons


def _rank_key(row: dict[str, Any]) -> tuple[float, float, float]:
    lat = _num(row.get("latency_p99_ms"))
    return (_sel(row, "macro_f1_attacks") or 0.0, _sel(row, "detection_rate") or 0.0,
            -(lat if lat is not None else math.inf))


def select_supervised(rows: list[dict[str, Any]], max_fpr: float = 0.01, max_latency_ms: float = 5.0) -> dict[str, Any]:
    """Pick the deployable supervised model from flat result rows.

    Each row needs: ``name``, ``status`` ("ok"), ``macro_f1_attacks``, ``detection_rate``,
    ``fpr`` (TEST, reported) and ``latency_p99_ms``; the selection itself uses
    ``val_macro_f1_attacks``, ``val_detection_rate`` and ``val_fpr`` when every row has them.
    ``display_name`` is optional.
    """
    candidates = [r for r in rows if r.get("status", "ok") == "ok" and _sel(r, "macro_f1_attacks") is not None]
    split = "validation" if _uses_val(candidates) else "test"
    result: dict[str, Any] = {"constraints": {"max_fpr": max_fpr, "max_latency_ms": max_latency_ms},
                              "selection_split": split,
                              "selected": None, "constraints_met": False, "flagged": True, "ranking": [],
                              "justification": "no successfully trained supervised model"}
    if not candidates:
        return result
    ranking = []
    for r in sorted(candidates, key=_rank_key, reverse=True):
        reasons = check_constraints(r, max_fpr, max_latency_ms)
        ranking.append({"name": r["name"], "display_name": r.get("display_name", r["name"]),
                        "eligible": not reasons, "violations": reasons,
                        "sel_macro_f1_attacks": _sel(r, "macro_f1_attacks"), "sel_fpr": _sel(r, "fpr"),
                        "macro_f1_attacks": _num(r.get("macro_f1_attacks")),
                        "detection_rate": _num(r.get("detection_rate")), "fpr": _num(r.get("fpr")),
                        "latency_p99_ms": _num(r.get("latency_p99_ms"))})
    for i, item in enumerate(ranking, 1):
        item["rank_by_macro_f1"] = i
    eligible = [item for item in ranking if item["eligible"]]
    best_overall = ranking[0]
    if eligible:
        best = eligible[0]
        text = (f"{best['display_name']} selected on the {split} split: it meets both hard constraints "
                f"({split} FPR {_fmt_pct(best['sel_fpr'])} <= {_fmt_pct(max_fpr)}, p99 single-sample CPU latency "
                f"{_fmt_ms(best['latency_p99_ms'])} <= {max_latency_ms:g} ms) and has the best {split} macro-F1 over "
                f"attack classes ({best['sel_macro_f1_attacks']:.4f}) among {len(eligible)} eligible model(s)")
        tied = [item["display_name"] for item in eligible[1:]
                if abs((item["sel_macro_f1_attacks"] or 0) - (best["sel_macro_f1_attacks"] or 0)) < 1e-12]
        if tied:
            text += f"; tie with {' and '.join(tied)} broken by detection rate then latency"
            result["tied_with"] = [item["name"] for item in eligible[1:]
                                   if item["display_name"] in tied]
        text += "."
        if split == "validation":
            text += (f" Reported on the untouched test split: macro-F1 {best['macro_f1_attacks']:.4f}, "
                     f"FPR {_fmt_pct(best['fpr'])}.")
        if best_overall["name"] != best["name"]:
            text += (f" The highest macro-F1 overall ({best_overall['display_name']}, "
                     f"{best_overall['sel_macro_f1_attacks']:.4f}) was rejected: {'; '.join(best_overall['violations'])}"
                     " - the most accurate model is not necessarily the best security model.")
        result.update(selected=best["name"], constraints_met=True, flagged=False)
    else:
        best = best_overall
        text = (f"No model meets the constraints (FPR <= {_fmt_pct(max_fpr)}, p99 latency <= {max_latency_ms:g} ms). "
                f"{best['display_name']} selected for its {split} macro-F1 over attack classes "
                f"({best['sel_macro_f1_attacks']:.4f}) but FLAGGED: {'; '.join(best['violations'])}.")
        result.update(selected=best["name"], constraints_met=False, flagged=True)
    result["justification"] = text
    result["ranking"] = ranking
    result["selected_metrics"] = best
    return result


def weighted_scores(rows: list[dict[str, Any]], weights: dict[str, float] | None = None) -> list[dict[str, Any]]:
    """Weighted multi-criteria score of each model (min-max normalised criteria, higher = better).

    Criteria: detection rate, 1 - FPR, macro-F1 over attacks, latency (log scale, lower is better).
    Each criterion is rescaled to [0, 1] across the compared models, then combined with
    ``weights`` (default :data:`DEFAULT_WEIGHTS`).
    """
    weights = dict(weights or DEFAULT_WEIGHTS)
    ok = [r for r in rows if r.get("status", "ok") == "ok" and _num(r.get("macro_f1_attacks")) is not None]
    if not ok:
        return []
    raw: dict[str, list[float | None]] = {
        "detection_rate": [_num(r.get("detection_rate")) for r in ok],
        "one_minus_fpr": [None if _num(r.get("fpr")) is None else 1.0 - _num(r.get("fpr")) for r in ok],
        "macro_f1_attacks": [_num(r.get("macro_f1_attacks")) for r in ok],
        "latency": [None if not _num(r.get("latency_p99_ms")) else -math.log10(max(_num(r.get("latency_p99_ms")), 1e-6))
                    for r in ok],
    }
    norm: dict[str, list[float]] = {}
    for key, values in raw.items():
        present = [v for v in values if v is not None]
        lo, hi = (min(present), max(present)) if present else (0.0, 0.0)
        norm[key] = [0.0 if v is None else (1.0 if hi - lo < 1e-12 else (v - lo) / (hi - lo)) for v in values]
    total_w = sum(weights.values()) or 1.0
    out = []
    for i, r in enumerate(ok):
        parts = {k: norm[k][i] for k in raw}
        score = sum(weights.get(k, 0.0) * parts[k] for k in raw) / total_w
        out.append({"name": r["name"], "display_name": r.get("display_name", r["name"]), "score": score,
                    "normalized": parts, "detection_rate": _num(r.get("detection_rate")), "fpr": _num(r.get("fpr")),
                    "macro_f1_attacks": _num(r.get("macro_f1_attacks")),
                    "latency_p99_ms": _num(r.get("latency_p99_ms"))})
    out.sort(key=lambda d: d["score"], reverse=True)
    for i, item in enumerate(out, 1):
        item["rank"] = i
    return out


def select_anomaly(rows: list[dict[str, Any]], max_fpr: float = 0.02) -> dict[str, Any]:
    """Pick the anomaly detector (see module docstring).

    Each row needs ``name``, ``status``, ``test_fpr``, ``test_detection_rate``, ``latency_p99_ms``
    and optionally ``zeroday_detection_rate``.
    """
    ok = [r for r in rows if r.get("status", "ok") == "ok"]
    result: dict[str, Any] = {"selected": None, "criterion": None, "flagged": True, "ranking": [],
                              "constraints": {"max_test_fpr": max_fpr},
                              "justification": "no successfully trained anomaly detector"}
    if not ok:
        return result
    use_zeroday = any(_num(r.get("zeroday_detection_rate")) is not None for r in ok)
    metric = "zeroday_detection_rate" if use_zeroday else "test_detection_rate"

    def key(r: dict[str, Any]) -> tuple[float, float, float]:
        lat = _num(r.get("latency_p99_ms"))
        fpr = _num(r.get("test_fpr"))
        return (_num(r.get(metric)) or 0.0, -(fpr if fpr is not None else 1.0), -(lat if lat is not None else math.inf))

    ranking = []
    for r in sorted(ok, key=key, reverse=True):
        fpr = _num(r.get("test_fpr"))
        violations = [] if fpr is not None and fpr <= max_fpr else [f"test FPR {_fmt_pct(fpr)} > {_fmt_pct(max_fpr)}"]
        ranking.append({"name": r["name"], "display_name": r.get("display_name", r["name"]),
                        "eligible": not violations, "violations": violations, metric: _num(r.get(metric)),
                        "test_detection_rate": _num(r.get("test_detection_rate")), "test_fpr": fpr,
                        "latency_p99_ms": _num(r.get("latency_p99_ms"))})
    eligible = [r for r in ranking if r["eligible"]]
    best = eligible[0] if eligible else ranking[0]
    label = "zero-day detection rate" if use_zeroday else "detection rate on test attacks (no zero-day split)"
    text = (f"{best['display_name']} selected: best {label} ({_fmt_pct(best.get(metric))}) at the threshold calibrated "
            f"on benign validation traffic (test FPR {_fmt_pct(best['test_fpr'])}).")
    if not eligible:
        text += f" FLAGGED: {'; '.join(best['violations'])}."
    result.update(selected=best["name"], criterion=metric, flagged=not eligible, ranking=ranking, justification=text,
                  selected_metrics=best)
    return result
