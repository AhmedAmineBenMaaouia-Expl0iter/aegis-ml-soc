"""Figures of the ML study (matplotlib, PNG, 150 dpi).

Figures are built with ``matplotlib.figure.Figure`` directly (no ``pyplot``):
no global state, no GUI backend, nothing to close - safe inside servers/tests.

Visual conventions (kept identical in every figure so the report reads as one system):

* categorical colours in a FIXED order (blue, orange, aqua, ...) - a colour keeps
  its meaning inside a figure; grouped bars use at most 3 slots;
* a single series is always blue; many models are compared with *small multiples*
  (one panel per model, the other models in light grey for context) instead of
  ten colours nobody can tell apart;
* magnitudes (confusion matrices) use one hue, light -> dark;
* signed changes (cross-dataset degradation) use red <-> blue around a grey zero;
* thresholds/budgets are dashed lines with a text label; hairline solid grids.
"""
from __future__ import annotations

import math
import os
from pathlib import Path
from typing import Any, Mapping, Sequence

import numpy as np

PALETTE = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
INK = "#191919"
INK2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"
CONTEXT = "#d4d4d4"          # other models in small multiples
DPI = 150

RC = {
    "font.family": "sans-serif",
    "font.sans-serif": ["Segoe UI", "DejaVu Sans", "Arial", "Liberation Sans"],
    "font.size": 9,
    "axes.edgecolor": AXIS,
    "axes.labelcolor": INK2,
    "axes.titlecolor": INK,
    "axes.titlesize": 10.5,
    "axes.labelsize": 9,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.linewidth": 0.8,
    "xtick.color": INK2,
    "ytick.color": INK2,
    "xtick.labelsize": 8.5,
    "ytick.labelsize": 8.5,
    "grid.color": GRID,
    "grid.linewidth": 0.8,
    "grid.linestyle": "-",
    "legend.frameon": False,
    "legend.fontsize": 8.5,
    "figure.facecolor": "white",
    "axes.facecolor": "white",
}


def _mpl() -> Any:
    import matplotlib

    return matplotlib


def _figure(width: float, height: float) -> Any:
    from matplotlib.figure import Figure

    return Figure(figsize=(width, height), dpi=DPI, layout="constrained")


def _save(fig: Any, path: str | os.PathLike) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=DPI, facecolor="white", bbox_inches="tight")
    return path


def _blues() -> Any:
    from matplotlib.colors import LinearSegmentedColormap

    return LinearSegmentedColormap.from_list("aegis_blues", ["#ffffff", "#cce3fd", "#84b9f3", "#338ced", "#1b64be",
                                                             "#0e3d7e"])


def _diverging() -> Any:
    from matplotlib.colors import LinearSegmentedColormap

    return LinearSegmentedColormap.from_list("aegis_div", ["#a32a2b", "#ec4647", "#efefef", "#338ced", "#0e3d7e"])


def _value_grid(ax: Any, axis: str = "x") -> None:
    ax.grid(True, axis=axis)
    ax.set_axisbelow(True)


def _label(row: Mapping[str, Any], selected: str | None) -> str:
    name = str(row.get("display_name") or row.get("name"))
    return f"{name}  (selected)" if selected and row.get("name") == selected else name


def _num(v: Any) -> float:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return float("nan")
    return f


# ---------------------------------------------------------------------------
# Dataset
# ---------------------------------------------------------------------------
def plot_class_distribution(counts: Mapping[str, Mapping[str, int]], path: str | os.PathLike,
                            title: str = "Rows per class and split") -> Path | None:
    """Horizontal grouped bars (log scale): rows of each label in each split."""
    splits = [s for s in counts if counts[s]]
    if not splits:
        return None
    labels: list[str] = []
    for s in splits:
        for lab in counts[s]:
            if lab not in labels:
                labels.append(lab)
    if "benign" in labels:
        labels.remove("benign")
        labels.insert(0, "benign")
    shown = splits[:6]
    with _mpl().rc_context(RC):
        fig = _figure(8.0, max(2.6, 0.42 * len(labels) * max(1, len(shown)) / 2 + 1.2))
        ax = fig.add_subplot()
        height = 0.8 / len(shown)
        y = np.arange(len(labels))
        for i, split in enumerate(shown):
            vals = [counts[split].get(lab, 0) for lab in labels]
            ax.barh(y + (i - (len(shown) - 1) / 2) * height, [v if v > 0 else np.nan for v in vals],
                    height=height * 0.92, color=PALETTE[i], label=split)
        ax.set_yticks(y, labels)
        ax.invert_yaxis()
        ax.set_xscale("log")
        ax.set_xlabel("rows (log scale)")
        ax.set_title(title, loc="left")
        _value_grid(ax, "x")
        ax.legend(loc="lower right", ncols=min(3, len(shown)))
        return _save(fig, path)


# ---------------------------------------------------------------------------
# Model comparison
# ---------------------------------------------------------------------------
def plot_supervised_metrics(rows: Sequence[Mapping[str, Any]], path: str | os.PathLike, selected: str | None = None,
                            max_fpr: float = 0.01) -> Path | None:
    """Left: macro-F1 (attacks), detection rate and precision per model. Right: FPR vs budget."""
    rows = [r for r in rows if r.get("status") == "ok"]
    if not rows:
        return None
    rows = sorted(rows, key=lambda r: _num(r.get("macro_f1_attacks")), reverse=False)
    names = [_label(r, selected) for r in rows]
    metrics = [("macro_f1_attacks", "macro-F1 (attack classes)"), ("detection_rate", "detection rate"),
               ("precision", "precision (attack)")]
    with _mpl().rc_context(RC):
        fig = _figure(10.5, max(3.0, 0.5 * len(rows) + 1.4))
        ax, ax2 = fig.subplots(1, 2, width_ratios=[2.2, 1], sharey=True)
        y = np.arange(len(rows))
        h = 0.8 / len(metrics)
        for i, (key, label) in enumerate(metrics):        # first legend entry = top bar of each group
            ax.barh(y + (1 - i) * h, [_num(r.get(key)) for r in rows], height=h * 0.92, color=PALETTE[i], label=label)
        lo = np.nanmin([_num(r.get(k)) for r in rows for k, _ in metrics] + [1.0])
        ax.set_xlim(max(0.0, min(0.9, math.floor(lo * 20) / 20 - 0.05)) if np.isfinite(lo) else 0.0, 1.0)
        ax.set_yticks(y, names)
        ax.set_xlabel("score on test (higher is better)")
        ax.set_title("Supervised models - detection quality on test", loc="left")
        _value_grid(ax, "x")
        ax.legend(loc="lower left", bbox_to_anchor=(0.0, 1.06), ncols=3, borderaxespad=0)
        fprs = [100 * _num(r.get("fpr")) for r in rows]
        ax2.barh(y, fprs, height=0.6, color=PALETTE[0])
        ax2.axvline(100 * max_fpr, color=INK, linestyle="--", linewidth=1)
        ax2.text(100 * max_fpr, len(rows) - 0.4, f" budget {100 * max_fpr:g} %", color=INK, fontsize=8, va="bottom")
        ax2.set_xlabel("false-positive rate on test (%)")
        ax2.set_title("False positives (lower is better)", loc="left")
        ax2.set_xlim(0, max([f for f in fprs if np.isfinite(f)] + [100 * max_fpr]) * 1.25)
        _value_grid(ax2, "x")
        return _save(fig, path)


def plot_unsupervised_metrics(rows: Sequence[Mapping[str, Any]], path: str | os.PathLike, selected: str | None = None,
                              target_fpr: float = 0.01) -> Path | None:
    """Anomaly detectors: detection rates (test attacks, zero-day) and ROC-AUC; right: test FPR."""
    rows = [r for r in rows if r.get("status") == "ok"]
    if not rows:
        return None
    rows = sorted(rows, key=lambda r: _num(r.get("zeroday_detection_rate") if r.get("zeroday_detection_rate")
                                           is not None else r.get("test_detection_rate")))
    metrics = [("test_detection_rate", "detection rate (test attacks)"),
               ("zeroday_detection_rate", "detection rate (zero-day)"), ("test_roc_auc", "ROC-AUC (test)")]
    metrics = [m for m in metrics if any(r.get(m[0]) is not None for r in rows)]
    names = [_label(r, selected) for r in rows]
    with _mpl().rc_context(RC):
        fig = _figure(10.5, max(2.8, 0.5 * len(rows) + 1.4))
        ax, ax2 = fig.subplots(1, 2, width_ratios=[2.2, 1], sharey=True)
        y = np.arange(len(rows))
        h = 0.8 / max(1, len(metrics))
        for i, (key, label) in enumerate(metrics):        # first legend entry = top bar of each group
            ax.barh(y + ((len(metrics) - 1) / 2 - i) * h, [_num(r.get(key)) for r in rows], height=h * 0.92,
                    color=PALETTE[i], label=label)
        ax.set_xlim(0, 1.0)
        ax.set_yticks(y, names)
        ax.set_xlabel("score (higher is better)")
        ax.set_title("Anomaly detectors (trained on benign traffic only)", loc="left")
        _value_grid(ax, "x")
        ax.legend(loc="lower left", bbox_to_anchor=(0.0, 1.06), ncols=3, borderaxespad=0)
        fprs = [100 * _num(r.get("test_fpr")) for r in rows]
        ax2.barh(y, fprs, height=0.6, color=PALETTE[0])
        ax2.axvline(100 * target_fpr, color=INK, linestyle="--", linewidth=1)
        ax2.text(100 * target_fpr, len(rows) - 0.4, f" target {100 * target_fpr:g} %", color=INK, fontsize=8,
                 va="bottom")
        ax2.set_xlabel("false-positive rate on test (%)")
        ax2.set_title("False positives", loc="left")
        ax2.set_xlim(0, max([f for f in fprs if np.isfinite(f)] + [100 * target_fpr]) * 1.25)
        _value_grid(ax2, "x")
        return _save(fig, path)


def plot_dr_vs_fpr(supervised: Sequence[Mapping[str, Any]], anomaly: Sequence[Mapping[str, Any]],
                   path: str | os.PathLike, max_fpr: float = 0.01) -> Path | None:
    """Every model as a point: x = FPR (log), y = detection rate. Top-left is best."""
    pts = []
    for r in supervised:
        if r.get("status") == "ok":
            pts.append(("supervised", r.get("display_name") or r["name"], _num(r.get("fpr")), _num(r.get("detection_rate"))))
    for r in anomaly:
        if r.get("status") == "ok":
            pts.append(("anomaly", r.get("display_name") or r["name"], _num(r.get("test_fpr")),
                        _num(r.get("test_detection_rate"))))
    pts = [p for p in pts if np.isfinite(p[2]) and np.isfinite(p[3])]
    if not pts:
        return None
    floor = 1e-4
    kinds = [(k, c, m, t) for k, c, m, t in (
        ("supervised", PALETTE[0], "o", "Supervised classifiers"),
        ("anomaly", PALETTE[1], "^", "Anomaly detectors (trained on benign only)")) if any(p[0] == k for p in pts)]
    # one panel per family, each with its own scale: the two families live in different FPR ranges
    width_in, height_in = 4.6 * len(kinds) + 0.4, 4.6
    with _mpl().rc_context(RC):
        fig = _figure(width_in, height_in)
        axes = fig.subplots(1, len(kinds), squeeze=False)[0]
        for ax, (kind, color, marker, title) in zip(axes, kinds):
            sel = [p for p in pts if p[0] == kind]
            xs = np.array([max(100 * p[2], 100 * floor) for p in sel])
            ys = np.array([p[3] for p in sel])
            ax.scatter(xs, ys, s=46, color=color, marker=marker, edgecolors="white", linewidths=1.5, zorder=3)
            ax.set_xscale("log")
            x_lo = xs.min() / 2.0
            x_hi = max(xs.max(), 100 * max_fpr) * 4.0          # room on the right for the labels
            y_pad = max(0.02, 0.08 * (ys.max() - ys.min()))
            y_lo, y_hi = max(0.0, ys.min() - y_pad), ys.max() + y_pad
            ax.set_xlim(x_lo, x_hi)
            ax.set_ylim(y_lo, y_hi)
            from matplotlib.ticker import FixedLocator, FuncFormatter, NullFormatter
            ticks = [t for t in (0.01, 0.03, 0.1, 0.3, 1, 3, 10, 30, 100) if x_lo <= t <= x_hi]
            ax.xaxis.set_major_locator(FixedLocator(ticks))
            ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g}"))
            ax.xaxis.set_minor_formatter(NullFormatter())
            ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{100 * v:.0f} %" if v <= 1.0 + 1e-9 else ""))
            if (y_hi - y_lo) < 0.15:
                ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{100 * v:.1f} %" if v <= 1.0 + 1e-9 else ""))
            _place_labels(ax, [p[1] for p in sel], xs, ys, (x_lo, x_hi), (y_lo, y_hi),
                          width_in / len(kinds) * 0.8, height_in * 0.78)
            ax.axvline(100 * max_fpr, color=INK, linestyle="--", linewidth=1)
            ax.text(100 * max_fpr, y_lo, f" budget {100 * max_fpr:g} %", fontsize=8, color=INK, va="bottom")
            ax.set_xlabel(f"false-positive rate on test (%, log; 0 drawn at {100 * floor:g} %)")
            ax.set_title(title, loc="left")
            _value_grid(ax, "both")
        axes[0].set_ylabel("detection rate on test attacks")
        fig.suptitle("Detection rate vs false-positive rate (top-left is best)", x=0.01, ha="left",
                     fontsize=11, color=INK)
        return _save(fig, path)


def _place_labels(ax: Any, texts: Sequence[str], xs: np.ndarray, ys: np.ndarray, xlim: tuple[float, float],
                  ylim: tuple[float, float], axes_w_in: float, axes_h_in: float, fontsize: float = 7.5) -> None:
    """Direct labels next to scatter points, nudged vertically (greedy) so they do not overlap.

    Works in axes-fraction space (log x axis); a hairline connector is drawn when a label moved.
    """
    fx = (np.log10(xs) - np.log10(xlim[0])) / (np.log10(xlim[1]) - np.log10(xlim[0]))
    fy = (ys - ylim[0]) / max(ylim[1] - ylim[0], 1e-9)
    line_h = fontsize * 1.35 / 72 / axes_h_in
    char_w = fontsize * 0.55 / 72 / axes_w_in
    placed: list[tuple[float, float, float, float]] = []
    for i in np.argsort(-fy):
        w = char_w * len(texts[i])
        x0 = fx[i] + 0.012
        if x0 + w > 1.0:                                   # no room on the right: label on the left
            x0 = fx[i] - 0.012 - w
        best = fy[i]
        for k in range(0, 13):
            candidate = fy[i] + (k // 2 + k % 2) * line_h * (1 if k % 2 else -1)
            box = (x0, candidate - line_h / 2, x0 + w, candidate + line_h / 2)
            if all(box[2] < b[0] or box[0] > b[2] or box[3] < b[1] or box[1] > b[3] for b in placed):
                best = candidate
                break
        placed.append((x0, best - line_h / 2, x0 + w, best + line_h / 2))
        moved = abs(best - fy[i]) > 1e-9
        ax.annotate(texts[i], xy=(xs[i], ys[i]), xytext=(x0, best), textcoords="axes fraction", fontsize=fontsize,
                    color=INK, va="center", ha="left",
                    arrowprops={"arrowstyle": "-", "color": AXIS, "lw": 0.6, "shrinkA": 0, "shrinkB": 3}
                    if moved else None)


def plot_latency(rows: Sequence[Mapping[str, Any]], path: str | os.PathLike, max_latency_ms: float = 5.0) -> Path | None:
    """Left: single-sample CPU latency p50 and p99 (log). Right: batch throughput on CPU (us/sample, log)."""
    rows = [r for r in rows if r.get("status") == "ok" and np.isfinite(_num(r.get("latency_p99_ms")))]
    if not rows:
        return None
    rows = sorted(rows, key=lambda r: _num(r.get("latency_p99_ms")), reverse=True)
    names = [str(r.get("display_name") or r["name"]) for r in rows]
    with _mpl().rc_context(RC):
        fig = _figure(10.5, max(3.0, 0.42 * len(rows) + 1.4))
        ax, ax2 = fig.subplots(1, 2, width_ratios=[1.6, 1], sharey=True)
        y = np.arange(len(rows))
        ax.barh(y, [_num(r.get("latency_p99_ms")) for r in rows], height=0.6, color=PALETTE[0], label="p99")
        ax.scatter([_num(r.get("latency_p50_ms")) for r in rows], y, color=PALETTE[1], s=30, zorder=3,
                   edgecolors="white", linewidths=1.2, label="p50 (median)")
        ax.axvline(max_latency_ms, color=INK, linestyle="--", linewidth=1)
        ax.text(max_latency_ms, len(rows) - 0.4, f" budget {max_latency_ms:g} ms", fontsize=8, color=INK,
                va="bottom")
        ax.set_xscale("log")
        ax.set_yticks(y, names)
        ax.set_xlabel("one-row prediction time on CPU, 1 thread (ms, log)")
        ax.set_title("Detection time per request (as deployed in the IDPS)", loc="left")
        _value_grid(ax, "x")
        ax.legend(loc="lower left", bbox_to_anchor=(0.0, 1.06), ncols=2, borderaxespad=0)
        thr = [_num(r.get("throughput_cpu_us")) for r in rows]
        ax2.barh(y, thr, height=0.6, color=PALETTE[0])
        ax2.set_xscale("log")
        ax2.set_xlabel("batch scoring on CPU (us per sample, log)")
        ax2.set_title("Batch throughput", loc="left")
        _value_grid(ax2, "x")
        return _save(fig, path)


# ---------------------------------------------------------------------------
# Confusion matrices
# ---------------------------------------------------------------------------
def _normalise_rows(cm: np.ndarray) -> np.ndarray:
    sums = cm.sum(axis=1, keepdims=True)
    with np.errstate(invalid="ignore", divide="ignore"):
        return np.where(sums > 0, cm / np.maximum(sums, 1), np.nan)


def plot_confusion(cm: Sequence[Sequence[int]], classes: Sequence[str], path: str | os.PathLike,
                   title: str = "Confusion matrix") -> Path | None:
    """Row-normalised confusion matrix (each row = 100 % of a true class) with percentages and counts."""
    cm = np.asarray(cm, dtype=np.float64)
    if cm.size == 0:
        return None
    norm = _normalise_rows(cm)
    k = len(classes)
    with _mpl().rc_context(RC):
        size = max(4.5, 0.75 * k + 2.2)
        fig = _figure(size + 1.2, size)
        ax = fig.add_subplot()
        im = ax.imshow(np.nan_to_num(norm), cmap=_blues(), vmin=0, vmax=1)
        for i in range(k):
            for j in range(k):
                if cm[i, j] == 0 and i != j:
                    continue
                value = norm[i, j]
                if not np.isfinite(value):
                    continue
                color = "white" if value > 0.55 else INK
                ax.text(j, i, f"{100 * value:.1f}%\n{int(cm[i, j]):,}", ha="center", va="center", fontsize=7,
                        color=color)
        ax.set_xticks(range(k), classes, rotation=35, ha="right")
        ax.set_yticks(range(k), classes)
        ax.set_xlabel("predicted class")
        ax.set_ylabel("true class")
        ax.set_title(title, loc="left")
        for spine in ax.spines.values():
            spine.set_visible(False)
        cb = fig.colorbar(im, ax=ax, shrink=0.8)
        cb.set_label("share of the true class (recall per row)")
        cb.outline.set_visible(False)
        return _save(fig, path)


def plot_confusion_grid(matrices: Mapping[str, tuple[str, Sequence[Sequence[int]]]], classes: Sequence[str],
                        path: str | os.PathLike) -> Path | None:
    """Small multiples: the row-normalised confusion matrix of every supervised model."""
    items = [(name, disp, np.asarray(cm, dtype=np.float64)) for name, (disp, cm) in matrices.items()
             if cm is not None and len(cm)]
    if not items:
        return None
    n = len(items)
    cols = min(4, n)
    rows = math.ceil(n / cols)
    k = len(classes)
    with _mpl().rc_context(RC):
        fig = _figure(3.1 * cols + 0.8, 3.0 * rows + 0.4)
        axes = np.atleast_1d(fig.subplots(rows, cols, squeeze=False)).ravel()
        im = None
        for ax, (name, disp, cm) in zip(axes, items):
            im = ax.imshow(np.nan_to_num(_normalise_rows(cm)), cmap=_blues(), vmin=0, vmax=1)
            ax.set_title(disp, loc="left", fontsize=9.5)
            ax.set_xticks(range(k), classes if k <= 10 else [], rotation=60, ha="right", fontsize=6.5)
            ax.set_yticks(range(k), classes if k <= 10 else [], fontsize=6.5)
            for spine in ax.spines.values():
                spine.set_visible(False)
        for ax in axes[n:]:
            ax.set_visible(False)
        if im is not None:
            cb = fig.colorbar(im, ax=list(axes[:n]), shrink=0.6)
            cb.set_label("share of the true class")
            cb.outline.set_visible(False)
        fig.suptitle("Confusion matrices of all supervised models (rows = true class, columns = predicted)",
                     x=0.01, ha="left", fontsize=10.5, color=INK)
        return _save(fig, path)


# ---------------------------------------------------------------------------
# Curves
# ---------------------------------------------------------------------------
def plot_curves(curves: Mapping[str, Mapping[str, Any]], kind: str, path: str | os.PathLike,
                title: str | None = None, fpr_budget: float | None = 0.01) -> Path | None:
    """ROC (``kind="roc"``) or precision-recall (``"pr"``) curves as small multiples.

    ``curves``: ``{name: {"display": str, "curves": output of evaluate.binary_curves, "auc": float}}``.
    Each panel highlights one model (blue) over all the others (grey context).
    ROC uses a log FPR axis: an IDS only operates at very low false-positive rates.
    """
    items = [(n, c) for n, c in curves.items() if c.get("curves")]
    if not items:
        return None
    n = len(items)
    cols = min(4, n)
    rows = math.ceil(n / cols)
    floor = 1e-5

    def xy(c: Mapping[str, Any]) -> tuple[np.ndarray, np.ndarray]:
        cv = c["curves"]
        if kind == "roc":
            return np.maximum(np.asarray(cv["fpr"], dtype=float), floor), np.asarray(cv["tpr"], dtype=float)
        return np.asarray(cv["recall"], dtype=float), np.asarray(cv["precision"], dtype=float)

    with _mpl().rc_context(RC):
        fig = _figure(3.0 * cols + 0.4, 2.7 * rows + 0.6)
        axes = np.atleast_1d(fig.subplots(rows, cols, squeeze=False, sharex=True, sharey=True)).ravel()
        for ax, (name, item) in zip(axes, items):
            for other, oc in items:
                if other != name:
                    ox, oy = xy(oc)
                    ax.plot(ox, oy, color=CONTEXT, linewidth=0.9, zorder=1)
            x, yv = xy(item)
            ax.plot(x, yv, color=PALETTE[0], linewidth=2, zorder=3)
            auc = item.get("auc")
            label = "ROC-AUC" if kind == "roc" else "PR-AUC"
            ax.set_title(f"{item.get('display', name)}" + (f"  ({label} {auc:.4f})" if auc is not None else ""),
                         loc="left", fontsize=8.5)
            if kind == "roc":
                ax.set_xscale("log")
                ax.set_xlim(floor, 1.0)
                if fpr_budget:
                    ax.axvline(fpr_budget, color=INK, linestyle="--", linewidth=0.9)
            else:
                share = item["curves"].get("attack_share")
                if share is not None:
                    ax.axhline(share, color=INK2, linestyle="--", linewidth=0.8)
            ax.set_ylim(0, 1.02)
            _value_grid(ax, "both")
        for ax in axes[n:]:
            ax.set_visible(False)
        xlabel = "false-positive rate (log)" if kind == "roc" else "recall (detection rate)"
        ylabel = "detection rate (TPR)" if kind == "roc" else "precision"
        fig.supxlabel(xlabel, fontsize=9, color=INK2)
        fig.supylabel(ylabel, fontsize=9, color=INK2)
        default_title = ("ROC curves, attack vs benign (dashed: FPR budget; grey: other models)" if kind == "roc" else
                         "Precision-recall curves, attack vs benign (dashed: share of attacks = random model)")
        fig.suptitle(title or default_title, x=0.01, ha="left", fontsize=10.5, color=INK)
        return _save(fig, path)


def plot_anomaly_histograms(hists: Mapping[str, Mapping[str, Any]], path: str | os.PathLike,
                            title: str | None = None) -> Path | None:
    """Anomaly-score distributions: benign vs known attacks vs zero-day, with the threshold.

    ``hists``: ``{name: {"display", "benign": array, "attack": array, "zeroday": array | None, "threshold": float}}``.
    """
    items = [(n, h) for n, h in hists.items() if h.get("benign") is not None and len(h["benign"])]
    if not items:
        return None
    n = len(items)
    cols = min(3, n)
    rows = math.ceil(n / cols)
    with _mpl().rc_context(RC):
        fig = _figure(4.2 * cols, 3.0 * rows + 0.6)
        axes = np.atleast_1d(fig.subplots(rows, cols, squeeze=False)).ravel()
        for ax, (name, h) in zip(axes, items):
            series = [("benign (test)", h.get("benign"), PALETTE[0]), ("known attacks (test)", h.get("attack"), PALETTE[1]),
                      ("zero-day", h.get("zeroday"), PALETTE[2])]
            values = np.concatenate([np.asarray(s, dtype=float) for _, s, _ in series if s is not None and len(s)])
            values = values[np.isfinite(values)]
            if not len(values):
                continue
            lo, hi = np.percentile(values, [0.5, 99.5])
            thr = _num(h.get("threshold"))
            if np.isfinite(thr):
                lo, hi = min(lo, thr), max(hi, thr)
            if hi <= lo:
                hi = lo + 1.0
            bins = np.linspace(lo, hi, 60)
            for label, s, color in series:
                if s is None or not len(s):
                    continue
                arr = np.asarray(s, dtype=float)
                arr = arr[(arr >= lo) & (arr <= hi)]          # drop (not clip) outliers: no fake spike at the edge
                if len(arr):
                    ax.hist(arr, bins=bins, density=True, histtype="step", linewidth=1.6, color=color, label=label)
            if np.isfinite(thr):
                ax.axvline(thr, color=INK, linestyle="--", linewidth=1)
                ax.text(thr, ax.get_ylim()[1] * 0.95, " threshold", fontsize=7.5, color=INK, va="top")
            ax.set_yscale("log")
            ax.set_title(str(h.get("display", name)), loc="left", fontsize=9.5)
            ax.set_xlabel("anomaly score (higher = more anomalous)", fontsize=8)
            _value_grid(ax, "y")
        for ax in axes[n:]:
            ax.set_visible(False)
        handles, labels = axes[0].get_legend_handles_labels()
        if handles:
            fig.legend(handles, labels, loc="outside lower center", ncols=3)
        fig.suptitle((title or "Anomaly-score distributions (density, log scale)")
                     + " - x axis limited to the 0.5-99.5 percentile range", x=0.01, ha="left", fontsize=10.5,
                     color=INK)
        return _save(fig, path)


# ---------------------------------------------------------------------------
# Explanations / training
# ---------------------------------------------------------------------------
def plot_feature_importance(top: Sequence[Mapping[str, Any]], path: str | os.PathLike,
                            title: str = "Feature importance") -> Path | None:
    """Top features as horizontal bars (error bars when a std is available)."""
    if not top:
        return None
    top = list(top)[::-1]
    names = [t["feature"] for t in top]
    vals = [_num(t["importance"]) for t in top]
    err = [_num(t.get("std")) for t in top] if any("std" in t for t in top) else None
    with _mpl().rc_context(RC):
        fig = _figure(7.5, max(2.6, 0.3 * len(top) + 1.2))
        ax = fig.add_subplot()
        ax.barh(np.arange(len(top)), vals, height=0.65, color=PALETTE[0], xerr=err,
                error_kw={"ecolor": INK2, "elinewidth": 0.8, "capsize": 2})
        ax.set_yticks(np.arange(len(top)), names)
        ax.set_xlabel("importance")
        ax.set_title(title, loc="left")
        _value_grid(ax, "x")
        return _save(fig, path)


def plot_training_curves(histories: Mapping[str, tuple[str, Sequence[Mapping[str, Any]]]],
                         path: str | os.PathLike) -> Path | None:
    """Train / validation loss per epoch of the neural networks (shows early stopping)."""
    items = [(n, d, h) for n, (d, h) in histories.items() if h]
    if not items:
        return None
    with _mpl().rc_context(RC):
        fig = _figure(4.6 * len(items), 3.2)
        axes = np.atleast_1d(fig.subplots(1, len(items), squeeze=False)).ravel()
        for ax, (name, disp, hist) in zip(axes, items):
            ep = [h["epoch"] for h in hist]
            ax.plot(ep, [h["train_loss"] for h in hist], color=PALETTE[0], linewidth=2, label="train loss")
            val = [_num(h.get("val_loss")) for h in hist]
            if any(np.isfinite(val)):
                ax.plot(ep, val, color=PALETTE[1], linewidth=2, label="validation loss")
                best = int(np.nanargmin(val))
                ax.scatter([ep[best]], [val[best]], color=PALETTE[1], s=40, zorder=3, edgecolors="white",
                           linewidths=1.5)
                ax.annotate(f"best epoch {ep[best]}", (ep[best], val[best]), textcoords="offset points",
                            xytext=(6, 8), fontsize=7.5, color=INK)
            ax.set_xlabel("epoch")
            ax.set_ylabel("loss")
            ax.set_title(disp, loc="left")
            _value_grid(ax, "y")
            ax.legend(loc="upper right")
        return _save(fig, path)


def plot_cross_heatmap(row_labels: Sequence[str], col_labels: Sequence[str], deltas: np.ndarray,
                       path: str | os.PathLike, title: str) -> Path | None:
    """Diverging heatmap of metric changes (cross-domain minus in-domain; negative = degradation)."""
    from matplotlib.colors import TwoSlopeNorm

    deltas = np.asarray(deltas, dtype=float)
    if deltas.size == 0:
        return None
    finite = deltas[np.isfinite(deltas)]
    span = max(0.05, float(np.max(np.abs(finite))) if finite.size else 0.05)
    with _mpl().rc_context(RC):
        fig = _figure(1.35 * len(col_labels) + 3.2, 0.45 * len(row_labels) + 1.8)
        ax = fig.add_subplot()
        im = ax.imshow(np.nan_to_num(deltas), cmap=_diverging(), norm=TwoSlopeNorm(vcenter=0.0, vmin=-span, vmax=span),
                       aspect="auto")
        for i in range(deltas.shape[0]):
            for j in range(deltas.shape[1]):
                v = deltas[i, j]
                if np.isfinite(v):
                    ax.text(j, i, f"{v:+.3f}", ha="center", va="center", fontsize=7.5,
                            color="white" if abs(v) > 0.6 * span else INK)
                else:
                    ax.text(j, i, "n/a", ha="center", va="center", fontsize=7.5, color=INK2)
        ax.set_xticks(range(len(col_labels)), col_labels, rotation=20, ha="right")
        ax.set_yticks(range(len(row_labels)), row_labels)
        for spine in ax.spines.values():
            spine.set_visible(False)
        cb = fig.colorbar(im, ax=ax, shrink=0.8)
        cb.set_label("change vs in-domain test (negative = worse)")
        cb.outline.set_visible(False)
        ax.set_title(title, loc="left")
        return _save(fig, path)


def plot_cross_matrix(train_names: Sequence[str], test_names: Sequence[str], values: np.ndarray,
                      path: str | os.PathLike, title: str, label: str) -> Path | None:
    """Train-dataset x test-dataset matrix of one metric (sequential blue)."""
    values = np.asarray(values, dtype=float)
    if values.size == 0:
        return None
    with _mpl().rc_context(RC):
        fig = _figure(1.6 * len(test_names) + 3.0, 0.7 * len(train_names) + 1.8)
        ax = fig.add_subplot()
        im = ax.imshow(np.nan_to_num(values), cmap=_blues(), vmin=0, vmax=1, aspect="auto")
        for i in range(values.shape[0]):
            for j in range(values.shape[1]):
                if np.isfinite(values[i, j]):
                    ax.text(j, i, f"{values[i, j]:.3f}", ha="center", va="center", fontsize=8,
                            color="white" if values[i, j] > 0.55 else INK)
        ax.set_xticks(range(len(test_names)), test_names, rotation=20, ha="right")
        ax.set_yticks(range(len(train_names)), train_names)
        ax.set_xlabel("tested on")
        ax.set_ylabel("trained on")
        for spine in ax.spines.values():
            spine.set_visible(False)
        cb = fig.colorbar(im, ax=ax, shrink=0.8)
        cb.set_label(label)
        cb.outline.set_visible(False)
        ax.set_title(title, loc="left")
        return _save(fig, path)
