"""Dataset reports: a Markdown document + a class-distribution chart for every prepared dataset.

Section 4.3 of the cahier des charges asks to document, for every dataset:
its source and collection conditions, the number of samples and features, the
classes and their distribution, the cleaning / preprocessing steps and the
train/test separation. All of that is recorded in the dataset card
(``data/prepared/<name>/card.json``) when the dataset is prepared; this module
turns the card into ``reports/datasets/<name>.md`` (+ a PNG chart in
``reports/datasets/figures/``) that can be pasted into the project report.
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Iterable, Sequence

from aegis.config import PROJECT_ROOT
from aegis.datasets.base import PREPARED_ROOT

REPORTS_ROOT = PROJECT_ROOT / "reports" / "datasets"
# card fields that name this PC's programs / contacted servers: counted, never listed, in the reports
PRIVATE_LIST_KEYS = ("programs", "top_servers")

# Chart tokens (reference palette of the project's data-viz guidelines, light surface)
_SURFACE = "#ffffff"
_INK = "#191919"
_INK_2 = "#666666"
_GRID = "#e7e7e7"
_AXIS = "#c2c2c2"
_SERIES = "#257de0"            # one series per panel -> one hue for every bar
_SPLIT_ORDER = ("train", "val", "test", "zeroday", "evasion", "cross_test")


# ---------------------------------------------------------------------------
# Small Markdown helpers
# ---------------------------------------------------------------------------
def _esc(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _is_number(text: Any) -> bool:
    return bool(re.fullmatch(r"-?[\d,]+(?:\.\d+)?(?: \(.*\))?", str(text).strip().strip("*")))


def _table(headers: Sequence[str], rows: Iterable[Sequence[Any]], align: str | None = None) -> str:
    """Markdown table; by default numeric columns are right-aligned and text columns left-aligned."""
    rows = list(rows)
    if not rows:
        return "_(none)_\n"
    if align is None:
        align = "".join("r" if all(_is_number(r[j]) or str(r[j]) == "" for r in rows) else "l"
                        for j in range(len(headers)))
    sep = ["---:" if a == "r" else ":---" for a in align]
    lines = ["| " + " | ".join(_esc(h) for h in headers) + " |", "| " + " | ".join(sep) + " |"]
    lines += ["| " + " | ".join(_esc(c) for c in row) + " |" for row in rows]
    return "\n".join(lines) + "\n"


def _n(value: Any) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return f"{value:,}"
    if isinstance(value, float):
        if value.is_integer():
            return f"{int(value):,}"
        return f"{value:,.0f}" if abs(value) >= 100 else f"{value:,.1f}"
    return str(value)


def _compact(n: float) -> str:
    """Three significant digits with a unit: 1004197 -> 1.00M, 25745 -> 25.7K, 515 -> 515."""
    n = float(n)
    for div, unit in ((1e9, "B"), (1e6, "M"), (1e3, "K")):
        if abs(n) >= div:
            v = n / div
            digits = 0 if v >= 100 else (1 if v >= 10 else 2)
            return f"{v:.{digits}f}{unit}"
    return f"{int(n)}"


def _axis_label(n: float) -> str:
    """Axis ticks: 1, 10, 100, 1K, 10K, 100K, 1M ..."""
    n = float(n)
    for div, unit in ((1e9, "B"), (1e6, "M"), (1e3, "K")):
        if abs(n) >= div:
            return f"{n / div:g}{unit}"
    return f"{n:g}"


def _splits(card: dict) -> list[str]:
    counts = card.get("counts", {})
    present = [s for s in card.get("splits", counts.keys()) if s in counts]
    return sorted(present, key=lambda s: _SPLIT_ORDER.index(s) if s in _SPLIT_ORDER else len(_SPLIT_ORDER))


def _all_classes(card: dict, splits: Sequence[str]) -> list[str]:
    counts = card.get("counts", {})
    seen = {c for s in splits for c in counts.get(s, {})}
    ordered = list(card.get("classes", []))            # training classes first, in taxonomy order
    return ordered + sorted(seen - set(ordered))       # then the held-out (zeroday) classes


# ---------------------------------------------------------------------------
# Chart
# ---------------------------------------------------------------------------
def plot_class_distribution(card: dict, path: Path | str) -> Path:
    """Small multiples: one panel per split, one horizontal bar per class (shared log axis)."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib import font_manager
    from matplotlib.ticker import FixedLocator, FuncFormatter, NullLocator

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    splits = _splits(card)
    classes = _all_classes(card, splits)
    counts = card.get("counts", {})
    if not splits or not classes:
        raise ValueError(f"card of {card.get('name')!r} has no class counts")
    try:
        font_manager.findfont("Segoe UI", fallback_to_default=False)
        family = ["Segoe UI", "DejaVu Sans"]
    except ValueError:
        family = ["DejaVu Sans"]

    vmax = max([1] + [v for s in splits for v in counts[s].values()])
    xmax = 10 ** math.ceil(math.log10(vmax * 4))
    base = 0.5                                              # bars grow from a single baseline at x = 0.5
    row_in = 0.34
    dpi = 150
    bar_h = min(0.45, (24 / dpi) / row_in)                  # bars at most 24 px thick
    width = 1.75 + 2.55 * len(splits)
    height = 1.35 + row_in * len(classes)
    with plt.rc_context({"font.family": family, "font.size": 8.5, "axes.edgecolor": _AXIS,
                         "axes.labelcolor": _INK_2, "xtick.color": _INK_2, "ytick.color": _INK,
                         "figure.facecolor": _SURFACE, "axes.facecolor": _SURFACE}):
        fig, axes = plt.subplots(1, len(splits), figsize=(width, height), dpi=dpi, sharey=True, squeeze=False)
        axes = axes[0]
        y = list(range(len(classes)))
        for ax, split in zip(axes, splits):
            vals = [int(counts[split].get(c, 0)) for c in classes]
            total = sum(vals)
            for yi, v in zip(y, vals):
                if v > 0:
                    ax.barh(yi, v - base, left=base, height=bar_h, color=_SERIES, linewidth=0)
                    ax.text(v * 1.18, yi, _compact(v), va="center", ha="left", color=_INK_2, fontsize=7.5)
                else:
                    ax.text(base * 1.25, yi, "0", va="center", ha="left", color=_INK_2, fontsize=7.5)
            ax.set_xscale("log")
            ax.set_xlim(base, xmax)
            ticks = [10 ** k for k in range(0, int(round(math.log10(xmax))) + 1)]
            ax.xaxis.set_major_locator(FixedLocator(ticks))
            ax.xaxis.set_minor_locator(NullLocator())
            ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _pos: _axis_label(v)))
            ax.grid(axis="x", color=_GRID, linewidth=0.8, linestyle="-")
            ax.set_axisbelow(True)
            for side in ("top", "right"):
                ax.spines[side].set_visible(False)
            for side in ("left", "bottom"):
                ax.spines[side].set_color(_AXIS)
                ax.spines[side].set_linewidth(0.8)
            ax.tick_params(axis="both", length=0, pad=4)
            ax.set_title(f"{split}  ({total:,} rows)", color=_INK, fontsize=9, loc="left", pad=6)
            ax.set_xlabel("rows (log scale)", color=_INK_2, fontsize=8)
        axes[0].set_yticks(y)
        axes[0].set_yticklabels(classes)
        axes[0].invert_yaxis()
        fig.suptitle(f"Rows per class in each split - {card.get('name', '')}", x=0.01, ha="left",
                     color=_INK, fontsize=10.5, fontweight="bold")
        fig.text(0.01, 1 - 0.42 / height, "After cleaning; logarithmic axis: each grid line is 10x the previous one.",
                 ha="left", va="top", color=_INK_2, fontsize=8)
        fig.tight_layout(rect=(0, 0, 1, 1 - 0.55 / height))
        fig.savefig(path, dpi=dpi, facecolor=_SURFACE)
        plt.close(fig)
    return path


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------
def _provenance_rows(prov: Any) -> list[list[Any]]:
    """Rows (file, bytes, SHA-256, URL) of a provenance entry.

    Handles the three shapes used by the cards: a MANIFEST entry (``files`` = list
    of dicts), a lab capture (``files`` = list of names, no checksum -> no row) and
    a combined dataset (one MANIFEST entry per part).
    """
    if not isinstance(prov, dict):
        return []
    if "files" not in prov and prov and all(isinstance(v, dict) for v in prov.values()):
        return [row for part in prov.values() for row in _provenance_rows(part)]
    rows = []
    for f in prov.get("files", []):
        if isinstance(f, dict):
            rows.append([f.get("path") or f.get("url"), _n(f.get("bytes")), f.get("sha256", ""), f.get("url", "")])
    return rows


def _cleaning_section(card: dict) -> str:
    steps = card.get("cleaning", [])
    rows = []
    for i, s in enumerate(steps, 1):
        rows.append([i, s.get("step"), s.get("description"), _n(s.get("rows_removed")),
                     _n(s.get("cells_changed")), _n(s.get("rows_after"))])
    out = _table(["#", "step", "what and why", "rows removed", "values changed", "rows after"], rows,
                 align="rllrrr")
    details = []
    for i, s in enumerate(steps, 1):
        bits = []
        if s.get("per_class"):
            bits.append("per class: " + ", ".join(f"{k} {v:,}" for k, v in s["per_class"].items()))
        d = s.get("details")
        if d:
            text = json.dumps(d, ensure_ascii=False, default=str)
            if len(text) > 900:
                text = text[:900] + " ...}"
            bits.append(f"details: `{text}`")
        if bits:
            details.append(f"- **{i}. {s.get('step')}** - " + "; ".join(bits))
    if details:
        out += "\n" + "\n".join(details) + "\n"
    return out


def _distribution_section(card: dict) -> str:
    splits = _splits(card)
    classes = _all_classes(card, splits)
    counts = card.get("counts", {})
    totals = {s: sum(counts[s].values()) for s in splits}
    rows = []
    for c in classes:
        row = [c + ("" if c in card.get("classes", []) else " *")]
        for s in splits:
            v = counts[s].get(c, 0)
            row.append(f"{v:,} ({100 * v / totals[s]:.2f} %)" if totals[s] and v else "0")
        row.append(f"{sum(counts[s].get(c, 0) for s in _counted_splits(card, splits)):,}")
        rows.append(row)
    grand = sum(totals[s] for s in _counted_splits(card, splits))
    rows.append(["**total**"] + [f"**{totals[s]:,}**" for s in splits] + [f"**{grand:,}**"])
    out = _table(["class"] + splits + ["all splits"], rows)
    if _split_info(card).get("zeroday_is_subset_of_test"):
        out += "\n'all splits' does not count `zeroday` again: it is a subset of `test`.\n"
    if any(c not in card.get("classes", []) for c in classes):
        out += "\n\\* not a training class (only in the extra evaluation splits).\n"
    return out


def _label_section(card: dict) -> str:
    lm = card.get("label_mapping", {})
    out = ""
    if lm.get("rules"):
        out += "Harmonisation rules (first match wins, case-insensitive, applied after removing ' - Attempted'):\n\n"
        out += _table(["pattern", "class", "original labels covered"],
                      [[f"`{r['pattern']}`", r["class"], r.get("examples", "")] for r in lm["rules"]], align="lll")
        if lm.get("attempted_rule"):
            out += f"\nAttempted attacks: {lm['attempted_rule']}.\n"
    if lm.get("table"):
        by_cat: dict[str, list[str]] = {}
        for name, cat in lm["table"].items():
            by_cat.setdefault(cat, []).append(name)
        cats = lm.get("categories", {})
        out += _table(["class", "meaning", "attack names"],
                      [[c, cats.get(c, ""), ", ".join(sorted(v))] for c, v in by_cat.items()], align="lll")
        if lm.get("note"):
            out += f"\nNote: {lm['note']}\n"
    if lm.get("rule"):
        out += f"Rule: {lm['rule']}.\n"
    if lm.get("family_to_class"):
        out += "\n" + _table(["lab family", "class"], sorted(lm["family_to_class"].items()), align="ll")
    obs = lm.get("observed")
    if obs:
        keys = [k for k in obs[0].keys()]
        out += "\nOriginal labels found in the data:\n\n" + _table(keys, [[_n(o.get(k)) for k in keys] for o in obs])
    return out or "_(no mapping recorded)_\n"


def _split_section(card: dict) -> str:
    sp = _split_info(card)
    out = f"Method: {sp.get('method', 'see card')}.\n"
    fr = sp.get("fractions")
    if fr:
        out += "\nTarget fractions: " + ", ".join(f"{k} {100 * v:.0f} %" for k, v in fr.items()) + ".\n"
    why = sp.get("why") or ("rows that are near-duplicates of each other (same attack burst, same campaign, same "
                            "session) must never be split between training and test, otherwise the test score "
                            "measures memorisation instead of detection. Every row has a `group`; a group never "
                            "spans two splits.")
    out += f"\nWhy: {why}\n"
    if sp.get("zeroday_is_subset_of_test"):
        out += "\nThe `zeroday` split is a subset of `test` (same rows), so it is not counted twice in totals.\n"
    cps = sp.get("cut_points")
    if cps:
        out += "\nTemporal cut points per (file, original label):\n\n"
        out += _table(["file", "original label", "class", "rows", "train", "val", "test", "train until", "val until"],
                      [[c["file"], c["label_raw"], c["label"], _n(c["rows"]), _n(c.get("train")), _n(c.get("val")),
                        _n(c.get("test")), c.get("train_until") or "", c.get("val_until") or ""] for c in cps],
                      align="lllrrrrll")
    for key, what in (("campaigns_per_split", "campaigns"), ("groups_per_split", "client IPs")):
        table = card.get(key)
        if table:
            splits = sorted({s for v in table.values() for s in v},
                            key=lambda s: _SPLIT_ORDER.index(s) if s in _SPLIT_ORDER else 99)
            out += f"\nDistinct groups ({what}) per class and split:\n\n"
            out += _table(["class"] + splits, [[c] + [_n(v.get(s, 0)) for s in splits] for c, v in sorted(table.items())])
    if card.get("zeroday_classes"):
        out += "\nClasses held out in `zeroday` (never trained on): " + ", ".join(card["zeroday_classes"]) + ".\n"
    if card.get("zeroday_attack_names"):
        out += ("\nAttack names in `zeroday` (absent from training, but of known categories): "
                + ", ".join(f"{k} ({v:,})" for k, v in card["zeroday_attack_names"].items()) + ".\n")
    return out


def _split_info(card: dict) -> dict:
    """The card's split description as a dict (older cards store only the method as a string)."""
    sp = card.get("split") or {}
    return sp if isinstance(sp, dict) else {"method": str(sp)}


def _counted_splits(card: dict, splits: Sequence[str]) -> list[str]:
    """Splits whose rows are distinct (a zeroday split that is a subset of test is not counted twice)."""
    if _split_info(card).get("zeroday_is_subset_of_test"):
        return [s for s in splits if s != "zeroday"]
    return list(splits)


def _extra_section(card: dict) -> str:
    out = []
    src = card.get("source")
    files = src.get("files") if isinstance(src, dict) else None
    if files and isinstance(files, list) and isinstance(files[0], dict) and "rows" in files[0]:
        keys = [k for k in files[0].keys()]
        out.append("Source files:\n\n" + _table(keys, [[_n(f.get(k)) for k in keys] for f in files]))
    if card.get("ip_stats"):
        rows = [[c, _n(v.get("distinct_src_ips")), _n(v.get("distinct_dst_ips")),
                 ", ".join(f"{t['ip']} ({100 * t['share']:.1f} %)" for t in v.get("top_src_ips", []))]
                for c, v in card["ip_stats"].items()]
        out.append("IP addresses per class (NOT used as features; shows why they would be a shortcut):\n\n"
                   + _table(["class", "source IPs", "destination IPs", "top source IPs"], rows, align="lrrl"))
    if card.get("dst_port_stats"):
        rows = [[c, _n(v.get("distinct_ports")),
                 ", ".join(f"{t['port']} ({100 * t['share']:.1f} %)" for t in v.get("top_ports", []))]
                for c, v in card["dst_port_stats"].items()]
        out.append("Destination ports per class ('Dst Port' IS a feature: a class bound to one port invites a "
                   "port shortcut):\n\n" + _table(["class", "distinct ports", "top ports"], rows, align="lrl"))
    if card.get("difficulty"):
        rows = [[k, v.get("mean"), _n(v.get("below_21")),
                 ", ".join(f"{c} {m}" for c, m in v.get("per_class_mean", {}).items())]
                for k, v in card["difficulty"].items()]
        out.append("Difficulty level (number of 21 reference classifiers that got the record right; not a feature):\n\n"
                   + _table(["file", "mean", "records < 21", "mean per class"], rows, align="lrrl"))
    if card.get("duplicates"):
        d = card["duplicates"]
        out.append(f"Duplicates: {d.get('duplicate_rows', 0):,} rows repeat an earlier (features, label) row; "
                   f"{d.get('conflicting_vectors', 0):,} feature vectors occur with different labels. "
                   f"{d.get('note', '')}")
    for key, title in (("capture_period", "Capture period"), ("source_ips", "Source IPs"),
                       ("variants_per_class", "Variants per class"), ("status_codes_per_class", "HTTP status codes per class"),
                       ("families_per_class", "Lab families per class"), ("caps", "Caps"),
                       ("protocols", "Flows per protocol"), ("programs", "Local programs"),
                       ("top_servers", "Server names"), ("privacy", "Privacy"),
                       ("timing", "Preparation time (s)"), ("memory", "Peak RAM (MB)")):
        if card.get(key):
            value = card[key]
            if key in PRIVATE_LIST_KEYS:
                # names of this PC's programs and of the servers it contacts are private: the card keeps them
                # (git-ignored data/prepared/), the report, which may be published, only counts them
                n = len(value) if hasattr(value, "__len__") else "?"
                out.append(f"{title}: {n} distinct in the top list (names kept private, see the local card)")
                continue
            if key == "caps" and isinstance(value, dict):
                value = {k: v for k, v in value.items() if k != "per_class"}
            out.append(f"{title}: `{json.dumps(value, default=str)}`")
    if card.get("notes"):
        out.append("Notes:\n\n" + "\n".join(f"- {n}" for n in card["notes"]))
    return "\n\n".join(out) + "\n" if out else "_(none)_\n"


def render_report(card: dict, figure_rel: str | None) -> str:
    """Markdown text of the report for one dataset card."""
    name = card.get("name", "?")
    splits = _splits(card)
    totals = {s: sum(card["counts"][s].values()) for s in splits}
    descs = card.get("feature_descriptions", {})
    prov = card.get("provenance", {})
    lines = [f"# Dataset report - {card.get('title', name)} (`{name}`)", ""]
    lines.append(f"_Generated by `python -m aegis.datasets report {name}` from `data/prepared/{name}/card.json`._")
    lines += ["", card.get("description", ""), ""]
    lines.append("## 1. Summary\n")
    distinct = sum(totals[s] for s in _counted_splits(card, splits))
    summary = [
        ["plane", card.get("plane")],
        ["samples (distinct rows)", f"{distinct:,}"],
        ["samples per split", ", ".join(f"{s} {n:,}" for s, n in totals.items())
         + (" (zeroday is a subset of test)" if _split_info(card).get("zeroday_is_subset_of_test") else "")],
        ["raw records in the source", _n(card.get("rows_raw"))],
        ["features", _n(len(card.get("feature_names", [])))],
        ["training classes", ", ".join(card.get("classes", []))],
        ["zero-day classes (held out)", ", ".join(card.get("zeroday_classes", [])) or "-"],
    ]
    if card.get("zeroday_attack_names"):
        summary.append(["zero-day attack names (absent from training)", ", ".join(card["zeroday_attack_names"])])
    summary += [["prepared on", card.get("created_at", "")], ["random seed", _n(card.get("seed"))]]
    lines.append(_table(["item", "value"], summary, align="ll"))
    lines.append("## 2. Source and provenance\n")
    src = card.get("source") or {}
    if not isinstance(src, dict):                    # local recordings: a list of capture files
        files = src if isinstance(src, list) else [src]
        lines.append("- Recorded locally: " + ", ".join(f"`{Path(str(f)).name}`" for f in files))
        if card.get("capture_period_utc"):
            lines.append("- Capture period (UTC): " + " to ".join(map(str, card["capture_period_utc"])))
        src = {}
    if src.get("url"):
        lines.append(f"- Origin: <{src['url']}>")
    if src.get("mirror"):
        lines.append(f"- Mirror used for the download: <{src['mirror']}>")
    if isinstance(prov, dict) and prov.get("downloaded_at"):
        lines.append(f"- Downloaded at: {prov['downloaded_at']} (`data/public/MANIFEST.json`, key `{prov.get('manifest_key')}`)")
    if isinstance(prov, dict) and prov.get("generator"):
        lines.append(f"- Generated by: {prov['generator']}")
    if card.get("parts"):
        lines.append("- Combined from the prepared datasets: " + ", ".join(card["parts"])
                     + (f" (not available: {', '.join(card['missing_parts'])})" if card.get("missing_parts") else ""))
    if card.get("license"):
        lines.append(f"- License / terms: {card['license']}")
    lines.append("")
    prov_rows = _provenance_rows(prov)
    if prov_rows:
        lines.append(_table(["file", "bytes", "SHA-256", "URL"], prov_rows, align="lrll"))
    elif isinstance(prov, dict) and prov.get("files"):
        lines.append("Files: " + ", ".join(map(str, prov["files"])) + "\n")
    if card.get("citation"):
        lines.append("References:\n")
        lines += [f"- {c}" for c in card["citation"]]
        lines.append("")
    lines.append("## 3. Collection conditions\n")
    lines.append((card.get("collection") or "_(not documented)_") + "\n")
    lines.append("## 4. Classes and label mapping\n")
    lines.append(_label_section(card))
    lines.append("## 5. Cleaning and preprocessing\n")
    lines.append("Every step below was applied in this order; counts are exact.\n")
    lines.append(_cleaning_section(card))
    lines.append("## 6. Train / validation / test separation\n")
    lines.append(_split_section(card))
    lines.append("## 7. Class distribution per split\n")
    lines.append(_distribution_section(card))
    if figure_rel:
        lines.append(f"\n![Rows per class and split]({figure_rel})\n")
    lines.append("## 8. Features\n")
    lines.append(f"{len(card.get('feature_names', []))} features, all stored as float32, in this order "
                 "(the same order is used everywhere: training, evaluation and live detection).\n")
    lines.append(_table(["#", "feature", "meaning"],
                        [[i, f"`{f}`", descs.get(f, "")] for i, f in enumerate(card.get("feature_names", []), 1)],
                        align="rll"))
    lines.append("## 9. Additional statistics\n")
    lines.append(_extra_section(card))
    return "\n".join(lines)


def write_dataset_report(
    name: str,
    *,
    root: Path | str = PREPARED_ROOT,
    out_dir: Path | str = REPORTS_ROOT,
    with_figure: bool = True,
) -> Path:
    """Write ``reports/datasets/<name>.md`` (+ ``figures/<name>_classes.png``). Returns the Markdown path."""
    card_path = Path(root) / name / "card.json"
    if not card_path.exists():
        raise FileNotFoundError(f"{card_path} not found: prepare the dataset first")
    card = json.loads(card_path.read_text(encoding="utf-8"))
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    figure_rel = None
    if with_figure and card.get("counts"):
        plot_class_distribution(card, out_dir / "figures" / f"{name}_classes.png")
        figure_rel = f"figures/{name}_classes.png"
    md_path = out_dir / f"{name}.md"
    md_path.write_text(render_report(card, figure_rel), encoding="utf-8")
    return md_path
