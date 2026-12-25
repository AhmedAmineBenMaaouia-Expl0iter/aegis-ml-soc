"""Figures drawn specifically for the report (French labels): architecture of AEGIS.

    python rapport/make_figures.py      # -> rapport/figures/architecture.png
"""
from __future__ import annotations

from pathlib import Path

from matplotlib.figure import Figure
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

OUT = Path(__file__).resolve().parent / "figures"

INK = "#1b2430"
MUTED = "#5b6573"
BLUE = "#257de0"
ORANGE = "#f47230"
GREEN = "#00a37a"
PURPLE = "#6a4ce2"
RED = "#d64545"
FILL = {"lab": "#f3f6fa", "idps": "#eaf2fd", "soc": "#f1edfd", "net": "#fff4ec", "model": "#eaf8f3"}


def box(ax, x, y, w, h, title, lines=(), fill="#ffffff", edge=INK, title_color=INK, size=8.6, lw=1.1,
        radius=0.12, dashed=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={radius}", linewidth=lw,
                                edgecolor=edge, facecolor=fill, linestyle="--" if dashed else "-", zorder=2))
    ax.text(x + 0.12, y + h - 0.12, title, ha="left", va="top", fontsize=size, fontweight="bold",
            color=title_color, zorder=3)
    for i, line in enumerate(lines):
        ax.text(x + 0.12, y + h - 0.42 - i * 0.27, line, ha="left", va="top", fontsize=size - 1.3, color=MUTED,
                zorder=3)


def arrow(ax, a, b, color=INK, text=None, style="-|>", lw=1.3, rad=0.0, text_offset=(0, 0.12), ls="-"):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle=style, mutation_scale=11, color=color, linewidth=lw,
                                 connectionstyle=f"arc3,rad={rad}", linestyle=ls, zorder=4))
    if text:
        ax.text((a[0] + b[0]) / 2 + text_offset[0], (a[1] + b[1]) / 2 + text_offset[1], text, ha="center",
                va="bottom", fontsize=7.2, color=color, zorder=5,
                bbox={"boxstyle": "round,pad=0.15", "fc": "white", "ec": "none", "alpha": 0.9})


def architecture(path: Path) -> Path:
    fig = Figure(figsize=(12.5, 7.4), dpi=170)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 17)
    ax.set_ylim(0, 10)
    ax.axis("off")

    # ---------------------------------------------------------------- lab (left)
    box(ax, 0.2, 3.35, 3.6, 6.4, "Laboratoire (127.0.0.0/8)", fill=FILL["lab"], edge="#9aa7b8",
        size=8.6, dashed=True)
    box(ax, 0.45, 7.85, 3.1, 1.25, "Utilisateurs simulés", ["60 utilisateurs, 8 profils", "127.0.1.x – 127.0.9.x"],
        edge=GREEN, title_color=GREEN)
    box(ax, 0.45, 6.2, 3.1, 1.4, "Attaquants", ["SQLi, XSS, force brute, stuffing,", "DoS/DDoS, recon, traversée,",
                                                  "injection de commandes"], edge=RED, title_color=RED)
    box(ax, 0.45, 4.85, 3.1, 1.1, "Botnet (DDoS)", ["30 adresses 127.200.x.y"], edge=RED, title_color=RED)
    box(ax, 0.45, 3.6, 3.1, 1.0, "Scan de ports", ["→ 8 ports leurres de l'IDPS :", "leurre, alerte, bannissement"],
        edge=RED, title_color=RED)

    # ---------------------------------------------------------------- IDPS gateway (centre)
    box(ax, 4.5, 3.35, 6.2, 6.4, "Passerelle IDPS en coupure  ·  127.0.0.1:8000", fill=FILL["idps"], edge=BLUE,
        title_color=BLUE, size=9.2, lw=1.6)
    box(ax, 4.75, 8.05, 5.7, 0.95, "1. Pré-contrôle (IPS)", ["IP bannie ? débit (seau à jetons) ? compte verrouillé ?"])
    box(ax, 4.75, 6.85, 5.7, 0.95, "2. Caractéristiques (46)",
        ["30 issues de la charge utile décodée + 16 comportementales par IP (10 s / 60 s)"])
    box(ax, 4.75, 5.05, 1.8, 1.55, "Signatures", ["12 règles", "(motifs connus)"], size=8.2)
    box(ax, 6.7, 5.05, 1.85, 1.55, "Supervisé", ["SVM linéaire", "P(att.) = 1 − P(bénin)"], size=8.2)
    box(ax, 8.7, 5.05, 1.75, 1.55, "Anomalies", ["One-Class SVM", "(zero-day)"], size=8.2)
    ax.text(4.85, 4.88, "3. fusion des trois détecteurs → verdict, gravité, explication", ha="left", va="top",
            fontsize=7.4, color=MUTED)
    box(ax, 4.75, 3.55, 5.7, 0.95, "4. Décision : IDS (alerte) ou IPS (playbooks)",
        ["rejet · bannissement croissant · débit limité · verrouillage · pare-feu (simulé)"],
        edge=ORANGE, title_color=ORANGE)

    # ---------------------------------------------------------------- protected app (right of gateway)
    box(ax, 11.3, 6.6, 2.4, 1.6, "Boutique vulnérable", ["127.0.0.1:8080", "SQLi / XSS réelles,", "traversée et cmdi simulées"],
        fill="#fff", edge=INK)

    # ---------------------------------------------------------------- SOC (right)
    box(ax, 14.0, 3.35, 2.8, 6.4, "Mini-SOC  ·  127.0.0.1:8800", fill=FILL["soc"], edge=PURPLE, title_color=PURPLE,
        size=8.8, lw=1.4)
    box(ax, 14.2, 8.0, 2.4, 1.15, "Journal des événements", ["SQLite + JSONL", "alertes agrégées, actions"])
    box(ax, 14.2, 6.35, 2.4, 1.35, "Tableau de bord", ["temps réel (SSE)", "alertes, réponse, trafic,", "modèles, score"])
    box(ax, 14.2, 4.3, 2.4, 1.75, "Assistant IA local", ["compréhension du langage", "entraînée sur le PC", "+ système expert",
                                                         "→ propose, n'agit pas"])
    box(ax, 14.2, 3.55, 2.4, 0.55, "Analyste (validation)", [], size=7.8)

    # ---------------------------------------------------------------- network plane (bottom)
    box(ax, 0.2, 0.25, 10.5, 2.75, "Plan réseau (flux CICFlowMeter, 73 caractéristiques)", fill=FILL["net"],
        edge=ORANGE, title_color=ORANGE, size=8.8, lw=1.3)
    box(ax, 0.45, 0.5, 3.1, 1.95, "Capteur de flux du labo", ["Npcap, interface de bouclage", "flux bidirectionnels",
                                                              "→ modèle réseau (CIC)"])
    box(ax, 3.8, 0.5, 3.3, 1.95, "Capteur du trafic RÉEL", ["carte Wi-Fi du PC", "métadonnées seulement :", "programme, nom du serveur",
                                                            "jamais le contenu"])
    box(ax, 7.35, 0.5, 3.1, 1.95, "Profil normal du PC", ["appris sans étiquettes", "(trafic jamais présumé bénin)",
                                                          "→ écart = anomalie"])
    box(ax, 11.3, 0.25, 5.5, 2.35, "Modèles entraînés sur ce PC", fill=FILL["model"], edge=GREEN, title_color=GREEN,
        size=8.8, lw=1.3)
    for i, line in enumerate(["GPU RTX 3050 + 16 threads CPU, réglage Optuna",
                              "10 modèles supervisés, 6 détecteurs d'anomalies",
                              "sélection : FPR ≤ 1 %, latence p99 ≤ 5 ms, puis F1",
                              "vérifiés par SHA-256, chargés par la passerelle",
                              "et les capteurs"]):
        ax.text(11.45, 2.15 - i * 0.36, ("• " if i < 4 else "   ") + line, fontsize=7.6, color=MUTED, va="top")

    # ---------------------------------------------------------------- arrows
    arrow(ax, (3.55, 8.4), (4.75, 8.5), GREEN, "requêtes HTTP")
    arrow(ax, (3.55, 6.9), (4.75, 8.2), RED)
    arrow(ax, (3.55, 5.4), (4.75, 8.15), RED)
    arrow(ax, (7.6, 8.05), (7.6, 7.8))
    arrow(ax, (7.6, 6.85), (7.6, 6.6))
    arrow(ax, (9.575, 5.05), (9.575, 4.5))
    arrow(ax, (10.7, 7.4), (11.3, 7.4), GREEN)
    ax.text(11.0, 7.15, "requête\nautorisée", fontsize=6.6, color=GREEN, ha="center", va="top")
    arrow(ax, (10.7, 4.0), (14.0, 4.45), PURPLE, "alertes / actions", text_offset=(0.1, 0.1))
    arrow(ax, (10.7, 2.75), (14.0, 3.7), ORANGE, "alertes réseau", text_offset=(0.0, 0.05))
    arrow(ax, (15.4, 4.3), (15.4, 4.1), PURPLE)

    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, facecolor="white", bbox_inches="tight", pad_inches=0.05)
    return path


# ---------------------------------------------------------------------------------------------------
# Model comparison figures (French), drawn from the saved study results - no retraining
# ---------------------------------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parent.parent
STUDIES = (("aegis_lab_http", "Plan HTTP (requêtes web, aegis_lab_http)"),
           ("cic_combined", "Plan réseau (flux, CIC-IDS2017 + CSE-CIC-IDS2018)"))
NOMS = {"decision_tree": "Arbre de décision", "random_forest": "Forêt aléatoire", "extra_trees": "Extra Trees",
        "knn": "k plus proches voisins", "svm": "SVM (noyau RBF)", "linear_svm": "SVM linéaire calibré",
        "logistic_regression": "Régression logistique", "xgboost": "XGBoost", "lightgbm": "LightGBM",
        "mlp": "Perceptron multicouche", "isolation_forest": "Isolation Forest", "ocsvm": "One-Class SVM",
        "lof": "Local Outlier Factor", "kmeans": "K-Means (distance)", "dbscan": "DBSCAN (nouveauté)",
        "autoencoder": "Autoencodeur"}


def _fr(x: float, nd: int = 2) -> str:
    return f"{x:.{nd}f}".replace(".", ",")


def _results(name: str) -> dict:
    import json
    return json.loads((ROOT / "reports" / "ml" / name / "results.json").read_text(encoding="utf-8"))


def comparaison_supervisee(path: Path) -> Path:
    """Per plane: macro-F1 (test), false-positive rate (test, log) and p99 latency (log) of the 10 models,
    in the order of the validation ranking; the selected model is green, constraint violations red."""
    import numpy as np
    from matplotlib.ticker import FixedLocator, FuncFormatter

    fig = Figure(figsize=(10.2, 7.6), dpi=200)
    axes = fig.subplots(2, 3, gridspec_kw={"width_ratios": [1.5, 1, 1], "wspace": 0.14, "hspace": 0.42})
    for row, (study, title) in enumerate(STUDIES):
        res = _results(study)
        sel = res["selection"]["supervised"]
        order = [r["name"] for r in sel["ranking"]]
        rows = {r["name"]: r for r in res["supervised"] if r.get("status") == "ok"}
        names = [n for n in order if n in rows][::-1]                 # best at the top
        y = np.arange(len(names))
        chosen = sel["selected"]
        f1 = [rows[n]["macro_f1_attacks"] for n in names]
        fpr = [max(100 * rows[n]["fpr"], 1e-3) for n in names]
        lat = [rows[n]["latency_p99_ms"] for n in names]
        colors = [GREEN if n == chosen else BLUE for n in names]
        ax1, ax2, ax3 = axes[row]
        ax1.barh(y, f1, color=colors, height=0.66)
        lo = 0.80 if min(f1) < 0.95 else 0.94
        ax1.set_xlim(lo, 1.0)
        ax1.xaxis.set_major_locator(FixedLocator(np.linspace(lo, 1.0, 5 if lo == 0.80 else 4)[:-1]))
        span = 1.0 - lo
        for yi, v in zip(y, f1):
            inside = v - lo > 0.12 * span                                # short bar: label outside, dark
            ax1.text(v - 0.01 * span if inside else v + 0.01 * span, yi, _fr(v, 4), ha="right" if inside else "left",
                     va="center", fontsize=6.6, color="white" if inside else INK, fontweight="bold")
        ax1.set_yticks(y, [NOMS.get(n, n) + ("  ◀ choisi" if n == chosen else "") for n in names], fontsize=7.6)
        for lab, n in zip(ax1.get_yticklabels(), names):
            if n == chosen:
                lab.set_fontweight("bold")
                lab.set_color(GREEN)
        ax1.set_title(f"{title}\nF1 macro sur les attaques (test)", fontsize=8.6, loc="left", color=INK)
        ax1.xaxis.set_major_formatter(FuncFormatter(lambda v, _: _fr(v, 2)))
        ax2.barh(y, fpr, color=[RED if v > 1 else c for v, c in zip(fpr, colors)], height=0.66)
        ax2.set_xscale("log")
        ax2.set_xlim(1e-3, 3)
        ax2.axvline(1.0, color=INK, ls="--", lw=0.9)
        ax2.text(0.9, len(names) - 0.4, "budget 1 %", fontsize=6.8, va="bottom", ha="right", color=INK)
        ax2.set_title("Taux de faux positifs (test, %)", fontsize=8.6, loc="left", color=INK)
        ax3.barh(y, lat, color=[RED if v > 5 else c for v, c in zip(lat, colors)], height=0.66)
        ax3.set_xscale("log")
        ax3.set_xlim(0.03, 30)
        ax3.axvline(5.0, color=INK, ls="--", lw=0.9)
        ax3.text(4.5, len(names) - 0.4, "limite 5 ms", fontsize=6.8, va="bottom", ha="right", color=INK)
        ax3.set_title("Latence p99 d'une requête (ms)", fontsize=8.6, loc="left", color=INK)
        for ax, ticks in ((ax2, [0.001, 0.01, 0.1, 1]), (ax3, [0.1, 1, 10])):
            ax.xaxis.set_major_locator(FixedLocator(ticks))
            ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g}".replace(".", ",")))
            ax.xaxis.set_minor_formatter(FuncFormatter(lambda v, _: ""))
            ax.set_yticks(y, [""] * len(y))
            ax.tick_params(axis="y", length=0)
        for ax in (ax1, ax2, ax3):
            ax.tick_params(axis="x", labelsize=7)
            ax.grid(axis="x", color="#dfe3e8", lw=0.6)
            ax.set_axisbelow(True)
            for side in ("top", "right"):
                ax.spines[side].set_visible(False)
    fig.text(0.01, 0.005, "Ordre : classement sur la partition de validation (critère de sélection). Vert : modèle "
             "choisi ; rouge : contrainte violée ; pas de barre de FPR : aucun faux positif.", fontsize=7, color=MUTED)
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, facecolor="white", bbox_inches="tight", pad_inches=0.05)
    return path


def comparaison_anomalies(path: Path) -> Path:
    """Per plane: detection of known attacks (test) and of never-seen families (zero-day) at the threshold
    calibrated for 1 % false positives on benign validation traffic; test FPR in the labels."""
    import numpy as np
    from matplotlib.ticker import FuncFormatter

    fig = Figure(figsize=(10.2, 3.9), dpi=200)
    axes = fig.subplots(1, 2, gridspec_kw={"wspace": 0.55})
    for ax, (study, title) in zip(axes, STUDIES):
        res = _results(study)
        chosen = res["selection"]["anomaly"]["selected"]
        rows = [r for r in res["unsupervised"] if r.get("status") == "ok"]
        rows.sort(key=lambda r: r.get("zeroday_detection_rate") or 0)
        y = np.arange(len(rows))
        known = [100 * (r.get("test_detection_rate") or 0) for r in rows]
        zero = [100 * (r.get("zeroday_detection_rate") or 0) for r in rows]
        ax.barh(y + 0.19, zero, height=0.36, color=[GREEN if r["name"] == chosen else ORANGE for r in rows],
                label="familles jamais vues (zero-day)")
        ax.barh(y - 0.19, known, height=0.36, color="#9aa6b5", label="attaques connues (test)")
        for yi, v in zip(y, zero):
            ax.text(v + 1, yi + 0.19, _fr(v, 1), va="center", fontsize=6.6, color=INK)
        for yi, v in zip(y, known):
            ax.text(v + 1, yi - 0.19, _fr(v, 1), va="center", fontsize=6.6, color=MUTED)
        labels = [f"{NOMS.get(r['name'], r['name'])}{'  ◀ choisi' if r['name'] == chosen else ''}\n"
                  f"FPR test {_fr(100 * (r.get('test_fpr') or 0), 2)} %" for r in rows]
        ax.set_yticks(y, labels, fontsize=7.2)
        for lab, r in zip(ax.get_yticklabels(), rows):
            if r["name"] == chosen:
                lab.set_color(GREEN)
                lab.set_fontweight("bold")
        ax.set_xlim(0, 112)
        ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g} %"))
        ax.tick_params(axis="x", labelsize=7)
        ax.set_title(f"{title}\ntaux de détection au seuil de 1 % de faux positifs", fontsize=8.4, loc="left",
                     color=INK)
        ax.grid(axis="x", color="#dfe3e8", lw=0.6)
        ax.set_axisbelow(True)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=2, fontsize=7.2, frameon=False, bbox_to_anchor=(0.5, -0.06))
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, facecolor="white", bbox_inches="tight", pad_inches=0.05)
    return path


if __name__ == "__main__":
    print(architecture(OUT / "architecture.png"))
    print(comparaison_supervisee(OUT / "comparaison_supervisee.png"))
    print(comparaison_anomalies(OUT / "comparaison_anomalies.png"))
