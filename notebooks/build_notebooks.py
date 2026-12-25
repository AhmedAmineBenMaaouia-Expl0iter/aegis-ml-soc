r"""Génère les notebooks Jupyter (en français) de l'étude Machine Learning d'AEGIS.

Le cahier des charges demande « des notebooks Python pour les algorithmes supervisés et/ou
non supervisés ». Plutôt que d'éditer des fichiers .ipynb à la main (JSON difficile à relire
et à versionner), ce script les écrit à partir de cellules Python/Markdown lisibles.
Pour modifier un notebook : modifier ce script puis le relancer.

Notebooks produits (dans le dossier notebooks/) :
    01_exploration_des_donnees.ipynb       jeux préparés, classes, nettoyage, découpages et fuite de données
    02_apprentissage_supervise.ipynb       DT, RF, KNN, SVM, régression logistique, XGBoost pas à pas
    03_apprentissage_non_supervise.ipynb   K-Means, DBSCAN, Isolation Forest, One-Class SVM, LOF (zero-day)
    04_comparaison_et_selection.ipynb      résultats des études complètes, sélection « cyber », modèles déployés
    05_integration_idps.ipynb              modèles dans l'IDPS : IDS (alerte) et IPS (blocage)

Usage (depuis la racine du projet, PowerShell) :
    .\.venv\Scripts\python.exe notebooks\build_notebooks.py                     # écrit les 5 notebooks
    .\.venv\Scripts\python.exe notebooks\build_notebooks.py --execute           # écrit puis exécute les 5
    .\.venv\Scripts\python.exe notebooks\build_notebooks.py --execute --only 01,03 --rapide

Options :
    --execute     exécute les notebooks avec nbclient (noyau « python3 » de l'environnement .venv,
                  rien n'est enregistré globalement) et sauvegarde les sorties dans les .ipynb
    --only        liste de préfixes (ex. 01,03) : n'écrit / n'exécute que ces notebooks
    --rapide      sous-échantillons réduits (variable AEGIS_NB_RAPIDE=1) : vérification rapide
    --jobs N      threads CPU des notebooks (variable AEGIS_NB_JOBS, défaut 2)
    --gpu         autorise le GPU pendant l'exécution (par défaut il est masqué : CUDA_VISIBLE_DEVICES="")
    --timeout S   délai maximal par cellule en secondes (défaut 900)
"""
from __future__ import annotations

import argparse
import ast
import os
import sys
import textwrap
import time
from pathlib import Path

import nbformat
from nbformat import v4 as nbf

NB_DIR = Path(__file__).resolve().parent
ROOT = NB_DIR.parent


def md(text: str):
    return nbf.new_markdown_cell(textwrap.dedent(text).strip("\n"))


def code(text: str):
    return nbf.new_code_cell(textwrap.dedent(text).strip("\n"))


def entete(numero: str, titre: str) -> str:
    return (f"*AEGIS — mini-SOC pédagogique assisté par IA, avec un IDPS à apprentissage automatique.*  \n"
            f"*Notebook {numero} généré par [build_notebooks.py](build_notebooks.py) : pour le modifier, "
            f"modifiez le générateur puis relancez-le.*\n\n# {titre}")


# =====================================================================================
# Cellule de mise en place, commune à tous les notebooks
# =====================================================================================
SETUP = r'''
# --- Mise en place (identique dans tous les notebooks AEGIS) ---
import os
import sys
import json
import time
import warnings
from pathlib import Path

# Ressources : peu de threads CPU par défaut (un entraînement peut tourner en parallèle sur la machine).
N_JOBS = int(os.environ.get("AEGIS_NB_JOBS", "2"))
for _variable in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(_variable, str(N_JOBS))
# Mode rapide (AEGIS_NB_RAPIDE=1) : sous-échantillons plus petits, pour vérifier que tout s'exécute.
RAPIDE = os.environ.get("AEGIS_NB_RAPIDE", "0") == "1"


def trouver_racine(depart: Path) -> Path:
    """Remonte les dossiers jusqu'à la racine du projet (celle qui contient aegis/ et config/)."""
    for dossier in [depart, *depart.parents]:
        if (dossier / "aegis" / "__init__.py").exists() and (dossier / "config" / "aegis.yaml").exists():
            return dossier
    raise RuntimeError("Racine du projet AEGIS introuvable : ouvrez ce notebook depuis le dossier notebooks/.")


ROOT = trouver_racine(Path.cwd().resolve())
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))          # pour pouvoir importer le paquet aegis

import numpy as np
import pandas as pd
import matplotlib
import matplotlib.pyplot as plt
from IPython.display import Image, Markdown, display

%matplotlib inline
# Palette catégorielle (ordre fixe, jamais recyclé) et habillage sobre des graphiques.
PALETTE = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
ENCRE, ENCRE_2, GRILLE, AXE = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
plt.rcParams.update({
    "figure.dpi": 100, "axes.prop_cycle": matplotlib.cycler(color=PALETTE),
    "axes.edgecolor": AXE, "axes.labelcolor": ENCRE_2, "axes.titlecolor": ENCRE, "text.color": ENCRE,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "axes.axisbelow": True,
    "grid.color": GRILLE, "grid.linewidth": 0.8, "xtick.color": ENCRE_2, "ytick.color": ENCRE_2,
    "legend.frameon": False, "font.size": 9, "axes.titlesize": 10, "axes.titleweight": "bold",
    "lines.linewidth": 2,
})
pd.set_option("display.max_columns", 60)
pd.set_option("display.width", 200)
pd.set_option("display.max_colwidth", 140)
warnings.filterwarnings("ignore", category=FutureWarning)


def note(texte: str) -> None:
    """Affiche un message en Markdown (par exemple pour expliquer qu'un fichier manque)."""
    display(Markdown(texte))


def en_pourcent(df: pd.DataFrame, colonnes, decimales: int = 2) -> pd.DataFrame:
    """Copie de df où les colonnes données (des proportions 0..1) sont écrites en pourcentage."""
    sortie = df.copy()
    for c in colonnes:
        if c in sortie.columns:
            sortie[c] = sortie[c].map(lambda v: "-" if v is None or pd.isna(v) else f"{100 * float(v):.{decimales}f} %")
    return sortie


print(f"Racine du projet : {ROOT}")
print(f"Threads CPU : {N_JOBS} | mode rapide : {RAPIDE}")
'''


# =====================================================================================
# 01 - Exploration des données
# =====================================================================================
def notebook_01() -> list:
    cells = []
    cells.append(md(entete("01", "01. Exploration des jeux de données") + r'''

**Objectif** : comprendre *sur quelles données* les modèles d'AEGIS apprennent et sont évalués, avant de parler d'algorithmes.

Pour chaque jeu de données préparé (`data/prepared/<nom>/`), ce notebook montre :

- sa **source** et la façon dont il a été **collecté** ;
- ses **classes** et leur **répartition** par split (`train` / `val` / `test` + splits spéciaux) ;
- les **étapes de nettoyage** appliquées, avec le nombre de lignes concernées ;
- les splits spéciaux : **`zeroday`** (familles d'attaques jamais montrées au modèle supervisé),
  **`evasion`** (variantes obfusquées d'attaques connues), **`attempted`** (attaques « tentées » des jeux CIC,
  jamais ré-étiquetées bénignes) ;
- **pourquoi** les découpages sont faits par *campagne* ou *dans le temps* et non au hasard (fuite de données).

Tous les chiffres affichés sont **lus dans les fichiers du projet** (`card.json`, fichiers parquet) : rien n'est saisi à la main.
Ce notebook ne modifie aucun fichier.

**Plan** : 1. Mise en place · 2. Le format « jeu préparé » · 3. Vue d'ensemble · 4. Chaque jeu en détail ·
5. Les features du jeu HTTP · 6. La politique « attempted » · 7. Découpages et fuite de données · 8. À retenir
'''))
    cells.append(md("## 1. Mise en place"))
    cells.append(code(SETUP))
    cells.append(md(r'''
## 2. Le format « jeu de données préparé »

Tous les jeux — le nôtre comme les jeux publics — sont convertis dans **le même format**
(voir [aegis/datasets/base.py](../aegis/datasets/base.py)), pour que le code d'entraînement les traite tous de la même façon :

```
data/prepared/<nom>/
    card.json        « carte d'identité » : provenance, classes, effectifs, étapes de nettoyage
    train.parquet    apprentissage
    val.parquet      validation : hyper-paramètres, seuils de décision, arrêt précoce
    test.parquet     test final (les chiffres rapportés) : jamais vu pendant l'entraînement ni le réglage
    <extra>.parquet  splits de test supplémentaires : zeroday, evasion, attempted ...
```

Chaque fichier parquet contient les colonnes suivantes :

| colonne | rôle |
|---|---|
| les *features* (`card["feature_names"]`, float32, même ordre partout) | ce que voit le modèle |
| `label` | classe harmonisée (taxonomie AEGIS, [aegis/core/taxonomy.py](../aegis/core/taxonomy.py)) ; `benign` = trafic normal |
| `label_raw` | étiquette d'origine du jeu source (ex. `DoS Hulk`, `sqli/evasion`) |
| `group` | clé de regroupement (campagne d'attaque, fichier + étiquette, ...) : **un groupe n'est jamais réparti sur deux splits** |
| `source` | fichier d'où vient la ligne |

Les jeux se (re)construisent en ligne de commande (voir [README.md](../README.md)) :

```powershell
.\.venv\Scripts\python.exe -m aegis capture --duration 900   # trafic étiqueté du labo -> aegis_lab_http et aegis_lab_flows
.\.venv\Scripts\python.exe -m aegis dataset cicids2017
.\.venv\Scripts\python.exe -m aegis dataset csecicids2018
.\.venv\Scripts\python.exe -m aegis dataset combined         # cic_combined = 2017 + 2018
.\.venv\Scripts\python.exe -m aegis dataset nsl_kdd
.\.venv\Scripts\python.exe -m aegis dataset real             # pc_real_flows : trafic réel de ce PC, NON étiqueté
.\.venv\Scripts\python.exe -m aegis dataset report <nom>     # rapport Markdown dans reports/datasets/
```
'''))
    cells.append(md(r'''
## 3. Vue d'ensemble

`list_prepared()` liste les dossiers de `data/prepared/` qui possèdent un `card.json`. La colonne **plan** indique où le
jeu sert dans AEGIS : `http` (requêtes web vues par la passerelle), `network` (flux réseau au format CICFlowMeter),
`benchmark` (NSL-KDD, jeu académique pour se comparer à la littérature).
'''))
    cells.append(code(r'''
import pyarrow.parquet as pq
from aegis.datasets import PREPARED_ROOT, list_prepared, load_prepared


def lire_carte(nom: str):
    chemin = PREPARED_ROOT / nom / "card.json"
    return json.loads(chemin.read_text(encoding="utf-8")) if chemin.exists() else None


NOMS = list_prepared()
CARTES = {nom: lire_carte(nom) for nom in NOMS}
print("Jeux préparés :", ", ".join(NOMS) if NOMS else "(aucun : voir les commandes de la section 2)")

lignes = []
for nom, carte in CARTES.items():
    totaux = {split: sum(c.values()) for split, c in carte.get("counts", {}).items()}
    lignes.append({
        "jeu": nom,
        "plan": carte.get("plane"),
        "features": len(carte.get("feature_names", [])),
        "classes d'entraînement": ", ".join(carte.get("classes", [])),
        **{f"lignes {s}": totaux.get(s) for s in ("train", "val", "test")},
        "splits spéciaux": ", ".join(f"{s} ({n:,})" for s, n in totaux.items() if s not in ("train", "val", "test")) or "-",
    })
VUE = pd.DataFrame(lignes).set_index("jeu") if lignes else pd.DataFrame()
VUE
'''))
    cells.append(md(r'''
## 4. Chaque jeu en détail

La fonction `presenter(nom)` ci-dessous lit la carte du jeu et affiche : description, collecte, sources, méthode de
découpage, effectifs par classe et par split (tableau + graphique en échelle logarithmique, car les classes ont des
tailles très différentes), puis le journal de nettoyage. Si un jeu n'est pas encore préparé, elle l'indique.

> Confidentialité : pour le jeu `pc_real_flows` (trafic réel du PC), seuls des comptes sont affichés,
> jamais la liste des programmes ou des serveurs contactés.
'''))
    cells.append(code(r'''
COULEUR_SPLIT = {"train": PALETTE[0], "val": PALETTE[1], "test": PALETTE[2], "zeroday": PALETTE[3],
                 "evasion": PALETTE[4], "attempted": PALETTE[6]}


def court(valeur, n: int = 700) -> str:
    texte = valeur if isinstance(valeur, str) else json.dumps(valeur, ensure_ascii=False, default=str)
    return texte if len(texte) <= n else texte[: n - 1] + "…"


def decrire_sources(carte: dict) -> None:
    source = carte.get("source")
    if isinstance(source, dict):
        for cle in ("url", "mirror", "archive"):
            if source.get(cle):
                print(f"  {cle:8s}: {source[cle]}")
        fichiers = [f.get("file") for f in source.get("files", []) if isinstance(f, dict)]
        if fichiers:
            print(f"  fichiers : {len(fichiers)} ({', '.join(fichiers[:6])}{' ...' if len(fichiers) > 6 else ''})")
    elif isinstance(source, list):
        print(f"  {len(source)} fichier(s) de capture")
    if carte.get("parts"):
        print("  assemblé à partir de :", ", ".join(carte["parts"]))
    for ref in (carte.get("citation") or [])[:3]:
        print("  référence :", court(ref, 220))
    if carte.get("license"):
        print("  licence   :", court(carte["license"], 200))


def table_effectifs(carte: dict) -> pd.DataFrame:
    effectifs = carte.get("counts", {})
    table = pd.DataFrame(effectifs).fillna(0).astype(int)
    ordre = sorted(table.index, key=lambda c: (c not in ("benign", "unlabeled"), c))
    table = table.loc[ordre]
    table.loc["TOTAL"] = table.sum()
    return table


def table_nettoyage(carte: dict) -> pd.DataFrame:
    lignes = []
    for etape in carte.get("cleaning", []):
        chiffres = {k: etape[k] for k in ("rows_removed", "rows_after", "cells_changed", "rows_moved") if k in etape}
        lignes.append({"étape": etape.get("step"),
                       "effet": ", ".join(f"{k}={v:,}" for k, v in chiffres.items()) or "-",
                       "description": etape.get("description", "")})
    return pd.DataFrame(lignes)


def graphe_classes(nom: str, carte: dict) -> None:
    effectifs = carte.get("counts", {})
    if not effectifs:
        return
    splits = list(effectifs)
    classes = sorted({c for d in effectifs.values() for c in d}, key=lambda c: (c not in ("benign", "unlabeled"), c))
    hauteur = 0.8 / len(splits)
    fig, ax = plt.subplots(figsize=(9, 0.22 * len(classes) * len(splits) + 1.2))
    y = np.arange(len(classes))
    for i, split in enumerate(splits):
        valeurs = [effectifs[split].get(c, 0) or np.nan for c in classes]      # 0 -> rien à tracer (échelle log)
        ax.barh(y + i * hauteur, valeurs, height=hauteur * 0.85, color=COULEUR_SPLIT.get(split, PALETTE[7]), label=split)
    ax.set_yticks(y + hauteur * (len(splits) - 1) / 2, classes)
    ax.invert_yaxis()
    ax.set_xscale("log")
    ax.set_xlabel("nombre de lignes (échelle logarithmique)")
    ax.set_title(f"{nom} : lignes par classe et par split")
    ax.grid(axis="y", visible=False)
    ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1.0), title="split")
    plt.show()


def presenter(nom: str) -> None:
    carte = CARTES.get(nom) or lire_carte(nom)
    if carte is None:
        note(f"**Attention** : le jeu `{nom}` n'est pas (encore) préparé (`data/prepared/{nom}/card.json` absent). "
             "Voir les commandes de la section 2.")
        return
    prive = nom == "pc_real_flows"
    note(f"#### `{nom}` — {carte.get('title', '')}")
    print(f"Plan : {carte.get('plane')} | {len(carte['feature_names'])} features | classes d'entraînement : {carte.get('classes')}")
    if carte.get("description"):
        print("Description :", court(carte["description"], 500))
    if carte.get("collection"):
        print("Collecte    :", court(carte["collection"], 1200))
    if not prive:
        print("Sources :")
        decrire_sources(carte)
    else:
        print(f"Sources : {len(carte.get('source') or [])} fichier(s) de capture locale (détails privés non affichés) ; "
              f"{len(carte.get('programs') or {})} programmes et {len(carte.get('top_servers') or {})} serveurs "
              "les plus fréquents comptés dans la carte.")
    decoupage = carte.get("split")
    if isinstance(decoupage, dict):
        print("Découpage :", decoupage.get("method"))
        if decoupage.get("why"):
            print("  pourquoi :", court(decoupage["why"], 900))
    elif decoupage:
        print("Découpage :", decoupage)
    if carte.get("zeroday_classes"):
        print("Classes envoyées dans le split zeroday :", carte["zeroday_classes"])
    display(table_effectifs(carte))
    graphe_classes(nom, carte)
    nettoyage = table_nettoyage(carte)
    if len(nettoyage):
        print("Journal de nettoyage (dans l'ordre d'application) :")
        display(nettoyage)
    if carte.get("duplicates", {}).get("note"):
        print("Doublons :", carte["duplicates"].get("duplicate_rows"), "lignes identiques -", carte["duplicates"]["note"])
'''))
    cells.append(md(r'''
### 4.1 `aegis_lab_http` — notre jeu HTTP (plan HTTP)

C'est **notre propre jeu**, le seul qui corresponde exactement à ce que voit la passerelle IDPS : une ligne = une
requête HTTP. Tout tourne sur la boucle locale (127.0.0.0/8) : des utilisateurs bénins simulés et des outils
d'attaque envoient leurs requêtes à travers la passerelle (`127.0.0.1:8000`) vers la boutique volontairement
vulnérable (`127.0.0.1:8080`).

- La passerelle calcule les **46 features** avec **le même code** que la détection en direct
  ([aegis/features/http.py](../aegis/features/http.py)) : 30 features de *contenu* (longueurs, encodages,
  mots-clés SQL/XSS, entropie...) et 16 features de *comportement* (fenêtres glissantes de 10 s et 60 s par IP
  source : nombre de requêtes, échecs de connexion, réponses 404...). Même code à l'entraînement et en production :
  pas de « training/serving skew ».
- La vérité terrain vient des en-têtes `X-Lab-Truth-*`, ajoutés **uniquement** par nos générateurs, retirés par la
  passerelle et **jamais utilisés comme features**.
- Split `zeroday` : `path_traversal` et `cmd_injection` ne sont **jamais montrées** au modèle supervisé ; elles
  mesurent la détection d'attaques inconnues. (Dans la boutique, la traversée de répertoires et l'injection de
  commandes sont **simulées** : aucune commande n'est exécutée, aucun vrai fichier n'est lu.)
- Split `evasion` : variantes **obfusquées** de SQLi et de XSS, gardées pour le test uniquement.
- Découpage **par campagne** (voir section 7).
'''))
    cells.append(code('presenter("aegis_lab_http")'))
    cells.append(md(r'''
### 4.2 `aegis_lab_flows` — les flux réseau du labo (plan réseau)

Pendant la capture, un capteur de flux (Npcap sur l'adaptateur de boucle locale) transforme les paquets du labo en
**flux** décrits par les **73 features** de type CICFlowMeter ([aegis/features/flow_schema.py](../aegis/features/flow_schema.py)),
les mêmes que celles des jeux CIC. L'étiquette vient du **plan d'adressage** du labo
([aegis/core/net.py](../aegis/core/net.py)) : `127.66.F.x` = famille d'attaque F, `127.200.x.y` = botnet DDoS,
`127.0.1.x`–`127.0.9.x` = utilisateurs bénins. Découpage par IP cliente (groupe). C'est un petit jeu : il sert surtout
à tester si un modèle appris sur les jeux publics fonctionne sur **notre** réseau (tests croisés, notebook 04).
'''))
    cells.append(code('presenter("aegis_lab_flows")'))
    cells.append(md(r'''
### 4.3 `cicids2017` et `csecicids2018` — jeux publics de flux réseau

Jeux du Canadian Institute for Cybersecurity, dans leur **version corrigée** (« improved », KU Leuven DistriNet) :
les fichiers d'origine contiennent des erreurs connues (flux mal découpés par l'outil CICFlowMeter, mauvaises
étiquettes) que cette version corrige. Points clés de la préparation ([aegis/datasets/cic.py](../aegis/datasets/cic.py)) :

- harmonisation des étiquettes vers la taxonomie AEGIS (`dos`, `ddos`, `port_scan`, `brute_force`, `botnet`, ...) ;
- valeurs non finies remplacées par 0, valeurs négatives impossibles ramenées à 0 (même convention que le capteur en direct) ;
- **doublons exacts supprimés** et vecteurs présents avec deux étiquettes différentes supprimés (bruit) ;
- classes trop rares (< 300 lignes après nettoyage) ou hors taxonomie -> split `zeroday` ;
- découpage **temporel** par (fichier, étiquette d'origine) : les 70 % plus anciens en `train`, les 15 % suivants en
  `val`, les 15 % plus récents en `test` ;
- attaques « ... - Attempted » isolées dans le split `attempted` (section 6).
'''))
    cells.append(code('presenter("cicids2017")'))
    cells.append(code('presenter("csecicids2018")'))
    cells.append(md(r'''
### 4.4 `cic_combined` — l'union 2017 + 2018 (modèle du plan réseau)

Concaténation split par split des deux jeux précédents (train avec train, test avec test...) : le modèle réseau de
l'IDPS est entraîné sur un trafic plus varié (deux bancs d'essai, deux années). Les lignes `zeroday` d'un jeu dont la
classe est entraînée dans le jeu combiné passent en `test`.
'''))
    cells.append(code('presenter("cic_combined")'))
    cells.append(md(r'''
### 4.5 `nsl_kdd` — le jeu académique de référence (benchmark)

NSL-KDD (version nettoyée de KDD'99, données simulées de 1998) n'est pas représentatif d'un réseau moderne, mais il
permet de se **comparer à la littérature**. Les 41 features d'origine deviennent plus nombreuses après l'encodage
*one-hot* des attributs catégoriels (protocole, service, drapeau). Particularités :

- `test` = le fichier officiel `KDDTest+` (enregistré séparément) ; `val` = 15 % stratifiés de `KDDTrain+` ;
- `zeroday` = les lignes de `KDDTest+` dont le **nom d'attaque** n'existe pas dans `KDDTrain+` : c'est un
  **sous-ensemble du test** (ces lignes sont aussi comptées dans `test`), et elles gardent leur catégorie connue
  (`dos`, `probe`, ...) comme `label`, le nom exact étant dans `label_raw`.
'''))
    cells.append(code('presenter("nsl_kdd")'))
    cells.append(md(r'''
### 4.6 Autres jeux (par ex. `pc_real_flows`, le trafic réel de ce PC)

`pc_real_flows` est construit à partir du trafic **réel** de ce PC (métadonnées de flux uniquement, jamais le contenu
des paquets), enregistré par `python -m aegis real` puis préparé par `python -m aegis dataset real`
([aegis/datasets/real.py](../aegis/datasets/real.py)). Ses lignes sont étiquetées **`unlabeled`** et **jamais
`benign`** : personne ne les a vérifiées une à une, et une machine peut être compromise sans le savoir. Ce jeu sert
uniquement à apprendre la **normalité de ce PC** sans supervision et à mesurer le taux d'alertes sur du trafic réel
(notebook 04). Découpage temporel 70/15/15.
'''))
    cells.append(code(r'''
CONNUS = {"aegis_lab_http", "aegis_lab_flows", "cicids2017", "csecicids2018", "cic_combined", "nsl_kdd"}
autres = [n for n in NOMS if n not in CONNUS]
if not autres:
    note("Aucun autre jeu préparé pour l'instant (par exemple `pc_real_flows` : "
         "`python -m aegis real --minutes 120 --out data/raw/real/flows_<horodatage>.jsonl` puis `python -m aegis dataset real`).")
for nom in autres:
    presenter(nom)
'''))
    cells.append(md(r'''
## 5. Regarder les features du jeu HTTP

Les tableaux de nombres ne parlent pas tout seuls : regardons comment quelques features **séparent** les classes.
On charge `aegis_lab_http` (petit jeu) avec `load_prepared`, puis on calcule la **moyenne** de quelques features par
classe, sur tous les splits (y compris `zeroday` et `evasion`). On s'attend à ce que :

- les features de *contenu* (`n_sql_keywords`, `n_xss_keywords`, ...) distinguent les injections ;
- les features de *comportement* (`w60_login_failures`, `w10_req_count`, `w60_404_count`, ...) distinguent la force
  brute, le bourrage d'identifiants, les inondations (DoS) et la reconnaissance, qui ont l'air innocentes **une
  requête à la fois** ;
- les familles zero-day (`path_traversal`, `cmd_injection`) aient leur propre signature (`n_dots`, `n_slashes`,
  `n_shell_chars`...), que le modèle supervisé n'aura jamais vue.
'''))
    cells.append(code(r'''
from aegis.features.http import BEHAVIOR_FEATURES, FEATURE_DESCRIPTIONS, PAYLOAD_FEATURES

LAB = load_prepared("aegis_lab_http") if "aegis_lab_http" in NOMS else None
if LAB is None:
    note("`aegis_lab_http` n'est pas préparé : `python -m aegis capture --duration 900`.")
else:
    print(f"{len(PAYLOAD_FEATURES)} features de contenu + {len(BEHAVIOR_FEATURES)} features de comportement")
    print("Lignes par split :", {s: len(df) for s, df in LAB.frames.items()})
    display(LAB.frames["train"].sample(3, random_state=0)[LAB.feature_names[:8] + ["label", "label_raw", "group"]])
'''))
    cells.append(code(r'''
FEATURES_CLES = ["n_sql_keywords", "n_xss_keywords", "n_shell_chars", "n_dots",
                 "w10_req_count", "w60_login_failures", "w60_distinct_usernames", "w60_404_count"]
if LAB is not None:
    morceaux = []
    for split, df in LAB.frames.items():
        part = df[FEATURES_CLES + ["label"]].copy()
        part["classe"] = part["label"] + (" (évasion)" if split == "evasion" else "")
        part["type"] = {"zeroday": "zero-day (jamais vue en entraînement)",
                        "evasion": "évasion (obfusquée)"}.get(split, "classe d'entraînement")
        morceaux.append(part)
    TOUT = pd.concat(morceaux, ignore_index=True)
    TOUT[FEATURES_CLES] = TOUT[FEATURES_CLES].astype("float64")      # moyennes calculées en double précision
    MOYENNES = TOUT.groupby(["type", "classe"])[FEATURES_CLES].mean().round(2)
    display(pd.DataFrame({"description": {f: FEATURE_DESCRIPTIONS[f][1] for f in FEATURES_CLES}}))
    display(MOYENNES)
'''))
    cells.append(code(r'''
if LAB is not None:
    couleurs_type = {"classe d'entraînement": PALETTE[0], "zero-day (jamais vue en entraînement)": PALETTE[2],
                     "évasion (obfusquée)": PALETTE[4]}
    moy = MOYENNES.reset_index()
    fig, axes = plt.subplots(2, 4, figsize=(15, 7), sharey=True)
    for ax, feature in zip(axes.ravel(), FEATURES_CLES):
        ax.barh(moy["classe"], moy[feature], color=[couleurs_type[t] for t in moy["type"]], height=0.6)
        ax.set_title(feature)
        ax.grid(axis="y", visible=False)
    axes[0, 0].invert_yaxis()          # axe y partagé : une seule inversion pour tous les panneaux
    from matplotlib.patches import Patch
    fig.legend(handles=[Patch(color=c, label=t) for t, c in couleurs_type.items()], loc="lower center", ncols=3)
    fig.suptitle("Moyenne de quelques features par classe (aegis_lab_http, tous splits)")
    fig.tight_layout(rect=(0, 0.05, 1, 0.97))
    plt.show()
'''))
    cells.append(md(r'''
**Lecture** : chaque panneau est une feature ; chaque barre la valeur moyenne pour une classe. Une feature est utile
quand une classe s'y distingue nettement des autres. Remarquez que **deux features suffisent rarement** : c'est la
combinaison des 46 features qu'apprennent les modèles (notebooks 02 et 03).
'''))
    cells.append(md(r'''
## 6. La politique « attempted » : une attaque tentée n'est jamais « bénigne »

Les versions corrigées des jeux CIC marquent `« <attaque> - Attempted »` les flux qui faisaient partie d'une attaque
mais ne montrent aucun comportement malveillant au niveau du flux (par ex. l'outil a ouvert une connexion TCP mais la
charge utile n'est jamais passée). Les auteurs suggèrent de les ré-étiqueter `benign`.

AEGIS adopte une position plus stricte, de SOC ([aegis/datasets/attempted.py](../aegis/datasets/attempted.py)) :
**une attaque tentée reste du trafic d'attaque**. Les apprendre comme « bénignes » apprendrait au modèle à ignorer
les premiers pas d'une vraie attaque ; les apprendre comme « attaques » ajouterait du bruit (elles ont l'air normales).
Elles sont donc **retirées** de train/val/test, gardent **leur vraie classe** (`DoS Hulk - Attempted` -> `dos`) et
vont dans leur propre split `attempted`, utilisé uniquement pour mesurer combien de ces tentatives chaque modèle signale.

Dans le journal de nettoyage des jeux CIC, on voit d'abord l'étape historique `attempted_to_benign`, puis l'étape
`attempted_isolated` qui l'annule : comme `label_raw` conserve l'étiquette d'origine, ces lignes ont pu être
retrouvées et déplacées. **Vérifions-le directement dans les fichiers** : on lit seulement la colonne `label_raw`
(lecture rapide, sans charger les features) et on compte les lignes « ... - Attempted » dans chaque split.
'''))
    cells.append(code(r'''
from aegis.datasets.attempted import ATTEMPTED_RE


def compter_attempted(nom: str) -> list:
    lignes = []
    for split in CARTES[nom].get("splits", []):
        chemin = PREPARED_ROOT / nom / f"{split}.parquet"
        if not chemin.exists():
            continue
        table = pq.read_table(chemin, columns=["label_raw"], read_dictionary=["label_raw"])
        comptes = table.column("label_raw").combine_chunks().value_counts()
        n_attempted = sum(int(n) for valeur, n in zip(comptes.field(0).to_pylist(), comptes.field(1).to_pylist())
                          if ATTEMPTED_RE.search(str(valeur)))
        lignes.append({"jeu": nom, "split": split, "lignes": table.num_rows, "lignes « ... - Attempted »": n_attempted})
    return lignes


JEUX_CIC = [n for n in ("cicids2017", "csecicids2018", "cic_combined") if n in CARTES]
if JEUX_CIC:
    VERIF = pd.DataFrame([l for n in JEUX_CIC for l in compter_attempted(n)])
    display(VERIF.pivot(index="jeu", columns="split", values="lignes « ... - Attempted »").fillna("-"))
    hors_split = VERIF[(VERIF["split"] != "attempted") & (VERIF["lignes « ... - Attempted »"] > 0)]
    print("Lignes « Attempted » trouvées hors du split attempted :", int(hors_split["lignes « ... - Attempted »"].sum()))
else:
    note("Aucun jeu CIC préparé : `python -m aegis dataset cicids2017` (puis csecicids2018, combined).")
'''))
    cells.append(code(r'''
# Détail du déplacement, tel qu'il est enregistré dans la carte de chaque jeu CIC
for nom in JEUX_CIC:
    etape = next((e for e in CARTES[nom].get("cleaning", []) if e.get("step") == "attempted_isolated"), None)
    if etape is None:
        continue
    print(f"{nom} : {etape['rows_moved']:,} lignes déplacées dans le split attempted ; par classe : {etape.get('by_class')}")
    if etape.get("by_original_label"):
        display(pd.Series(etape["by_original_label"], name="lignes").to_frame().T)
'''))
    cells.append(md(r'''
## 7. Découpages et fuite de données (*data leakage*)

**Le piège** : les requêtes d'une même campagne d'attaque se ressemblent énormément (même outil, même cible, même
rythme) ; les flux d'une même rafale DoS aussi. Avec un découpage **aléatoire**, des quasi-copies d'une même campagne
se retrouvent à la fois en `train` et en `test` : le score de test mesure alors la **mémorisation**, pas la capacité à
détecter une attaque **nouvelle**. Le score est flatteur... et faux.

**Les parades d'AEGIS** :

| jeu | découpage | idée |
|---|---|---|
| `aegis_lab_http` | par **campagne** (`group`) | une campagne entière va en train, en val **ou** en test (~70/15/15 % des lignes de chaque classe) |
| `aegis_lab_flows` | par **IP cliente** | un client entier d'un seul côté |
| jeux CIC | **temporel** par (fichier, étiquette d'origine) | on teste sur du trafic **plus récent** que celui appris, comme en production |
| `nsl_kdd` | test **officiel** `KDDTest+` | enregistré séparément, contient des attaques absentes de l'entraînement |
| `pc_real_flows` | **temporel** 70/15/15 | on mesure toujours sur du trafic postérieur |

Les cellules suivantes vérifient ces propriétés dans les fichiers, puis montrent l'effet d'un mauvais découpage.
'''))
    cells.append(code(r'''
def groupes(nom: str, split: str) -> set:
    chemin = PREPARED_ROOT / nom / f"{split}.parquet"
    colonne = pq.read_table(chemin, columns=["group"], read_dictionary=["group"]).column("group").combine_chunks()
    return set(colonne.unique().to_pylist())


lignes = []
for nom, carte in CARTES.items():
    presents = [s for s in carte.get("splits", []) if (PREPARED_ROOT / nom / f"{s}.parquet").exists()]
    g = {s: groupes(nom, s) for s in presents}
    communs = {f"{a} & {b}": len(g[a] & g[b]) for i, a in enumerate(presents) for b in presents[i + 1:]}
    lignes.append({"jeu": nom, **{f"groupes {s}": len(g[s]) for s in presents},
                   "partagés entre deux splits": sum(communs.values())})
GROUPES = pd.DataFrame(lignes).set_index("jeu")
GROUPES = GROUPES[[c for c in GROUPES.columns if c != "partagés entre deux splits"] + ["partagés entre deux splits"]]
display(GROUPES.apply(lambda colonne: colonne.map(lambda v: "-" if pd.isna(v) else int(v))))
note("Un groupe n'apparaît que dans **un seul** split (0 partagé). Exception attendue : pour `pc_real_flows`, "
     "le groupe est le **programme** et le découpage est **temporel** ; un même programme peut donc apparaître "
     "dans plusieurs splits.")
'''))
    cells.append(code(r'''
# Campagnes du jeu HTTP par split (dans la carte) : chaque classe d'attaque a des campagnes DIFFÉRENTES en train et en test
if "aegis_lab_http" in CARTES:
    display(pd.DataFrame(CARTES["aegis_lab_http"].get("campaigns_per_split", {})).T.fillna(0).astype(int))
'''))
    cells.append(code(r'''
# Points de coupure temporels d'un jeu CIC : pour chaque (fichier, étiquette d'origine), le test est PLUS RÉCENT que le train
for nom in ("cicids2017", "csecicids2018"):
    decoupage = (CARTES.get(nom) or {}).get("split")
    coupures = decoupage.get("cut_points") if isinstance(decoupage, dict) else None
    if coupures:
        table = pd.DataFrame(coupures)
        # les points de coupure ont été calculés AVANT l'isolement des « Attempted » (section 6) : on ne les montre pas
        table = table[~table["label_raw"].astype(str).str.contains(ATTEMPTED_RE)]
        print(f"{nom} : pour chaque (fichier, étiquette d'origine), dates de début, de fin du train, de fin de la val, de fin")
        display(table[["file", "label_raw", "rows", "train", "val", "test", "first", "train_until", "val_until",
                       "last"]].head(10))
        break
'''))
    cells.append(md(r'''
**Expérience** : mesurons l'effet d'un découpage aléatoire sur `aegis_lab_http`. On entraîne le **même** arbre de
décision deux fois :

- (a) sur un découpage **aléatoire** 70/30 de toutes les lignes train+val+test (des requêtes d'une même campagne se
  retrouvent des deux côtés) ;
- (b) avec le découpage **par campagne** d'AEGIS (on apprend sur `train`, on évalue sur `test`).

On compare la macro-F1 sur les classes d'attaque. (Les tailles d'entraînement diffèrent un peu ; ce qui compte est
l'ordre de grandeur de l'écart.)
'''))
    cells.append(code(r'''
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier

if LAB is not None:
    CLASSES = LAB.classes
    ATTAQUES = list(range(1, len(CLASSES)))

    def Xy(df):
        return df[LAB.feature_names].to_numpy(np.float32), pd.Categorical(df["label"], categories=CLASSES).codes

    X_pool, y_pool = Xy(pd.concat([LAB.frames[s] for s in ("train", "val", "test")], ignore_index=True))
    Xa, Xb, ya, yb = train_test_split(X_pool, y_pool, test_size=0.3, stratify=y_pool, random_state=42)
    arbre_a = DecisionTreeClassifier(min_samples_leaf=2, random_state=42).fit(Xa, ya)
    f1_aleatoire = f1_score(yb, arbre_a.predict(Xb), labels=ATTAQUES, average="macro", zero_division=0)

    X_tr, y_tr = Xy(LAB.frames["train"])
    X_te, y_te = Xy(LAB.frames["test"])
    arbre_b = DecisionTreeClassifier(min_samples_leaf=2, random_state=42).fit(X_tr, y_tr)
    f1_campagne = f1_score(y_te, arbre_b.predict(X_te), labels=ATTAQUES, average="macro", zero_division=0)

    display(pd.DataFrame({"découpage": ["(a) aléatoire", "(b) par campagne (AEGIS)"],
                          "lignes d'entraînement": [len(Xa), len(X_tr)],
                          "macro-F1 attaques (test)": [round(f1_aleatoire, 4), round(f1_campagne, 4)]}).set_index("découpage"))
    ecart = f1_aleatoire - f1_campagne
    if ecart > 0.005:
        print(f"Le découpage aléatoire donne un score plus élevé de {ecart:.4f} : c'est la part due à la mémorisation "
              "de campagnes déjà vues. Le chiffre honnête est celui du découpage par campagne.")
    else:
        print(f"Écart faible ici ({ecart:+.4f}) : sur ce jeu et ce modèle, la mémorisation gonfle peu le score. "
              "Le découpage par campagne reste la seule façon de le garantir.")
'''))
    cells.append(md(r'''
## 8. À retenir

- Tous les jeux partagent **un format commun** (features + `label` + `label_raw` + `group` + `source`), documenté par une
  **carte** (`card.json`) qui trace chaque étape de nettoyage et ses effets.
- **Notre jeu HTTP** est capturé par notre propre passerelle, avec le même code de features qu'en production.
  Les jeux publics (CIC-IDS2017/2018 corrigés, NSL-KDD) servent au plan réseau et à la comparaison avec la littérature.
- Les splits spéciaux rendent l'évaluation **honnête** : `zeroday` (familles jamais vues), `evasion` (obfuscation),
  `attempted` (attaques tentées, jamais appelées « bénignes »). Le trafic réel du PC reste **non étiqueté**.
- Les découpages **par campagne** ou **dans le temps** empêchent la fuite de données ; un découpage aléatoire peut
  surestimer les scores.

Suite : [02_apprentissage_supervise.ipynb](02_apprentissage_supervise.ipynb) (algorithmes supervisés) et
[03_apprentissage_non_supervise.ipynb](03_apprentissage_non_supervise.ipynb) (détection d'anomalies).
'''))
    return cells


# =====================================================================================
# 02 - Apprentissage supervisé
# =====================================================================================
def notebook_02() -> list:
    cells = []
    cells.append(md(entete("02", "02. Apprentissage supervisé : six algorithmes pas à pas") + r'''

**Objectif** : entraîner et comparer, **de façon lisible**, les algorithmes supervisés demandés par le cahier des
charges — Arbre de décision, Random Forest, KNN, SVM, Régression logistique, XGBoost — sur notre jeu HTTP
`aegis_lab_http` (46 features, 7 classes dont `benign`).

On écrit directement le code scikit-learn / XGBoost (pas de « boîte noire ») et on mesure ce qui compte pour un IDS :

| métrique | question | formule |
|---|---|---|
| accuracy | quelle part des requêtes est bien classée ? | (bien classées) / total |
| précision, rappel, F1 (macro) | chaque classe est-elle bien reconnue ? | moyenne sur les classes |
| **macro-F1 attaques** | trouve-t-on *toutes* les familles d'attaque, même rares ? | moyenne des F1 des classes d'attaque |
| **taux de détection** (DR) | quelle part des attaques déclenche une alerte ? | VP / (VP + FN) |
| **taux de faux positifs** (FPR) | quelle part du trafic légitime déclenche une alerte ? | FP / (FP + VN) |
| **temps de détection** | combien de temps pour juger **une** requête ? | latence p50 / p99 en ms |

**Protocole** (le même que l'étude complète [aegis/ml/study.py](../aegis/ml/study.py)) : on apprend sur `train`, on
règle le seuil de décision sur `val`, on mesure sur `test` (jamais vu). Puis on regarde les splits `zeroday` et
`evasion`. Enfin on compare avec les modèles **optimisés** de l'étude complète s'ils existent.

> L'entraînement est volontairement **léger** (sous-échantillons pour KNN et SVM, peu d'arbres, CPU uniquement) pour
> que le notebook tourne en quelques minutes. Les chiffres définitifs sont ceux de l'étude complète
> (`reports/ml/aegis_lab_http/report.md`), avec recherche d'hyper-paramètres.
'''))
    cells.append(md("## 1. Mise en place"))
    cells.append(code(SETUP))
    cells.append(md(r'''
## 2. Chargement des données

On charge le jeu préparé avec `load_prepared` et on transforme les étiquettes texte en **codes entiers** : `0` =
`benign`, puis une valeur par classe d'attaque, dans l'ordre de `card["classes"]`. Les classes inconnues du modèle
(familles zero-day) reçoivent le code `-1`.
'''))
    cells.append(code(r'''
from aegis.datasets import list_prepared, load_prepared

if "aegis_lab_http" not in list_prepared():
    raise RuntimeError("Le jeu aegis_lab_http n'est pas préparé : lancez `python -m aegis capture --duration 900`.")
DS = load_prepared("aegis_lab_http")
CLASSES = DS.classes                       # "benign" en premier
FEATURES = DS.feature_names
ATTAQUES = list(range(1, len(CLASSES)))    # codes des classes d'attaque


def matrices(split: str):
    df = DS.frames[split]
    X = df[FEATURES].to_numpy(dtype=np.float32)
    y = pd.Categorical(df["label"], categories=CLASSES).codes.astype(int)     # -1 = classe inconnue
    return X, y, df["label"].astype(str).to_numpy()


X_train, y_train, _ = matrices("train")
X_val, y_val, _ = matrices("val")
X_test, y_test, _ = matrices("test")
print("Classes :", CLASSES)
print(f"train {X_train.shape} | val {X_val.shape} | test {X_test.shape} | features : {len(FEATURES)}")
display(pd.DataFrame({s: DS.frames[s]["label"].value_counts() for s in ("train", "val", "test")}).fillna(0).astype(int))
'''))
    cells.append(md(r'''
## 3. Les briques communes

### 3.1 Pré-traitement

- Les **arbres** (Decision Tree, Random Forest, XGBoost) n'ont besoin d'aucun pré-traitement : ils comparent une
  feature à un seuil, ce qui ne dépend pas de l'échelle.
- Les modèles à **distance** (KNN, SVM) et **linéaires** (régression logistique) ne « voient » que les features de
  grande amplitude si on ne les met pas à l'échelle. Les features réseau ont des queues lourdes (un compteur va de 0 à
  des milliers). AEGIS applique donc `sign(x)·log(1+|x|)` -> centrage-réduction -> écrêtage à ±10
  (classe `LogStandardScaler` de [aegis/ml/estimators.py](../aegis/ml/estimators.py)). On l'écrit ici avec un
  `Pipeline` scikit-learn.

### 3.2 Déséquilibre des classes

Les classes n'ont pas la même taille. Sans correction, un modèle peut négliger les petites classes. On donne à chaque
ligne un **poids** inversement proportionnel à l'effectif de sa classe (« balanced » de scikit-learn), avec un rapport
max/min plafonné à 100, puis normalisé (poids moyen = 1) — exactement `capped_balanced_weights` de
[aegis/ml/common.py](../aegis/ml/common.py).
'''))
    cells.append(code(r'''
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from aegis.ml.common import capped_balanced_weights, stratified_subsample


def log_signe(X):
    return np.sign(X) * np.log1p(np.abs(X))


def ecreter(X):
    return np.clip(X, -10.0, 10.0)


def avec_mise_a_l_echelle(classifieur) -> Pipeline:
    """log signé -> centrage-réduction -> écrêtage -> classifieur (comme LogStandardScaler d'AEGIS)."""
    return Pipeline([("log", FunctionTransformer(log_signe)), ("std", StandardScaler()),
                     ("clip", FunctionTransformer(ecreter)), ("clf", classifieur)])


def poids_equilibres(y, plafond: float = 100.0):
    classes, inverse, effectifs = np.unique(y, return_inverse=True, return_counts=True)
    w = len(y) / (len(classes) * effectifs)          # poids « balanced » de chaque classe
    w = np.minimum(w, w.min() * plafond)              # rapport max/min plafonné
    w *= len(y) / (w * effectifs).sum()               # poids moyen d'une ligne = 1
    return w[inverse], dict(zip(classes.tolist(), w))


W_train, POIDS_CLASSE = poids_equilibres(y_train)
assert np.allclose(W_train, capped_balanced_weights(y_train)[0], rtol=1e-5)     # identique à la version AEGIS
print("Poids par classe :", {CLASSES[c]: round(w, 3) for c, w in POIDS_CLASSE.items()})
'''))
    cells.append(md(r'''
### 3.3 La règle de décision d'AEGIS

Un classifieur donne une probabilité par classe. AEGIS ne prend pas simplement la classe la plus probable :

1. **P(attaque) = 1 − P(benign)** ;
2. la requête est une attaque si **P(attaque) ≥ seuil** ; son type est alors la classe d'attaque la plus probable ;
3. le seuil est réglé sur la **validation** pour que le FPR reste sous le budget de **1 %** (avec une marge : cible
   0,8 % d'abord), sans jamais descendre sous 0,5, et seulement si le modèle garde au moins 90 % de sa macro-F1 ;
   sinon on garde 0,5. C'est la fonction `tune_attack_threshold` de [aegis/ml/evaluate.py](../aegis/ml/evaluate.py),
   utilisée telle quelle ci-dessous (même règle que dans l'IDPS, [aegis/detection/ml.py](../aegis/detection/ml.py)).

Pourquoi ? Dans un SOC, chaque faux positif est une alerte qu'un analyste doit traiter, et en mode IPS un utilisateur
légitime bloqué : le budget de faux positifs est un **plafond**.
'''))
    cells.append(code(r'''
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score

from aegis.ml.evaluate import tune_attack_threshold


def p_attaque(proba):
    return 1.0 - proba[:, 0]                          # colonne 0 = benign


def decider(proba, seuil):
    classe_attaque = 1 + np.argmax(proba[:, 1:], axis=1)
    return np.where(p_attaque(proba) >= seuil, classe_attaque, 0)


def un_seul_thread(modele):
    """L'IDPS juge une requête à la fois sur un seul thread : on mesure la latence dans ces conditions."""
    reglages = {k: 1 for k in modele.get_params() if k == "n_jobs" or k.endswith("__n_jobs")}
    if reglages:
        modele.set_params(**reglages)
    return modele


def mesurer_latence(modele, X, n_appels: int = 200, graine: int = 0):
    """Temps de détection : n appels avec UNE seule ligne chacun -> percentiles en millisecondes."""
    rng = np.random.default_rng(graine)
    lignes = [np.ascontiguousarray(X[i:i + 1]) for i in rng.integers(0, len(X), n_appels + 10)]
    for ligne in lignes[:10]:
        modele.predict_proba(ligne)                   # échauffement
    temps = []
    for ligne in lignes[10:]:
        t0 = time.perf_counter_ns()
        modele.predict_proba(ligne)
        temps.append((time.perf_counter_ns() - t0) / 1e6)
    return float(np.percentile(temps, 50)), float(np.percentile(temps, 99))


RESULTATS, MODELES, PREDICTIONS = {}, {}, {}


def evaluer(nom: str, modele, secondes_fit: float, lignes_fit: int) -> pd.Series:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        proba_val = modele.predict_proba(X_val)
        info = tune_attack_threshold(proba_val, y_val, target_fpr=0.01, margin=0.8, min_retained=0.9)
        seuil = info["threshold"]
        t0 = time.perf_counter()
        proba = modele.predict_proba(X_test)
        secondes_lot = time.perf_counter() - t0
    # validation : sert à CHOISIR le modèle (section 5.1) ; test : sert seulement à le MESURER
    pred_val = decider(proba_val, seuil)
    att_val, alerte_val = y_val != 0, pred_val != 0
    pred = decider(proba, seuil)
    vraie_attaque, alerte = y_test != 0, pred != 0
    vp, fp = int(np.sum(vraie_attaque & alerte)), int(np.sum(~vraie_attaque & alerte))
    fn, vn = int(np.sum(vraie_attaque & ~alerte)), int(np.sum(~vraie_attaque & ~alerte))
    p50, p99 = mesurer_latence(un_seul_thread(modele), X_test, n_appels=100 if RAPIDE else 300)
    res = {
        "seuil": seuil, "stratégie du seuil": info["strategy"],
        "accuracy": accuracy_score(y_test, pred),
        "précision macro": precision_score(y_test, pred, average="macro", zero_division=0),
        "rappel macro": recall_score(y_test, pred, average="macro", zero_division=0),
        "F1 macro": f1_score(y_test, pred, average="macro", zero_division=0),
        "macro-F1 attaques": f1_score(y_test, pred, labels=ATTAQUES, average="macro", zero_division=0),
        "taux de détection": vp / (vp + fn), "FPR": fp / (fp + vn),
        "précision (alerte)": vp / (vp + fp) if vp + fp else float("nan"),
        "ROC-AUC": roc_auc_score(vraie_attaque, p_attaque(proba)),
        "entraînement (s)": secondes_fit, "lignes d'entraînement": lignes_fit,
        "latence p50 (ms)": p50, "latence p99 (ms)": p99,
        "µs / requête (lot)": secondes_lot * 1e6 / len(X_test),
        "macro-F1 attaques (val)": f1_score(y_val, pred_val, labels=ATTAQUES, average="macro", zero_division=0),
        "taux de détection (val)": float(np.mean(alerte_val[att_val])) if att_val.any() else float("nan"),
        "FPR (val)": float(np.mean(alerte_val[~att_val])) if (~att_val).any() else float("nan"),
    }
    RESULTATS[nom], MODELES[nom], PREDICTIONS[nom] = res, (modele, seuil), pred
    print(f"{nom} : macro-F1 attaques {res['macro-F1 attaques']:.4f} | DR {res['taux de détection']:.2%} | "
          f"FPR {res['FPR']:.2%} | p99 {p99:.3f} ms | seuil {seuil:.3f} ({info['strategy']})")
    return pd.Series(res, name=nom)
'''))
    cells.append(md(r'''
## 4. Les six algorithmes

### 4.1 Arbre de décision (Decision Tree)

**Principe** : une suite de questions « feature ≤ seuil ? » apprises en choisissant, à chaque nœud, la question qui
sépare le mieux les classes (critère de Gini). **+** très rapide et **explicable** (on peut lire les règles).
**−** instable : un petit changement des données peut changer tout l'arbre, et il sur-apprend facilement.
'''))
    cells.append(code(r'''
from sklearn.tree import DecisionTreeClassifier, export_text

t0 = time.perf_counter()
arbre = DecisionTreeClassifier(criterion="gini", max_depth=30, min_samples_leaf=2, random_state=42)
arbre.fit(X_train, y_train, sample_weight=W_train)
evaluer("Decision Tree", arbre, time.perf_counter() - t0, len(X_train))
print("\nLes premières règles apprises (3 niveaux) :")
print(export_text(arbre, feature_names=list(FEATURES), class_names=list(CLASSES), max_depth=3))
'''))
    cells.append(md(r'''
### 4.2 Random Forest

**Principe** (*bagging*) : beaucoup d'arbres, chacun appris sur un tirage aléatoire des lignes et, à chaque nœud, sur
un sous-ensemble aléatoire des features ; on **moyenne** leurs probabilités. Les erreurs des arbres se compensent.
**+** robuste, peu sensible aux hyper-paramètres. **−** plus lourd en mémoire et plus lent qu'un seul arbre.
'''))
    cells.append(code(r'''
from sklearn.ensemble import RandomForestClassifier

t0 = time.perf_counter()
foret = RandomForestClassifier(n_estimators=40 if RAPIDE else 100, max_depth=30, max_features="sqrt",
                               min_samples_leaf=1, n_jobs=N_JOBS, random_state=42)
foret.fit(X_train, y_train, sample_weight=W_train)
evaluer("Random Forest", foret, time.perf_counter() - t0, len(X_train))
importances = pd.Series(foret.feature_importances_, index=FEATURES).sort_values(ascending=False)
print("\nFeatures les plus utilisées par la forêt :")
print(importances.head(10).round(4).to_string())
'''))
    cells.append(md(r'''
**Le temps de détection d'une forêt.** Pour juger *une seule* requête, scikit-learn appelle chaque arbre séparément
depuis Python : avec beaucoup d'arbres, la latence d'une requête peut dépasser le budget de l'IPS. AEGIS enveloppe donc
les forêts entraînées dans `FastTreeEnsemble` ([aegis/ml/estimators.py](../aegis/ml/estimators.py)), qui parcourt
**tous les arbres en même temps** avec quelques opérations numpy vectorisées, pour les petits lots ; les probabilités
sont les mêmes. L'étude complète mesure la latence de la version enveloppée. Vérifions-le sur notre forêt :
'''))
    cells.append(code(r'''
from aegis.ml.estimators import FastTreeEnsemble

foret_rapide = FastTreeEnsemble(estimator=foret)            # aucun ré-entraînement : on enveloppe la forêt apprise
echantillon = X_test[:200]
identiques = all(np.allclose(foret_rapide.predict_proba(echantillon[i:i + 1]), foret.predict_proba(echantillon[i:i + 1]))
                 for i in range(len(echantillon)))
p50_sk, p99_sk = mesurer_latence(foret, X_test, n_appels=100 if RAPIDE else 300)
p50_fast, p99_fast = mesurer_latence(foret_rapide, X_test, n_appels=100 if RAPIDE else 300)
print(f"Mêmes probabilités sur 200 requêtes jugées une à une : {identiques}")
print(f"scikit-learn      : p50 {p50_sk:.3f} ms | p99 {p99_sk:.3f} ms")
print(f"FastTreeEnsemble  : p50 {p50_fast:.3f} ms | p99 {p99_fast:.3f} ms")
'''))
    cells.append(md(r'''
### 4.3 k plus proches voisins (KNN)

**Principe** : pas d'apprentissage à proprement parler ; pour juger une requête, on cherche les *k* requêtes
d'entraînement les plus proches (distance euclidienne après mise à l'échelle) et elles **votent** (pondérées par
l'inverse de la distance). **+** simple, aucune hypothèse sur la forme des classes. **−** la prédiction coûte cher
(comparer à toute la base), et le KNN n'accepte pas de poids de classe : comme dans AEGIS, on l'entraîne sur un
**sous-échantillon stratifié** qui garde toutes les classes rares (`stratified_subsample`).
'''))
    cells.append(code(r'''
from sklearn.neighbors import KNeighborsClassifier

idx_knn = stratified_subsample(y_train, 6_000 if RAPIDE else 15_000, seed=42)
t0 = time.perf_counter()
knn = avec_mise_a_l_echelle(KNeighborsClassifier(n_neighbors=7, weights="distance", p=2, n_jobs=N_JOBS))
knn.fit(X_train[idx_knn], y_train[idx_knn])
evaluer("k-Nearest Neighbours", knn, time.perf_counter() - t0, len(idx_knn))
'''))
    cells.append(md(r'''
### 4.4 SVM à noyau RBF

**Principe** : chercher la frontière qui sépare les classes avec la **plus grande marge** ; le noyau gaussien (RBF)
permet des frontières courbes. Plusieurs classes : un SVM par paire de classes. Les probabilités viennent d'un
calibrage interne (`probability=True`). **+** très bon sur des données de taille moyenne. **−** le coût d'entraînement
croît à peu près comme le **carré** du nombre de lignes : comme dans AEGIS, on l'entraîne sur un sous-échantillon.
'''))
    cells.append(code(r'''
from sklearn.svm import SVC

idx_svm = stratified_subsample(y_train, 2_000 if RAPIDE else 4_000, seed=42)
w_svm, _ = poids_equilibres(y_train[idx_svm])
t0 = time.perf_counter()
svm = avec_mise_a_l_echelle(SVC(C=10.0, kernel="rbf", gamma=1.0 / len(FEATURES), probability=True, random_state=42))
svm.fit(X_train[idx_svm], y_train[idx_svm], clf__sample_weight=w_svm)
evaluer("SVM (RBF kernel)", svm, time.perf_counter() - t0, len(idx_svm))
'''))
    cells.append(md(r'''
### 4.5 Régression logistique

**Principe** : un modèle **linéaire** — un score par classe = somme pondérée des features — transformé en probabilités
par la fonction *softmax*. **+** rapide, stable, interprétable (les coefficients). **−** ne sait tracer que des
frontières linéaires (dans l'espace des features mises à l'échelle) : c'est une **référence** à battre.
'''))
    cells.append(code(r'''
from sklearn.linear_model import LogisticRegression

t0 = time.perf_counter()
logreg = avec_mise_a_l_echelle(LogisticRegression(C=1.0, max_iter=500))
logreg.fit(X_train, y_train, clf__sample_weight=W_train)
evaluer("Logistic Regression", logreg, time.perf_counter() - t0, len(X_train))
'''))
    cells.append(md(r'''
### 4.6 XGBoost (gradient boosting)

**Principe** (*boosting*) : des arbres peu profonds ajoutés **les uns après les autres**, chacun corrigeant les erreurs
des précédents (descente de gradient sur la perte). L'**arrêt précoce** surveille la validation et s'arrête quand elle
ne s'améliore plus. **+** souvent le meilleur sur des données tabulaires. **−** plus d'hyper-paramètres à régler.
Ici on force `device="cpu"` (l'étude complète utilise le GPU quand il est disponible).
'''))
    cells.append(code(r'''
from xgboost import XGBClassifier

W_val = np.array([POIDS_CLASSE.get(int(c), 1.0) for c in y_val], dtype=np.float32)
t0 = time.perf_counter()
xgb = XGBClassifier(n_estimators=150 if RAPIDE else 400, learning_rate=0.1, max_depth=8, subsample=0.9,
                    colsample_bytree=0.8, tree_method="hist", device="cpu", n_jobs=N_JOBS,
                    objective="multi:softprob", eval_metric="mlogloss", early_stopping_rounds=30,
                    random_state=42, verbosity=0)
xgb.fit(X_train, y_train, sample_weight=W_train, eval_set=[(X_val, y_val)], sample_weight_eval_set=[W_val], verbose=False)
print("Meilleure itération (arrêt précoce) :", xgb.best_iteration)
evaluer("XGBoost", xgb, time.perf_counter() - t0, len(X_train))
'''))
    cells.append(md(r'''
## 5. Comparaison

Le tableau rassemble les métriques sur le **test**. Les graphiques montrent les quatre critères qui comptent pour un
IDPS ; les lignes pointillées sont les contraintes de la sélection d'AEGIS : **FPR ≤ 1 %** et **latence p99 ≤ 5 ms**.
(La latence affichée pour Random Forest est celle de scikit-learn brut, sans l'enveloppe `FastTreeEnsemble` de la
section 4.2 ; les latences dépendent aussi de la charge de la machine au moment de la mesure.)
'''))
    cells.append(code(r'''
TABLEAU = pd.DataFrame(RESULTATS).T
COLS_PCT = ["accuracy", "précision macro", "rappel macro", "F1 macro", "macro-F1 attaques", "taux de détection",
            "FPR", "précision (alerte)", "ROC-AUC"]
affichage = en_pourcent(TABLEAU.drop(columns=["stratégie du seuil"]), COLS_PCT)
for c in ("seuil", "entraînement (s)", "latence p50 (ms)", "latence p99 (ms)", "µs / requête (lot)"):
    affichage[c] = TABLEAU[c].astype(float).round(3)
display(affichage)
'''))
    cells.append(code(r'''
noms = list(RESULTATS)
fig, axes = plt.subplots(1, 4, figsize=(16, 3.2), sharey=True)
for ax, (col, titre, limite, log) in zip(axes, [
        ("macro-F1 attaques", "macro-F1 (classes d'attaque)", None, False),
        ("taux de détection", "taux de détection", None, False),
        ("FPR", "taux de faux positifs (FPR)", 0.01, False),
        ("latence p99 (ms)", "latence p99 (ms, échelle log)", 5.0, True)]):
    valeurs = [float(RESULTATS[n][col]) for n in noms]
    ax.barh(noms, valeurs, color=PALETTE[0], height=0.6)
    if limite is not None:
        ax.axvline(limite, color=ENCRE, ls="--", lw=1)
    if log:
        ax.set_xscale("log")
    ax.set_title(titre)
    ax.grid(axis="y", visible=False)
axes[0].invert_yaxis()
fig.tight_layout()
plt.show()
'''))
    cells.append(md(r'''
### 5.1 Quel modèle choisir ? La règle « cyber » d'AEGIS

*Le modèle le plus exact n'est pas forcément le meilleur modèle de sécurité.* La sélection d'AEGIS
([aegis/ml/selection.py](../aegis/ml/selection.py)) impose d'abord deux **contraintes dures** — FPR ≤ 1 % et latence
p99 ≤ 5 ms — puis choisit, parmi les modèles qui les respectent, la meilleure **macro-F1 sur les classes d'attaque**
(égalités : taux de détection, puis latence). Le choix se fait sur la partition de **validation** ; le test ne sert
qu'à mesurer le modèle choisi (choisir sur le test reviendrait à regarder la copie avant l'examen et gonflerait le
score annoncé). On applique la même fonction à nos six modèles :
'''))
    cells.append(code(r'''
from aegis.ml.selection import select_supervised

lignes_selection = [{"name": n, "display_name": n, "status": "ok", "macro_f1_attacks": float(r["macro-F1 attaques"]),
                     "detection_rate": float(r["taux de détection"]), "fpr": float(r["FPR"]),
                     "latency_p99_ms": float(r["latence p99 (ms)"]),
                     "val_macro_f1_attacks": float(r["macro-F1 attaques (val)"]),
                     "val_detection_rate": float(r["taux de détection (val)"]),
                     "val_fpr": float(r["FPR (val)"])} for n, r in RESULTATS.items()]
CHOIX = select_supervised(lignes_selection, max_fpr=0.01, max_latency_ms=5.0)
print(CHOIX["justification"])
classement = pd.DataFrame(CHOIX["ranking"])[["rank_by_macro_f1", "display_name", "eligible", "sel_macro_f1_attacks",
                                             "sel_fpr", "macro_f1_attacks", "detection_rate", "fpr", "latency_p99_ms",
                                             "violations"]]
classement = classement.rename(columns={"sel_macro_f1_attacks": "macro-F1 (val, choix)", "sel_fpr": "FPR (val)",
                                        "macro_f1_attacks": "macro-F1 (test)", "fpr": "FPR (test)"})
display(en_pourcent(classement, ["detection_rate", "FPR (val)", "FPR (test)"]))
plus_exact = max(RESULTATS, key=lambda n: RESULTATS[n]["accuracy"])
print(f"\nModèle à la meilleure accuracy : {plus_exact} ({RESULTATS[plus_exact]['accuracy']:.4f}) ; "
      f"modèle retenu par la règle cyber : {CHOIX['selected']}.")
'''))
    cells.append(md(r'''
### 5.2 Matrices de confusion

Une ligne = la vraie classe, une colonne = la classe prédite ; chaque case donne le **pourcentage de la ligne**.
La diagonale = bonnes réponses. Les confusions entre classes d'attaque (par ex. force brute vs bourrage d'identifiants)
sont moins graves qu'une attaque prédite `benign` (colonne `benign` = attaques manquées) ou qu'une requête bénigne
prédite attaque (ligne `benign` = faux positifs).
'''))
    cells.append(code(r'''
from matplotlib.colors import LinearSegmentedColormap

BLEUS = LinearSegmentedColormap.from_list("aegis_bleus", ["#ffffff", "#cce3fd", "#84b9f3", "#338ced", "#1b64be", "#0e3d7e"])


def tracer_confusion(ax, cm, titre: str) -> None:
    cmn = cm / np.maximum(cm.sum(axis=1, keepdims=True), 1)
    ax.imshow(cmn, cmap=BLEUS, vmin=0, vmax=1)
    ax.set_xticks(range(len(CLASSES)), CLASSES, rotation=45, ha="right")
    ax.set_yticks(range(len(CLASSES)), CLASSES)
    for i in range(len(CLASSES)):
        for j in range(len(CLASSES)):
            if cm[i, j]:
                ax.text(j, i, f"{100 * cmn[i, j]:.0f}", ha="center", va="center", fontsize=7,
                        color="#ffffff" if cmn[i, j] > 0.55 else ENCRE)
    ax.set_xlabel("classe prédite")
    ax.set_ylabel("vraie classe")
    ax.set_title(titre)
    ax.grid(False)


retenu = CHOIX["selected"]
fig, ax = plt.subplots(figsize=(5.5, 5))
tracer_confusion(ax, confusion_matrix(y_test, PREDICTIONS[retenu], labels=range(len(CLASSES))),
                 f"{retenu} (retenu) - test, % par ligne")
plt.show()

fig, axes = plt.subplots(2, 3, figsize=(15, 9.5))
for ax, nom in zip(axes.ravel(), RESULTATS):
    tracer_confusion(ax, confusion_matrix(y_test, PREDICTIONS[nom], labels=range(len(CLASSES))), nom)
fig.tight_layout()
plt.show()
'''))
    cells.append(md(r'''
## 6. Attaques inconnues (`zeroday`) et obfusquées (`evasion`)

### 6.1 Zero-day

`path_traversal` et `cmd_injection` n'ont **jamais** été montrées aux modèles : ils ne peuvent pas les nommer.
La seule question est : **lèvent-ils quand même une alerte** (en les confondant avec une attaque connue) ?
Toute détection ici est un « effet de bord » de la ressemblance avec les attaques apprises — c'est pour cela qu'AEGIS
ajoute un détecteur d'anomalies (notebook 03).
'''))
    cells.append(code(r'''
X_zd, _, lab_zd = matrices("zeroday")
familles = sorted(set(lab_zd))
lignes, preds_zd = [], {}
for nom, (modele, seuil) in MODELES.items():
    pred = decider(modele.predict_proba(X_zd), seuil)
    preds_zd[nom] = pred
    lignes.append({"modèle": nom, **{f"signalées : {f}": float(np.mean(pred[lab_zd == f] != 0)) for f in familles},
                   "signalées (toutes)": float(np.mean(pred != 0))})
ZERODAY = pd.DataFrame(lignes).set_index("modèle")
display(en_pourcent(ZERODAY, ZERODAY.columns))

print(f"\n{retenu} : pour quelle classe connue prend-il les attaques zero-day ? (% par famille)")
croise = pd.crosstab(pd.Series(lab_zd, name="famille zero-day"),
                     pd.Series([CLASSES[c] for c in preds_zd[retenu]], name="classe prédite"), normalize="index")
display((100 * croise).round(1))
'''))
    cells.append(md(r'''
### 6.2 Évasion

Les variantes obfusquées de SQLi et de XSS (commentaires SQL à la place des espaces, encodages multiples, balises et
événements HTML moins courants...) sont des attaques **connues** déguisées. On mesure le taux de détection (alerte
levée) et la part reconnue dans la **bonne** classe. Les features d'AEGIS décodent l'URL plusieurs fois, les entités
HTML et neutralisent les commentaires SQL avant de compter les mots-clés ([aegis/core/textutil.py](../aegis/core/textutil.py)) :
c'est ce qui donne une chance au modèle face à l'obfuscation, là où une signature naïve échoue (notebook 05).
'''))
    cells.append(code(r'''
X_ev, y_ev, lab_ev = matrices("evasion")
lignes = []
for nom, (modele, seuil) in MODELES.items():
    pred = decider(modele.predict_proba(X_ev), seuil)
    ligne = {"modèle": nom, "détectées (toutes)": float(np.mean(pred != 0)),
             "bonne classe (toutes)": float(np.mean(pred == y_ev))}
    for c in sorted(set(lab_ev)):
        masque = lab_ev == c
        ligne[f"détectées : {c}"] = float(np.mean(pred[masque] != 0))
    lignes.append(ligne)
EVASION = pd.DataFrame(lignes).set_index("modèle")
display(en_pourcent(EVASION, EVASION.columns))
'''))
    cells.append(md(r'''
## 7. Comparaison avec l'étude complète (modèles optimisés)

L'étude complète ([aegis/ml/study.py](../aegis/ml/study.py)) entraîne 10 modèles supervisés (les six ci-dessus +
Extra Trees, SVM linéaire, LightGBM, réseau de neurones MLP) avec une **recherche d'hyper-paramètres** (Optuna), sur
les données complètes, mesure tout de la même façon et écrit `reports/ml/aegis_lab_http/results.json`. Si ce fichier
existe, on met ses chiffres à côté des nôtres.
'''))
    cells.append(code(r'''
CHEMIN = ROOT / "reports" / "ml" / "aegis_lab_http" / "results.json"
if not CHEMIN.exists():
    note("L'étude complète n'a pas encore produit `reports/ml/aegis_lab_http/results.json`. Pour la lancer "
         "(longue : recherche d'hyper-paramètres sur tous les modèles) :\n\n"
         "```powershell\n.\\.venv\\Scripts\\python.exe -m aegis ml study --dataset aegis_lab_http --profile full --export-plane http\n```")
else:
    ETUDE = json.loads(CHEMIN.read_text(encoding="utf-8"))
    print(f"Étude : profil {ETUDE['profile']}, terminée le {ETUDE['finished_at']}")
    if ETUDE["profile"] == "quick":
        note("**Profil `quick`** : petits sous-échantillons et 2 essais d'optimisation par modèle. "
             "Ces chiffres vérifient la chaîne de traitement, ils ne servent pas à comparer les algorithmes.")
    lignes = []
    for r in ETUDE["supervised"]:
        if r.get("status") != "ok":
            continue
        ici = RESULTATS.get(r["display_name"], {})
        lignes.append({"modèle": r["display_name"],
                       "macro-F1 attaques (étude)": r.get("macro_f1_attacks"), "macro-F1 attaques (notebook)": ici.get("macro-F1 attaques"),
                       "FPR (étude)": r.get("fpr"), "FPR (notebook)": ici.get("FPR"),
                       "DR (étude)": r.get("detection_rate"), "DR (notebook)": ici.get("taux de détection"),
                       "p99 ms (étude)": r.get("latency_p99_ms"), "lignes d'entraînement (étude)": r.get("train_rows"),
                       "essais HPO": r.get("hpo_trials")})
    COMPARAISON = pd.DataFrame(lignes).set_index("modèle")
    display(en_pourcent(COMPARAISON, [c for c in COMPARAISON.columns if c.startswith(("macro", "FPR", "DR"))]))
    print("Sélection de l'étude :", ETUDE["selection"]["supervised"].get("justification"))
    note("Rapport complet : [reports/ml/aegis_lab_http/report.md](../reports/ml/aegis_lab_http/report.md)")
'''))
    cells.append(md(r'''
## 8. À retenir

- Chaque algorithme a son compromis : l'arbre est **lisible**, la forêt et XGBoost sont souvent les plus **justes**,
  KNN et SVM coûtent cher sur beaucoup de lignes, la régression logistique est une **référence** rapide.
- Pour un IDPS, l'accuracy ne suffit pas : on regarde la **macro-F1 sur les attaques**, le **taux de détection**, le
  **taux de faux positifs** (budget de 1 %) et le **temps de détection** d'une requête (p99 ≤ 5 ms).
- Un modèle supervisé ne connaît que ce qu'il a vu : face aux familles **zero-day**, il ne détecte que par
  ressemblance. D'où le détecteur d'anomalies du notebook suivant.

Suite : [03_apprentissage_non_supervise.ipynb](03_apprentissage_non_supervise.ipynb).
'''))
    return cells


# =====================================================================================
# 03 - Apprentissage non supervisé
# =====================================================================================
def notebook_03() -> list:
    cells = []
    cells.append(md(entete("03", "03. Apprentissage non supervisé : détecter l'inconnu") + r'''

**Objectif** : apprendre **uniquement le trafic normal** et signaler ce qui s'en écarte. C'est la seule façon de
détecter une attaque que personne n'a encore étiquetée (*zero-day*).

On compare les cinq algorithmes non supervisés du cahier des charges : **K-Means**, **DBSCAN**, **Isolation Forest**,
**One-Class SVM** et **LOF** (Local Outlier Factor), en mode *détection de nouveauté* (*novelty detection*) :

1. **apprentissage** sur les lignes `benign` du split `train` uniquement (aucune attaque) ;
2. **calibrage** du seuil d'alerte sur les lignes `benign` de `val` : on fixe le seuil pour que **1 %** du trafic
   bénin de validation dépasse le seuil (budget de faux positifs) ;
3. **mesure** sur `test` (attaques connues + trafic bénin), sur `zeroday` (familles jamais vues) et sur `evasion`.

Deux jeux : `aegis_lab_http` (requêtes HTTP du labo) puis un **sous-échantillon** de `cic_combined` (flux réseau
CIC-IDS2017 + CSE-CIC-IDS2018), avec ses splits `zeroday` et `attempted`.

> Convention (la même que scikit-learn et [aegis/ml/estimators.py](../aegis/ml/estimators.py)) : `score_samples(x)`
> est un score de **normalité** (plus grand = plus normal) ; le **score d'anomalie** est son opposé
> (plus grand = plus anormal). Une alerte = score d'anomalie ≥ seuil.
'''))
    cells.append(md("## 1. Mise en place"))
    cells.append(code(SETUP))
    cells.append(md(r'''
## 2. Les cinq détecteurs

| algorithme | idée | score d'anomalie |
|---|---|---|
| **Isolation Forest** | des arbres aléatoires coupent l'espace au hasard ; un point **isolé en peu de coupes** est rare | longueur moyenne du chemin (courte = anormal) |
| **One-Class SVM** | entoure le trafic normal d'une frontière lisse (noyau gaussien) ; `nu` ≈ part de points d'entraînement laissés dehors | distance signée à la frontière |
| **LOF** | compare la **densité locale** d'un point à celle de ses voisins ; plus clairsemé que ses voisins = anormal | facteur de densité relative |
| **K-Means** | regroupe le trafic normal en *k* prototypes (centroïdes) | distance au centroïde le plus proche, divisée par la dispersion typique de ce groupe |
| **DBSCAN** | trouve les **régions denses** du trafic normal (points « cœurs ») ; DBSCAN ne sait pas noter un nouveau point, on prend l'extension naturelle | distance au point cœur le plus proche, divisée par `eps` |

K-Means et DBSCAN sont des algorithmes de *clustering* : on les transforme en détecteurs avec un score de distance,
exactement comme `KMeansAnomaly` et `DBSCANNovelty` dans AEGIS. Les détecteurs à distance (tous sauf Isolation
Forest) travaillent sur les features mises à l'échelle (`sign(x)·log(1+|x|)` -> centrage-réduction -> écrêtage ±10),
apprises sur le trafic bénin d'entraînement. Les algorithmes dont le coût explose avec le nombre de lignes
(One-Class SVM, LOF, DBSCAN) sont entraînés sur un sous-échantillon, comme dans l'étude complète.
'''))
    cells.append(code(r'''
from sklearn.cluster import DBSCAN, KMeans
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.neighbors import LocalOutlierFactor, NearestNeighbors
from sklearn.svm import OneClassSVM


def log_signe(X):
    return np.sign(X) * np.log1p(np.abs(X))


class EchelleLog:
    """sign(x)·log(1+|x|) -> centrage-réduction -> écrêtage à ±10 (comme LogStandardScaler d'AEGIS)."""

    def fit(self, X):
        Z = log_signe(X)
        self.moyenne, self.ecart = Z.mean(axis=0), Z.std(axis=0)
        self.ecart[self.ecart < 1e-6] = 1.0           # feature constante : on la centre seulement
        return self

    def transform(self, X):
        return np.clip((log_signe(X) - self.moyenne) / self.ecart, -10, 10).astype(np.float32)


# Chaque fonction apprend sur du trafic BÉNIN et renvoie une fonction score(X) -> score d'anomalie (grand = anormal).
def isolation_forest(Xb):
    modele = IsolationForest(n_estimators=200, max_samples=512, n_jobs=N_JOBS, random_state=42).fit(Xb)
    return lambda X: -modele.score_samples(X)


def one_class_svm(Xb):
    echelle = EchelleLog().fit(Xb)
    modele = OneClassSVM(kernel="rbf", nu=0.01, gamma=1.0 / Xb.shape[1]).fit(echelle.transform(Xb))
    return lambda X: -modele.score_samples(echelle.transform(X))


def lof(Xb):
    echelle = EchelleLog().fit(Xb)
    modele = LocalOutlierFactor(n_neighbors=35, novelty=True, n_jobs=N_JOBS).fit(echelle.transform(Xb))
    return lambda X: -modele.score_samples(echelle.transform(X))


def k_means(Xb, k: int = 24):
    echelle = EchelleLog().fit(Xb)
    Z = echelle.transform(Xb)
    km = KMeans(n_clusters=k, n_init="auto", random_state=42).fit(Z)
    distance = np.sqrt(((Z - km.cluster_centers_[km.labels_]) ** 2).sum(axis=1))
    dispersion = np.array([max(float(np.median(distance[km.labels_ == c])), 1e-3) if np.any(km.labels_ == c) else 1.0
                           for c in range(k)])
    return lambda X: (km.transform(echelle.transform(X)) / dispersion).min(axis=1)


def dbscan(Xb, min_samples: int = 10, quantile: float = 0.95):
    echelle = EchelleLog().fit(Xb)
    Z = echelle.transform(Xb)
    # eps automatique : distance typique au min_samples-ième voisin (heuristique de la « k-distance »)
    k_distance = NearestNeighbors(n_neighbors=min_samples).fit(Z).kneighbors(Z)[0][:, -1]
    eps = max(float(np.quantile(k_distance, quantile)), 1e-6)
    db = DBSCAN(eps=eps, min_samples=min_samples, n_jobs=N_JOBS).fit(Z)
    coeurs = Z[db.core_sample_indices_] if len(db.core_sample_indices_) else Z
    print(f"   DBSCAN : eps={eps:.3f}, {len(set(db.labels_) - {-1})} groupes denses, "
          f"{np.mean(db.labels_ == -1):.1%} de points bruit, {len(coeurs):,} points cœurs")
    voisin = NearestNeighbors(n_neighbors=1).fit(coeurs)
    return lambda X: voisin.kneighbors(echelle.transform(X))[0][:, 0] / eps


DETECTEURS = {"Isolation Forest": isolation_forest, "One-Class SVM": one_class_svm, "LOF": lof,
              "K-Means": k_means, "DBSCAN": dbscan}
'''))
    cells.append(md(r'''
## 3. Calibrer le seuil : 1 % de faux positifs sur la validation

Un détecteur d'anomalies ne dit pas « attaque / pas attaque » : il donne un **score**. C'est nous qui choisissons le
seuil, en fonction du nombre d'alertes que le SOC peut absorber. Règle d'AEGIS : le seuil est la plus petite valeur
telle qu'au plus 1 % des lignes **bénignes de validation** l'atteignent (statistique d'ordre, ex æquo compris). On
l'écrit ici et on vérifie qu'elle donne le même résultat que `threshold_for_fpr` de
[aegis/ml/evaluate.py](../aegis/ml/evaluate.py).
'''))
    cells.append(code(r'''
from aegis.ml.evaluate import threshold_for_fpr


def seuil_pour_fpr(scores_benins, fpr_cible: float = 0.01) -> float:
    s = np.sort(np.asarray(scores_benins, dtype=np.float64))[::-1]        # du plus anormal au plus normal
    k = int(np.floor(fpr_cible * len(s) + 1e-9))                         # nombre de lignes autorisées au-dessus
    return float(s[-1]) if k >= len(s) else float(np.nextafter(s[k], np.inf))


essai = np.random.default_rng(0).normal(size=5_000)
assert seuil_pour_fpr(essai, 0.01) == threshold_for_fpr(essai, 0.01)
print("Seuil identique à aegis.ml.evaluate.threshold_for_fpr ; part au-dessus :", np.mean(essai >= seuil_pour_fpr(essai)))
'''))
    cells.append(code(r'''
def sous_echantillon(X, n, graine: int = 42):
    if n is None or len(X) <= n:
        return X
    return X[np.sort(np.random.default_rng(graine).choice(len(X), n, replace=False))]


def etudier(X_train_benin, X_val_benin, X_test, lab_test, extras: dict, tailles: dict):
    """Entraîne chaque détecteur, calibre son seuil et mesure les taux d'alerte. Renvoie (tableau, scores)."""
    lignes, scores = [], {}
    benin = lab_test == "benign"
    for nom, entrainer in DETECTEURS.items():
        X_fit = sous_echantillon(X_train_benin, tailles.get(nom))
        print(f"-> {nom} : apprentissage sur {len(X_fit):,} lignes bénignes")
        t0 = time.perf_counter()
        score = entrainer(X_fit)
        t_fit = time.perf_counter() - t0
        s_val = score(X_val_benin)
        seuil = seuil_pour_fpr(s_val, 0.01)
        t0 = time.perf_counter()
        s_test = score(X_test)
        us_ligne = (time.perf_counter() - t0) * 1e6 / len(X_test)
        alerte = s_test >= seuil
        ligne = {"détecteur": nom, "lignes d'entraînement": len(X_fit), "entraînement (s)": round(t_fit, 2),
                 "µs / ligne (lot)": round(us_ligne, 1), "FPR validation": float(np.mean(s_val >= seuil)),
                 "FPR test": float(alerte[benin].mean()), "DR test (attaques connues)": float(alerte[~benin].mean()),
                 "ROC-AUC test": round(float(roc_auc_score(~benin, s_test)), 4)}
        for classe in sorted(set(lab_test) - {"benign"}):
            ligne[f"DR {classe}"] = float(alerte[lab_test == classe].mean())
        scores[nom] = {"seuil": seuil, "bénin (test)": s_test[benin], "attaques connues (test)": s_test[~benin]}
        for split, (X_extra, lab_extra) in extras.items():
            s_extra = score(X_extra)
            attaque = lab_extra != "benign"
            ligne[f"DR {split} (toutes)"] = float(np.mean(s_extra[attaque] >= seuil))
            for famille in sorted(set(lab_extra[attaque])):
                ligne[f"DR {split} : {famille}"] = float(np.mean(s_extra[lab_extra == famille] >= seuil))
            if split == "zeroday":
                scores[nom]["zero-day"] = s_extra[attaque]
        lignes.append(ligne)
    return pd.DataFrame(lignes).set_index("détecteur"), scores


def afficher(tableau: pd.DataFrame) -> None:
    taux = [c for c in tableau.columns if c.startswith(("DR", "FPR"))]
    display(en_pourcent(tableau, taux).T)


def histogrammes(scores: dict, titre: str) -> None:
    couleurs = {"bénin (test)": PALETTE[0], "attaques connues (test)": PALETTE[1], "zero-day": PALETTE[2]}
    fig, axes = plt.subplots(2, 3, figsize=(15, 7.5))
    axes = axes.ravel()
    for ax in axes[len(scores):]:
        ax.axis("off")
    for ax, (nom, s) in zip(axes, scores.items()):
        series = {k: v for k, v in s.items() if k in couleurs and len(v)}
        tout = np.concatenate(list(series.values()))
        bas, haut = np.percentile(tout, [0.5, 99.5])
        bas, haut = min(bas, s["seuil"]), max(haut, s["seuil"])
        if haut <= bas:
            haut = bas + 1.0
        for cle, valeurs in series.items():
            ax.hist(np.clip(valeurs, bas, haut), bins=60, range=(bas, haut), density=True, histtype="step",
                    lw=1.6, color=couleurs[cle], label=cle)
        ax.axvline(s["seuil"], color=ENCRE, ls="--", lw=1)
        ax.set_yscale("log")
        ax.set_title(nom)
        ax.set_xlabel("score d'anomalie (pointillés : seuil)")
    poignees, libelles = axes[0].get_legend_handles_labels()
    axes[-1].legend(poignees + [plt.Line2D([], [], color=ENCRE, ls="--", lw=1)],
                    libelles + ["seuil calibré (1 % du bénin de validation)"], loc="center", fontsize=10)
    fig.suptitle(titre)
    fig.tight_layout()
    plt.show()
'''))
    cells.append(md(r'''
## 4. Jeu HTTP du labo (`aegis_lab_http`)

Splits utilisés : apprentissage sur `train` bénin, seuil sur `val` bénin, mesure sur `test`, `zeroday`
(`path_traversal`, `cmd_injection`) et `evasion` (SQLi/XSS obfusquées).
'''))
    cells.append(code(r'''
from aegis.datasets import PREPARED_ROOT, list_prepared, load_prepared

JEUX = list_prepared()
LAB = load_prepared("aegis_lab_http") if "aegis_lab_http" in JEUX else None
if LAB is None:
    note("`aegis_lab_http` n'est pas préparé : `python -m aegis capture --duration 900`.")
else:
    def Xl(split):
        df = LAB.frames[split]
        return df[LAB.feature_names].to_numpy(np.float32), df["label"].astype(str).to_numpy()

    X_tr, l_tr = Xl("train")
    X_va, l_va = Xl("val")
    X_te, l_te = Xl("test")
    EXTRAS_LAB = {s: Xl(s) for s in ("zeroday", "evasion") if s in LAB.frames}
    TAILLES_LAB = {"One-Class SVM": 1_500 if RAPIDE else 3_000, "LOF": 3_000 if RAPIDE else 8_000,
                   "DBSCAN": 2_000 if RAPIDE else 4_000, "Isolation Forest": None, "K-Means": None}
    print(f"bénin train {np.sum(l_tr == 'benign'):,} | bénin val {np.sum(l_va == 'benign'):,} | test {len(l_te):,} | "
          + " | ".join(f"{s} {len(v[1]):,}" for s, v in EXTRAS_LAB.items()))
    RES_LAB, SCORES_LAB = etudier(X_tr[l_tr == "benign"], X_va[l_va == "benign"], X_te, l_te, EXTRAS_LAB, TAILLES_LAB)
    afficher(RES_LAB)
'''))
    cells.append(code(r'''
if LAB is not None:
    histogrammes(SCORES_LAB, "aegis_lab_http : scores d'anomalie (densité, échelle log)")
'''))
    cells.append(md(r'''
**Comment lire** : sur chaque histogramme, la courbe bleue (trafic bénin de test) doit rester **à gauche** du seuil
(pointillés) : seul ~1 % la dépasse, par construction. Plus les courbes orange (attaques connues) et verte (zero-day)
sont **à droite** du seuil, plus le détecteur les signale. Dans le tableau, comparez « FPR validation » et « FPR test » :
si le FPR de test s'éloigne nettement de 1 %, le calibrage ne se transfère pas bien (le trafic bénin de test diffère
de celui de validation). Un « FPR validation » **inférieur** à 1 % est normal quand beaucoup de requêtes bénignes ont
exactement le même score (requêtes identiques) : la règle ne dépasse jamais le budget, ex æquo compris.
Regardez enfin les lignes par classe : un détecteur peut très bien attraper une famille et en ignorer totalement
une autre.
'''))
    cells.append(md(r'''
## 5. Flux réseau (`cic_combined`, sous-échantillon)

`cic_combined` contient plusieurs millions de flux : on lit un **sous-échantillon aléatoire** directement dans les
fichiers parquet, lot par lot (la mémoire reste faible), avec une probabilité de tirage par classe calculée à partir
des effectifs de la carte. On garde les splits spéciaux `zeroday` (`heartbleed`, `infiltration`, `web_attack`) et
`attempted` (attaques tentées, avec leur vraie classe).
'''))
    cells.append(code(r'''
import pyarrow.parquet as pq


def echantillonner(nom: str, split: str, par_classe=None, total=None, classes=None, benin=None,
                   graine: int = 0) -> pd.DataFrame:
    """Tirage aléatoire lot par lot, sans tout charger : environ par_classe lignes par classe (benin lignes pour la
    classe benign si précisé), ou environ total lignes (tirage proportionnel)."""
    carte = json.loads((PREPARED_ROOT / nom / "card.json").read_text(encoding="utf-8"))
    effectifs = {c: n for c, n in carte["counts"][split].items() if classes is None or c in classes}
    if par_classe is not None:
        proba = {c: min(1.0, (benin if c == "benign" and benin else par_classe) / n) for c, n in effectifs.items()}
    else:
        proba = {c: min(1.0, total / max(sum(effectifs.values()), 1)) for c in effectifs}
    rng = np.random.default_rng(graine)
    morceaux = []
    fichier = pq.ParquetFile(PREPARED_ROOT / nom / f"{split}.parquet")
    for lot in fichier.iter_batches(batch_size=262_144, columns=carte["feature_names"] + ["label"]):
        df = lot.to_pandas()
        garder = rng.random(len(df)) < df["label"].astype(str).map(proba).fillna(0.0).to_numpy()
        if garder.any():
            morceaux.append(df.loc[garder])
    return pd.concat(morceaux, ignore_index=True) if morceaux else pd.DataFrame()


CIC_OK = "cic_combined" in JEUX
if not CIC_OK:
    note("`cic_combined` n'est pas préparé : `python -m aegis dataset cicids2017`, `... csecicids2018`, puis `... combined`.")
else:
    carte_cic = json.loads((PREPARED_ROOT / "cic_combined" / "card.json").read_text(encoding="utf-8"))
    FEATURES_CIC = carte_cic["feature_names"]
    t0 = time.perf_counter()
    df_tr = echantillonner("cic_combined", "train", total=10_000 if RAPIDE else 30_000, classes={"benign"}, graine=1)
    df_va = echantillonner("cic_combined", "val", total=4_000 if RAPIDE else 10_000, classes={"benign"}, graine=2)
    df_te = echantillonner("cic_combined", "test", par_classe=1_500 if RAPIDE else 3_000,
                           benin=5_000 if RAPIDE else 20_000, graine=3)      # plus de bénin : FPR plus stable
    df_zd = echantillonner("cic_combined", "zeroday", par_classe=10_000, graine=4)            # petit split : tout
    df_at = echantillonner("cic_combined", "attempted", par_classe=500 if RAPIDE else 1_000, graine=5)
    print(f"échantillonnage en {time.perf_counter() - t0:.1f} s")

    def Xc(df):
        X = np.nan_to_num(df[FEATURES_CIC].to_numpy(np.float32), nan=0.0, posinf=0.0, neginf=0.0)
        return X, df["label"].astype(str).to_numpy()

    Xc_tr, _ = Xc(df_tr)
    Xc_va, _ = Xc(df_va)
    Xc_te, lc_te = Xc(df_te)
    EXTRAS_CIC = {"zeroday": Xc(df_zd), "attempted": Xc(df_at)}
    display(pd.DataFrame({"train (bénin)": df_tr["label"].value_counts(), "val (bénin)": df_va["label"].value_counts(),
                          "test": df_te["label"].value_counts(), "zeroday": df_zd["label"].value_counts(),
                          "attempted": df_at["label"].value_counts()}).fillna(0).astype(int))
'''))
    cells.append(code(r'''
if CIC_OK:
    TAILLES_CIC = {"One-Class SVM": 1_500 if RAPIDE else 3_000, "LOF": 3_000 if RAPIDE else 8_000,
                   "DBSCAN": 2_000 if RAPIDE else 4_000, "Isolation Forest": None, "K-Means": None}
    RES_CIC, SCORES_CIC = etudier(Xc_tr, Xc_va, Xc_te, lc_te, EXTRAS_CIC, TAILLES_CIC)
    afficher(RES_CIC)
'''))
    cells.append(code(r'''
if CIC_OK:
    histogrammes(SCORES_CIC, "cic_combined (sous-échantillon) : scores d'anomalie (densité, échelle log)")
'''))
    cells.append(md(r'''
**Comparer avec le jeu HTTP** : si les taux de détection sont nettement plus bas ici, c'est attendu. Le trafic bénin
des jeux CIC est bien plus varié que celui du labo (des centaines de machines, de nombreux services), donc le « normal »
appris est large ; et beaucoup de flux d'attaque, pris **un par un**, ressemblent à des flux ordinaires (une connexion
d'un DoS ou d'une force brute a l'air banale ; c'est leur **nombre** qui trahit l'attaque). Le split `attempted`
contient, par définition, des tentatives sans charge malveillante visible. C'est la limite principale de la
détection d'anomalies **flux par flux** — et la raison pour laquelle le modèle supervisé reste indispensable sur les
attaques connues.
'''))
    cells.append(md(r'''
## 6. Pourquoi le non supervisé compte pour les zero-day... et ses limites

**Pourquoi il compte**

- Un modèle supervisé ne reconnaît que les classes qu'on lui a montrées (notebook 02). Un détecteur de nouveauté n'a
  besoin d'**aucun exemple d'attaque** : tout ce qui sort du « normal » appris est signalé. C'est la seule défense
  contre une famille jamais vue (lignes « DR zeroday » des tableaux).
- Dans l'IDPS, le modèle d'anomalies est consulté **quand les signatures et le modèle supervisé disent tous deux
  « bénin »** ([aegis/detection/engine.py](../aegis/detection/engine.py)) ; une alerte porte alors l'étiquette
  `anomaly` (« zero-day possible ») et demande l'avis d'un analyste.
- Pour le trafic **réel** de ce PC, AEGIS apprend de la même façon la normalité *de cette machine*, sans étiquettes
  ([aegis/ml/realbaseline.py](../aegis/ml/realbaseline.py), modèle exporté dans `models/real/`).

**Ses limites** (à lire dans les tableaux ci-dessus)

- **Le compromis seuil / faux positifs** : abaisser le seuil détecte plus, mais chaque point de FPR en plus, c'est des
  milliers d'alertes inutiles sur un gros trafic. Le budget de 1 % est un choix opérationnel, pas une loi.
- **Les attaques qui ressemblent au normal passent** : une attaque dont chaque requête ou flux a l'air ordinaire
  (rythme lent, requêtes de connexion banales, tentatives « attempted » sans charge utile) reste sous le seuil.
- **Pas de nom d'attaque** : le détecteur dit « inhabituel », pas « injection SQL » ; l'analyste doit qualifier.
- **Le « normal » change** (*concept drift*) : nouvelles applications, nouveaux usages. Le seuil, calibré sur la
  validation, doit être recalibré sur du trafic récent.
- **Contamination** : si le trafic d'apprentissage contient des attaques non repérées, elles deviennent « normales ».
- **Les jeux de laboratoire sont plus simples que la réalité** : les taux mesurés ici sont optimistes.

C'est pourquoi AEGIS combine les trois approches (signatures + supervisé + anomalies) : chacune couvre un angle mort
des autres.
'''))
    cells.append(md(r'''
## 7. Résultats de l'étude complète (si disponibles)

L'étude complète entraîne aussi un auto-encodeur (réseau de neurones, GPU) en plus des cinq détecteurs, sur
beaucoup plus de données, et choisit le détecteur au meilleur taux de détection **zero-day** à FPR calibré
([aegis/ml/selection.py](../aegis/ml/selection.py), fonction `select_anomaly`).
'''))
    cells.append(code(r'''
PY = ".\\.venv\\Scripts\\python.exe"
COMMANDES = {"aegis_lab_http": f"{PY} -m aegis ml study --dataset aegis_lab_http --profile full --export-plane http",
             "cic_combined": f"{PY} -m aegis ml study --dataset cic_combined --profile standard --export-plane network"}
for jeu, commande in COMMANDES.items():
    chemin = ROOT / "reports" / "ml" / jeu / "results.json"
    if not chemin.exists():
        note(f"`reports/ml/{jeu}/results.json` n'existe pas encore. Il est produit par :\n\n```powershell\n{commande}\n```")
        continue
    etude = json.loads(chemin.read_text(encoding="utf-8"))
    note(f"**{jeu}** — profil `{etude['profile']}`, terminé le {etude['finished_at']}"
         + (" — *profil quick : vérification de la chaîne, pas une comparaison*" if etude["profile"] == "quick" else ""))
    colonnes = ["display_name", "status", "train_rows", "test_detection_rate", "test_fpr", "test_roc_auc",
                "zeroday_detection_rate", "evasion_detection_rate", "attempted_detection_rate", "latency_p99_ms"]
    table = pd.DataFrame([{c: r.get(c) for c in colonnes} for r in etude["unsupervised"]]).set_index("display_name")
    display(en_pourcent(table.dropna(axis=1, how="all"), ["test_detection_rate", "test_fpr", "zeroday_detection_rate",
                                                          "evasion_detection_rate", "attempted_detection_rate"]))
    print("Sélection :", etude["selection"]["anomaly"].get("justification"))
'''))
    cells.append(md(r'''
## 8. À retenir

- Les détecteurs non supervisés apprennent **le normal seulement** ; le seuil est **calibré** pour un budget de faux
  positifs (1 % du trafic bénin de validation).
- Ils sont moins précis qu'un modèle supervisé sur les attaques connues, mais ce sont les **seuls** à pouvoir signaler
  une famille jamais vue.
- Leurs limites (attaques discrètes, dérive du normal, absence de nom d'attaque) expliquent l'architecture **hybride**
  d'AEGIS et la présence d'un analyste humain dans la boucle.

Suite : [04_comparaison_et_selection.ipynb](04_comparaison_et_selection.ipynb).
'''))
    return cells


# =====================================================================================
# 04 - Comparaison et sélection
# =====================================================================================
def notebook_04() -> list:
    cells = []
    cells.append(md(entete("04", "04. Comparaison des modèles et sélection « cyber »") + r'''

**Objectif** : lire les résultats des **études complètes** (tous les modèles, optimisés, sur les données complètes),
les comparer et comprendre **pourquoi** AEGIS retient tel modèle pour l'IDPS.

Une étude ([aegis/ml/study.py](../aegis/ml/study.py)) écrit dans `reports/ml/<jeu>/` :

| fichier | contenu |
|---|---|
| `results.json` | tout : configuration, matériel, chaque modèle (métriques, seuil, temps, détails), sélection, détection hybride |
| `metrics_supervised.csv` | une ligne par modèle supervisé (macro-F1, taux de détection, FPR, latences, ...) |
| `metrics_unsupervised.csv` | une ligne par détecteur d'anomalies (DR test, FPR test, DR zero-day, ...) |
| `report.md`, `figures/*.png` | rapport lisible et graphiques |
| `hpo/<modèle>_trials.csv`, `study.log` | essais d'optimisation des hyper-paramètres, journal |

Les autres sources lues ici : les **modèles déployés** (`models/<plan>/model_card.json`), les **tests croisés**
entre jeux (`reports/ml/cross/`) et la **ligne de base du trafic réel** de ce PC (`reports/ml/pc_real_flows/`).
Chaque section indique la commande qui produit un fichier manquant. Aucun chiffre n'est saisi à la main.
'''))
    cells.append(md("## 1. Mise en place"))
    cells.append(code(SETUP))
    cells.append(code(r'''
RAPPORTS = ROOT / "reports" / "ml"
PY = ".\\.venv\\Scripts\\python.exe"
# Commandes de scripts/train_all.ps1 (profil « full » pour les petits jeux, « standard » pour les millions de lignes)
COMMANDES = {
    "aegis_lab_http": "-m aegis ml study --dataset aegis_lab_http --profile full --export-plane http",
    "cic_combined": "-m aegis ml study --dataset cic_combined --profile standard --export-plane network",
    "aegis_lab_flows": "-m aegis ml study --dataset aegis_lab_flows --profile full",
    "nsl_kdd": "-m aegis ml study --dataset nsl_kdd --profile full --export-plane benchmark",
    "cicids2017": "-m aegis ml study --dataset cicids2017 --profile standard",
    "csecicids2018": "-m aegis ml study --dataset csecicids2018 --profile standard",
}
COLS_SUP = ["display_name", "status", "macro_f1_attacks", "detection_rate", "fpr", "precision", "accuracy", "mcc",
            "roc_auc", "latency_p99_ms", "threshold", "train_rows", "device", "fit_seconds"]
COLS_ANO = ["display_name", "status", "test_detection_rate", "test_fpr", "test_roc_auc", "zeroday_detection_rate",
            "evasion_detection_rate", "attempted_detection_rate", "latency_p99_ms", "train_rows", "device"]
TAUX = ["macro_f1_attacks", "detection_rate", "fpr", "precision", "accuracy", "test_detection_rate", "test_fpr",
        "zeroday_detection_rate", "evasion_detection_rate", "attempted_detection_rate", "zeroday_flagged_rate",
        "cross_test_detection_rate"]


def commande(jeu: str) -> str:
    return f"{PY} {COMMANDES.get(jeu, f'-m aegis ml study --dataset {jeu} --profile standard')}"


def manquant(chemin: Path, cmd: str) -> None:
    note(f"**Fichier absent** : `{chemin.relative_to(ROOT).as_posix()}`. Il est produit par :\n\n```powershell\n{cmd}\n```")


def charger_etude(jeu: str):
    """(results, tableau supervisé, tableau anomalies) ou None si l'étude n'existe pas encore."""
    chemin = RAPPORTS / jeu / "results.json"
    if not chemin.exists():
        manquant(chemin, commande(jeu))
        return None
    res = json.loads(chemin.read_text(encoding="utf-8"))
    csv_sup, csv_ano = RAPPORTS / jeu / "metrics_supervised.csv", RAPPORTS / jeu / "metrics_unsupervised.csv"
    sup = pd.read_csv(csv_sup) if csv_sup.exists() else pd.DataFrame([{k: v for k, v in r.items() if k != "details"}
                                                                      for r in res["supervised"]])
    # results.json contient aussi des colonnes absentes du CSV (ex. attempted_detection_rate)
    plats = pd.DataFrame([{k: v for k, v in r.items() if k != "details"} for r in res["supervised"]])
    for c in plats.columns:
        if c not in sup.columns:
            sup[c] = plats[c].values
    ano = pd.DataFrame([{k: v for k, v in r.items() if k != "details"} for r in res["unsupervised"]])
    if csv_ano.exists() and not len(ano):
        ano = pd.read_csv(csv_ano)
    return res, sup, ano
'''))
    cells.append(md(r'''
## 2. Inventaire des études disponibles

Le **profil** compte : `quick` = quelques minutes sur de petits sous-échantillons, 2 essais d'optimisation par modèle
(vérifie que la chaîne fonctionne, **ne sert pas à comparer**) ; `standard` et `full` = l'étude réelle.
'''))
    cells.append(code(r'''
lignes = []
for dossier in sorted(p for p in RAPPORTS.iterdir() if p.is_dir()) if RAPPORTS.exists() else []:
    chemin = dossier / "results.json"
    if not chemin.exists():
        continue
    try:
        r = json.loads(chemin.read_text(encoding="utf-8"))
    except ValueError:
        continue
    if r.get("format") != "aegis-ml-study/1":
        continue
    sel = r.get("selection", {})
    lignes.append({
        "étude": dossier.name, "plan": r["dataset"].get("plane"), "profil": r.get("profile"),
        "terminée le": r.get("finished_at"), "durée (min)": round((r.get("duration_s") or 0) / 60, 1),
        "supervisés OK": sum(m.get("status") == "ok" for m in r.get("supervised", [])),
        "anomalies OK": sum(m.get("status") == "ok" for m in r.get("unsupervised", [])),
        "supervisé retenu": sel.get("supervised", {}).get("selected"),
        "contraintes respectées": sel.get("supervised", {}).get("constraints_met"),
        "anomalies retenu": sel.get("anomaly", {}).get("selected"), "erreurs": len(r.get("errors", [])),
    })
INVENTAIRE = pd.DataFrame(lignes)
if len(INVENTAIRE):
    display(INVENTAIRE.set_index("étude"))
    rapides = INVENTAIRE[INVENTAIRE["profil"] == "quick"]["étude"].tolist()
    if rapides:
        note(f"**Attention** : {', '.join(rapides)} = profil `quick` (vérification de la chaîne). Relancer avec le "
             "profil `standard` ou `full` pour des chiffres à commenter.")
else:
    note("Aucune étude terminée. Lancer par exemple :\n\n```powershell\n" + commande("aegis_lab_http") + "\n```\n\n"
         "ou tout enchaîner : `powershell -ExecutionPolicy Bypass -File scripts\\train_all.ps1`.")
'''))
    cells.append(md(r'''
## 3. Les outils de lecture

`afficher_etude(jeu)` affiche, pour une étude :

1. le tableau des **modèles supervisés** (test) et quatre graphiques : macro-F1 sur les attaques, taux de détection,
   FPR (pointillés : contrainte 1 %), latence p99 (pointillés : contrainte 5 ms) — le modèle retenu est en orange ;
2. le nuage **taux de détection / FPR** de tous les modèles (en haut à gauche = idéal) ;
3. le tableau des **détecteurs d'anomalies** ;
4. la **sélection** : classement, contraintes violées, justification, et comparaison avec le modèle à la meilleure
   accuracy ;
5. la détection **hybride** (supervisé OU anomalies) et les splits spéciaux (`zeroday`, `evasion`, `attempted`).
'''))
    cells.append(code(r'''
from matplotlib.patches import Patch

from aegis.ml.selection import DEFAULT_WEIGHTS, select_supervised


def graphes_supervises(sup: pd.DataFrame, retenu, titre: str, fpr_max: float, latence_max: float) -> None:
    ok = sup[sup["status"] == "ok"].sort_values("macro_f1_attacks", ascending=False)
    if not len(ok):
        return
    couleurs = [PALETTE[1] if n == retenu else PALETTE[0] for n in ok["name"]]
    fig, axes = plt.subplots(1, 4, figsize=(16, 0.42 * len(ok) + 1.8), sharey=True)
    for ax, (col, libelle, limite, log) in zip(axes, [
            ("macro_f1_attacks", "macro-F1 (classes d'attaque)", None, False),
            ("detection_rate", "taux de détection", None, False),
            ("fpr", "taux de faux positifs (FPR)", fpr_max, False),
            ("latency_p99_ms", "latence p99 (ms, log)", latence_max, True)]):
        ax.barh(ok["display_name"], ok[col].astype(float), color=couleurs, height=0.6)
        if limite is not None:
            ax.axvline(limite, color=ENCRE, ls="--", lw=1)
        if log:
            ax.set_xscale("log")
        ax.set_title(libelle)
        ax.grid(axis="y", visible=False)
    axes[0].invert_yaxis()
    fig.legend(handles=[Patch(color=PALETTE[1], label="modèle retenu"), Patch(color=PALETTE[0], label="autres modèles")],
               loc="lower center", ncols=2)
    fig.suptitle(titre)
    fig.tight_layout(rect=(0, 0.08, 1, 0.95))
    plt.show()


def nuage_dr_fpr(sup: pd.DataFrame, ano: pd.DataFrame, titre: str, fpr_max: float, a_nommer=()) -> None:
    """Un point par modèle ; seuls les modèles de a_nommer sont étiquetés (les autres sont dans les tableaux)."""
    fig, ax = plt.subplots(figsize=(9, 5))
    series = [("supervisés", sup[sup["status"] == "ok"], "fpr", "detection_rate", PALETTE[0])]
    if len(ano):
        series.append(("anomalies", ano[ano["status"] == "ok"], "test_fpr", "test_detection_rate", PALETTE[1]))
    for libelle, df, x, y, couleur in series:
        ax.scatter(df[x].astype(float), df[y].astype(float), s=60, color=couleur, label=libelle,
                   edgecolors="#ffffff", linewidths=1.5, zorder=3)
        for _, r in df.iterrows():
            if r["name"] in a_nommer and pd.notna(r[x]) and pd.notna(r[y]):
                ax.annotate(r["display_name"], (float(r[x]), float(r[y])), textcoords="offset points", xytext=(6, -10),
                            fontsize=8, color=ENCRE)
    ax.axvline(fpr_max, color=ENCRE, ls="--", lw=1)
    ax.set_xscale("symlog", linthresh=1e-3)
    ax.set_xlabel("taux de faux positifs (test, échelle symlog ; pointillés : budget)")
    ax.set_ylabel("taux de détection (test)")
    ax.set_title(titre + " (étiquetés : modèles retenus et le plus « exact »)")
    ax.legend(loc="center left", bbox_to_anchor=(1.01, 0.5))
    fig.tight_layout()
    plt.show()


def afficher_etude(jeu: str, detail: bool = True):
    charge = charger_etude(jeu)
    if charge is None:
        return None
    res, sup, ano = charge
    cfg, sel = res["config"], res["selection"]
    fpr_max, latence_max = cfg.get("target_fpr", 0.01), cfg.get("max_latency_ms", 5.0)
    retenu = sel["supervised"].get("selected")
    note(f"**{jeu}** — plan `{res['dataset'].get('plane')}`, profil `{res['profile']}`, lignes utilisées "
         f"{cfg.get('rows_used')} — [rapport](../reports/ml/{jeu}/report.md)")
    display(en_pourcent(sup[[c for c in COLS_SUP if c in sup.columns]].set_index("display_name")
                        .sort_values("macro_f1_attacks", ascending=False), TAUX))
    if detail:
        graphes_supervises(sup, retenu, f"{jeu} : modèles supervisés (test)", fpr_max, latence_max)
        ok = sup[sup["status"] == "ok"]
        a_nommer = {retenu, sel["anomaly"].get("selected")}
        if len(ok) and "accuracy" in ok:
            a_nommer.add(ok.loc[ok["accuracy"].astype(float).idxmax(), "name"])
        nuage_dr_fpr(sup, ano, f"{jeu} : détection vs faux positifs", fpr_max, a_nommer)
    if len(ano):
        print("Détecteurs d'anomalies (appris sur le trafic bénin seulement) :")
        display(en_pourcent(ano[[c for c in COLS_ANO if c in ano.columns]].set_index("display_name"), TAUX))
    return res, sup, ano
'''))
    cells.append(code(r'''
def afficher_selection(res: dict, sup: pd.DataFrame) -> None:
    sel = res["selection"]
    note("**Décision (supervisé)** : " + str(sel["supervised"].get("justification")))
    classement = pd.DataFrame(sel["supervised"].get("ranking", []))
    if len(classement):
        classement["violations"] = classement["violations"].map(lambda v: "; ".join(v) if v else "-")
        display(en_pourcent(classement.set_index("rank_by_macro_f1")[["display_name", "eligible", "macro_f1_attacks",
                                                                     "detection_rate", "fpr", "latency_p99_ms",
                                                                     "violations"]], TAUX))
    ok = sup[sup["status"] == "ok"]
    if len(ok) and "accuracy" in ok:
        exact = ok.loc[ok["accuracy"].astype(float).idxmax()]
        retenu = sel["supervised"].get("selected")
        ligne_retenu = ok[ok["name"] == retenu]
        if exact["name"] != retenu and len(ligne_retenu):
            r = ligne_retenu.iloc[0]
            ligne = classement[classement["name"] == exact["name"]] if len(classement) else pd.DataFrame()
            raison = ligne["violations"].iloc[0] if len(ligne) else "-"
            debut = (f"Le modèle le plus « exact » en test ({exact['display_name']}, accuracy {float(exact['accuracy']):.5f}) "
                     f"n'est PAS celui retenu ({r['display_name']}, accuracy {float(r['accuracy']):.5f})")
            ligne_r = classement[classement["name"] == retenu] if len(classement) else pd.DataFrame()
            f1_val_exact = float(ligne["sel_macro_f1_attacks"].iloc[0]) if len(ligne) and "sel_macro_f1_attacks" in ligne else None
            f1_val_r = float(ligne_r["sel_macro_f1_attacks"].iloc[0]) if len(ligne_r) and "sel_macro_f1_attacks" in ligne_r else None
            if raison not in ("", "-"):
                print(f"{debut} : il viole les contraintes ({raison}).")
            elif f1_val_exact is not None and f1_val_r is not None and f1_val_exact < f1_val_r:
                print(f"{debut} : il respecte les contraintes, mais sa macro-F1 sur les attaques en validation "
                      f"({f1_val_exact:.6f}) est plus faible ({f1_val_r:.6f} pour le modèle retenu). La règle privilégie "
                      "la détection de chaque famille d'attaque, pas la part globale de lignes bien classées, "
                      "et elle décide sur la validation, jamais sur le test.")
            elif f1_val_exact is not None and f1_val_exact == f1_val_r:
                print(f"{debut} : les deux respectent les contraintes et sont à égalité exacte de macro-F1 en validation "
                      f"({f1_val_r:.6f}) ; l'égalité est départagée par le taux de détection, puis par la latence.")
            else:
                print(f"{debut} : la règle (contraintes, puis macro-F1 sur les attaques en validation) en a décidé "
                      "ainsi ; voir la justification ci-dessus.")
        elif sel["supervised"].get("constraints_met"):
            print(f"Ici, le modèle à la meilleure accuracy ({exact['display_name']}) est aussi le modèle retenu : "
                  "il respecte les contraintes. Ce n'est pas garanti en général.")
        else:
            print(f"Aucun modèle ne respecte toutes les contraintes : le modèle retenu ({exact['display_name']}, ici aussi "
                  "le plus exact) est SIGNALÉ (flagged) ; les contraintes violées sont dans le classement ci-dessus.")
    # la sélection est reproductible : on la recalcule à partir du tableau
    lignes = sup.to_dict("records")
    refait = select_supervised(lignes, max_fpr=res["config"].get("target_fpr", 0.01),
                               max_latency_ms=res["config"].get("max_latency_ms", 5.0))
    print("Sélection recalculée à partir du tableau :", refait["selected"],
          "(identique)" if refait["selected"] == sel["supervised"].get("selected") else "(différente !)")
    ponderes = sel.get("weighted_scores") or []
    if ponderes:
        print(f"\nScore multicritère pondéré (pour discussion seulement, poids {DEFAULT_WEIGHTS}) :")
        display(en_pourcent(pd.DataFrame(ponderes).set_index("rank")[["display_name", "score", "detection_rate", "fpr",
                                                                       "macro_f1_attacks", "latency_p99_ms"]], TAUX))
    note("**Décision (anomalies)** : " + str(sel["anomaly"].get("justification")))


def afficher_hybride_et_extras(res: dict, sup: pd.DataFrame) -> None:
    hyb = res.get("hybrid")
    if hyb:
        lignes = []
        for split in ["test"] + [k for k in hyb if k not in ("test", "supervised", "anomaly", "rule",
                                                              "latency_p99_ms_upper_bound")]:
            part = hyb.get(split)
            if isinstance(part, dict) and "hybrid" in part:
                lignes.append({"split": split, f"DR {hyb['supervised']}": part["supervised"].get("detection_rate"),
                               f"DR {hyb['anomaly']}": part["anomaly"].get("detection_rate"),
                               "DR hybride": part["hybrid"].get("detection_rate"), "FPR hybride": part["hybrid"].get("fpr")})
        print("Détection hybride —", hyb.get("rule"))
        tab = pd.DataFrame(lignes).set_index("split")
        display(en_pourcent(tab, tab.columns))
        if hyb.get("latency_p99_ms_upper_bound") is not None:
            print(f"Les deux modèles jugent chaque requête : p99 cumulé ≤ {hyb['latency_p99_ms_upper_bound']:.3f} ms")
    extras = [c for c in ("zeroday_flagged_rate", "evasion_detection_rate", "attempted_detection_rate",
                          "cross_test_detection_rate") if c in sup.columns and sup[c].notna().any()]
    if extras:
        print("Splits spéciaux, modèles supervisés (part des attaques qui déclenchent une alerte) :")
        display(en_pourcent(sup[sup["status"] == "ok"].set_index("display_name")[extras], extras))
'''))
    cells.append(md(r'''
## 4. Plan HTTP : `aegis_lab_http` (le modèle de la passerelle)

C'est le modèle qui juge **chaque requête web** dans l'IDPS (export dans `models/http/`).
'''))
    cells.append(code(r'''
ETUDE_HTTP = afficher_etude("aegis_lab_http")
'''))
    cells.append(md(r'''
### 4.1 La sélection « cyber » : le plus exact n'est pas forcément le meilleur

La fonction `select_supervised` ([aegis/ml/selection.py](../aegis/ml/selection.py)) applique une **optimisation sous
contraintes**, mesurée sur le **test** :

1. **contraintes dures** : FPR ≤ 1 % (chaque faux positif = une alerte à traiter, et en mode IPS un utilisateur
   légitime bloqué) et latence p99 d'une requête sur CPU ≤ 5 ms (l'IPS est **en ligne** : chaque requête attend le verdict) ;
2. parmi les modèles qui les respectent : la meilleure **macro-F1 sur les classes d'attaque** (trouver *toutes* les
   familles, pas seulement les fréquentes) ;
3. égalités : taux de détection, puis latence ;
4. si aucun modèle ne respecte les contraintes : la meilleure macro-F1 est retenue mais **signalée** (`flagged`).

Pourquoi pas l'accuracy ? Elle est dominée par les classes nombreuses (souvent le trafic bénin) : un modèle peut
gagner un peu d'accuracy tout en produisant **trop de faux positifs** — à l'échelle d'un SOC, 1 % d'un million de
requêtes bénignes par jour = 10 000 alertes inutiles. Le score multicritère pondéré est affiché pour la discussion
mais ne décide pas : des poids sont toujours un peu arbitraires, des contraintes sont explicites.

Le détecteur d'anomalies est choisi sur son taux de détection **zero-day** au seuil calibré (FPR test ≤ 2 %).
'''))
    cells.append(code(r'''
if ETUDE_HTTP is not None:
    afficher_selection(*ETUDE_HTTP[:2])
    afficher_hybride_et_extras(*ETUDE_HTTP[:2])
'''))
    cells.append(md(r'''
## 5. Plan réseau : `cic_combined` (le modèle des flux)

Le modèle qui juge les **flux réseau** (capteur du labo et trafic réel), entraîné sur CIC-IDS2017 + CSE-CIC-IDS2018
(export dans `models/network/`). Le split `attempted` mesure la détection des attaques tentées.
'''))
    cells.append(code(r'''
ETUDE_RESEAU = afficher_etude("cic_combined")
if ETUDE_RESEAU is not None:
    afficher_selection(*ETUDE_RESEAU[:2])
    afficher_hybride_et_extras(*ETUDE_RESEAU[:2])
'''))
    cells.append(md(r'''
## 6. Les autres études

`aegis_lab_flows` (flux du labo), `nsl_kdd` (benchmark académique), `cicids2017` et `csecicids2018` (chaque jeu seul).
Affichage compact : tableau et décision.
'''))
    cells.append(code(r'''
ETUDES = {}
for jeu in ("aegis_lab_flows", "nsl_kdd", "cicids2017", "csecicids2018"):
    resultat = afficher_etude(jeu, detail=False)
    if resultat is not None:
        ETUDES[jeu] = resultat
        print("Décision :", resultat[0]["selection"]["supervised"].get("justification"))
'''))
    cells.append(md(r'''
### 6.1 Récapitulatif : le modèle retenu de chaque étude
'''))
    cells.append(code(r'''
toutes = {**({"aegis_lab_http": ETUDE_HTTP} if ETUDE_HTTP else {}),
          **({"cic_combined": ETUDE_RESEAU} if ETUDE_RESEAU else {}), **ETUDES}
lignes = []
for jeu, (res, sup, ano) in toutes.items():
    sel = res["selection"]["supervised"]
    m = sel.get("selected_metrics") or {}
    lignes.append({"étude": jeu, "profil": res["profile"], "supervisé retenu": m.get("display_name"),
                   "macro_f1_attacks": m.get("macro_f1_attacks"), "detection_rate": m.get("detection_rate"),
                   "fpr": m.get("fpr"), "latence p99 (ms)": m.get("latency_p99_ms"),
                   "contraintes respectées": sel.get("constraints_met"),
                   "anomalies retenu": (res["selection"]["anomaly"].get("selected_metrics") or {}).get("display_name")})
if lignes:
    display(en_pourcent(pd.DataFrame(lignes).set_index("étude"), TAUX))
else:
    note("Aucune étude disponible pour l'instant.")
'''))
    cells.append(md(r'''
## 7. Les modèles déployés dans l'IDPS (`models/<plan>/`)

L'export ([aegis/ml/export.py](../aegis/ml/export.py)) écrit, pour chaque plan, `best_model.joblib` (supervisé),
`anomaly_model.joblib` (anomalies) et `model_card.json` (métriques, seuils et **empreinte SHA-256** de chaque fichier).
Les fichiers joblib sont des *pickles* : les charger peut exécuter du code. L'IDPS ne charge donc un modèle **que si son
SHA-256 correspond à la carte** ([aegis/detection/ml.py](../aegis/detection/ml.py)). On refait ce contrôle ici
(lecture seule, sans dé-sérialiser les modèles).

| plan | utilisé pour | produit par |
|---|---|---|
| `http` | chaque requête de la passerelle | étude `aegis_lab_http --export-plane http` |
| `network` | flux du capteur labo et du trafic réel | étude `cic_combined --export-plane network` |
| `real` | normalité **de ce PC** (anomalies, trafic réel) | `python -m aegis.ml.realbaseline` |
| `benchmark` | comparaison NSL-KDD (non utilisé par l'IDPS) | étude `nsl_kdd --export-plane benchmark` |
'''))
    cells.append(code(r'''
from aegis.ml.export import sha256_file

PRODUCTEURS = {"http": commande("aegis_lab_http"), "network": commande("cic_combined"),
               "real": f"{PY} -m aegis.ml.realbaseline", "benchmark": commande("nsl_kdd")}


def resume_modele(part) -> str:
    if not part:
        return "-"
    nom = part.get("display_name") or part.get("name") or part.get("model")
    seuil = part.get("threshold")
    return f"{nom} (seuil {seuil:.4g})" if isinstance(seuil, (int, float)) else str(nom)


lignes = []
for plan, cmd in PRODUCTEURS.items():
    dossier = ROOT / "models" / plan
    chemin = dossier / "model_card.json"
    if not chemin.exists():
        manquant(chemin, cmd)
        continue
    carte = json.loads(chemin.read_text(encoding="utf-8"))
    sup, ano = carte.get("supervised"), carte.get("anomaly")
    binaire = ((sup or {}).get("metrics") or {}).get("binary") or {}
    integrite = []
    for role, f in (carte.get("files") or {}).items():
        fichier = dossier / f["file"]
        etat = "absent" if not fichier.exists() else ("OK" if sha256_file(fichier) == f["sha256"] else "DIFFÉRENT")
        integrite.append(f"{role}: {etat}")
    lignes.append({"plan": plan, "jeu": (carte.get("dataset") or {}).get("name"), "profil": carte.get("profile"),
                   "exporté le": carte.get("exported_at") or carte.get("trained_at"),
                   "supervisé": resume_modele(sup), "anomalies": resume_modele(ano),
                   "DR test (supervisé)": binaire.get("detection_rate"), "FPR test (supervisé)": binaire.get("fpr"),
                   "p99 ms (supervisé)": ((sup or {}).get("latency") or {}).get("p99_ms"),
                   "SHA-256": ", ".join(integrite) or "-"})
    justification = ((carte.get("selection") or {}).get("supervised") or {}).get("justification")
    if justification:
        print(f"[{plan}] {justification}")
if lignes:
    display(en_pourcent(pd.DataFrame(lignes).set_index("plan"), ["DR test (supervisé)", "FPR test (supervisé)"]))
'''))
    cells.append(md(r'''
## 8. Fiabilité entre environnements : tests croisés (`reports/ml/cross/`)

Un modèle peut obtenir un excellent score sur **son** test et s'effondrer sur le trafic d'un autre réseau (autres
utilisateurs, autres systèmes, autre outil de capture) : c'est la raison la plus courante de l'échec des IDS
« académiques » en production. `python -m aegis ml cross` ([aegis/ml/cross.py](../aegis/ml/cross.py)) entraîne sur le
jeu A (seuil réglé sur la validation de A) et évalue sur le test de A (**in-domain**) et sur le test de B
(**cross-domain**). Dégradation = métrique croisée − métrique in-domain (négatif = pire).
'''))
    cells.append(code(r'''
CROSS = RAPPORTS / "cross"
MODELES_ARBRES = "decision_tree,random_forest,extra_trees,xgboost,lightgbm,mlp,logistic_regression"
runs = []
for fichier in sorted(CROSS.glob("*__*.json")) if CROSS.exists() else []:
    try:
        donnees = json.loads(fichier.read_text(encoding="utf-8"))
    except ValueError:
        continue
    if donnees.get("format") == "aegis-ml-cross/1":
        runs.append(donnees)
if not runs:
    note("Aucun test croisé pour l'instant (`reports/ml/cross/` vide ou absent). Commandes (scripts/train_all.ps1) :\n\n"
         "```powershell\n"
         f"{PY} -m aegis ml cross --train cicids2017 --test csecicids2018 --models {MODELES_ARBRES} --profile standard\n"
         f"{PY} -m aegis ml cross --train csecicids2018 --test cicids2017 --models {MODELES_ARBRES} --profile standard\n"
         f"{PY} -m aegis ml cross --train cic_combined --test aegis_lab_flows --models {MODELES_ARBRES} --profile standard\n"
         "```")
else:
    lignes = []
    for run in runs:
        for m in run.get("models", []):
            if m.get("status") != "ok":
                continue
            ind, crx = m.get("in_domain") or {}, m.get("cross_domain") or {}
            lignes.append({"entraîné sur": run["train_dataset"], "testé sur": run["test_dataset"],
                           "modèle": m.get("display_name"), "type": m.get("kind"),
                           "DR in-domain": ind.get("detection_rate"), "DR croisé": crx.get("detection_rate"),
                           "FPR in-domain": ind.get("fpr"), "FPR croisé": crx.get("fpr"),
                           "macro-F1 in-domain": ind.get("macro_f1_attacks"), "macro-F1 croisée": crx.get("macro_f1_attacks")})
    CROISES = pd.DataFrame(lignes)
    display(en_pourcent(CROISES.set_index(["entraîné sur", "testé sur", "modèle"]),
                        [c for c in CROISES.columns if c.startswith(("DR", "FPR", "macro"))]))
    for run in runs:
        print(f"{run['train_dataset']} -> {run['test_dataset']} : {run.get('n_shared_features')} features communes, "
              f"classes partagées {run.get('shared_classes')}, classes inconnues de A {run.get('unknown_test_labels')}")
    for image in [CROSS / "cross_matrix.png"] + [CROSS / r["figure"] for r in runs if r.get("figure")]:
        if image.exists():
            display(Image(filename=str(image)))
'''))
    cells.append(md(r'''
## 9. Le trafic réel de ce PC (`reports/ml/pc_real_flows/`)

Deux questions avant de faire confiance à un IDS réseau sur une vraie machine
([aegis/ml/realbaseline.py](../aegis/ml/realbaseline.py)) :

1. **Combien d'alertes** les modèles lèveraient-ils sur le trafic ordinaire de ce PC ? Les jeux publics viennent
   d'autres réseaux, d'autres années (*domain shift*).
2. **Peut-on apprendre la normalité de cette machine ?** Les détecteurs d'anomalies sont entraînés sur le trafic réel
   (jeu `pc_real_flows`, **non étiqueté** : on ne prétend pas qu'il est bénin), apprentissage sur les premiers 70 % de
   l'enregistrement, seuil sur les 15 % suivants (cible : 1 % d'alertes), mesure sur les 15 % derniers. La détection
   est mesurée sur des flux d'attaque jamais vus (tests CIC, `attempted`, `zeroday`, flux d'attaque du labo).

Le taux d'alertes sur le trafic réel est une **borne haute** du taux de fausses alertes : certaines alertes pourraient
être de vraies menaces, on ne le sait pas sans enquête.
'''))
    cells.append(code(r'''
REEL = RAPPORTS / "pc_real_flows" / "results.json"
if not REEL.exists():
    manquant(REEL, f"{PY} -m aegis real --minutes 120 --out data/raw/real/flows_<horodatage>.jsonl\n"
                   f"{PY} -m aegis dataset real\n{PY} -m aegis.ml.realbaseline")
else:
    base = json.loads(REEL.read_text(encoding="utf-8"))
    print(f"Profil {base.get('profile')} | cible d'alertes {base.get('target_alert_rate')} | tailles {base.get('split_sizes')}")
    lignes = [{"détecteur": r.get("display_name"), "lignes d'entraînement": r.get("train_rows"),
               "alertes sur le trafic réel (test)": r.get("real_test_alert_rate"),
               "alertes (validation)": r.get("val_alert_rate"),
               "détection moyenne des attaques": r.get("attack_detection_macro"),
               "entraînement (s)": r.get("fit_seconds"), "appareil": r.get("device"),
               "retenu": r.get("model") == base.get("selected")}
              for r in base.get("results", []) if "error" not in r]
    TAB_REEL = pd.DataFrame(lignes).set_index("détecteur")
    display(en_pourcent(TAB_REEL, ["alertes sur le trafic réel (test)", "alertes (validation)", "détection moyenne des attaques"]))
    if len(TAB_REEL):
        fig, ax = plt.subplots(figsize=(7, 4.5))
        ax.scatter(TAB_REEL["alertes sur le trafic réel (test)"], TAB_REEL["détection moyenne des attaques"], s=60,
                   color=[PALETTE[1] if r else PALETTE[0] for r in TAB_REEL["retenu"]], edgecolors="#ffffff",
                   linewidths=1.5, zorder=3)
        for nom, r in TAB_REEL.iterrows():
            ax.annotate(nom, (r["alertes sur le trafic réel (test)"], r["détection moyenne des attaques"]),
                        textcoords="offset points", xytext=(5, 3), fontsize=8, color=ENCRE_2)
        cible = float(base.get("target_alert_rate") or 0.01)
        ax.axvline(2 * cible, color=ENCRE, ls="--", lw=1)
        ax.set_xlabel("part des flux réels qui déclenchent une alerte (pointillés : 2 x la cible)")
        ax.set_ylabel("détection moyenne des jeux d'attaque")
        ax.set_title("Normalité de ce PC : alertes réelles vs détection (orange : retenu)")
        plt.show()
    choisi = next((r for r in base.get("results", []) if r.get("model") == base.get("selected")), None)
    if choisi and choisi.get("attack_detection"):
        print(f"Détection par jeu d'attaque — {choisi.get('display_name')} :")
        display(en_pourcent(pd.Series(choisi["attack_detection"], name="détectés").to_frame(), ["détectés"]))
    sup_reel = base.get("supervised_model_on_real_traffic") or {}
    if "flagged_rate" in sup_reel:
        print(f"Modèle supervisé réseau déployé ({sup_reel.get('model')}) sur {sup_reel.get('real_flows'):,} flux réels : "
              f"{sup_reel['flagged_rate']:.2%} signalés comme attaques, par classe : {sup_reel.get('flagged_by_class')}")
    elif sup_reel.get("error"):
        print("Modèle supervisé réseau non évalué :", sup_reel["error"])
'''))
    cells.append(md(r'''
## 10. Figures des études

Chaque étude produit ses propres figures dans `reports/ml/<jeu>/figures/`. On affiche ici, si elles existent, deux
figures clés des plans HTTP et réseau : taux de détection vs FPR, et matrice de confusion du modèle retenu.
'''))
    cells.append(code(r'''
for jeu in ("aegis_lab_http", "cic_combined"):
    for figure in ("dr_vs_fpr.png", "confusion_best.png"):
        chemin = RAPPORTS / jeu / "figures" / figure
        if chemin.exists():
            note(f"`reports/ml/{jeu}/figures/{figure}`")
            display(Image(filename=str(chemin)))
        else:
            print(f"(pas encore de reports/ml/{jeu}/figures/{figure})")
'''))
    cells.append(md(r'''
## 11. À retenir

- Le choix du modèle se fait sur le **test**, sous deux contraintes explicites (**FPR ≤ 1 %**, **p99 ≤ 5 ms**), puis à
  la meilleure **macro-F1 sur les attaques** : le modèle le plus « exact » n'est pas forcément le meilleur pour la sécurité.
- La détection **hybride** (supervisé OU anomalies) élargit la couverture aux familles inconnues, au prix des faux
  positifs des deux détecteurs.
- Les **tests croisés** et la **ligne de base du trafic réel** mesurent ce que les scores de test ne disent pas :
  la robustesse hors du laboratoire.
- Les modèles déployés sont **vérifiés par SHA-256** avant chargement.

Suite : [05_integration_idps.ipynb](05_integration_idps.ipynb) (les modèles à l'œuvre dans l'IDPS).
'''))
    return cells


# =====================================================================================
# 05 - Intégration dans l'IDPS
# =====================================================================================
def notebook_05() -> list:
    cells = []
    cells.append(md(entete("05", "05. Intégration dans l'IDPS : détecter (IDS) et bloquer (IPS)") + r'''

**Objectif** : voir les modèles **au travail**, avec le vrai code de l'IDPS, mais sans lancer de serveur ni envoyer
le moindre paquet : on fabrique des requêtes à la main et on les passe dans les mêmes composants que la passerelle.

Rappel du trajet d'une requête dans la passerelle (`127.0.0.1:8000` -> boutique `127.0.0.1:8080`,
[docs/01_ARCHITECTURE.md](../docs/01_ARCHITECTURE.md)) :

1. **pré-contrôle** (IPS) : IP bannie -> `403`, IP limitée -> `429` ;
2. **lecture** de la requête ; 3. **features** (46, [aegis/features/http.py](../aegis/features/http.py)) ;
4. **détection** : signatures -> modèle supervisé -> (si les deux disent « bénin ») modèle d'anomalies
   ([aegis/detection/engine.py](../aegis/detection/engine.py)) ;
5. **alerte** (agrégée par IP et type d'attaque) ; 6. **réponse** : le *playbook* du type d'attaque décide
   ([aegis/prevention/response.py](../aegis/prevention/response.py)) ; en mode IDS les actions sont seulement
   **recommandées** ; 7. **transmettre ou refuser** (`403`, `423` compte verrouillé) ; 8. le code de réponse alimente
   les fenêtres de comportement.

Ce notebook : chargement des modèles avec contrôle **SHA-256**, signatures, verdicts sur des requêtes construites à la
main (recherche bénigne, injections SQL, XSS, force brute), **explications** par occlusion, puis décisions de l'IPS
en mode **IDS** et **IPS**. Les règles de pare-feu restent en **simulation** (*dry-run*) : aucune règle n'est créée.
'''))
    cells.append(md("## 1. Mise en place"))
    cells.append(code(SETUP))
    cells.append(code(r'''
from urllib.parse import quote, quote_plus

from aegis.config import load_config, resolve_path
from aegis.core.models import FlowEvent, RequestEvent
from aegis.detection.engine import DetectionEngine
from aegis.detection.ml import PlaneDetector
from aegis.detection.signatures import SignatureEngine
from aegis.features.http import FeatureExtractor
from aegis.ml.export import load_artifact, sha256_file
from aegis.prevention import AccountGuard, BlockList, RateLimiter, ResponseEngine, make_enforcer

CFG = load_config()                          # config/aegis.yaml par-dessus les valeurs par défaut d'aegis/config.py
DOSSIER_HTTP = resolve_path(CFG["detection"]["models_dir"]) / "http"
print("Mode configuré :", CFG["idps"]["mode"], "| modèles :", DOSSIER_HTTP)
'''))
    cells.append(md(r'''
## 2. Charger les modèles : contrôle d'intégrité SHA-256

Les modèles sont des fichiers *pickle* : un fichier modifié par un attaquant pourrait exécuter du code au chargement.
L'export enregistre donc l'empreinte SHA-256 de chaque fichier dans `model_card.json`, et
`PlaneDetector.from_config` -> `load_plane(..., verify=True)` ([aegis/ml/export.py](../aegis/ml/export.py)) refuse un
fichier dont l'empreinte ne correspond pas, **avant** de le dé-sérialiser.
'''))
    cells.append(code(r'''
CARTE_HTTP = None
chemin_carte = DOSSIER_HTTP / "model_card.json"
if chemin_carte.exists():
    CARTE_HTTP = json.loads(chemin_carte.read_text(encoding="utf-8"))
    for role, f in (CARTE_HTTP.get("files") or {}).items():
        fichier = DOSSIER_HTTP / f["file"]
        calcule = sha256_file(fichier) if fichier.exists() else None
        print(f"{role:10s} {f['file']:22s} attendu {f['sha256'][:16]}... calculé {(calcule or '(absent)')[:16]}... -> "
              f"{'OK' if calcule == f['sha256'] else 'DIFFÉRENT'}")
else:
    note("**Pas de modèles HTTP** (`models/http/model_card.json` absent) : la suite fonctionne avec les **signatures "
         "seules**, ce qui montre justement leurs angles morts. Pour produire les modèles :\n\n```powershell\n"
         ".\\.venv\\Scripts\\python.exe -m aegis ml study --dataset aegis_lab_http --profile full --export-plane http\n```")

HTTP = PlaneDetector.from_config(CFG, "http")          # même chargement que l'IDPS (aegis/idps/runtime.py)
print("\nModèle supervisé chargé :", HTTP.available, "| détecteur d'anomalies chargé :", HTTP.anomaly_available)
for role, resume in HTTP.describe().items():
    if isinstance(resume, dict):
        print(f"  {role:10s}: {resume['display_name']} | seuil {resume['threshold']:.4g} | {resume['n_features']} features"
              f" | entraîné le {resume['trained_at']}")
'''))
    cells.append(code(r'''
# Démonstration du refus : on annonce une empreinte fausse (aucun fichier n'est modifié).
fichier = DOSSIER_HTTP / "best_model.joblib"
if fichier.exists():
    try:
        load_artifact(fichier, expected_sha256="0" * 64)
        print("chargé (inattendu)")
    except ValueError as erreur:
        print("Chargement refusé avant dé-sérialisation :", erreur)
else:
    print("(pas de fichier best_model.joblib : démonstration sautée)")
'''))
    cells.append(md(r'''
## 3. Les signatures

Le jeu de règles ([config/signatures.yaml](../config/signatures.yaml)) est **volontairement petit et naïf** : il joue
le rôle d'un IDS classique à signatures (comme Snort ou Suricata) dans les expériences — précis sur ce qu'il connaît,
aveugle à l'obfuscation, aux attaques comportementales et aux familles sans règle.
'''))
    cells.append(code(r'''
SIGNATURES = SignatureEngine.from_file(resolve_path(CFG["detection"]["signatures_path"]))
display(pd.DataFrame([{"id": s.id, "classe": s.label, "sévérité": s.severity, "champ": s.field, "message": s.msg}
                      for s in SIGNATURES.signatures]).set_index("id"))
'''))
    cells.append(md(r'''
## 4. Le moteur de détection et des requêtes construites à la main

On assemble le même `DetectionEngine` que l'IDPS, et un `FeatureExtractor` (qui garde les fenêtres de comportement par
IP). Les requêtes sont des `RequestEvent` : méthode, chemin, chaîne de requête **encodée comme sur le réseau**, corps,
en-têtes. Les adresses suivent le plan du labo : `127.0.1.x` = utilisateurs bénins, `127.66.F.x` = attaquants
([aegis/core/net.py](../aegis/core/net.py)). Rien n'est envoyé : tout est calculé en mémoire.

Comme dans `AegisRuntime.inspect_request` ([aegis/idps/runtime.py](../aegis/idps/runtime.py)), le temps de détection
mesuré = features + tous les détecteurs.
'''))
    cells.append(code(r'''
DET = CFG["detection"]


def nouveau_moteur(reseau=None) -> DetectionEngine:
    return DetectionEngine(signatures=SIGNATURES, http=HTTP, network=reseau,
                           signatures_enabled=DET.get("signatures_enabled", True),
                           anomaly_enabled=DET.get("anomaly_enabled", True), explain_top_k=DET.get("explain_top_k", 5))


MOTEUR = nouveau_moteur()
NAVIGATEUR = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
FORMULAIRE = "application/x-www-form-urlencoded"


def enc(valeur: str) -> str:
    """Encodage %XX complet (espace -> %20), comme les outils d'attaque du labo (aegis/attacks/common.py)."""
    return quote(valeur, safe="")


def requete(src_ip: str, methode: str, chemin: str, query: str = "", body: str = "", ts=None) -> RequestEvent:
    entetes = {"user-agent": NAVIGATEUR}
    if body:
        entetes["content-type"] = FORMULAIRE
    return RequestEvent(src_ip=src_ip, method=methode, path=chemin, query=query, body=body, headers=entetes,
                        ts=time.time() if ts is None else ts)


def inspecter(moteur, extracteur, evenement: RequestEvent, statut: int = 200):
    t0 = time.perf_counter()
    features = extracteur.extract(evenement)
    verdict = moteur.inspect_http(evenement, features)
    verdict.latency_ms = (time.perf_counter() - t0) * 1000.0
    extracteur.observe_response(evenement, statut)      # le code de réponse nourrit les fenêtres de comportement
    return features, verdict


def resume_verdict(nom: str, evenement: RequestEvent, verdict) -> dict:
    return {"scénario": nom, "IP source": evenement.src_ip, "requête": f"{evenement.method} {evenement.target}"[:70],
            "verdict": verdict.label, "confiance": verdict.confidence, "sévérité": verdict.severity,
            "sources": ", ".join(verdict.sources) or "-", "classe ML": verdict.ml_label,
            "P(attaque) ML": round(1 - verdict.ml_proba["benign"], 4) if "benign" in verdict.ml_proba else None,
            "score anomalie / seuil": (f"{verdict.anomaly_score} / {verdict.anomaly_threshold}"
                                       if verdict.anomaly_score is not None else "-"),
            "temps de détection (ms)": round(verdict.latency_ms, 3)}
'''))
    cells.append(code(r'''
t = time.time()
UNION = "' UNION SELECT username,password,role FROM users-- "
SCENARIOS = [
    ("recherche bénigne", requete("127.0.1.10", "GET", "/search", "q=" + enc("chaussures de randonnée"), ts=t)),
    ("SQLi UNION", requete("127.66.1.1", "GET", "/search", "q=" + enc(UNION), ts=t + 1)),
    ("SQLi UNION (espaces en +)", requete("127.66.1.2", "GET", "/search", "q=" + quote_plus(UNION), ts=t + 2)),
    ("SQLi obfusquée (commentaires)", requete("127.66.1.3", "GET", "/search",
                                              "q=" + enc("'/**/UNION/**/SELECT/**/username,password,role/**/FROM/**/users-- "),
                                              ts=t + 3)),
    ("SQLi contournement login", requete("127.66.1.4", "POST", "/login",
                                         body="username=" + enc("admin' -- ") + "&password=x", ts=t + 4)),
    ("XSS <script>", requete("127.66.2.1", "GET", "/search", "q=" + enc("<script>alert(document.cookie)</script>"), ts=t + 5)),
    ("XSS obfusquée", requete("127.66.2.2", "GET", "/search", "q=" + enc("<details open ontoggle=alert(1)>"), ts=t + 6)),
]
EXTRACTEUR = FeatureExtractor()
RESULTATS = {}
for nom, evenement in SCENARIOS:
    RESULTATS[nom] = (evenement, *inspecter(MOTEUR, EXTRACTEUR, evenement))
display(pd.DataFrame([resume_verdict(n, e, v) for n, (e, f, v) in RESULTATS.items()]).set_index("scénario"))
'''))
    cells.append(md(r'''
**Lecture** : la colonne *sources* dit **qui** a levé l'alerte — `ml` (modèle supervisé), `signature:SIG-xxxx`,
`anomaly` (modèle d'anomalies). Quand une signature et le modèle sont d'accord sur la même classe, la confiance
augmente (deux détecteurs indépendants). Comparez les variantes **obfusquées** : les signatures cherchent un motif
exact (`union\s+select`, `<script`...) dans une vue où seuls les `%XX` sont décodés ; il suffit d'écrire les espaces
`+` (encodage de formulaire, que le serveur comprend comme des espaces) ou de les remplacer par des commentaires SQL
`/**/` pour que le motif ne corresponde plus. Les features, elles, lisent les paramètres comme le serveur (`+` = espace),
décodent plusieurs fois et neutralisent les commentaires SQL avant de compter les mots-clés
([aegis/core/textutil.py](../aegis/core/textutil.py)) : le modèle reçoit donc la même information dans les trois cas.
'''))
    cells.append(code(r'''
# Ce que voient les détecteurs : quelques features de contenu de chaque requête
colonnes = ["payload_len", "n_quotes", "n_comment_tokens", "n_sql_keywords", "sql_tautology", "n_xss_keywords",
            "n_html_tags", "n_angle_brackets", "special_ratio", "entropy"]
display(pd.DataFrame({nom: {c: round(f[c], 3) for c in colonnes} for nom, (e, f, v) in RESULTATS.items()}).T)
'''))
    cells.append(md(r'''
## 5. Une attaque comportementale : la force brute

Une tentative de connexion ratée est **banale**. Quarante en dix secondes depuis la même IP, sur le même compte, ne le
sont pas. Aucune signature ne peut le voir sur une requête isolée : ce sont les features de **comportement** (fenêtres
de 10 s et 60 s par IP : `w60_login_attempts`, `w60_login_failures`, `w60_fail_ratio`, ...) qui le révèlent.
On rejoue 40 tentatives (`POST /login`, une toutes les 0,25 s, la boutique répond `401`).
'''))
    cells.append(code(r'''
MOTS_DE_PASSE = ["123456", "password", "qwerty", "letmein", "dragon", "monkey", "football", "iloveyou", "admin",
                 "welcome", "sunshine", "princess", "abc123", "starwars", "master", "shadow", "superman", "michael",
                 "batman", "trustno1"]
t0 = time.time()
FORCE_BRUTE = [requete("127.66.3.1", "POST", "/login",
                       body=f"username=admin&password={enc(MOTS_DE_PASSE[i % 20] + str(i // 20))}", ts=t0 + 0.25 * i)
               for i in range(40)]
suivi = []
EXTRACTEUR_FB = FeatureExtractor()
for i, evenement in enumerate(FORCE_BRUTE, 1):
    features, verdict = inspecter(MOTEUR, EXTRACTEUR_FB, evenement, statut=401)
    suivi.append({"tentative": i, "verdict": verdict.label, "sources": ", ".join(verdict.sources) or "-",
                  "P(attaque) ML": 1 - verdict.ml_proba["benign"] if "benign" in verdict.ml_proba else np.nan,
                  "w60_login_attempts": features["w60_login_attempts"],
                  "w60_login_failures": features["w60_login_failures"], "w10_req_count": features["w10_req_count"]})
FB_FEATURES, FB_VERDICT = features, verdict
SUIVI = pd.DataFrame(suivi).set_index("tentative")
display(SUIVI.iloc[[0, 1, 4, 9, 19, 39]])
premiere = SUIVI.index[SUIVI["verdict"] != "benign"]
print("Première tentative signalée :", int(premiere[0]) if len(premiere) else "aucune (sans modèle ML, rien ne la voit)")
'''))
    cells.append(code(r'''
fig, axes = plt.subplots(1, 2, figsize=(13, 3.4))
if SUIVI["P(attaque) ML"].notna().any():
    axes[0].plot(SUIVI.index, SUIVI["P(attaque) ML"], color=PALETTE[0])
    if HTTP.available:
        axes[0].axhline(HTTP.supervised["threshold"], color=ENCRE, ls="--", lw=1)
    axes[0].set_ylim(0, 1.02)
    axes[0].set_title("P(attaque) du modèle supervisé (pointillés : seuil)")
else:
    axes[0].text(0.5, 0.5, "pas de modèle supervisé chargé", ha="center", va="center", color=ENCRE_2)
    axes[0].set_title("P(attaque) du modèle supervisé")
axes[0].set_xlabel("tentative")
axes[1].plot(SUIVI.index, SUIVI["w60_login_failures"], color=PALETTE[0])
axes[1].set_title("échecs de connexion de cette IP sur 60 s (w60_login_failures)")
axes[1].set_xlabel("tentative")
fig.tight_layout()
plt.show()
'''))
    cells.append(md(r'''
## 6. Expliquer une alerte (occlusion)

Pour chaque alerte levée par un modèle, AEGIS calcule une **explication par occlusion**
([aegis/ml/export.py](../aegis/ml/export.py), fonction `explain`) : chaque feature est remplacée, une à la fois, par sa
valeur « normale » (médiane du trafic bénin d'entraînement) et on redemande au modèle. Si P(attaque) chute beaucoup,
c'est que **cette** valeur rendait la requête suspecte. La méthode marche avec n'importe quel modèle ; ce sont ces
lignes que l'analyste voit dans le tableau de bord du SOC.
'''))
    cells.append(code(r'''
a_expliquer = [(n, f, v) for n, (e, f, v) in RESULTATS.items() if v.is_attack] + [("force brute (40e tentative)", FB_FEATURES, FB_VERDICT)]
au_moins_une = False
for nom, features, verdict in a_expliquer:
    explication = MOTEUR.explain("http", features, verdict)
    if not explication:
        continue
    au_moins_une = True
    print(f"\n{nom} -> {verdict.label} (sources : {', '.join(verdict.sources)})")
    display(pd.DataFrame(explication)[["feature", "value", "baseline", "contribution", "description_fr"]])
if not au_moins_une:
    note("Aucune explication : elles ne concernent que les alertes levées par un **modèle** (`ml` ou `anomaly`). "
         "Une alerte de signature s'explique par la règle elle-même (colonne *sources*).")
'''))
    cells.append(md(r'''
## 7. La réponse : IDS (recommander) vs IPS (bloquer)

Les **playbooks** ([aegis/config.py](../aegis/config.py), section `prevention.playbooks`) disent quoi faire pour chaque
type d'attaque :

- `drop_request` : refuser **cette** requête (`403`) au lieu de la transmettre ;
- `block_ip` : bannir l'IP source, seulement après `block_after` infractions en 5 minutes (réponse graduée : une
  requête suspecte isolée n'entraîne pas de bannissement, ce qui limite les dégâts d'un faux positif) ; durée initiale
  `block_ttl_s`, **doublée** à chaque récidive (plafond 24 h) ;
- `rate_limit` : seau à jetons (5 requêtes/s, rafale de 10) pour les inondations ;
- `lock_account` : verrouiller le compte visé quelques minutes (force brute).

En mode **IDS**, rien n'est appliqué : les mêmes actions sont enregistrées comme **recommandées** pour l'analyste.
'''))
    cells.append(code(r'''
PV = CFG["prevention"]
display(pd.DataFrame([{"type": label, "actions": ", ".join(pb.get("actions", [])), "block_after": pb.get("block_after"),
                       "durée de bannissement (s)": pb.get("block_ttl_s", PV["block_ttl_s"])}
                      for label, pb in PV["playbooks"].items()]).set_index("type"))


def nouvelle_reponse() -> ResponseEngine:
    rl = PV["rate_limit"]
    return ResponseEngine(PV, BlockList(PV["block_ttl_s"], PV["max_block_ttl_s"], PV["escalation_factor"], PV.get("whitelist")),
                          RateLimiter(rl["rate"], rl["burst"], rl["ttl_s"]), AccountGuard(PV["account_lock_s"]),
                          make_enforcer(PV.get("firewall")))


def rejouer(evenements, mode: str, statut_boutique: int = 200) -> pd.DataFrame:
    """Rejoue des requêtes comme la passerelle : pré-contrôle (IPS), détection, playbook, transmission ou refus."""
    reponse, extracteur, lignes = nouvelle_reponse(), FeatureExtractor(), []
    for i, evt in enumerate(evenements, 1):
        ligne = {"#": i, "IP": evt.src_ip, "requête": f"{evt.method} {evt.target}"[:55]}
        if mode == "ips" and reponse.blocklist.is_blocked(evt.src_ip, evt.ts):
            lignes.append({**ligne, "verdict": "(non inspectée)", "décision passerelle": "403 blocked (IP bannie)", "actions": "-"})
            continue
        if mode == "ips" and not reponse.ratelimiter.allow(evt.src_ip, evt.ts):
            lignes.append({**ligne, "verdict": "(non inspectée)", "décision passerelle": "429 rate_limited", "actions": "-"})
            continue
        features = extracteur.extract(evt)
        verdict = MOTEUR.inspect_http(evt, features)
        decision = "transmise à la boutique"
        if mode == "ips" and evt.username and reponse.accounts.is_locked(evt.username, evt.ts):
            decision = f"423 account_locked ({evt.username})"
        actions = []
        if verdict.is_attack:
            drop, entete, actions, _ = reponse.decide(src_ip=evt.src_ip, label=verdict.label, mode=mode, plane="http",
                                                      username=evt.username, reason=f"{verdict.label} from {evt.src_ip}",
                                                      now=evt.ts)
            if drop and decision == "transmise à la boutique":
                decision = f"403 {entete or 'dropped'}"
        extracteur.observe_response(evt, statut_boutique if decision.startswith("transmise") else int(decision[:3]))
        texte = "; ".join(f"{a.action} {a.target}" + (f" {a.ttl_s:.0f}s" if a.ttl_s else "")
                          + (" [appliquée]" if a.enforced else " [recommandée]") for a in actions) or "-"
        lignes.append({**ligne, "verdict": verdict.label, "décision passerelle": decision, "actions": texte})
    return pd.DataFrame(lignes).set_index("#")
'''))
    cells.append(md(r'''
### 7.1 Trois injections SQL de la même IP, puis un utilisateur bénin

Playbook `sqli` : `drop_request` + `block_ip` après 2 infractions.
'''))
    cells.append(code(r'''
t = time.time()
SEQUENCE_SQLI = [requete("127.66.1.1", "GET", "/search", "q=" + enc(p), ts=t + k) for k, p in enumerate([
    "' UNION SELECT username,password,role FROM users-- ", "' OR '1'='1' -- ", "1; DROP TABLE users-- "])]
SEQUENCE_SQLI.append(requete("127.0.1.10", "GET", "/search", "q=" + enc("sac à dos"), ts=t + 3))
for mode in ("ids", "ips"):
    note(f"**Mode {mode.upper()}**")
    display(rejouer(SEQUENCE_SQLI, mode))
'''))
    cells.append(md(r'''
### 7.2 La force brute en IDS et en IPS

Playbook `brute_force` : `drop_request` + `block_ip` dès la 1re infraction + `lock_account` (le compte visé). En IPS,
dès que l'attaque est reconnue, l'IP est bannie et les tentatives suivantes sont refusées **avant** même d'être
inspectées ; le compte `admin` est verrouillé, ce qui protège aussi contre une attaque venant d'autres IP.
Sans modèle supervisé chargé, aucune ligne n'est détectée : c'est l'angle mort des signatures.
'''))
    cells.append(code(r'''
for mode in ("ids", "ips"):
    tableau = rejouer(FORCE_BRUTE, mode, statut_boutique=401)
    note(f"**Mode {mode.upper()}** — décisions : {tableau['décision passerelle'].value_counts().to_dict()}")
    alertes = tableau[(tableau["verdict"] != "benign") | (tableau["actions"] != "-")]
    display(alertes.head(6) if len(alertes) else tableau.head(3))
'''))
    cells.append(md(r'''
### 7.3 Escalade des bannissements, limitation de débit et pare-feu (simulation)

Trois mécanismes de [aegis/prevention/](../aegis/prevention/) en action, sur des objets en mémoire :

- **escalade** : un récidiviste est banni de plus en plus longtemps (TTL × facteur à chaque nouveau bannissement dans
  les 24 h, plafonné) — une IP peut changer de propriétaire (DHCP, NAT), d'où des bannissements temporaires ;
- **seau à jetons** : une IP limitée a une rafale de jetons, rechargée à débit fixe ; au-delà -> `429` ;
- **pare-feu** : les exécuteurs Windows (`netsh`) et Linux (`iptables`) sont en **dry-run** par défaut : ils produisent
  la commande exacte qu'un administrateur lancerait, sans rien appliquer. (Le pare-feu Windows ne filtre pas la boucle
  locale : dans le labo, le blocage est fait **en ligne** par la passerelle.)
'''))
    cells.append(code(r'''
liste = BlockList(PV["block_ttl_s"], PV["max_block_ttl_s"], PV["escalation_factor"])
instant, durees = time.time(), []
for k in range(6):
    entree = liste.block("127.66.1.1", reason="sqli", now=instant)
    durees.append({"bannissement n°": entree.offense, "durée (s)": entree.ttl_s, "durée (min)": round(entree.ttl_s / 60, 1)})
    instant += entree.ttl_s + 1                # on attend la fin du bannissement, puis l'IP récidive
display(pd.DataFrame(durees).set_index("bannissement n°"))

limiteur = RateLimiter(PV["rate_limit"]["rate"], PV["rate_limit"]["burst"], PV["rate_limit"]["ttl_s"])
instant = time.time()
limiteur.limit("127.66.5.1", now=instant)
rafale = [limiteur.allow("127.66.5.1", instant) for _ in range(15)]
une_seconde_apres = [limiteur.allow("127.66.5.1", instant + 1.0) for _ in range(10)]
print(f"15 requêtes simultanées : {sum(rafale)} acceptées, {len(rafale) - sum(rafale)} refusées (429) ; "
      f"1 s plus tard : {sum(une_seconde_apres)} acceptées sur 10")

for type_pare_feu in ("inline", "windows", "iptables"):
    executeur = make_enforcer({"enforcer": type_pare_feu, "dry_run": True})
    print(f"{type_pare_feu:9s} ->", executeur.on_block("127.66.1.1", 900))
'''))
    cells.append(md(r'''
## 8. Le plan réseau : des flux au lieu de requêtes

Le même moteur juge aussi des **flux** (`FlowEvent`, 73 features CICFlowMeter) avec le modèle réseau
(`models/network/`) puis, si besoin, le modèle d'anomalies. Pour les flux du trafic **réel** de ce PC, le modèle
d'anomalies utilisé est celui de la normalité de cette machine (`models/real/`). On rejoue ici quelques flux du test de
`aegis_lab_flows` (flux du labo). Un flux est vu **après coup** : pas de `drop_request`, seulement limitation ou
bannissement.
'''))
    cells.append(code(r'''
from aegis.datasets import PREPARED_ROOT

carte_reseau = resolve_path(CFG["detection"]["models_dir"]) / "network" / "model_card.json"
fichier_flux = PREPARED_ROOT / "aegis_lab_flows" / "test.parquet"
if not carte_reseau.exists():
    note("Pas de modèle réseau (`models/network/` absent). Il est produit par :\n\n```powershell\n"
         ".\\.venv\\Scripts\\python.exe -m aegis ml study --dataset cic_combined --profile standard --export-plane network\n```")
elif not fichier_flux.exists():
    note("`aegis_lab_flows` n'est pas préparé (`python -m aegis capture --duration 900`).")
else:
    RESEAU = PlaneDetector.from_config(CFG, "network")
    moteur_reseau = nouveau_moteur(reseau=RESEAU)
    flux = pd.read_parquet(fichier_flux)
    noms_features = json.loads((PREPARED_ROOT / "aegis_lab_flows" / "card.json").read_text(encoding="utf-8"))["feature_names"]
    echantillon = pd.concat([d.sample(min(2, len(d)), random_state=0) for _, d in flux.groupby("label")])
    lignes = []
    for _, r in echantillon.iterrows():
        evenement = FlowEvent(src_ip="127.66.0.1", dst_ip="127.0.0.1", src_port=50000, dst_port=int(r["Dst Port"]),
                              protocol=int(r["Protocol"]), features={f: float(r[f]) for f in noms_features},
                              truth_label=r["label"], source="replay:aegis_lab_flows")
        v = moteur_reseau.inspect_flow(evenement)
        lignes.append({"vraie classe": r["label"], "verdict": v.label, "confiance": v.confidence,
                       "sources": ", ".join(v.sources) or "-", "classe ML": v.ml_label,
                       "temps de détection (ms)": round(v.latency_ms, 3)})
    display(pd.DataFrame(lignes))
'''))
    cells.append(md(r'''
## 9. À retenir, et pour aller plus loin

- Les modèles ne sont chargés que si leur **SHA-256** correspond à la carte ; un modèle cassé ou altéré ne fait pas
  tomber l'IDPS (il continue avec les détecteurs restants).
- **Trois détecteurs** se complètent : les signatures (précises, mais aveugles à l'obfuscation et au comportement), le
  modèle supervisé (classes connues, y compris comportementales), le modèle d'anomalies (l'inconnu).
- Chaque alerte de modèle est **expliquée** (occlusion) pour l'analyste.
- La **réponse est graduée** (refuser la requête -> bannir après N infractions, avec escalade -> verrouiller le compte
  -> limiter le débit) et, en mode IDS, seulement **recommandée**.

Pour voir tout cela en vrai, sur la boucle locale uniquement :

```powershell
.\.venv\Scripts\python.exe -m aegis lab                         # la boutique vulnérable (127.0.0.1:8080)
.\.venv\Scripts\python.exe -m aegis idps --mode ips --flows     # IDPS (127.0.0.1:8000) + SOC (http://127.0.0.1:8800)
.\.venv\Scripts\python.exe -m aegis attack sqli --count 50
.\.venv\Scripts\python.exe -m aegis demo                        # démonstration chiffrée IDS puis IPS
```

L'assistant IA du SOC est **100 % local** (modèle de compréhension du langage entraîné sur ce PC + système expert) :
il explique les alertes et **propose** des actions, que l'analyste approuve.
'''))
    return cells


# =====================================================================================
# Construction, vérification, exécution
# =====================================================================================
NOTEBOOKS = {
    "01": ("01_exploration_des_donnees.ipynb", notebook_01),
    "02": ("02_apprentissage_supervise.ipynb", notebook_02),
    "03": ("03_apprentissage_non_supervise.ipynb", notebook_03),
    "04": ("04_comparaison_et_selection.ipynb", notebook_04),
    "05": ("05_integration_idps.ipynb", notebook_05),
}


def construire(cells: list) -> nbformat.NotebookNode:
    nb = nbf.new_notebook(cells=cells)
    nb.metadata = {
        "kernelspec": {"name": "python3", "display_name": "Python 3 (ipykernel)", "language": "python"},
        "language_info": {"name": "python", "pygments_lexer": "ipython3"},
        "aegis": {"generated_by": "notebooks/build_notebooks.py", "language": "fr"},
    }
    return nb


def verifier_syntaxe(nb: nbformat.NotebookNode, nom: str) -> None:
    """Compile chaque cellule de code (les commandes magiques IPython « % » sont neutralisées)."""
    for i, cell in enumerate(nb.cells):
        if cell.cell_type != "code":
            continue
        source = "\n".join("pass" if ligne.lstrip().startswith(("%", "!")) else ligne for ligne in cell.source.splitlines())
        try:
            ast.parse(source)
        except SyntaxError as exc:
            raise SystemExit(f"{nom} : erreur de syntaxe dans la cellule {i} : {exc}") from exc


def executer(chemin: Path, timeout: int) -> tuple[bool, float, str]:
    import asyncio

    from nbclient import NotebookClient
    from nbclient.exceptions import CellExecutionError

    if sys.platform.startswith("win"):
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())   # zmq + Windows
    nb = nbformat.read(chemin, as_version=4)
    client = NotebookClient(nb, timeout=timeout, kernel_name="python3", allow_errors=False,
                            resources={"metadata": {"path": str(NB_DIR)}})
    t0 = time.perf_counter()
    ok, message = True, "ok"
    try:
        client.execute()
    except CellExecutionError as exc:
        ok, message = False, str(exc).strip().splitlines()[-1][:300] if str(exc).strip() else repr(exc)
    except Exception as exc:  # noqa: BLE001 - délai dépassé, noyau mort...
        ok, message = False, f"{type(exc).__name__}: {exc}"[:300]
    nbformat.write(nb, chemin)        # on garde les sorties (y compris l'erreur éventuelle, pour diagnostic)
    return ok, time.perf_counter() - t0, message


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Génère (et exécute) les notebooks AEGIS en français.")
    parser.add_argument("--execute", action="store_true", help="exécuter les notebooks avec nbclient")
    parser.add_argument("--only", default=None, help="préfixes à traiter, ex. 01,03 (défaut : tous)")
    parser.add_argument("--rapide", action="store_true", help="sous-échantillons réduits (AEGIS_NB_RAPIDE=1)")
    parser.add_argument("--jobs", type=int, default=2, help="threads CPU des notebooks (défaut 2)")
    parser.add_argument("--gpu", action="store_true", help="ne pas masquer le GPU pendant l'exécution")
    parser.add_argument("--timeout", type=int, default=900, help="délai maximal par cellule (s)")
    args = parser.parse_args(argv)

    # « 1,3 » est accepté comme « 01,03 » (PowerShell transforme 01,03 non guillemeté en liste d'entiers)
    choisis = [p.strip().zfill(2) for p in args.only.replace(" ", ",").split(",") if p.strip()] if args.only \
        else list(NOTEBOOKS)
    inconnus = [p for p in choisis if p not in NOTEBOOKS]
    if inconnus:
        parser.error(f"notebooks inconnus : {inconnus} (choix : {', '.join(NOTEBOOKS)})")

    ecrits = []
    for prefixe in choisis:
        nom, fabrique = NOTEBOOKS[prefixe]
        nb = construire(fabrique())
        nbformat.validate(nb)
        verifier_syntaxe(nb, nom)
        chemin = NB_DIR / nom
        nbformat.write(nb, chemin)
        ecrits.append(chemin)
        print(f"écrit   {chemin.relative_to(ROOT)}  ({len(nb.cells)} cellules)")

    if not args.execute:
        return 0
    os.environ["AEGIS_NB_JOBS"] = str(args.jobs)
    os.environ["AEGIS_NB_RAPIDE"] = "1" if args.rapide else "0"
    for variable in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
        os.environ[variable] = str(args.jobs)
    if not args.gpu:
        os.environ["CUDA_VISIBLE_DEVICES"] = ""          # aucun notebook n'a besoin du GPU
    echecs = 0
    for chemin in ecrits:
        ok, duree, message = executer(chemin, args.timeout)
        echecs += not ok
        print(f"{'exécuté' if ok else 'ÉCHEC  '} {chemin.name}  en {duree:.0f} s" + ("" if ok else f" : {message}"))
    return 1 if echecs else 0


if __name__ == "__main__":
    sys.exit(main())
