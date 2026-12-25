"""AEGIS policy for "Attempted" attacks of the CIC improved datasets: never call them benign.

The CIC "improved" datasets mark ``"<attack> - Attempted"`` the flows that were part of
an attack run but show no malicious behaviour at the flow level (e.g. the tool opened a
TCP connection but the attack payload never went through). The dataset authors suggest
relabelling them benign.

AEGIS takes a stricter SOC stance ("nothing is benign without evidence"): an attempted
attack is still attack traffic. Teaching a model that these flows are benign would teach
it to ignore the first steps of real attacks; teaching it that they are attacks would add
label noise (they look normal). So they are taken OUT of training entirely:

* removed from train / val / test (and zeroday),
* labelled with their real attack class (``DoS Hulk - Attempted`` -> ``dos``),
* stored in their own ``attempted`` split, on which the study reports how many of them
  each model flags - an honest measure of detecting attacks "that did not quite work".

    python -m aegis.datasets attempted cicids2017
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import pandas as pd

from aegis.datasets.base import PREPARED_ROOT, load_prepared, save_prepared

ATTEMPTED_RE = re.compile(r"\s*-\s*attempted\s*$", re.IGNORECASE)


def isolate_attempted(name: str, root: Path | str = PREPARED_ROOT) -> dict:
    """Move every "... - Attempted" row of a prepared CIC dataset into an ``attempted`` split."""
    from aegis.datasets.cic import harmonise_label

    ds = load_prepared(name, root=root)
    if "attempted" in ds.frames:
        return {"dataset": name, "already_done": True, "rows": len(ds.frames["attempted"])}
    moved, by_raw = [], Counter()
    for split in list(ds.frames):
        df = ds.frames[split]
        raw = df["label_raw"].astype(str)
        mask = raw.str.contains(ATTEMPTED_RE)
        if not mask.any():
            continue
        att = df.loc[mask].copy()
        base_labels = {r: harmonise_label(ATTEMPTED_RE.sub("", r)) for r in att["label_raw"].astype(str).unique()}
        att["label"] = att["label_raw"].astype(str).map(base_labels)
        att["group"] = att["group"].astype(str) + "#attempted"
        by_raw.update(att["label_raw"].astype(str).value_counts().to_dict())
        moved.append(att)
        ds.frames[split] = df.loc[~mask].reset_index(drop=True)
    if not moved:
        return {"dataset": name, "rows": 0}
    attempted = pd.concat(moved, ignore_index=True)
    ds.frames["attempted"] = attempted
    card = dict(ds.card)
    for key in ("counts", "splits"):
        card.pop(key, None)
    card.setdefault("cleaning", []).append({
        "step": "attempted_isolated",
        "description": "AEGIS policy: flows labelled '<attack> - Attempted' are NOT relabelled benign. They are "
                       "removed from train/val/test, given their real attack class and stored in the 'attempted' "
                       "split, used only to measure detection of attempted attacks.",
        "rows_moved": int(len(attempted)),
        "by_original_label": dict(sorted(by_raw.items())),
        "by_class": attempted["label"].value_counts().to_dict(),
    })
    mapping = card.get("label_mapping")
    if isinstance(mapping, dict):
        mapping["attempted_rule"] = ("label ends with ' - Attempted' -> its attack class, isolated in the "
                                     "'attempted' split (never used for training, never called benign)")
    ds.card = card
    save_prepared(ds, root=root)
    return {"dataset": name, "rows": int(len(attempted)), "by_class": attempted["label"].value_counts().to_dict(),
            "by_original_label": dict(by_raw)}


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("names", nargs="+")
    args = ap.parse_args(argv)
    for n in args.names:
        print(json.dumps(isolate_attempted(n), indent=2, default=str))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
