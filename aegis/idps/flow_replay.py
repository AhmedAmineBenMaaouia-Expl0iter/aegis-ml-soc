"""Replay dataset flows as live FlowEvents (network plane demo / evaluation).

Why replay?
===========
The network model is trained on CIC-IDS2017 / CSE-CIC-IDS2018 flows. Their
attacks (DDoS from a botnet, SSH brute force, infiltration ...) cannot all be
reproduced on one laptop, so the SOC demo *replays* held-out dataset flows
through the same path as live flows: ``FlowEvent -> network detector -> alert
-> IPS``. Because the replayed rows come from the TEST split, this is also an
end-to-end evaluation of the deployed pipeline on data never seen in training.

Two sources
===========
* :func:`replay_prepared` - rows of a prepared dataset
  (``data/prepared/<name>/<split>.parquet``, see aegis.datasets.base). Prepared
  rows have features and labels but no IP addresses (identifiers are removed
  so the model cannot learn shortcuts), so plausible endpoints are
  synthesised:

    benign flows  : 10.0.x.y        -> 192.168.10.50 (the victim web server)
    attack flows  : 172.16.C.1..P   -> 192.168.10.50, C = one octet per attack
                    class, P = ``attacker_pool`` addresses per class

  A small, stable pool per attack class lets the IPS really block an attacker
  and see the next flows of that class being stopped. These are documentation
  addresses of a fictitious network: NOTHING is ever sent to them (replay only
  creates Python objects), and an IPS must not push real firewall rules for
  events whose ``source`` starts with ``"replay:"``.
* :func:`replay_cic_csv` - raw rows of a CIC "improved" CSV inside its zip,
  with their real addresses and ports, harmonised with the AEGIS flow contract
  (:func:`aegis.features.flow.cic_row_to_features`).

Every event gets ``truth_label`` = the row label (ground truth, for demo
scoring only - never a detection feature) and ``source = "replay:<dataset>"``.
Pacing uses the asyncio clock: ``rate`` flows per second on average (Windows
timers are coarse, ~15 ms, so the loop catches up with short bursts).
"""
from __future__ import annotations

import asyncio
import csv
import inspect
import io
import json
import logging
import math
import random
import time
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterator

from aegis.config import PROJECT_ROOT
from aegis.core.models import FlowEvent
from aegis.core.taxonomy import BENIGN
from aegis.features.flow import INIT_WIN_ABSENT, cic_row_to_features

log = logging.getLogger("aegis.idps.flow_replay")

__all__ = [
    "VICTIM_IP", "BENIGN_NET", "ATTACK_NET", "PREPARED_ROOT",
    "replay_prepared", "replay_cic_csv", "cic_label_to_class", "EndpointSynthesizer", "iter_prepared_rows",
]

VICTIM_IP = "192.168.10.50"          # the web server attacked in CIC-IDS2017
BENIGN_NET = "10.0"                  # benign clients 10.0.x.y
ATTACK_NET = "172.16"                # attackers 172.16.<class octet>.<1..pool>
PREPARED_ROOT = PROJECT_ROOT / "data" / "prepared"   # same as aegis.datasets.base.PREPARED_ROOT (no pandas import)

OnFlow = Callable[[FlowEvent], Any]     # plain function or coroutine function


# ---------------------------------------------------------------------------
# Labels and synthetic endpoints
# ---------------------------------------------------------------------------
_dataset_mapper: Any = None                # cached aegis.datasets.cic.harmonise_label (False = unavailable)


def _harmonise_with_dataset_rules(raw: str, attempted: bool) -> str | None:
    """Use the dataset preparation's own label rules when they can be imported (single source of truth)."""
    global _dataset_mapper
    if _dataset_mapper is None:
        try:
            from aegis.datasets.cic import harmonise_label
            _dataset_mapper = harmonise_label
        except Exception:  # noqa: BLE001 - module missing or pandas unusable: built-in table below
            _dataset_mapper = False
    if _dataset_mapper is False:
        return None
    try:
        return _dataset_mapper(raw, attempted)
    except Exception:  # noqa: BLE001
        return None


def cic_label_to_class(raw: str, attempted: bool = False) -> str:
    """Map a raw CIC-IDS2017 / CSE-CIC-IDS2018 label to the AEGIS network classes.

    The rules are those of the dataset preparation (``aegis.datasets.cic``),
    so that replayed truth labels are the labels the model was trained on:
    "... - Attempted" rows (attack traffic without attack content, Liu et al.
    2022, or ``attempted=True`` from the "Attempted Category" column) are
    benign, scans run by the infiltrated host are port scans, Heartbleed is
    its own (zero-day) class. A built-in copy of the rules is used when that
    module cannot be imported.
    """
    label = _harmonise_with_dataset_rules(raw, attempted)
    if label is not None:
        return label
    low = " ".join((raw or "").replace("\x96", "-").replace("–", "-").split()).lower()
    if not low or low == "benign" or attempted or low.endswith("attempted"):
        return BENIGN
    if low.startswith("ddos"):
        return "ddos"
    if low.startswith("dos"):
        return "dos"
    if "infil" in low and ("portscan" in low or "port scan" in low):
        return "port_scan"
    if "portscan" in low or "port scan" in low:
        return "port_scan"
    if ("ftp" in low or "ssh" in low) and ("patator" in low or "brute" in low):
        return "brute_force"
    if low.startswith("web attack") or low.startswith("brute force -") or low in ("sql injection", "xss"):
        return "web_attack"
    if low.startswith("bot"):
        return "botnet"
    if low.startswith("infil"):
        return "infiltration"
    if low.startswith("heartbleed"):
        return "heartbleed"
    return low.replace(" ", "_")


class EndpointSynthesizer:
    """Deterministic fake endpoints for flows that have none (see module docstring)."""

    def __init__(self, classes: list[str] | tuple[str, ...] = (), *, seed: int = 0, attacker_pool: int = 4) -> None:
        if not 1 <= attacker_pool <= 250:
            raise ValueError("attacker_pool must be in 1..250")
        self.rng = random.Random(seed)
        self.attacker_pool = attacker_pool
        self._octets: dict[str, int] = {}
        for label in classes:
            self._octet(label)

    def _octet(self, label: str) -> int:
        if label == BENIGN:
            return 0
        if label not in self._octets:
            self._octets[label] = min(250, len(self._octets) + 1)
        return self._octets[label]

    def attacker_ips(self, label: str) -> list[str]:
        """The pool of source addresses used for one attack class."""
        octet = self._octet(label)
        return [f"{ATTACK_NET}.{octet}.{i}" for i in range(1, self.attacker_pool + 1)]

    def endpoints(self, label: str, protocol: int, dst_port: int) -> tuple[str, int, str, int]:
        """(src_ip, src_port, dst_ip, dst_port) for one replayed flow."""
        rng = self.rng
        if label == BENIGN:
            src = f"{BENIGN_NET}.{rng.randrange(0, 256)}.{rng.randrange(1, 255)}"
        else:
            src = f"{ATTACK_NET}.{self._octet(label)}.{rng.randrange(1, self.attacker_pool + 1)}"
        if protocol == 1:                      # ICMP has no ports
            return src, 0, VICTIM_IP, 0
        return src, rng.randrange(1024, 65536), VICTIM_IP, dst_port


# ---------------------------------------------------------------------------
# Prepared datasets (pyarrow only: no pandas needed)
# ---------------------------------------------------------------------------
def _read_card(folder: Path) -> dict:
    card_path = folder / "card.json"
    if not card_path.exists():
        raise FileNotFoundError(f"no prepared dataset at {folder} (card.json missing)")
    return json.loads(card_path.read_text(encoding="utf-8"))


def iter_prepared_rows(
    name: str,
    split: str = "test",
    *,
    root: str | Path | None = None,
    limit: int | None = None,
    seed: int = 0,
    shuffle: bool = True,
    batch_size: int = 2048,
) -> tuple[dict, Iterator[tuple[dict[str, float], str]]]:
    """Return (card, iterator of (features, label)) for one split of a prepared dataset.

    With ``shuffle`` the rows come in a random order fixed by ``seed`` (test
    splits are often sorted by class or capture day); ``limit`` keeps the first
    rows of that order.
    """
    import numpy as np
    import pyarrow.parquet as pq

    folder = Path(root) / name if root is not None else PREPARED_ROOT / name
    card = _read_card(folder)
    path = folder / f"{split}.parquet"
    if not path.exists():
        raise FileNotFoundError(f"split {split!r} not found in {folder}")
    feature_names: list[str] = list(card["feature_names"])
    columns = feature_names + ["label"]

    def rows_of(batch_dict: dict[str, list]) -> Iterator[tuple[dict[str, float], str]]:
        labels = batch_dict["label"]
        cols = [(name, batch_dict[name]) for name in feature_names]
        for i in range(len(labels)):
            feats = {}
            for name, values in cols:
                x = values[i]
                x = 0.0 if x is None else float(x)
                feats[name] = x if math.isfinite(x) else 0.0
            yield feats, str(labels[i])

    def generate() -> Iterator[tuple[dict[str, float], str]]:
        if shuffle:
            table = pq.read_table(path, columns=columns)
            order = np.random.default_rng(seed).permutation(table.num_rows)
            if limit is not None:
                order = order[: max(0, int(limit))]
            for start in range(0, len(order), batch_size):
                chunk = table.take(order[start:start + batch_size])
                yield from rows_of(chunk.to_pydict())
        else:
            remaining = None if limit is None else max(0, int(limit))
            for batch in pq.ParquetFile(path).iter_batches(batch_size=batch_size, columns=columns):
                data = batch.to_pydict()
                if remaining is not None:
                    if remaining <= 0:
                        return
                    if len(data["label"]) > remaining:
                        data = {k: v[:remaining] for k, v in data.items()}
                    remaining -= len(data["label"])
                yield from rows_of(data)

    return card, generate()


async def _deliver(on_flow: OnFlow, event: FlowEvent, errors: list[str]) -> None:
    """Call the consumer; a failing callback is counted (and logged once), the replay goes on."""
    try:
        result = on_flow(event)
        if inspect.isawaitable(result):
            await result
    except Exception as exc:  # noqa: BLE001 - one bad event must not stop a long demo replay
        if not errors:
            log.warning("replay callback failed: %r (further errors are only counted)", exc)
        errors.append(repr(exc))


class _Pacer:
    """Average-rate pacing on the asyncio clock (catches up after coarse Windows timer sleeps)."""

    def __init__(self, rate: float | None) -> None:
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self.loop = asyncio.get_running_loop()
        self.t0 = self.loop.time()
        self.n = 0

    async def wait(self) -> None:
        if self.interval:
            delay = self.t0 + self.n * self.interval - self.loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
        elif self.n % 256 == 0:
            await asyncio.sleep(0)            # let other tasks run when replaying at full speed
        self.n += 1


def _stopped(stop_event: Any) -> bool:
    return stop_event is not None and stop_event.is_set()


async def replay_prepared(
    name: str,
    split: str = "test",
    *,
    on_flow: OnFlow,
    rate: float = 200.0,
    limit: int | None = None,
    seed: int = 0,
    stop_event: asyncio.Event | Any | None = None,
    root: str | Path | None = None,
    shuffle: bool = True,
    attacker_pool: int = 4,
) -> dict[str, Any]:
    """Replay one split of a prepared dataset as FlowEvents.

    Args:
        name: prepared dataset name (folder under data/prepared).
        split: "test" (default), "val", "train" or an extra split such as "cross_test".
        on_flow: callback receiving each FlowEvent (sync function or coroutine function).
        rate: average flows per second (``0``/``None`` = as fast as possible).
        limit: maximum number of flows.
        seed: fixes the row order and the synthetic endpoints.
        stop_event: asyncio/threading Event; replay stops as soon as it is set.
        root: alternative prepared-datasets root (tests).
        shuffle: random row order (True) or file order (False).
        attacker_pool: source addresses per attack class.

    Returns a summary: flows sent, per-label counts, attacker pools, elapsed time.
    """
    card, rows = iter_prepared_rows(name, split, root=root, limit=limit, seed=seed, shuffle=shuffle)
    if card.get("plane") not in (None, "network"):
        log.warning("replaying %r whose plane is %r: its features are not CIC flow features", name, card.get("plane"))
    synth = EndpointSynthesizer(card.get("classes", []), seed=seed, attacker_pool=attacker_pool)
    source = f"replay:{name}"
    labels: Counter[str] = Counter()
    errors: list[str] = []
    pacer = _Pacer(rate)
    started = time.monotonic()
    stopped = False
    for feats, label in rows:
        if _stopped(stop_event):
            stopped = True
            break
        await pacer.wait()
        if _stopped(stop_event):
            stopped = True
            break
        protocol = int(feats.get("Protocol", 6) or 6)
        dst_port = int(feats.get("Dst Port", 0))
        src_ip, src_port, dst_ip, dst_port = synth.endpoints(label, protocol, dst_port)
        event = FlowEvent(src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port,
                          protocol=protocol, features=feats, ts=time.time(), truth_label=label, source=source)
        await _deliver(on_flow, event, errors)
        labels[label] += 1
    elapsed = time.monotonic() - started
    sent = sum(labels.values())
    return {
        "source": source,
        "split": split,
        "sent": sent,
        "labels": dict(labels),
        "attacker_ips": {lab: synth.attacker_ips(lab) for lab in labels if lab != BENIGN},
        "errors": len(errors),
        "elapsed_s": round(elapsed, 3),
        "rate": round(sent / elapsed, 1) if elapsed > 0 else 0.0,
        "stopped": stopped,
    }


# ---------------------------------------------------------------------------
# Raw CIC CSV rows
# ---------------------------------------------------------------------------
def _int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


async def replay_cic_csv(
    zip_path: str | Path,
    member: str,
    *,
    on_flow: OnFlow,
    rate: float = 200.0,
    limit: int | None = None,
    stop_event: asyncio.Event | Any | None = None,
    label_map: Callable[[str], str] | None = None,
    skip: int = 0,
    absent_init_win: int = INIT_WIN_ABSENT,
) -> dict[str, Any]:
    """Stream the rows of a CIC "improved" CSV (inside its zip) as FlowEvents.

    Real Src/Dst IP and ports are kept; features are the 73 FLOW_FEATURES
    harmonised with the AEGIS contract (``absent_init_win`` for the Init Win of
    a direction without TCP packet - use the value of your training data);
    ``truth_label`` is ``label_map(row["Label"])``, by default
    :func:`cic_label_to_class` (which also honours the "Attempted Category"
    column). The zip is read in streaming mode: nothing is extracted to disk.
    """
    zip_path = Path(zip_path)
    source = f"replay:{zip_path.stem}/{member}"
    labels: Counter[str] = Counter()
    raw_labels: Counter[str] = Counter()
    errors: list[str] = []
    sent = 0
    pacer = _Pacer(rate)
    started = time.monotonic()
    stopped = False
    with zipfile.ZipFile(zip_path) as zf, zf.open(member) as fh:
        reader = csv.reader(io.TextIOWrapper(fh, encoding="utf-8", errors="replace", newline=""))
        header = next(reader)
        for index, values in enumerate(reader):
            if index < skip:
                continue
            if limit is not None and sent >= limit:
                break
            if _stopped(stop_event):
                stopped = True
                break
            if len(values) != len(header):
                continue                       # truncated / malformed line
            row = dict(zip(header, values))
            await pacer.wait()
            if _stopped(stop_event):
                stopped = True
                break
            feats = cic_row_to_features(row, absent_init_win)
            protocol = _int(row.get("Protocol"), 0)
            raw = row.get("Label", "")
            if label_map is not None:
                label = label_map(raw)
            else:
                attempted = str(row.get("Attempted Category", "-1")).strip() not in ("-1", "-1.0", "")
                label = cic_label_to_class(raw, attempted)
            event = FlowEvent(
                src_ip=row.get("Src IP", ""), dst_ip=row.get("Dst IP", ""),
                src_port=_int(row.get("Src Port")), dst_port=_int(row.get("Dst Port")),
                protocol=protocol, features=feats, ts=time.time(), truth_label=label, source=source,
            )
            await _deliver(on_flow, event, errors)
            sent += 1
            labels[label] += 1
            raw_labels[raw] += 1
    elapsed = time.monotonic() - started
    return {
        "source": source,
        "sent": sent,
        "labels": dict(labels),
        "raw_labels": dict(raw_labels),
        "errors": len(errors),
        "elapsed_s": round(elapsed, 3),
        "rate": round(sent / elapsed, 1) if elapsed > 0 else 0.0,
        "stopped": stopped,
    }
