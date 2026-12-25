"""Traffic capture used to build the AEGIS-Lab dataset.

When capture is enabled, the gateway writes one JSON line per HTTP request to
``data/raw/capture.jsonl`` (path configurable). Each line contains::

    id, ts, src_ip, src_port, method, path, query, body (truncated), user_agent,
    content_type, username,                       <- what the sensor saw
    status, resp_bytes, upstream_ms,              <- how the server answered
    truth_label, truth_campaign, truth_variant,   <- lab ground truth (X-Lab-Truth-* headers)
    features {name: value}                        <- the 46 features, computed at arrival time

The features are computed by the very same FeatureExtractor that is used for
live detection, so the dataset matches what the deployed model will see.
Honeyport connections go to a second file (``network_path``)::

    ts, src_ip, src_port, dst_port, kind="honeyport"
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from aegis.core.models import RequestEvent


class CaptureWriter:
    """Append-only JSONL writer with periodic flushing."""

    def __init__(self, path: str | Path, network_path: str | Path | None = None,
                 max_body_chars: int = 2048, flush_every: int = 200) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a", encoding="utf-8", newline="\n")
        self._net_fh = None
        if network_path:
            npath = Path(network_path)
            npath.parent.mkdir(parents=True, exist_ok=True)
            self._net_fh = open(npath, "a", encoding="utf-8", newline="\n")
        self.max_body_chars = max_body_chars
        self.flush_every = flush_every
        self._pending = 0
        self.records = 0
        self._last_flush = time.time()

    def write_request(self, event: RequestEvent, features: dict[str, float], status: int,
                      resp_bytes: int = 0, upstream_ms: float = 0.0) -> None:
        rec: dict[str, Any] = {
            "id": event.id,
            "ts": round(event.ts, 6),
            "src_ip": event.src_ip,
            "src_port": event.src_port,
            "method": event.method,
            "path": event.path,
            "query": event.query,
            "body": (event.body or "")[: self.max_body_chars],
            "user_agent": event.user_agent,
            "content_type": event.content_type,
            "username": event.username,
            "status": int(status),
            "resp_bytes": int(resp_bytes),
            "upstream_ms": round(float(upstream_ms), 3),
            "truth_label": event.truth_label,
            "truth_campaign": event.truth_campaign,
            "truth_variant": event.truth_variant,
            "features": {k: round(float(v), 6) for k, v in features.items()},
        }
        self._fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.records += 1
        self._pending += 1
        self._maybe_flush()

    def write_network(self, src_ip: str, src_port: int, dst_port: int, kind: str = "honeyport",
                      ts: float | None = None) -> None:
        if self._net_fh is None:
            return
        rec = {"ts": round(time.time() if ts is None else ts, 6), "src_ip": src_ip, "src_port": src_port,
               "dst_port": dst_port, "kind": kind}
        self._net_fh.write(json.dumps(rec) + "\n")
        self._pending += 1
        self._maybe_flush()

    def _maybe_flush(self) -> None:
        now = time.time()
        if self._pending >= self.flush_every or now - self._last_flush > 1.0:
            self.flush()

    def flush(self) -> None:
        self._fh.flush()
        if self._net_fh:
            self._net_fh.flush()
        self._pending = 0
        self._last_flush = time.time()

    def close(self) -> None:
        try:
            self.flush()
        finally:
            self._fh.close()
            if self._net_fh:
                self._net_fh.close()
