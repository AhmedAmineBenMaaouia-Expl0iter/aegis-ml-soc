"""Signature-based detection (the approach of Snort / Suricata).

Strength : precise, explainable, near-zero false positives for the patterns it knows.
Weakness : blind to anything not written in a rule - new attacks (zero-day),
           obfuscated variants, and behavioural attacks (brute force, floods)
           that look innocent one request at a time.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from aegis.core.models import RequestEvent
from aegis.core.textutil import multi_unquote

FIELDS = ("request", "path", "user_agent")


@dataclass
class Signature:
    id: str
    msg: str
    label: str
    severity: str
    field: str
    pattern: str
    mitre: list[str] = field(default_factory=list)
    confidence: float = 0.9
    enabled: bool = True

    def __post_init__(self) -> None:
        if self.field not in FIELDS:
            raise ValueError(f"{self.id}: unknown field {self.field!r} (expected one of {FIELDS})")
        self.regex = re.compile(self.pattern, re.IGNORECASE)


class SignatureEngine:
    def __init__(self, signatures: list[Signature]) -> None:
        self.signatures = [s for s in signatures if s.enabled]

    @classmethod
    def from_file(cls, path: str | Path) -> "SignatureEngine":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
        return cls([Signature(**item) for item in data])

    def __len__(self) -> int:
        return len(self.signatures)

    @staticmethod
    def views(event: RequestEvent) -> dict[str, str]:
        """Normalised views of the request the rules are matched against."""
        path = multi_unquote(event.path or "/")
        query = multi_unquote(event.query or "")
        body = multi_unquote(event.body or "")
        return {
            "request": f"{path}?{query} {body}" if query else f"{path} {body}",
            "path": path,
            "user_agent": event.user_agent,
        }

    def match(self, event: RequestEvent) -> list[dict]:
        views = self.views(event)
        hits = []
        for sig in self.signatures:
            m = sig.regex.search(views[sig.field])
            if m:
                hits.append({"id": sig.id, "msg": sig.msg, "label": sig.label, "severity": sig.severity,
                             "mitre": sig.mitre, "confidence": sig.confidence, "match": m.group(0)[:80]})
        return hits
