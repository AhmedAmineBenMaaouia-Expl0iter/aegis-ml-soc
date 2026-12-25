"""Text helpers shared by the HTTP feature extractor and the signature engine.

Attackers hide payloads with URL-encoding (``%27`` = ``'``), double encoding
(``%2527``), HTML entities (``&lt;script&gt;``) or SQL comments
(``UN/**/ION``). Before analysing a request we therefore decode it the same way
the target application would, so ``%27%20OR%201%3D1`` is seen as ``' OR 1=1``.
"""
from __future__ import annotations

import html
import json
import math
import re
from collections import Counter
from typing import Iterable
from urllib.parse import parse_qsl, unquote

PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")
DOUBLE_PCT_RE = re.compile(r"%25[0-9a-fA-F]{2}", re.IGNORECASE)
SQL_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
WS_RE = re.compile(r"\s+")

LOGIN_USER_KEYS = ("username", "user", "login", "email", "user_name")


def multi_unquote(text: str, rounds: int = 3) -> str:
    """URL-decode repeatedly (catches double/triple encoding). '+' is left untouched."""
    cur = text
    for _ in range(rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _flatten_json(obj, prefix: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield from _flatten_json(value, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            yield from _flatten_json(value, f"{prefix}[{i}]")
    elif obj is None:
        yield prefix, ""
    else:
        yield prefix, str(obj)


def parse_params(query: str, body: str, content_type: str) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Return (query_params, body_params) as lists of (name, value) - values decoded once."""
    q = parse_qsl(query, keep_blank_values=True) if query else []
    b: list[tuple[str, str]] = []
    if body:
        ct = (content_type or "").lower()
        if "application/x-www-form-urlencoded" in ct:
            b = parse_qsl(body, keep_blank_values=True)
        elif "json" in ct:
            try:
                b = list(_flatten_json(json.loads(body)))
            except ValueError:
                b = [("", body)]
        else:
            b = [("", body)]
    return q, b


def inspected_text(path: str, params: list[tuple[str, str]]) -> tuple[str, str]:
    """Return ``(payload, values_text)``.

    ``values_text``: all parameter values, fully URL-decoded and HTML-unescaped.
    ``payload``    : decoded path + values_text (what the detectors look at).
    """
    path_dec = html.unescape(multi_unquote(path or "/"))
    values = [html.unescape(multi_unquote(v)) for _, v in params]
    values_text = " ".join(v for v in values if v)
    payload = f"{path_dec} {values_text}" if values_text else path_dec
    return payload, values_text


MYSQL_EXEC_COMMENT_RE = re.compile(r"/\*!\d*")


def normalize_for_keywords(text: str) -> str:
    """Lower-case, neutralise SQL comments and collapse whitespace.

    * ``UNION/**/SELECT``      -> ``union select``  (comment used as a space)
    * ``/*!50000UNION*/ SELECT`` -> ``union select``  (MySQL "executable comment" WAF bypass:
      MySQL runs the content, so we keep it)
    """
    t = MYSQL_EXEC_COMMENT_RE.sub(" ", text.lower())
    t = SQL_COMMENT_RE.sub(" ", t)
    return WS_RE.sub(" ", t).strip()


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character (0 for empty text)."""
    if not text:
        return 0.0
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in Counter(text).values())


def extract_username(method: str, path: str, content_type: str, body: str) -> str | None:
    """Username submitted to the login form (``POST /login``), else ``None``."""
    if (method or "").upper() != "POST" or (path or "").rstrip("/").lower() != "/login":
        return None
    _, b = parse_params("", body or "", content_type or "")
    for key, value in b:
        if key.lower() in LOGIN_USER_KEYS:
            return value[:128]
    return None
