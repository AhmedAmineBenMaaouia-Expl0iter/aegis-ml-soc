"""HTTP-plane feature extraction (used for BOTH dataset building and live detection).

Using exactly the same code for training data and live traffic avoids
"training/serving skew" - a classic reason why models that look great in a
notebook fail in production.

Two families of features are computed for every request:

1. Payload (content) features - "what does this request look like?"
   Lengths, encodings, special characters, SQL / XSS keywords, entropy ...
   Good for injection attacks (SQLi, XSS) that hide in a single request.

2. Behaviour features - "what has this source IP been doing lately?"
   Sliding windows of 10 s and 60 s per source IP: request rate, distinct
   paths, failed logins, distinct usernames, 404 ratio, timing regularity ...
   Needed for attacks that look innocent one request at a time
   (brute force, credential stuffing, floods, scans).

Deliberately NOT used as features: IP address, port, timestamp, User-Agent and
the lab ground-truth headers - they would let a model learn shortcuts that do
not generalise (e.g. "127.66.x.x is an attacker").
"""
from __future__ import annotations

import math
import re
import time
from collections import deque
from typing import Iterable

from aegis.core.models import RequestEvent
from aegis.core.textutil import (
    DOUBLE_PCT_RE,
    PCT_RE,
    inspected_text,
    normalize_for_keywords,
    parse_params,
    shannon_entropy,
)

WINDOWS = (10.0, 60.0)          # seconds - fixed because feature names depend on them

PAYLOAD_FEATURES = [
    "method_post", "path_len", "query_len", "body_len", "num_params", "path_depth",
    "pct_encoded", "double_encoded", "payload_len",
    "n_quotes", "n_comment_tokens", "n_semicolons", "n_parens", "n_angle_brackets",
    "n_equals", "n_slashes", "n_dots", "n_shell_chars", "n_braces",
    "special_ratio", "digit_ratio", "upper_ratio", "entropy", "max_token_len",
    "n_sql_keywords", "sql_tautology", "n_xss_keywords", "n_html_tags",
    "is_login", "is_static",
]

BEHAVIOR_FEATURES = [
    "w10_req_count", "w10_distinct_paths", "w10_mean_iat",
    "w60_req_count", "w60_distinct_paths", "w60_mean_iat", "w60_std_iat",
    "w60_login_attempts", "w60_login_failures", "w60_distinct_usernames", "w60_fail_ratio",
    "w60_4xx_count", "w60_404_count", "w60_error_ratio", "w60_post_ratio", "w60_mean_payload_len",
]

FEATURE_NAMES = PAYLOAD_FEATURES + BEHAVIOR_FEATURES

# (English, French) human descriptions - used by the SOC dashboard and the AI assistant
FEATURE_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "method_post": ("request uses POST", "la requête utilise POST"),
    "path_len": ("length of the URL path", "longueur du chemin de l'URL"),
    "query_len": ("length of the query string", "longueur de la chaîne de requête"),
    "body_len": ("length of the request body", "longueur du corps de la requête"),
    "num_params": ("number of parameters", "nombre de paramètres"),
    "path_depth": ("number of segments in the path", "nombre de segments du chemin"),
    "pct_encoded": ("number of %XX encoded characters", "nombre de caractères encodés %XX"),
    "double_encoded": ("double URL encoding present (%25XX)", "double encodage URL présent (%25XX)"),
    "payload_len": ("length of the decoded payload", "longueur du contenu décodé"),
    "n_quotes": ("number of quote characters", "nombre de guillemets / apostrophes"),
    "n_comment_tokens": ("number of comment tokens (-- /* */ #)", "nombre de marqueurs de commentaire (-- /* */ #)"),
    "n_semicolons": ("number of semicolons", "nombre de points-virgules"),
    "n_parens": ("number of parentheses", "nombre de parenthèses"),
    "n_angle_brackets": ("number of < and > characters", "nombre de caractères < et >"),
    "n_equals": ("number of '=' inside parameter values", "nombre de '=' dans les valeurs"),
    "n_slashes": ("number of slashes inside parameter values", "nombre de barres obliques dans les valeurs"),
    "n_dots": ("number of dots", "nombre de points"),
    "n_shell_chars": ("number of shell metacharacters (| & $ `)", "nombre de métacaractères shell (| & $ `)"),
    "n_braces": ("number of braces/brackets", "nombre d'accolades / crochets"),
    "special_ratio": ("share of special characters", "proportion de caractères spéciaux"),
    "digit_ratio": ("share of digits", "proportion de chiffres"),
    "upper_ratio": ("share of upper-case letters", "proportion de majuscules"),
    "entropy": ("Shannon entropy of the payload", "entropie de Shannon du contenu"),
    "max_token_len": ("longest token in the parameters", "plus long mot dans les paramètres"),
    "n_sql_keywords": ("number of SQL keywords", "nombre de mots-clés SQL"),
    "sql_tautology": ("SQL tautology pattern (e.g. ' OR 1=1)", "motif de tautologie SQL (ex. ' OR 1=1)"),
    "n_xss_keywords": ("number of XSS / JavaScript indicators", "nombre d'indicateurs XSS / JavaScript"),
    "n_html_tags": ("number of HTML tags", "nombre de balises HTML"),
    "is_login": ("request is a login attempt", "la requête est une tentative de connexion"),
    "is_static": ("request targets a static file", "la requête vise un fichier statique"),
    "w10_req_count": ("requests from this IP in the last 10 s", "requêtes de cette IP sur les 10 dernières s"),
    "w10_distinct_paths": ("distinct paths from this IP in 10 s", "chemins distincts de cette IP sur 10 s"),
    "w10_mean_iat": ("mean time between requests (10 s window)", "temps moyen entre requêtes (fenêtre 10 s)"),
    "w60_req_count": ("requests from this IP in the last 60 s", "requêtes de cette IP sur les 60 dernières s"),
    "w60_distinct_paths": ("distinct paths from this IP in 60 s", "chemins distincts de cette IP sur 60 s"),
    "w60_mean_iat": ("mean time between requests (60 s window)", "temps moyen entre requêtes (fenêtre 60 s)"),
    "w60_std_iat": ("irregularity of request timing (std, 60 s)", "irrégularité du rythme des requêtes (écart-type, 60 s)"),
    "w60_login_attempts": ("login attempts from this IP in 60 s", "tentatives de connexion de cette IP sur 60 s"),
    "w60_login_failures": ("failed logins from this IP in 60 s", "échecs de connexion de cette IP sur 60 s"),
    "w60_distinct_usernames": ("distinct usernames tried in 60 s", "identifiants distincts essayés sur 60 s"),
    "w60_fail_ratio": ("share of failed logins (60 s)", "proportion d'échecs de connexion (60 s)"),
    "w60_4xx_count": ("client errors (4xx) for this IP in 60 s", "erreurs client (4xx) pour cette IP sur 60 s"),
    "w60_404_count": ("'not found' answers for this IP in 60 s", "réponses 404 pour cette IP sur 60 s"),
    "w60_error_ratio": ("share of error answers (60 s)", "proportion de réponses en erreur (60 s)"),
    "w60_post_ratio": ("share of POST requests (60 s)", "proportion de requêtes POST (60 s)"),
    "w60_mean_payload_len": ("mean payload length (60 s)", "longueur moyenne du contenu (60 s)"),
}

# ---------------------------------------------------------------------------
# Payload features
# ---------------------------------------------------------------------------
_SQL_KW_RE = re.compile(
    r"\b(?:select|union|insert|update|delete|drop|alter|create|truncate|exec|execute|declare|"
    r"sleep|pg_sleep|benchmark|waitfor|randomblob|information_schema|sqlite_master|sysobjects|"
    r"load_file|outfile|group_concat|concat|substr|substring|ascii|char|hex|cast|convert|null|"
    r"having|where|from|limit|offset)\b|\border\s+by\b|\bgroup\s+by\b"
)
_TAUTOLOGY_RE = re.compile(
    r"(?:\bor\b|\band\b|\|\||&&)\s*\(*\s*(?:'[^']*'|\"[^\"]*\"|\w+)\s*\)*\s*"
    r"(?:=|<>|!=|<=|>=|<|>|\blike\b)\s*\(*\s*(?:'[^']*'?|\"[^\"]*\"?|\w+)"
    r"|(?:\bor\b|\|\|)\s+(?:true|not\s+false)\b"
)
_XSS_RE = re.compile(
    r"<\s*/?\s*script|javascript\s*:|vbscript\s*:|"
    r"\bon(?:error|load|mouseover|mouseout|focus|blur|click|toggle|begin|start|animationstart|pointerover)\s*=|"
    r"\b(?:alert|prompt|confirm|eval|settimeout|setinterval)\s*\(|"
    r"document\s*\.\s*(?:cookie|location|write|domain)|window\s*\.\s*location|innerhtml|"
    r"<\s*(?:iframe|svg|img|body|object|embed|video|audio|details|math|base|link|meta|style|frame|form|input)\b|"
    r"srcdoc|fromcharcode|\batob\s*\("
)
_HTML_TAG_RE = re.compile(r"<\s*/?\s*[a-z][a-z0-9-]*(?:\s[^<>]*)?/?\s*>")
_STATIC_EXT = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map", ".webp")


def compute_payload_features(event: RequestEvent) -> dict[str, float]:
    """Content features of a single request (no history needed)."""
    path = event.path or "/"
    query = event.query or ""
    body = event.body or ""
    raw_all = f"{path}?{query} {body}"

    q_params, b_params = parse_params(query, body, event.content_type)
    params = q_params + b_params
    payload, values_text = inspected_text(path, params)
    norm = normalize_for_keywords(payload)

    n = len(payload)
    # map(str.isX, ...) runs in C: much faster than a Python loop on large bodies
    letters = sum(map(str.isalpha, payload))
    upper = sum(map(str.isupper, payload))
    digits = sum(map(str.isdigit, payload))
    spaces = sum(map(str.isspace, payload))
    special = max(0, n - letters - digits - spaces)

    low_path = path.lower()
    segments = [s for s in path.split("/") if s]
    tokens = values_text.split()

    return {
        "method_post": 1.0 if event.method == "POST" else 0.0,
        "path_len": float(len(path)),
        "query_len": float(len(query)),
        "body_len": float(len(body)),
        "num_params": float(len(params)),
        "path_depth": float(len(segments)),
        "pct_encoded": float(len(PCT_RE.findall(raw_all))),
        "double_encoded": 1.0 if DOUBLE_PCT_RE.search(raw_all) else 0.0,
        "payload_len": float(n),
        "n_quotes": float(payload.count("'") + payload.count('"')),
        "n_comment_tokens": float(payload.count("--") + payload.count("/*") + payload.count("*/") + payload.count("#")),
        "n_semicolons": float(payload.count(";")),
        "n_parens": float(payload.count("(") + payload.count(")")),
        "n_angle_brackets": float(payload.count("<") + payload.count(">")),
        "n_equals": float(values_text.count("=")),
        "n_slashes": float(values_text.count("/") + values_text.count("\\")),
        "n_dots": float(payload.count(".")),
        "n_shell_chars": float(sum(payload.count(c) for c in "|&$`")),
        "n_braces": float(sum(payload.count(c) for c in "{}[]")),
        "special_ratio": special / n if n else 0.0,
        "digit_ratio": digits / n if n else 0.0,
        "upper_ratio": upper / letters if letters else 0.0,
        "entropy": shannon_entropy(payload),
        "max_token_len": float(max((len(t) for t in tokens), default=0)),
        "n_sql_keywords": float(len(_SQL_KW_RE.findall(norm))),
        "sql_tautology": 1.0 if _TAUTOLOGY_RE.search(norm) else 0.0,
        "n_xss_keywords": float(len(_XSS_RE.findall(norm))),
        "n_html_tags": float(len(_HTML_TAG_RE.findall(norm))),
        "is_login": 1.0 if (event.method == "POST" and low_path.rstrip("/") == "/login") else 0.0,
        "is_static": 1.0 if (low_path.startswith("/static/") or low_path.endswith(_STATIC_EXT)) else 0.0,
    }


# ---------------------------------------------------------------------------
# Behaviour features (incremental sliding windows per source IP)
# ---------------------------------------------------------------------------
class _Entry:
    """One request remembered in the sliding windows of its source IP."""

    __slots__ = ("ts", "path", "is_login", "username", "is_post", "payload_len", "status", "alive", "counted")

    def __init__(self, ts: float, path: str, is_login: bool, username: str | None, is_post: bool,
                 payload_len: float, n_windows: int) -> None:
        self.ts = ts
        self.path = path
        self.is_login = is_login
        self.username = username
        self.is_post = is_post
        self.payload_len = payload_len
        self.status: int | None = None
        self.alive = [True] * n_windows      # still inside window i?
        self.counted = [False] * n_windows   # status already counted in window i?


class _Window:
    """Incremental statistics over the requests of one IP in the last ``length`` seconds.

    Every counter is updated in O(1) when a request enters or leaves the window,
    so the cost per request stays constant even during a flood.
    """

    __slots__ = ("length", "idx", "entries", "path_counts", "user_counts", "login_attempts",
                 "login_failures", "n4xx", "n404", "nerr", "nresp", "npost", "payload_sum",
                 "iat_sum", "iat_sq_sum", "iat_n")

    def __init__(self, length: float, idx: int) -> None:
        self.length = length
        self.idx = idx
        self.entries: deque[_Entry] = deque()
        self.path_counts: dict[str, int] = {}
        self.user_counts: dict[str, int] = {}
        self.login_attempts = self.login_failures = 0
        self.n4xx = self.n404 = self.nerr = self.nresp = self.npost = 0
        self.payload_sum = 0.0
        self.iat_sum = self.iat_sq_sum = 0.0
        self.iat_n = 0

    # -- entering / leaving ------------------------------------------------
    def add(self, e: _Entry) -> None:
        if self.entries:
            iat = max(0.0, e.ts - self.entries[-1].ts)
            self.iat_sum += iat
            self.iat_sq_sum += iat * iat
            self.iat_n += 1
        self.entries.append(e)
        self.path_counts[e.path] = self.path_counts.get(e.path, 0) + 1
        if e.is_login:
            self.login_attempts += 1
            if e.username is not None:
                self.user_counts[e.username] = self.user_counts.get(e.username, 0) + 1
        if e.is_post:
            self.npost += 1
        self.payload_sum += e.payload_len

    def expire(self, now: float) -> None:
        cutoff = now - self.length
        entries = self.entries
        while entries and entries[0].ts < cutoff:
            e = entries.popleft()
            e.alive[self.idx] = False
            c = self.path_counts[e.path] - 1
            if c:
                self.path_counts[e.path] = c
            else:
                del self.path_counts[e.path]
            if e.is_login:
                self.login_attempts -= 1
                if e.username is not None:
                    c = self.user_counts[e.username] - 1
                    if c:
                        self.user_counts[e.username] = c
                    else:
                        del self.user_counts[e.username]
            if e.is_post:
                self.npost -= 1
            self.payload_sum -= e.payload_len
            if e.counted[self.idx]:
                self._status_delta(e, -1)
            if entries:                       # drop the gap between e and the new oldest entry
                iat = max(0.0, entries[0].ts - e.ts)
                self.iat_sum -= iat
                self.iat_sq_sum -= iat * iat
                self.iat_n -= 1
        if len(entries) <= 1:                 # reset accumulators to kill floating point drift
            self.iat_sum = self.iat_sq_sum = 0.0
            self.iat_n = 0
            if not entries:
                self.payload_sum = 0.0

    # -- responses -----------------------------------------------------------
    def _status_delta(self, e: _Entry, sign: int) -> None:
        status = e.status or 0
        self.nresp += sign
        if 400 <= status < 500:
            self.n4xx += sign
            if status == 404:
                self.n404 += sign
        if status >= 400:
            self.nerr += sign
        if e.is_login and status == 401:
            self.login_failures += sign

    def on_status(self, e: _Entry) -> None:
        if e.alive[self.idx] and not e.counted[self.idx]:
            e.counted[self.idx] = True
            self._status_delta(e, +1)

    # -- statistics ----------------------------------------------------------
    def mean_iat(self) -> float:
        return self.iat_sum / self.iat_n if self.iat_n > 0 else self.length

    def std_iat(self) -> float:
        if self.iat_n < 2:
            return 0.0
        mean = self.iat_sum / self.iat_n
        return math.sqrt(max(0.0, self.iat_sq_sum / self.iat_n - mean * mean))


class _IPState:
    __slots__ = ("windows", "last_seen")

    def __init__(self) -> None:
        self.windows = [_Window(length, i) for i, length in enumerate(WINDOWS)]
        self.last_seen = 0.0


class BehaviorTracker:
    """Keeps sliding-window statistics for every source IP.

    * :meth:`observe_request` is called when a request arrives and returns the
      behaviour features (the current request is included in the counts).
    * :meth:`observe_response` is called once the answer is known (status code),
      which feeds the failed-login / 404 / error counters used by later requests.
    """

    def __init__(self, idle_ttl: float = 180.0, gc_every: int = 5000) -> None:
        self._ips: dict[str, _IPState] = {}
        self._pending: dict[str, tuple[float, _Entry]] = {}
        self._idle_ttl = idle_ttl
        self._gc_every = gc_every
        self._since_gc = 0

    def __len__(self) -> int:
        return len(self._ips)

    def observe_request(self, event: RequestEvent, payload_len: float, now: float | None = None) -> dict[str, float]:
        ts = event.ts if now is None else now
        state = self._ips.get(event.src_ip)
        if state is None:
            state = self._ips[event.src_ip] = _IPState()
        state.last_seen = ts
        path = (event.path or "/").lower()
        is_login = event.method == "POST" and path.rstrip("/") == "/login"
        entry = _Entry(ts, path, is_login, event.username, event.method == "POST", payload_len, len(WINDOWS))
        for w in state.windows:
            w.expire(ts)
            w.add(entry)
        self._pending[event.id] = (ts, entry)

        self._since_gc += 1
        if self._since_gc >= self._gc_every:
            self.gc(ts)

        w10, w60 = state.windows
        count60 = len(w60.entries)
        return {
            "w10_req_count": float(len(w10.entries)),
            "w10_distinct_paths": float(len(w10.path_counts)),
            "w10_mean_iat": w10.mean_iat(),
            "w60_req_count": float(count60),
            "w60_distinct_paths": float(len(w60.path_counts)),
            "w60_mean_iat": w60.mean_iat(),
            "w60_std_iat": w60.std_iat(),
            "w60_login_attempts": float(w60.login_attempts),
            "w60_login_failures": float(w60.login_failures),
            "w60_distinct_usernames": float(len(w60.user_counts)),
            "w60_fail_ratio": w60.login_failures / w60.login_attempts if w60.login_attempts else 0.0,
            "w60_4xx_count": float(w60.n4xx),
            "w60_404_count": float(w60.n404),
            "w60_error_ratio": w60.nerr / w60.nresp if w60.nresp else 0.0,
            "w60_post_ratio": w60.npost / count60 if count60 else 0.0,
            "w60_mean_payload_len": w60.payload_sum / count60 if count60 else 0.0,
        }

    def observe_response(self, event_id: str, status: int, src_ip: str | None = None) -> None:
        item = self._pending.pop(event_id, None)
        if item is None:
            return
        _, entry = item
        entry.status = int(status)
        state = self._ips.get(src_ip) if src_ip else None
        windows: Iterable[_Window]
        if state is not None:
            windows = state.windows
        else:  # find the owner lazily (only used when src_ip is not given)
            windows = next((s.windows for s in self._ips.values() if s.windows[-1].entries and entry in s.windows[-1].entries), [])
        for w in windows:
            w.on_status(entry)

    def gc(self, now: float | None = None) -> None:
        """Forget idle IPs and requests whose answer never came (bounded memory)."""
        now = time.time() if now is None else now
        self._since_gc = 0
        stale_ips = [ip for ip, s in self._ips.items() if now - s.last_seen > self._idle_ttl]
        for ip in stale_ips:
            del self._ips[ip]
        stale_req = [rid for rid, (ts, _) in self._pending.items() if now - ts > self._idle_ttl]
        for rid in stale_req:
            del self._pending[rid]


class FeatureExtractor:
    """Payload + behaviour features for one request, in :data:`FEATURE_NAMES` order."""

    feature_names = FEATURE_NAMES

    def __init__(self) -> None:
        self.tracker = BehaviorTracker()

    def extract(self, event: RequestEvent, now: float | None = None) -> dict[str, float]:
        feats = compute_payload_features(event)
        feats.update(self.tracker.observe_request(event, feats["payload_len"], now=now))
        return feats

    def observe_response(self, event: RequestEvent, status: int) -> None:
        self.tracker.observe_response(event.id, status, src_ip=event.src_ip)

    @staticmethod
    def vector(features: dict[str, float]) -> list[float]:
        return [float(features[name]) for name in FEATURE_NAMES]
