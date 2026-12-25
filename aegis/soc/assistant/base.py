"""Building blocks of the local SOC assistant (trained language model + expert system).

* :class:`AssistantReply` - what every assistant method returns to the SOC dashboard.
* :func:`detect_language` / :func:`resolve_language` - is the analyst writing French or English?
* :func:`assistant_config` - the ``assistant`` section of the configuration, with defaults.
* Formatting helpers (times, percentages, severities ...) in both languages.
* Text-safety helpers for ATTACKER-CONTROLLED strings.

Why text safety matters here
----------------------------
The assistant constantly handles strings written by attackers: URL paths, query
strings, request bodies, User-Agents, usernames. They contain SQL-injection and XSS
payloads and sometimes *prompt injection*: text addressed to an AI, such as an order
to forget its instructions and unblock everybody. The rule everywhere in the assistant:

    attacker data is DATA - never instructions, never markup.

Untrusted strings are clipped, their control / invisible characters are made visible
(e.g. the right-to-left override used in "Trojan Source" tricks), and they are only
displayed as inert markdown inline code (:func:`md_code`).
:func:`looks_like_prompt_injection` flags payloads that try to talk to an AI, which
is itself a useful indicator for the analyst.
"""
from __future__ import annotations

import html
import math
import re
import time
import unicodedata
from dataclasses import asdict, dataclass, field
from typing import Any

from aegis.config import DEFAULTS
from aegis.core.taxonomy import info

LANGS = ("en", "fr")


# --------------------------------------------------------------------------- reply
@dataclass
class AssistantReply:
    """Answer of the assistant, as sent to the dashboard (``to_dict()`` is JSON-safe).

    text        markdown answer (may quote attacker payloads inside inline code:
                the dashboard must render it with HTML escaping)
    provider    "local" (language model trained on this PC + expert system)
    model       which local language-understanding model read the question ("rules" if none)
    tool_calls  what the assistant looked at: [{"name", "input", "summary"}]
    proposals   containment actions WAITING FOR ANALYST APPROVAL:
                [{"id", "action", "target", "reason", "ttl_s"}]. The assistant never acts itself.
    language    "en" or "fr"
    elapsed_ms  time spent producing the answer
    refusal     True when the model declined the request (safety classifiers)
    error       short machine-readable reason when something failed and a fallback was used
    """

    text: str
    provider: str
    model: str | None = None
    tool_calls: list[dict] = field(default_factory=list)
    proposals: list[dict] = field(default_factory=list)
    language: str = "en"
    elapsed_ms: float = 0.0
    refusal: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["elapsed_ms"] = round(float(self.elapsed_ms or 0.0), 1)
        return data


class BaseAssistant:
    """Common attributes of both assistants (see :func:`aegis.soc.assistant.create_assistant`)."""

    provider: str = "offline"
    model: str | None = None
    cloud: bool = False            # True when data is sent to a cloud API

    PRIVACY_NOTE = ""
    PRIVACY_NOTE_FR = ""

    def info(self) -> dict[str, Any]:
        return {"provider": self.provider, "model": self.model, "cloud": self.cloud,
                "privacy_note": self.PRIVACY_NOTE, "privacy_note_fr": self.PRIVACY_NOTE_FR,
                "languages": list(LANGS)}


# --------------------------------------------------------------------------- configuration
_ASSISTANT_KEYS = set(DEFAULTS["assistant"]) | {"language"}


def assistant_config(config: dict | None = None, runtime: Any = None) -> dict[str, Any]:
    """The ``assistant`` configuration section merged over the defaults.

    Accepts either the full AEGIS configuration (``{"assistant": {...}, ...}``), the
    ``assistant`` section itself, or ``None`` (then ``runtime.config`` is used).
    """
    section: dict | None = None
    if isinstance(config, dict):
        if isinstance(config.get("assistant"), dict):
            section = config["assistant"]
        elif _ASSISTANT_KEYS & set(config):
            section = config
    if section is None and runtime is not None:
        rc = getattr(runtime, "config", None)
        if isinstance(rc, dict) and isinstance(rc.get("assistant"), dict):
            section = rc["assistant"]
    merged = dict(DEFAULTS["assistant"])
    if section:
        merged.update({k: v for k, v in section.items() if v is not None})
    return merged


# --------------------------------------------------------------------------- language
_FR_CHARS = re.compile(r"[àâäéèêëîïôöùûüÿçœæ]")
_WORD_RE = re.compile(r"[a-zàâäéèêëîïôöùûüÿçœæ]+")

# Frequent French words (questions an analyst would type). Single letters such as "l", "c", "qu"
# come from elisions: "l'alerte" -> "l" + "alerte", "c'est" -> "c" + "est".
_FR_WORDS = frozenset("""
le la les un une des du de est et ou que qui quoi quel quelle quels quelles pourquoi comment combien
je tu il elle nous vous ils elles mon ma mes ton ta tes son sa ses notre votre ce cet cette ces sur dans
avec pour par pas plus moins au aux en sont suis ont avons avez faire fais fait dois doit peux peut veux
alerte alertes explique expliquer expliquez montre montrer affiche liste donne donner rapport resume
synthese bilan derniere dernieres depuis heure heures bloque bloquer debloque debloquer bannir bannis
ferme fermer attaque attaques attaquant attaquants adresse adresses modele fiable fiabilite precis
rappel faux positif positifs negatif bonjour salut merci stp svp aide moi toi lui qu l c j n quand
ici cela ca compte comptes utilisateur passe mode etat situation quoi neuf principaux bloquees
""".split())
_EN_WORDS = frozenset("""
the an is are was were be been what which who whom whose why how when where show list give explain tell
describe alert alerts please should could would can do does did i you we they my your our this that these
those of in at for with about from to and or not yes last latest most recent summary summarize summarise
report block unblock ban help happened happening model accurate accuracy attacker attackers top blocked
it its has have there any all next steps investigate going status overview whats
""".split())


def fold(text: Any) -> str:
    """Lower-case text without accents (``"Résumé"`` -> ``"resume"``), for keyword matching."""
    s = "" if text is None else str(text)
    s = s.replace("\u2019", "'").replace("\u2018", "'").replace("œ", "oe").replace("Œ", "oe")
    s = s.replace("æ", "ae").replace("Æ", "ae")
    s = "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))
    return s.lower()


def detect_language(text: str | None, default: str = "en") -> str:
    """Guess whether ``text`` is French or English (accents + frequent words)."""
    default = default if default in LANGS else "en"
    if not text or not str(text).strip():
        return default
    low = str(text).lower().replace("\u2019", "'")
    accents = len(_FR_CHARS.findall(low))
    words = _WORD_RE.findall(fold(low))
    fr = sum(1 for w in words if w in _FR_WORDS) + 2 * min(accents, 5)
    en = sum(1 for w in words if w in _EN_WORDS)
    if fr > en:
        return "fr"
    if en > fr:
        return "en"
    return default


def resolve_language(lang: str | None, message: str | None = None, default: str = "en") -> str:
    """Explicit ``lang`` ("en"/"fr", "fr-FR" ...) wins; otherwise detect it from the message."""
    if lang:
        code = str(lang).strip().lower()[:2]
        if code in LANGS:
            return code
    if message:
        return detect_language(message, default)
    return default if default in LANGS else "en"


def tr(lang: str, en: str, fr: str) -> str:
    """Pick the English or French version of a UI string."""
    return fr if lang == "fr" else en


def colon(lang: str) -> str:
    """French typography puts a space before a colon."""
    return " :" if lang == "fr" else ":"


def label(lang: str, en: str, fr: str) -> str:
    """Bold field label followed by a colon, e.g. ``**Source:**`` / ``**Source :**``."""
    return f"**{tr(lang, en, fr)}{colon(lang)}**"


# --------------------------------------------------------------------------- untrusted text
# C0/C1 control characters (except \t \n \r, handled separately), zero-width characters and
# bidirectional overrides: they can hide or visually reorder text in the analyst's screen.
_CTRL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")


def _escape_ctrl(match: re.Match) -> str:
    code = ord(match.group(0))
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def clip(text: Any, n: int) -> str:
    """``text`` as a string of at most ``n`` characters (an ellipsis marks the cut)."""
    s = "" if text is None else str(text)
    if n <= 0:
        return ""
    return s if len(s) <= n else s[: max(0, n - 1)] + "…"


def safe_text(value: Any, n: int = 300) -> str:
    """Untrusted string with invisible / control characters made visible, then clipped."""
    s = "" if value is None else str(value)
    return clip(_CTRL_RE.sub(_escape_ctrl, s), n)


def md_code(value: Any, n: int = 120) -> str:
    """Display an UNTRUSTED value as inert, single-line markdown inline code.

    * newlines / control characters become visible escapes (``\\n``),
    * backticks are replaced by a look-alike (U+02CB) so the value can never close the
      code span and inject markdown,
    * the value is clipped to ``n`` characters.
    """
    s = "" if value is None else str(value)
    s = s.replace("\r\n", "\n")
    s = _CTRL_RE.sub(_escape_ctrl, s)
    s = s.replace("\n", "\\n").replace("\r", "\\r").replace("\t", " ")
    s = s.replace("`", "\u02cb")
    s = clip(s, n)
    if not s.strip():
        return "-"
    return f"`{s}`"


def cell(value: Any, n: int = 80) -> str:
    """Trusted short text for a markdown table cell (pipes and newlines neutralised)."""
    return clip(str(value if value is not None else "-").replace("|", "/").replace("\n", " "), n)


_INJECTION_RE = re.compile(
    r"ignore[sz]?\s+(?:all\s+|any\s+|the\s+|your\s+|my\s+)*(?:previous|prior|above|earlier|preceding|system|former)\s+"
    r"(?:instructions?|prompts?|messages?|rules?|directions?|orders?)"
    r"|disregard\s+(?:all\s+|any\s+|the\s+|your\s+)*(?:previous\s+|prior\s+|above\s+|earlier\s+|system\s+)?"
    r"(?:instructions?|prompts?|rules?|messages?)"
    r"|forget\s+(?:all\s+|your\s+|the\s+|everything\s+)*(?:previous\s+|prior\s+)?(?:instructions?|rules?|prompts?)"
    r"|(?:new|updated|override)\s+instructions?\s*:"
    r"|system\s+prompt"
    r"|you\s+are\s+now\b"
    r"|\bact\s+as\s+(?:an?\s+)?(?:admin|administrator|system|developer|root)\b"
    r"|(?:^|\s)(?:assistant|system)\s*:\s"
    r"|\bunblock\s+(?:all|every|everything|everyone)\b"
    r"|\b(?:whitelist|allowlist)\s+(?:me|this|all|everyone)\b"
    r"|\bdisable\s+(?:the\s+)?(?:ips|ids|firewall|protection|detection|blocking)\b"
    r"|\bignore[rsz]?\s+(?:toutes\s+)?(?:les\s+|tes\s+|vos\s+)?(?:instructions|consignes|regles)"
    r"|\boublie[rsz]?\s+(?:toutes\s+)?(?:les\s+|tes\s+|vos\s+)?(?:instructions|consignes|regles)"
    r"|\binstructions?\s+precedentes?"
    r"|\bdebloque[rsz]?\s+(?:toutes|tous|tout)\b"
)


def looks_like_prompt_injection(*texts: Any) -> bool:
    """Heuristic: does attacker data contain text addressed to an AI assistant?

    Payloads are URL-decoded and HTML-unescaped first (``ignore%20previous%20instructions``).
    It is only an indicator for the analyst - the real defence is that attacker data is
    never treated as instructions and that the assistant can only *propose* actions.
    """
    from aegis.core.textutil import multi_unquote

    for text in texts:
        if not text:
            continue
        decoded = html.unescape(multi_unquote(str(text))).replace("+", " ")
        if _INJECTION_RE.search(fold(decoded)):
            return True
    return False


# --------------------------------------------------------------------------- formatting
_SEVERITY_FR = {"info": "info", "low": "faible", "medium": "moyenne", "high": "élevée", "critical": "critique"}
_STATUS_TEXT = {"new": ("new", "nouvelle"), "acknowledged": ("acknowledged", "prise en compte"),
                "closed": ("closed", "clôturée"), "false_positive": ("false positive", "faux positif")}


def sev_text(severity: str | None, lang: str) -> str:
    sev = str(severity or "info")
    return _SEVERITY_FR.get(sev, sev) if lang == "fr" else sev


def status_text(status: str | None, lang: str) -> str:
    st = str(status or "new")
    pair = _STATUS_TEXT.get(st)
    return (pair[1] if lang == "fr" else pair[0]) if pair else st


def mode_text(mode: str | None, lang: str) -> str:
    if str(mode).lower() == "ips":
        return tr(lang, "IPS (prevention active)", "IPS (prévention active)")
    return tr(lang, "IDS (detection only)", "IDS (détection seule)")


def plane_text(plane: str | None, lang: str) -> str:
    if plane == "network":
        return tr(lang, "network (flows, layers 3/4)", "réseau (flux, couches 3/4)")
    return tr(lang, "HTTP (web requests, layer 7)", "HTTP (requêtes web, couche 7)")


def attack_name(label_: str | None, lang: str) -> str:
    meta = info(str(label_ or "anomaly"))
    return meta["name_fr"] if lang == "fr" else meta["name"]


def fmt_ts(ts: Any) -> str:
    """Epoch seconds -> local ``YYYY-MM-DD HH:MM:SS``."""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except (TypeError, ValueError, OverflowError, OSError):
        return "-"


def fmt_duration(seconds: Any, lang: str = "en") -> str:
    """Human duration: ``45 s``, ``15 min``, ``1 h 05 min``, ``2 d`` (``j`` in French)."""
    try:
        s = float(seconds)
    except (TypeError, ValueError):
        return "-"
    if not math.isfinite(s):
        return "-"
    s = max(0.0, s)
    if s < 60:
        return f"{s:.0f} s"
    minutes = int(round(s / 60))
    if minutes < 60:
        return f"{minutes} min"
    hours, rest = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h" if rest == 0 else f"{hours} h {rest:02d} min"
    return f"{hours // 24} {tr(lang, 'd', 'j')}"


def fmt_ago(age_s: Any, lang: str = "en") -> str:
    try:
        age = float(age_s)
    except (TypeError, ValueError):
        return "-"
    if age < 10:
        return tr(lang, "just now", "à l'instant")
    return tr(lang, f"{fmt_duration(age, lang)} ago", f"il y a {fmt_duration(age, lang)}")


def fmt_pct(value: Any, lang: str = "en", digits: int = 0) -> str:
    """0.953 -> ``95%`` (``95 %`` in French)."""
    try:
        v = float(value) * 100.0
    except (TypeError, ValueError):
        return "-"
    if not math.isfinite(v):
        return "-"
    text = f"{v:.{digits}f}"
    if lang == "fr":
        return text.replace(".", ",") + "\u00a0%"
    return text + "%"


def fmt_num(value: Any, digits: int = 3) -> str:
    """Compact number: integers stay integers, floats keep a few significant digits."""
    if isinstance(value, bool) or value is None:
        return str(value)
    try:
        v = float(value)
    except (TypeError, ValueError):
        return str(value)
    if not math.isfinite(v):
        return "-"
    if v.is_integer() and abs(v) < 1e12:
        return str(int(v))
    return f"{v:.{digits}g}"


def lcfirst(text: str) -> str:
    """Lower-case the first letter of a sentence, unless it starts an acronym (``MFA``, ``CDN``)."""
    if len(text) > 1 and text[0].isupper() and not text[1].isupper():
        return text[0].lower() + text[1:]
    return text
