"""Local AI analyst: language model trained on this PC + a deterministic expert system.

No network, no API key, no data leaving the PC. The assistant:

1. understands the analyst's question (English / French): the *intent* comes from the
   language-understanding model trained locally (:mod:`aegis.soc.assistant.nlu`), with
   exact command patterns first and keyword rules as a fallback when the model is unsure,
2. queries the SOC database through read-only tools
   (:class:`~aegis.soc.assistant.tools.SocTools`) - every lookup is listed in
   ``reply.tool_calls`` so the analyst sees what the answer is based on,
3. writes a structured markdown answer (headings, bullet lists, small tables),
4. turns its recommendations into *proposals* (block an IP, switch to IPS ...) that the
   analyst approves in the dashboard. It never acts by itself.

Why an expert system rather than a text-generating model?
  * It is predictable and auditable: the same question on the same data gives the same answer.
  * It cannot invent facts: every number, alert and IP comes from the SOC database.
  * It cannot be prompt-injected: intent detection only reads the ANALYST's message. Attacker
    payloads stored in alerts are never interpreted, only displayed as clipped inline code.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from aegis.core.taxonomy import info, severity_rank
from aegis.soc.assistant import knowledge
from aegis.soc.assistant.base import (
    AssistantReply,
    BaseAssistant,
    assistant_config,
    attack_name,
    cell,
    clip,
    colon,
    fmt_ago,
    fmt_duration,
    fmt_num,
    fmt_pct,
    fmt_ts,
    fold,
    label,
    lcfirst,
    md_code,
    mode_text,
    plane_text,
    resolve_language,
    sev_text,
    status_text,
    tr,
)
from aegis.soc.assistant.tools import (
    ProposalBook,
    ProposalError,
    SocTools,
    ToolError,
    compact_input,
    describe_call,
    lab_role_text,
    parse_alert_id,
    unwrap,
)

log = logging.getLogger("aegis.soc.assistant.offline")

HIGH = severity_rank("high")
CRITICAL = severity_rank("critical")
BLOCK_HITS = 5                  # this many hits justify a ban even for a low-severity attack
CLOSE_AFTER_S = 60              # a contained alert without new hit for this long can be closed
ONGOING_S = 900                 # an attack seen in the last 15 minutes is "ongoing"

# ============================================================================ message parsing
# All patterns run on the *folded* message (lower case, no accents: "résumé" -> "resume").
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(r"(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])")
_ALERT_REF_RE = re.compile(
    r"#\s?(\d{1,9})(?![\d.])"
    r"|\b(?:alert|alerte|alarm|alarme|incident)s?\s*(?:n\s?[°o]\.?\s*|no\.?\s+|number\s+|numero\s+|id\s+)?#?\s*"
    r"(\d{1,9})(?![\d.])")
_MINUTES_RE = re.compile(r"(?<![\d.])(\d{1,5})\s*(?:minutes?|mins?|mn)\b")
_HOURS_RE = re.compile(r"(?<![\d.])(\d{1,3})\s*(?:hours?|hrs?|heures?|h)\b")
_LAST_HOUR_RE = re.compile(r"\b(?:last|past|previous)\s+hour\b|\bderniere\s+heure\b")
_LAST_DAY_RE = re.compile(r"\b(?:last|past|previous)\s+day\b|\bdernier\s+jour\b")
_TODAY_RE = re.compile(r"\btoday\b|\baujourd'?hui\b")

_HELP_RE = re.compile(
    r"^\s*(?:help|aide|menu|\?+|commands?|commandes?|hello|hi|hey|bonjour|salut|coucou)\s*[!?.]*\s*$"
    r"|\bwhat can you do\b|\bhow (?:do|can) i use you\b|\bque (?:sais|peux)[- ]tu faire\b|\btu sais faire quoi\b"
    r"|\bcomment (?:t'utiliser|ca marche)\b|\bhelp me\b")
_THANKS_RE = re.compile(r"^\s*(?:thanks?|thank you|thx|merci(?: beaucoup)?|super|great|parfait|cool|ok|okay|d'accord)"
                        r"\s*[!.]*\s*$")
_ACTION_RE = re.compile(
    r"^\s*(?:(?:please|pls|plz|kindly|can you|could you|would you|peux[- ]tu|pourrais[- ]tu|tu peux|merci de|stp|svp)"
    r"\s*,?\s*)?"
    r"(?P<verb>block|ban|blacklist|unblock|unban|bloque[rz]?|bannis|bannir|debloque[rz]?|unlock|deverrouille[rz]?"
    r"|close|ferme[rz]?|cloture[rz]?|mark|marque[rz]?|flag|switch|passe[rz]?|enable|active[rz]?|disable"
    r"|desactive[rz]?|set|mets|mettre|put)\b")
_FP_RE = re.compile(r"\b(?:false positives?|faux positifs?|fp)\b")
_QUESTION_RE = re.compile(
    r"^\s*(?:what|why|how|is|are|was|were|does|do|did|can|could|should|which|who|when|where|qu'?est|est[- ]ce"
    r"|c'est quoi|pourquoi|comment|quel|quelle|quels|quelles|qui|quand|combien|peut[- ]on|faut[- ]il|dois[- ]je)\b")
_REPORT_RE = re.compile(r"\b(?:incident report|report|reports|rapport|rapports|write[- ]?up|post[- ]?mortem"
                        r"|compte[- ]rendu|fiche d'incident)\b")
_EXPLAIN_RE = re.compile(r"\b(?:explain|explique[rz]?|explication|why|pourquoi|details?|detaille[rz]?|describe"
                         r"|decri[st]|decrire|analy[sz]e[rz]?|tell me (?:more )?about|parle[- ]moi de"
                         r"|what happened with|que s'est-il passe avec)\b")
_THIS_RE = re.compile(r"\b(?:this|it|that|cette|cet|ce|ca|celle[- ]ci|alert|alerte)\b")
_LATEST_RE = re.compile(
    r"\b(?:latest|last|most recent|newest|derniere|plus recente)\b[^.?!]{0,30}\b(?:alert|alerte|incident)\b(?!s)"
    r"|\b(?:alert|alerte|incident)\b(?!s)[^.?!]{0,30}\b(?:latest|last|most recent|derniere|plus recente)\b")
_CRITICAL_RE = re.compile(r"\b(?:most (?:critical|severe|dangerous|important)|worst|highest severity"
                          r"|plus (?:critique|grave|severe|dangereuse|importante)|la pire)\b")
_ALERT_WORD_RE = re.compile(r"\b(?:alert|alerte|alerts|alertes|incident|incidents)\b")
_RECOMMEND_RE = re.compile(
    r"\bwhat (?:should|do|can|must) (?:i|we) do\b|\bnext steps?\b|\brecommend\w*|\brecommand\w*|\badvi[cs]e\b"
    r"|\bconseil\w*|\bque (?:dois|devons|doit|faut)[- ]?(?:je|nous|on|il)?\s*faire\b|\bquoi faire\b|\bque faire\b"
    r"|\bhow (?:should|do|can) (?:i|we) (?:respond|react|handle|contain|mitigate)\b"
    r"|\bcomment (?:reagir|repondre|contenir|traiter|me proteger|nous proteger)\b"
    r"|\bshould (?:i|we) (?:block|ban|unblock|close|switch)\b"
    r"|\b(?:faut[- ]il|dois[- ]je|devrais[- ]je|doit[- ]on) (?:bloquer|bannir|debloquer|fermer|cloturer|passer)\b"
    r"|\baction plan\b|\bplan d'action\b|\bprochaines? etapes?\b|\bwhat now\b|\bet maintenant\b")
_BLOCKED_RE = re.compile(r"\b(?:blocked|banned|blocklist|block list|blacklist|ban list|bans|bannie?s?|bloquee?s?"
                         r"|liste de blocage|rate[- ]limited|limitee?s?|locked|verrouillee?s?|containment"
                         r"|confinement|contained)\b")
_TOP_RE = re.compile(r"\b(?:top|main|biggest|most active|worst|principa(?:l|ux|les?)|plus actifs?|plus dangereux)\b"
                     r"[^.?!]{0,30}\b(?:attackers?|sources?|ips?|offenders?|attaquants?|adresses?)\b"
                     r"|\bwho (?:is|are) attacking\b|\bqui (?:nous )?attaque\b|\battackers?\b|\battaquants?\b"
                     r"|\b(?:list|show|display|liste[rz]?|montre[rz]?|affiche[rz]?)\b[^.?!]{0,20}"
                     r"\b(?:ips|ip addresses|addresses|adresses(?: ip)?|sources)\b")
_MODEL_WORD_RE = re.compile(r"\b(?:model|models|modele|modeles|classifier|classifieur|detector|detecteur|ml|ia|ai"
                            r"|aegis|ids|ips|idps|machine learning|xgboost|random forest|detection)\b")
_PERF_WORD_RE = re.compile(r"\b(?:accura\w*|performance|performs?|precision|precis|recall|rappel|f1|fpr|scores?"
                           r"|reliab\w*|fiab\w*|efficace|efficacite|metrics?|metriques?|false positive rate"
                           r"|taux de faux positifs|how (?:good|well)|quality|qualite|trained|entraine|good|bon"
                           r"|detection rate|taux de detection|marche bien|works? well|robust\w*)\b")
_MODEL_DIRECT_RE = re.compile(r"\b(?:scoreboard|model cards?|model info|fiches? (?:du |de )?modeles?|ground truth"
                              r"|verite terrain|which models?|quels? modeles?|loaded models?|modeles? charges?"
                              r"|ml engine|moteur ml)\b")
_KNOW_Q_RE = re.compile(
    r"\b(?:what is|what's|whats|what are|what does|define|definition|meaning of|explain|tell me about|how does"
    r"|difference between|difference entre|qu'est[- ]ce que|qu'est[- ]ce qu|c'est quoi|que signifie|que veut dire"
    r"|comment fonctionne|a quoi sert|parle[- ]moi|definis|why is|why are|pourquoi|explique[rz]?)\b")
_LIST_RE = re.compile(
    r"\b(?:list|show|display|give me|get|liste[rz]?|montre[rz]?|affiche[rz]?|donne[- ]moi|voir)\b[^.?!]{0,40}"
    r"\b(?:alerts?|alertes?)\b|^\s*(?:alerts|alertes)\s*[?!.]*\s*$"
    r"|\b(?:open|new|closed|critical|high|medium|low|latest|recent|last) alerts\b"
    r"|\b(?:dernieres|recentes) alertes\b|\balertes recentes\b"
    r"|\balertes (?:ouvertes|nouvelles|critiques|fermees|cloturees|elevees|moyennes|faibles)\b")
_SUMMARY_RE = re.compile(
    r"\b(?:summary|summari[sz]e|overview|status|situation|what happened|what's happening|what is happening"
    r"|whats happening|what's going on|what is going on|recap|briefing|brief|resume|resumer|synthese|bilan"
    r"|etat des lieux|point de situation|que s'est[- ]il passe|quoi de neuf|what's new|activity|activite|sitrep"
    r"|tableau de bord)\b")
_TO_IPS_RE = re.compile(r"\bips\b|\bprevention\b|\bblocking\b|\bblocage\b|\bbloquant\b")
_TO_IDS_RE = re.compile(r"\bids\b|\bdetection (?:only|seule)\b|\bdetect only\b|\bmonitor(?:ing)? only\b"
                        r"|\bsurveillance seule\b")
_MODE_TARGET_RE = re.compile(r"\bto\s+(ips|ids)\b|\ben\s+(?:mode\s+)?(ips|ids)\b|\bmode\s+(ips|ids)\b")
_CLOSED_WORD_RE = re.compile(r"\b(?:closed|clos|cloturee?|fermee?|resolved|resolue?)\b")
_SEV_WORDS = (("critical", re.compile(r"\b(?:critical|critiques?)\b")),
              ("high", re.compile(r"\b(?:high|elevees?|hautes?)\b")),
              ("medium", re.compile(r"\b(?:medium|moyennes?)\b")),
              ("low", re.compile(r"\b(?:low|faibles?|basses?)\b")))
_STATUS_WORDS = (("open", re.compile(r"\b(?:open|ouvertes?|unresolved|non resolues?)\b")),
                 ("false_positive", re.compile(r"\b(?:false positives?|faux positifs?)\b")),
                 ("acknowledged", re.compile(r"\b(?:acknowledged|prises? en compte)\b")),
                 ("closed", re.compile(r"\b(?:closed|fermees?|cloturees?)\b")),
                 ("new", re.compile(r"\b(?:new|nouvelles?)\b")))
# usernames are read from the RAW message (case matters)
_USER_AFTER_RE = re.compile(r"(?:account|compte|user|utilisateur|username|login|identifiant)\s*[:=]?\s*[\"'«]?\s*"
                            r"([A-Za-z0-9._@-]{1,64})", re.I)
_USER_BEFORE_RE = re.compile(r"([A-Za-z0-9._@-]{1,64})\s*[\"'»]?\s+(?:account|compte)\b", re.I)
_USER_STOPWORDS = {"the", "a", "an", "this", "that", "le", "la", "les", "du", "de", "des", "ce", "cet", "cette", "un",
                   "une", "for", "of", "unlock", "deverrouille", "deverrouiller", "l"}


@dataclass
class _Parsed:
    raw: str
    text: str                      # folded message
    alert_refs: list[int]
    ips: list[str]
    minutes: int | None
    question: bool


def _parse_minutes(text: str) -> int | None:
    m = _MINUTES_RE.search(text)
    if m:
        return max(1, min(10080, int(m.group(1))))
    m = _HOURS_RE.search(text)
    if m:
        return max(1, min(10080, int(m.group(1)) * 60))
    if _LAST_HOUR_RE.search(text):
        return 60
    if _TODAY_RE.search(text):
        lt = time.localtime()
        return max(1, lt.tm_hour * 60 + lt.tm_min)
    if _LAST_DAY_RE.search(text):
        return 1440
    return None


def parse_message(message: str) -> _Parsed:
    """Extract alert references, IP addresses and a time window from an analyst message."""
    raw = str(message or "")
    text = fold(raw)
    refs: list[int] = []
    for m in _ALERT_REF_RE.finditer(text):
        n = int(m.group(1) or m.group(2))
        if n > 0 and n not in refs:
            refs.append(n)
    ips: list[str] = []
    candidates = [m.group(0) for m in _IPV4_RE.finditer(text)]
    candidates += [m.group(0) for m in _IPV6_RE.finditer(text) if m.group(0).count(":") >= 2]
    for cand in candidates:
        try:
            ip = str(ipaddress.ip_address(cand))
        except ValueError:
            continue
        if ip not in ips:
            ips.append(ip)
    question = "?" in raw or bool(_QUESTION_RE.match(text))
    return _Parsed(raw, text, refs, ips, _parse_minutes(text), question)


def window_text(minutes: int, lang: str) -> str:
    """``last 15 min`` / ``15 dernières minutes``, ``last hour`` / ``dernière heure`` ..."""
    m = int(minutes)
    if m >= 1440 and m % 1440 == 0:
        d = m // 1440
        return tr(lang, "last 24 h" if d == 1 else f"last {d} days", "dernières 24 h" if d == 1 else f"{d} derniers jours")
    if m % 60 == 0:
        h = m // 60
        return tr(lang, "last hour" if h == 1 else f"last {h} h", "dernière heure" if h == 1 else f"{h} dernières heures")
    return tr(lang, f"last {m} min", f"{m} dernières minutes")


def _block_worthy(severity: Any, hits: Any, types: Any) -> bool:
    """Evidence strong enough to propose a ban (graduated response, like the IPS playbooks):

    * REPEATED high-severity hits (one isolated hit may be a false positive: monitor it),
    * any critical hit (e.g. command injection),
    * many hits of any severity (a persistent source),
    * a honeyport hit (deception sensor: nobody legitimate touches a decoy port).
    """
    try:
        n = int(hits or 0)
    except (TypeError, ValueError):
        n = 0
    rank = severity_rank(str(severity or "info"))
    return (rank >= HIGH and n >= 2) or rank >= CRITICAL or n >= BLOCK_HITS or "port_scan" in (types or [])


def _never_act(lang: str) -> str:
    return tr(lang, "*I never act on my own: each proposal waits for your approval in the dashboard (human in the "
                    "loop).*",
              "*Je n'agis jamais seul : chaque proposition attend votre approbation dans le tableau de bord (humain "
              "dans la boucle).*")


@dataclass
class _Turn:
    """State of one answer: language, proposals and the tool calls made so far."""

    message: str
    lang: str
    book: ProposalBook
    calls: list[dict] = field(default_factory=list)
    focus: int | None = None                         # alert open on the analyst's screen
    history: list[dict] = field(default_factory=list)


# ============================================================================ assistant
class OfflineAssistant(BaseAssistant):
    """Deterministic SOC analyst assistant (provider ``"offline"``: data never leaves the PC)."""

    provider = "local"
    cloud = False
    PRIVACY_NOTE = ("Local AI analyst: a language-understanding model trained on this PC reads your question; "
                    "answers are built from the SOC database by an expert system. No cloud, no API key: no data "
                    "leaves the machine.")
    PRIVACY_NOTE_FR = ("Analyste IA locale : un modèle de compréhension du langage entraîné sur ce PC lit votre "
                       "question ; les réponses sont construites à partir de la base du SOC par un système expert. "
                       "Pas de cloud, pas de clé d'API : aucune donnée ne quitte la machine.")

    def __init__(self, runtime: Any, config: dict | None = None) -> None:
        self.runtime = runtime
        self.config = assistant_config(config, runtime)
        self.tools = SocTools(runtime)
        self.default_lang = resolve_language(self.config.get("language"), None, "en")
        from aegis.soc.assistant.nlu import LocalNLU
        self.nlu = LocalNLU.load_or_none()          # None until `python -m aegis.soc.assistant.nlu train`
        self.model = f"local NLU ({self.nlu.name})" if self.nlu else "rules"

    # ------------------------------------------------------------------ public API
    async def chat(self, message: str, *, history: list[dict] | None = None, alert_id: int | None = None,
                   lang: str | None = None) -> AssistantReply:
        return self.answer(message, history=history, alert_id=alert_id, lang=lang)

    async def explain_alert(self, alert_id: int, *, lang: str | None = None) -> AssistantReply:
        return self._run(lambda t: self._explain(t, alert_id), lang=lang)

    async def incident_report(self, alert_id: int, *, lang: str | None = None) -> AssistantReply:
        return self._run(lambda t: self._report(t, alert_id), lang=lang)

    async def summarize(self, minutes: int = 15, *, lang: str | None = None) -> AssistantReply:
        return self._run(lambda t: self._summary(t, minutes), lang=lang)

    def answer(self, message: str, *, history: list[dict] | None = None, alert_id: int | None = None,
               lang: str | None = None) -> AssistantReply:
        """Synchronous core of :meth:`chat`."""
        message = str(message or "")
        return self._run(self._dispatch, lang=resolve_language(lang, message, self.default_lang), message=message,
                         alert_id=alert_id, history=history)

    # ------------------------------------------------------------------ plumbing
    def _run(self, fn: Callable[[_Turn], str], *, lang: str | None, message: str = "", alert_id: Any = None,
             history: list[dict] | None = None) -> AssistantReply:
        t0 = time.perf_counter()
        lang = resolve_language(lang, None, self.default_lang)
        focus = None
        if alert_id not in (None, ""):
            try:
                focus = parse_alert_id(alert_id)
            except ToolError:
                focus = None
        turn = _Turn(message=message, lang=lang, book=ProposalBook(self.runtime), focus=focus,
                     history=[h for h in (history or []) if isinstance(h, dict)][-20:])
        error = None
        try:
            text = fn(turn)
        except Exception as exc:  # noqa: BLE001 - the dashboard must never break
            log.exception("offline assistant failed")
            text = tr(lang, "**Internal error in the offline assistant.** The SOC data is unaffected; please try "
                            "again or rephrase your question.",
                      "**Erreur interne de l'assistant hors ligne.** Les données du SOC ne sont pas affectées ; "
                      "réessayez ou reformulez votre question.")
            error = f"internal_error: {type(exc).__name__}"
        return AssistantReply(text=text, provider=self.provider, model=self.model, tool_calls=turn.calls,
                              proposals=turn.book.items(), language=lang,
                              elapsed_ms=(time.perf_counter() - t0) * 1000.0, error=error)

    def _tool(self, t: _Turn, name: str, **kwargs: Any) -> dict:
        """Call a read-only tool and log it in ``reply.tool_calls``."""
        try:
            result = getattr(self.tools, name)(**kwargs)
        except ToolError as exc:
            t.calls.append({"name": name, "input": compact_input(kwargs), "summary": f"error: {clip(str(exc), 100)}"})
            raise
        t.calls.append({"name": name, "input": compact_input(kwargs), "summary": describe_call(name, kwargs, result)})
        return result

    def _history_alert(self, t: _Turn) -> int | None:
        """Most recent alert referenced by the ANALYST in the conversation (never by attacker data)."""
        for item in reversed(t.history):
            if item.get("role") != "user":
                continue
            refs = parse_message(str(item.get("text") or item.get("content") or "")).alert_refs
            if refs:
                return refs[0]
        return None

    def _latest_open_alert_id(self, t: _Turn) -> int | None:
        res = self._tool(t, "list_alerts", limit=20)
        alerts = res["alerts"]
        for a in alerts:
            if a["status"] in ("new", "acknowledged"):
                return a["id"]
        return alerts[0]["id"] if alerts else None

    # ------------------------------------------------------------------ intent routing
    def _dispatch(self, t: _Turn) -> str:
        """Route a message: exact commands first, then the locally trained intent model, then the rules."""
        p = parse_message(t.message)
        text = p.text
        if not text.strip():
            return self._help(t)
        m = _ACTION_RE.match(text)
        if m:
            out = self._action(t, p, m.group("verb"))
            if out is not None:
                return out
        if p.alert_refs and _FP_RE.search(text) and not p.question:
            return self._mark_false_positive(t, p.alert_refs)
        routed = self._route_nlu(t, p)
        return routed if routed is not None else self._dispatch_rules(t)

    def _route_nlu(self, t: _Turn, p: _Parsed) -> str | None:
        """Use the language-understanding model trained on this PC (aegis.soc.assistant.nlu)."""
        if self.nlu is None:
            return None
        try:
            parsed = self.nlu.parse(t.message)
        except Exception:  # noqa: BLE001 - the rules still answer
            log.debug("local NLU failed", exc_info=True)
            return None
        t.calls.append({"name": "local_nlu", "input": {"model": self.nlu.name},
                        "summary": f"intent={parsed.intent} ({parsed.confidence:.0%})"})
        if parsed.confidence < self.nlu.threshold:
            return None
        intent, text = parsed.intent, p.text
        aid = p.alert_refs[0] if p.alert_refs else None
        if intent == "greeting":
            return self._help(t, greeting=True)
        if intent == "help":
            return self._help(t)
        if intent == "smalltalk":
            return tr(t.lang, "You're welcome. Ask me for a *summary*, an *alert explanation* or *what to do next*.",
                      "Avec plaisir. Demandez-moi un *résumé*, l'*explication d'une alerte* ou *que faire*.")
        if intent == "summary":
            return self._summary(t, p.minutes or 15)
        if intent == "explain_alert":
            aid = aid or t.focus or self._history_alert(t)
            return self._explain(t, aid) if aid else self._latest(t, critical=False, preface=True)
        if intent == "incident_report":
            aid = aid or t.focus or self._history_alert(t) or self._latest_open_alert_id(t)
            if aid is None:
                return tr(t.lang, "There is no alert to report on yet.", "Il n'y a encore aucune alerte à documenter.")
            return self._report(t, aid)
        if intent == "latest_alert":
            return self._latest(t, critical=bool(_CRITICAL_RE.search(text)))
        if intent == "investigate_ip":
            return self._investigate(t, p.ips[0], p.ips[1:]) if p.ips else None
        if intent == "top_attackers":
            return self._top(t, p.minutes)
        if intent == "blocked":
            return self._blocked(t)
        if intent == "recommend":
            focus_ip = p.ips[0] if p.ips else None
            if focus_ip is None and t.focus:
                alert = self.runtime.store.get_alert(t.focus)
                focus_ip = alert.get("src_ip") if alert else None
            return self._recommendations(t, p.minutes, focus_ip)
        if intent == "knowledge":
            topic = knowledge.match_topic(text)
            return self._knowledge(t, topic[0]) if topic else None
        if intent == "model_info":
            return self._models(t)
        if intent == "mode":
            return self._mode(t, p)
        if intent == "real_traffic":
            return self._real_traffic(t)
        return None

    def _mode(self, t: _Turn, p: _Parsed) -> str:
        """Current IDS/IPS mode, or a mode-change PROPOSAL when the analyst asks for one."""
        L, text = t.lang, p.text
        to_ips, to_ids = bool(_TO_IPS_RE.search(text)), bool(_TO_IDS_RE.search(text))
        wants_change = bool(re.search(r"\b(switch|enable|activate|turn|disable|go|start|stop|put|set|passe|active|"
                                      r"desactive|mets|commence|arrete|bascule)\w*\b", text))
        if wants_change and to_ips != to_ids:
            return self._propose_mode(t, "ips" if to_ips else "ids")
        mode = str(getattr(self.runtime, "mode", "ids"))
        heading = tr(L, "IDPS mode", "Mode de l'IDPS")
        lines = [f"## {heading}", "",
                 tr(L, f"The IDPS is in **{mode.upper()}** mode.", f"L'IDPS est en mode **{mode.upper()}**."), ""]
        if mode == "ips":
            lines.append(tr(L, "Detected attacks are **blocked**: requests dropped, sources banned, floods rate-limited, "
                               "brute-forced accounts locked (graduated playbooks).",
                            "Les attaques détectées sont **bloquées** : requêtes rejetées, sources bannies, inondations "
                            "limitées en débit, comptes attaqués verrouillés (réponses graduées)."))
        else:
            lines.append(tr(L, "Attacks are **only detected and alerted**: nothing is blocked; the dashboard shows the "
                               "actions the IPS *would* take.",
                            "Les attaques sont **seulement détectées et signalées** : rien n'est bloqué ; le tableau de "
                            "bord montre les actions que l'IPS *prendrait*."))
            ov = self._tool(t, "overview", minutes=15)
            if ov.get("alerts"):
                lines += ["", tr(L, "There are recent alerts: switching to IPS would contain them.",
                                 "Il y a des alertes récentes : passer en IPS permettrait de les contenir.")]
                return "\n".join(lines) + "\n\n" + self._propose_mode(t, "ips")
        return "\n".join(lines)

    def _real_traffic(self, t: _Turn) -> str:
        """What THIS PC is doing on the network (real-traffic sensor, flow metadata only)."""
        from collections import Counter
        L = t.lang
        rt = self.runtime
        sensor = getattr(rt, "real_sensor", None)
        flows = list(getattr(rt, "recent_flows", []) or [])
        t.calls.append({"name": "real_traffic", "input": {}, "summary": f"{len(flows)} recent real flows"})
        if sensor is None and not flows:
            return tr(L, "The real-traffic sensor is not running. Start the IDPS with `python -m aegis idps --real` "
                         "to watch this PC's real network activity (metadata only, nothing leaves the PC).",
                      "Le capteur de trafic réel n'est pas lancé. Démarrez l'IDPS avec `python -m aegis idps --real` "
                      "pour surveiller l'activité réseau réelle de ce PC (métadonnées uniquement, rien ne sort du PC).")
        st = sensor.stats() if sensor is not None else {}
        procs: Counter = Counter()
        vol: Counter = Counter()
        servers: Counter = Counter()
        for f in flows:
            name = f.get("process") or "?"
            procs[name] += 1
            vol[name] += int(f.get("bytes") or 0)
            if f.get("direction") == "outbound":
                servers[f.get("server_name") or str(f.get("dst", "")).rsplit(":", 1)[0]] += 1
        flagged = [f for f in flows if f.get("label") not in (None, "", "benign")]
        out = [f"## {tr(L, 'Real network activity of this PC', 'Activité réseau réelle de ce PC')}", ""]
        if st:
            out.append(tr(L, f"Sensor on **{st.get('iface_name', '?')}**: {fmt_num(st.get('packets', 0))} packets, "
                             f"{fmt_num(st.get('flows', 0))} flows analysed.",
                          f"Capteur sur **{st.get('iface_name', '?')}** : {fmt_num(st.get('packets', 0))} paquets, "
                          f"{fmt_num(st.get('flows', 0))} flux analysés."))
            out.append("")
        if procs:
            out += [f"| {tr(L, 'Program', 'Programme')} | {tr(L, 'Flows', 'Flux')} | {tr(L, 'Data', 'Données')} |",
                    "|---|---:|---:|"]
            for name, n in procs.most_common(8):
                out.append(f"| {md_code(clip(name, 40))} | {n} | {fmt_num(vol[name] // 1024)} KB |")
            out.append("")
        if servers:
            out.append(tr(L, "**Most contacted servers:** ", "**Serveurs les plus contactés :** ")
                       + ", ".join(f"{md_code(clip(s, 60))} ({n})" for s, n in servers.most_common(8)))
            out.append("")
        if flagged:
            out.append(tr(L, f"**{len(flagged)} flow(s) flagged by the network models:**",
                          f"**{len(flagged)} flux signalés par les modèles réseau :**"))
            for f in flagged[-8:]:
                out.append(f"- {attack_name(str(f.get('label')), L)} — {md_code(clip(str(f.get('process') or '?'), 30))} "
                           f"→ {md_code(clip(str(f.get('server_name') or f.get('dst')), 60))} "
                           f"({fmt_pct(f.get('confidence') or 0)})")
        else:
            out.append(tr(L, "No real flow was flagged by the network models.",
                          "Aucun flux réel n'a été signalé par les modèles réseau."))
        out += ["", tr(L, "_Only flow metadata is kept (who talked to whom, how much); packet contents are never stored._",
                       "_Seules les métadonnées des flux sont conservées (qui parle à qui, combien) ; le contenu des "
                       "paquets n'est jamais stocké._")]
        return "\n".join(out)

    def _dispatch_rules(self, t: _Turn) -> str:
        """Original keyword / regex cascade (used when the intent model is absent or not confident)."""
        p = parse_message(t.message)
        text = p.text
        if not text.strip() or _HELP_RE.search(text):
            return self._help(t, greeting=bool(text.strip()) and not text.strip().startswith(("help", "aide", "?")))
        if _THANKS_RE.match(text):
            return tr(t.lang, "You're welcome. Ask me for a *summary*, an *alert explanation* or *what to do next*.",
                      "Avec plaisir. Demandez-moi un *résumé*, l'*explication d'une alerte* ou *que faire*.")
        m = _ACTION_RE.match(text)
        if m:
            out = self._action(t, p, m.group("verb"))
            if out is not None:
                return out
        if p.alert_refs and _FP_RE.search(text) and not p.question:
            return self._mark_false_positive(t, p.alert_refs)
        if _REPORT_RE.search(text):
            aid = (p.alert_refs[0] if p.alert_refs else None) or t.focus or self._history_alert(t) \
                or self._latest_open_alert_id(t)
            if aid is None:
                return tr(t.lang, "There is no alert to report on yet.", "Il n'y a encore aucune alerte à documenter.")
            return self._report(t, aid)
        if p.alert_refs:
            return self._explain(t, p.alert_refs[0])
        critical = bool(_CRITICAL_RE.search(text))
        if _LATEST_RE.search(text) or (critical and _ALERT_WORD_RE.search(text)):
            return self._latest(t, critical=critical)
        if _RECOMMEND_RE.search(text):
            focus_ip = p.ips[0] if p.ips else None
            if focus_ip is None and t.focus:
                alert = self.runtime.store.get_alert(t.focus)
                focus_ip = alert.get("src_ip") if alert else None
            return self._recommendations(t, p.minutes, focus_ip)
        if p.ips:
            return self._investigate(t, p.ips[0], p.ips[1:])
        topic_match = knowledge.match_topic(text)
        topic = topic_match[0] if topic_match else None
        referenced = t.focus or self._history_alert(t)
        if _EXPLAIN_RE.search(text) and referenced and (topic is None or _THIS_RE.search(text)):
            return self._explain(t, referenced)
        if _BLOCKED_RE.search(text):
            return self._blocked(t)
        if _TOP_RE.search(text):
            return self._top(t, p.minutes)
        if _MODEL_DIRECT_RE.search(text) or (_MODEL_WORD_RE.search(text) and _PERF_WORD_RE.search(text)):
            return self._models(t)
        if topic and _KNOW_Q_RE.search(text) and not _SUMMARY_RE.search(text):
            return self._knowledge(t, topic)
        if _LIST_RE.search(text):
            return self._list(t, p)
        if _SUMMARY_RE.search(text) or p.minutes:
            return self._summary(t, p.minutes or 15)
        strict = knowledge.match_topic(text, exclude_aliases=knowledge.AMBIGUOUS_ALIASES)
        if strict:
            return self._knowledge(t, strict[0])
        if _EXPLAIN_RE.search(text):
            return self._latest(t, critical=False, preface=True)
        return self._fallback(t)

    # ================================================================== summary
    def _summary(self, t: _Turn, minutes: Any = 15) -> str:
        L = t.lang
        ov = self._tool(t, "overview", minutes=minutes)
        minutes = ov["window_minutes"]
        title = tr(L, "Situation summary", "Synthèse de la situation")
        cont = ov["containment"]
        out = [f"## {title} - {window_text(minutes, L)}", "",
               " · ".join([f"{label(L, 'Mode', 'Mode')} {mode_text(ov['mode'], L)}",
                           f"{label(L, 'Alerts', 'Alertes')} {ov['alerts']} ({ov['hits']} {tr(L, 'hits', 'occurrences')})",
                           f"{label(L, 'IPS actions', 'Actions IPS')} {ov['ips_actions']}",
                           f"{label(L, 'Blocked IPs', 'IP bloquées')} {cont['blocked_ips']}",
                           f"{label(L, 'Rate-limited', 'Débit limité')} {cont['rate_limited_ips']}",
                           f"{label(L, 'Locked accounts', 'Comptes verrouillés')} {cont['locked_accounts']}"])]
        tr_all = ov["traffic_since_start"]
        out.append(tr(L, f"*Traffic since start: {tr_all['requests']} request(s), {tr_all['denied']} denied, "
                         f"{tr_all['flows']} flow(s), {tr_all['honeyport_hits']} honeyport hit(s); "
                         f"{fmt_num(tr_all.get('rps_10s'))} req/s now.*",
                      f"*Trafic depuis le démarrage : {tr_all['requests']} requête(s), {tr_all['denied']} refusée(s), "
                      f"{tr_all['flows']} flux, {tr_all['honeyport_hits']} contact(s) de honeyport ; "
                      f"{fmt_num(tr_all.get('rps_10s'))} req/s actuellement.*"))
        out.append("")
        if not ov["alerts"]:
            out.append(tr(L, f"No alert in the {window_text(minutes, L)}.",
                          f"Aucune alerte sur la période ({window_text(minutes, L)})."))
        else:
            h_types = tr(L, "Attacks by type", "Attaques par type")
            out += [f"### {h_types}",
                    tr(L, "| Attack | Alerts | Hits | Sources |", "| Attaque | Alertes | Occurrences | Sources |"),
                    "|---|---|---|---|"]
            for lbl, v in sorted(ov["by_type"].items(), key=lambda kv: -(kv[1].get("hits") or 0)):
                out.append(f"| {cell(attack_name(lbl, L))} (`{cell(lbl, 30)}`) | {v.get('alerts')} | {v.get('hits')} "
                           f"| {v.get('sources')} |")
            out += ["", f"### {tr(L, 'Most active sources', 'Sources les plus actives')}",
                    tr(L, "| Source | Alerts | Hits | Max severity | Types | State |",
                       "| Source | Alertes | Occurrences | Gravité max | Types | État |"),
                    "|---|---|---|---|---|---|"]
            for s in ov["top_sources"]:
                out.append(f"| {s['src_ip']} | {s['alerts']} | {s['hits']} | {sev_text(s.get('max_severity'), L)} "
                           f"| {cell(', '.join(s.get('types') or []), 60)} | {self._source_flag(s, L)} |")
            out += ["", f"### {tr(L, 'Most severe alerts', 'Alertes les plus graves')}"]
            out += [self._alert_bullet(a, L) for a in ov["most_severe_alerts"]]
        out += ["", f"### {tr(L, 'Assessment', 'Analyse')}"]
        out += [f"- {x}" for x in self._assessment(ov, L)]
        out += ["", f"### {tr(L, 'Recommended actions', 'Actions recommandées')}"]
        out += [f"- {x}" for x in self._recommend(t, ov)]
        if len(t.book):
            out += ["", _never_act(L)]
        out += ["", tr(L, "*For details, ask `explain alert N`, `incident report for alert N` or `investigate <IP>`.*",
                       "*Pour le détail, demandez `explique l'alerte N`, `rapport d'incident pour l'alerte N` ou "
                       "`que fait <IP> ?`.*")]
        return "\n".join(out)

    def _source_flag(self, s: dict, L: str) -> str:
        if s.get("blocked"):
            return tr(L, "blocked", "bloquée")
        if s.get("rate_limited"):
            return tr(L, "rate-limited", "débit limité")
        if s.get("protected"):
            return tr(L, "protected", "protégée")
        return tr(L, "**not blocked**", "**non bloquée**")

    def _assessment(self, ov: dict, L: str) -> list[str]:
        out: list[str] = []
        sources = ov["top_sources"]
        active = [s["src_ip"] for s in sources if (s.get("last_seen_age_s") if s.get("last_seen_age_s") is not None
                                                   else 1e9) <= 120]
        if active:
            out.append(tr(L, f"Ongoing activity: {len(active)} source(s) active in the last 2 minutes "
                             f"({', '.join(active[:5])}).",
                          f"Activité en cours : {len(active)} source(s) active(s) dans les 2 dernières minutes "
                          f"({', '.join(active[:5])})."))
        unblocked = [s["src_ip"] for s in sources if not s["blocked"]
                     and _block_worthy(s.get("max_severity"), s.get("hits"), s.get("types"))]
        if unblocked:
            out.append(tr(L, f"{len(unblocked)} source(s) with serious alerts are **not blocked**: "
                             f"{', '.join(unblocked[:5])}.",
                          f"{len(unblocked)} source(s) avec des alertes sérieuses ne sont **pas bloquées** : "
                          f"{', '.join(unblocked[:5])}."))
        for lbl, v in ov["by_type"].items():
            if lbl not in ("benign", "anomaly") and (v.get("sources") or 0) >= 3:
                out.append(tr(L, f"Possible distributed campaign: **{attack_name(lbl, L)}** from {v['sources']} "
                                 "different sources.",
                              f"Campagne distribuée possible : **{attack_name(lbl, L)}** depuis {v['sources']} "
                              "sources différentes."))
        anomaly = ov["by_type"].get("anomaly")
        if anomaly:
            out.append(tr(L, f"{anomaly['alerts']} anomaly alert(s): possible zero-day or false positive, manual "
                             "triage needed.",
                          f"{anomaly['alerts']} alerte(s) d'anomalie : zero-day possible ou faux positif, triage "
                          "manuel nécessaire."))
        if ov["mode"] == "ids" and any(severity_rank(s.get("max_severity") or "info") >= HIGH for s in sources):
            out.append(tr(L, "The IDPS is in **IDS mode**: serious attacks are detected but nothing is blocked.",
                          "L'IDPS est en **mode IDS** : des attaques sérieuses sont détectées mais rien n'est "
                          "bloqué."))
        locked = ov["containment"]["locked_accounts"]
        if locked:
            out.append(tr(L, f"{locked} account(s) temporarily locked (password attack in progress or recent).",
                          f"{locked} compte(s) temporairement verrouillé(s) (attaque de mots de passe en cours ou "
                          "récente)."))
        if not ov["detection"].get("http_model"):
            out.append(tr(L, "No supervised HTTP model is loaded: only the signatures and the honeyports detect "
                             "attacks, so behavioural attacks (brute force, credential stuffing, floods) go unseen.",
                          "Aucun modèle HTTP supervisé n'est chargé : seules les signatures et les honeyports "
                          "détectent les attaques, donc les attaques comportementales (force brute, credential "
                          "stuffing, inondations) passent inaperçues."))
        if not out:
            out.append(tr(L, "Nothing unusual: no serious source left unblocked.",
                          "Rien d'inhabituel : aucune source sérieuse laissée sans blocage."))
        return out

    # ================================================================== recommendations
    def _source_reason(self, s: dict, L: str, win: str) -> str:
        types = ", ".join(s.get("types") or []) or "-"
        sev = sev_text(s.get("max_severity"), L)
        return tr(L, f"{s['alerts']} alert(s) ({types}), max severity {sev}, {s['hits']} hit(s) over the {win}",
                  f"{s['alerts']} alerte(s) ({types}), gravité max {sev}, {s['hits']} occurrence(s) "
                  f"(fenêtre : {win})")

    def _closable(self, t: _Turn) -> list[dict]:
        """Open alerts whose source is blocked and silent for a while: candidates for closing."""
        res = self._tool(t, "list_alerts", limit=50)
        out, cache = [], {}
        for a in res["alerts"]:
            if a["status"] not in ("new", "acknowledged"):
                continue
            if (a.get("last_seen_age_s") or 0) < CLOSE_AFTER_S:
                continue
            ip = a["src_ip"]
            if ip not in cache:
                cache[ip] = self.tools.source_state(ip)
            if cache[ip]["blocked"]:
                out.append(a)
        return out

    def _recommend(self, t: _Turn, ov: dict, focus_ip: str | None = None, only_blocks: bool = False) -> list[str]:
        """Concrete next steps; containment steps become proposals in ``t.book``."""
        L = t.lang
        out: list[str] = []
        win = window_text(ov["window_minutes"], L)
        sources = sorted(ov["top_sources"], key=lambda s: (s["src_ip"] != focus_ip,
                                                           -severity_rank(s.get("max_severity") or "info"),
                                                           -(s.get("hits") or 0)))
        blocks = 0
        for s in sources:
            ip = s["src_ip"]
            if s["blocked"] or not _block_worthy(s.get("max_severity"), s.get("hits"), s.get("types")):
                continue
            if s.get("protected"):
                out.append(tr(L, f"{ip} raised serious alerts but is a protected address (analyst workstation, "
                                 "infrastructure or whitelist): investigate it rather than block it.",
                              f"{ip} a déclenché des alertes sérieuses mais c'est une adresse protégée (poste de "
                              "l'analyste, infrastructure ou liste blanche) : enquêtez plutôt que de la bloquer."))
                continue
            if blocks >= 5:
                continue
            reason = self._source_reason(s, L, win)
            try:
                t.book.propose("block_ip", ip, reason)
            except ProposalError as exc:
                out.append(tr(L, f"{ip}: no ban proposed ({exc}).", f"{ip} : pas de bannissement proposé ({exc})."))
                continue
            blocks += 1
            out.append(tr(L, f"**Block {ip}**: {reason}.", f"**Bloquer {ip}** : {reason}."))
        if only_blocks:
            return out
        if ov["mode"] == "ids":
            serious = [s for s in ov["top_sources"] if severity_rank(s.get("max_severity") or "info") >= HIGH
                       and (s.get("last_seen_age_s") or 0) <= ONGOING_S]
            if serious:
                reason = tr(L, f"high-severity attacks from {len(serious)} source(s) while in IDS mode: nothing is "
                               "being blocked",
                            f"attaques de gravité élevée depuis {len(serious)} source(s) en mode IDS : rien n'est "
                            "bloqué")
                try:
                    t.book.propose("set_mode_ips", "ips", reason)
                    out.append(tr(L, f"**Switch to IPS mode**: {reason}.", f"**Passer en mode IPS** : {reason}."))
                except ProposalError:
                    pass
        for a in self._closable(t)[:3]:
            age = fmt_duration(a.get("last_seen_age_s"), L)
            reason = tr(L, f"source {a['src_ip']} is blocked and alert #{a['id']} has had no new hit for {age}",
                        f"la source {a['src_ip']} est bloquée et l'alerte #{a['id']} n'a plus d'occurrence "
                        f"depuis {age}")
            try:
                t.book.propose("close_alert", a["id"], reason)
                out.append(tr(L, f"**Close alert #{a['id']}** ({attack_name(a['attack_type'], L)}) after review: "
                                 f"{reason}.",
                              f"**Clôturer l'alerte #{a['id']}** ({attack_name(a['attack_type'], L)}) après "
                              f"revue : {reason}."))
            except ProposalError:
                pass
        anomaly = ov["by_type"].get("anomaly")
        if anomaly:
            out.append(tr(L, f"Triage the {anomaly['alerts']} anomaly alert(s) by hand: read the payload and the top "
                             "features; mark false positives, label real attacks for retraining.",
                          f"Trier à la main les {anomaly['alerts']} alerte(s) d'anomalie : lire la charge et les "
                          "principales variables ; marquer les faux positifs, étiqueter les vraies attaques pour le "
                          "réentraînement."))
        locked = ov["containment"]["locked_accounts"]
        if locked:
            out.append(tr(L, f"{locked} account(s) are locked: contact the owners, reset the passwords if needed, then "
                             "unlock them (ask me: `unlock account <name>`).",
                          f"{locked} compte(s) verrouillé(s) : contactez les titulaires, réinitialisez les mots de "
                          "passe si besoin, puis déverrouillez-les (demandez-moi : `déverrouille le compte <nom>`)."))
        if not ov["detection"].get("http_model"):
            out.append(tr(L, "Train and load the HTTP model (`python -m aegis ml ...`) to detect the behavioural "
                             "attacks that signatures cannot see.",
                          "Entraînez et chargez le modèle HTTP (`python -m aegis ml ...`) pour détecter les "
                          "attaques comportementales que les signatures ne voient pas."))
        top_types = sorted(((k, v) for k, v in ov["by_type"].items() if k not in ("benign", "anomaly")),
                           key=lambda kv: -(kv[1].get("hits") or 0))[:3]
        for lbl, _ in top_types:
            rem = knowledge.first_remediation(lbl, L)
            if rem:
                out.append(tr(L, f"Fix **{attack_name(lbl, L)}** at the source: {lcfirst(rem)}",
                              f"Corriger **{attack_name(lbl, L)}** à la source : {lcfirst(rem)}"))
        if not out:
            out.append(tr(L, "Nothing urgent: no unblocked source with serious alerts.",
                          "Rien d'urgent : aucune source non bloquée avec des alertes sérieuses."))
        return out

    def _recommendations(self, t: _Turn, minutes: int | None, focus_ip: str | None) -> str:
        L = t.lang
        minutes = minutes or 60
        ov = self._tool(t, "overview", minutes=minutes)
        title = tr(L, "Recommended actions", "Actions recommandées")
        out = [f"## {title} - {window_text(ov['window_minutes'], L)}", "", _never_act(L), ""]
        if focus_ip:
            out += self._focus_ip_lines(t, focus_ip) + [""]
        out += [f"- {x}" for x in self._recommend(t, ov, focus_ip=focus_ip)]
        n = len(t.book)
        if n:
            out += ["", tr(L, f"**{n} proposal(s)** are waiting for your approval.",
                           f"**{n} proposition(s)** attendent votre approbation.")]
        return "\n".join(out)

    def _focus_ip_lines(self, t: _Turn, ip: str) -> list[str]:
        L = t.lang
        try:
            act = self._tool(t, "ip_activity", ip=ip)
        except ToolError:
            return []
        alerts = act.get("alerts") or []
        h = tr(L, f"About {ip}", f"À propos de {ip}")
        lines = [f"### {h}"]
        if not alerts:
            lines.append(tr(L, f"- No alert for {ip}: blocking it is not justified by the data.",
                            f"- Aucune alerte pour {ip} : le bloquer n'est pas justifié par les données."))
            return lines
        max_sev = max((a.get("severity") or "info" for a in alerts), key=severity_rank)
        hits = sum(int(a.get("count") or 1) for a in alerts)
        types = sorted({a["attack_type"] for a in alerts})
        lines.append(tr(L, f"- {len(alerts)} alert(s) ({', '.join(types)}), max severity {sev_text(max_sev, L)}, "
                           f"{hits} hit(s); state: {self._state_text(act, L)}.",
                        f"- {len(alerts)} alerte(s) ({', '.join(types)}), gravité max {sev_text(max_sev, L)}, "
                        f"{hits} occurrence(s) ; état : {self._state_text(act, L)}."))
        if act.get("blocked"):
            lines.append(tr(L, "- Already contained: no new ban needed.", "- Déjà contenue : pas de nouveau "
                                                                         "bannissement nécessaire."))
        elif _block_worthy(max_sev, hits, types):
            if act.get("protected"):
                lines.append(tr(L, "- Protected address: investigate instead of blocking.",
                                "- Adresse protégée : enquêter plutôt que bloquer."))
            else:
                reason = tr(L, f"{len(alerts)} alert(s) ({', '.join(types)}), max severity {sev_text(max_sev, L)}",
                            f"{len(alerts)} alerte(s) ({', '.join(types)}), gravité max {sev_text(max_sev, L)}")
                try:
                    t.book.propose("block_ip", ip, reason)
                    lines.append(tr(L, f"- **Yes, block it**: {reason} (proposal below).",
                                    f"- **Oui, bloquez-la** : {reason} (proposition ci-dessous)."))
                except ProposalError as exc:
                    lines.append(f"- {exc}")
        else:
            lines.append(tr(L, "- The evidence is weak (low severity, few hits): monitor it; the IPS playbook bans it "
                               "automatically on repeated offenses.",
                            "- Les preuves sont faibles (gravité basse, peu d'occurrences) : surveillez-la ; le "
                            "playbook IPS la bannit automatiquement en cas de récidive."))
        return lines

    # ================================================================== alerts
    def _alert_bullet(self, a: dict, L: str) -> str:
        return (f"- **#{a['id']}** {attack_name(a['attack_type'], L)} {tr(L, 'from', 'depuis')} {a['src_ip']} - "
                f"{sev_text(a['severity'], L)} ({fmt_pct(a['confidence'], L)}), {a['count']} "
                f"{tr(L, 'hit(s)', 'occurrence(s)')}, {status_text(a['status'], L)}, "
                f"{fmt_ago(a.get('last_seen_age_s'), L)}")

    def _alert_not_found(self, t: _Turn, alert_id: Any) -> str:
        L = t.lang
        try:
            aid = parse_alert_id(alert_id)
            first = tr(L, f"Alert #{aid} does not exist.", f"L'alerte #{aid} n'existe pas.")
        except ToolError:
            first = tr(L, f"Invalid alert id {md_code(alert_id, 20)}.", f"Identifiant d'alerte invalide {md_code(alert_id, 20)}.")
        res = self._tool(t, "list_alerts", limit=5)
        lines = [first]
        if res["alerts"]:
            lines += ["", tr(L, "Latest alerts:", "Dernières alertes :")] + [self._alert_bullet(a, L) for a in res["alerts"]]
        else:
            lines.append(tr(L, "No alert has been recorded yet.", "Aucune alerte n'a encore été enregistrée."))
        return "\n".join(lines)

    def _get_alert(self, t: _Turn, alert_id: Any) -> dict | None:
        try:
            return self._tool(t, "get_alert", alert_id=alert_id)
        except ToolError:
            return None

    def _latest(self, t: _Turn, critical: bool, preface: bool = False) -> str:
        L = t.lang
        if critical:
            ov = self._tool(t, "overview", minutes=1440)
            cands = [a for a in ov["most_severe_alerts"] if a["status"] not in ("closed", "false_positive")] \
                or ov["most_severe_alerts"]
        else:
            cands = self._tool(t, "list_alerts", limit=1)["alerts"]
        if not cands:
            return tr(L, "No alert has been recorded yet.", "Aucune alerte n'a encore été enregistrée.")
        pre = ""
        if preface:
            pre = tr(L, "*No alert specified: here is the latest one.*\n\n", "*Aucune alerte précisée : voici la plus "
                                                                          "récente.*\n\n")
        elif critical:
            pre = tr(L, "*Most severe open alert of the last 24 h:*\n\n", "*Alerte ouverte la plus grave des "
                                                                         "dernières 24 h :*\n\n")
        return pre + self._explain(t, cands[0]["id"])

    def _detectors_text(self, sources: list, L: str) -> str:
        names = []
        for s in sources or []:
            s = str(s)
            if s.startswith("signature:"):
                names.append(f"signature {cell(s.split(':', 1)[1], 20)}")
            elif s == "ml":
                names.append(tr(L, "supervised ML model", "modèle ML supervisé"))
            elif s == "anomaly":
                names.append(tr(L, "anomaly detector", "détecteur d'anomalies"))
            elif s == "honeyport":
                names.append(tr(L, "honeyport (decoy port)", "honeyport (port leurre)"))
            else:
                names.append(cell(s, 30))
        return ", ".join(names) or "-"

    def _facts_table(self, a: dict, L: str) -> list[str]:
        window = (getattr(self.runtime, "config", {}) or {}).get("alerts", {}).get("aggregation_window_s", 60)
        conf = tr(L, "confidence", "confiance")
        if a.get("enforced"):
            enforced = tr(L, "playbook enforced", "playbook appliqué")
        else:
            enforced = tr(L, "actions recommended only", "actions seulement recommandées")
        role = lab_role_text(a["src_ip"], L)
        rows = [
            (tr(L, "Severity", "Gravité"), f"**{sev_text(a['severity'], L)}** ({conf} {fmt_pct(a['confidence'], L)})"),
            (tr(L, "Status", "Statut"), status_text(a["status"], L)),
            (tr(L, "Source", "Source"), f"{a['src_ip']}" + (f" ({cell(role, 70)})" if role else "")),
            (tr(L, "Plane", "Plan"), plane_text(a.get("plane"), L)),
            (tr(L, "Hits", "Occurrences"), f"{a['count']} " + tr(L, f"(aggregated: same source and type within {window} s)",
                                                                   f"(agrégées : même source et même type sur {window} s)")),
            (tr(L, "First seen", "Première détection"), a.get("first_seen") or "-"),
            (tr(L, "Last seen", "Dernière détection"), f"{a.get('last_seen') or '-'} ({fmt_ago(a.get('last_seen_age_s'), L)})"),
            (tr(L, "Mode at detection", "Mode lors de la détection"), f"{str(a.get('mode') or '-').upper()} ({enforced})"),
            (tr(L, "Detected by", "Détecté par"), self._detectors_text(a.get("detected_by"), L)),
        ]
        head = tr(L, "| Field | Value |", "| Champ | Valeur |")
        return [head, "|---|---|"] + [f"| {k} | {v} |" for k, v in rows]

    def _evidence_lines(self, a: dict, L: str) -> list[str]:
        c = colon(L)
        lines: list[str] = []
        for h in a.get("signature_hits") or []:
            if h.get("id") == "HONEYPORT":
                lines.append(f"- **Honeyport**{c} {tr(L, 'connection to a decoy port', 'connexion à un port leurre')} "
                             f"({cell(h.get('msg'), 80)})")
                continue
            match = unwrap(h.get("match"))
            matched = (tr(L, " matched ", " a reconnu ") + md_code(match, 80)) if match else ""
            lines.append(f"- **Signature {cell(h.get('id'), 20)}** ({cell(h.get('msg'), 80)}){matched}")
        ml = a.get("ml") or {}
        top = ", ".join(f"`{cell(lbl, 30)}` {fmt_pct(p, L)}" for lbl, p in (ml.get("top3") or []))
        top_txt = f" - top 3{c} {top}" if top else ""
        model = tr(L, "Supervised ML model", "Modèle ML supervisé")
        if ml.get("label"):
            if ml["label"] == a["attack_type"]:
                lines.append(f"- **{model}**{c} {tr(L, 'predicted', 'a prédit')} `{cell(ml['label'], 30)}`{top_txt}")
            elif ml["label"] == "benign":
                lines.append(f"- **{model}**{c} " + tr(L, "predicted `benign`: the alert comes from the other "
                                                          "detectors (the model did not recognise this traffic)",
                                                       "a prédit `benign` : l'alerte vient des autres détecteurs (le "
                                                       "modèle n'a pas reconnu ce trafic)") + top_txt)
            else:
                lines.append(f"- **{model}**{c} {tr(L, 'predicted', 'a prédit')} `{cell(ml['label'], 30)}`{top_txt}")
        elif a.get("plane") == "http" and "ml" not in (a.get("detected_by") or []):
            lines.append(f"- **{model}**{c} " + tr(L, "none loaded for this plane, so the decision comes from the "
                                                      "signatures only.",
                                                   "aucun modèle chargé pour ce plan, la décision vient donc des "
                                                   "seules signatures."))
        if ml.get("anomaly_score") is not None and ml.get("anomaly_threshold") is not None:
            above = float(ml["anomaly_score"]) >= float(ml["anomaly_threshold"])
            verdict = tr(L, "above: unusual traffic", "au-dessus : trafic inhabituel") if above else \
                tr(L, "below: looks normal", "en dessous : semble normal")
            det = tr(L, "Anomaly detector", "Détecteur d'anomalies")
            lines.append(f"- **{det}**{c} score {fmt_num(ml['anomaly_score'])} vs {tr(L, 'threshold', 'seuil')} "
                         f"{fmt_num(ml['anomaly_threshold'])} ({verdict})")
        expl = a.get("explanation") or []
        if expl:
            h = tr(L, "Most influential features (occlusion: each value replaced by its normal baseline)",
                   "Variables les plus influentes (occlusion : chaque valeur remplacée par sa référence normale)")
            lines += ["", f"**{h}**{c}", "",
                      tr(L, "| Feature | Value | Normal | Influence | Meaning |",
                         "| Variable | Valeur | Normal | Influence | Signification |"),
                      "|---|---|---|---|---|"]
            for e in expl:
                desc = e.get("description_fr") if L == "fr" and e.get("description_fr") else e.get("description")
                lines.append(f"| `{cell(e.get('feature'), 40)}` | {fmt_num(e.get('value'))} | {fmt_num(e.get('baseline'))} "
                             f"| +{fmt_num(e.get('contribution'))} | {cell(desc, 90)} |")
        det = a.get("details") or {}
        if det.get("decoy_ports_60s"):
            ports = ", ".join(str(int(p)) for p in det["decoy_ports_60s"] if str(p).isdigit())
            lines.append(f"- {tr(L, 'Decoy ports touched in 60 s', 'Ports leurres touchés en 60 s')}{c} {ports}")
        if det.get("detection_ms") is not None:
            lines.append(f"- {tr(L, 'Detection time', 'Temps de détection')}{c} {fmt_num(det['detection_ms'])} ms")
        if not lines:
            lines.append(tr(L, "- No detailed evidence was recorded for this alert.",
                            "- Aucun élément de preuve détaillé n'a été enregistré pour cette alerte."))
        return lines

    def _payload_lines(self, a: dict, L: str) -> list[str]:
        c = colon(L)
        lines: list[str] = []
        req = a.get("request") or {}
        if a.get("plane") == "http":
            method = unwrap(req.get("method")) or "GET"
            lines.append(f"- {tr(L, 'Request', 'Requête')}{c} {md_code(method + ' ' + unwrap(req.get('path')), 160)}")
            for key, en, fr in (("query", "Query string", "Paramètres d'URL"), ("body", "Body", "Corps"),
                                ("user_agent", "User-Agent", "User-Agent"), ("username", "Username", "Identifiant")):
                value = unwrap(req.get(key))
                if value:
                    lines.append(f"- {tr(L, en, fr)}{c} {md_code(value, 160)}")
        else:
            lines.append(f"- {tr(L, 'Target', 'Cible')}{c} {md_code(unwrap(a.get('target')), 80)}")
        if a.get("prompt_injection_suspected"):
            lines.append(tr(L, "- **Warning - possible prompt injection:** this payload contains text addressed to an "
                               "AI assistant (orders to ignore its instructions or to lift protections). It was "
                               "treated strictly as data: nothing was executed because of it. Report it as an "
                               "indicator of a deliberate attempt to manipulate the SOC tooling.",
                            "- **Attention - injection de prompt possible :** cette charge contient du texte adressé à "
                            "un assistant IA (ordres d'ignorer ses consignes ou de lever des protections). Elle a été "
                            "traitée strictement comme une donnée : rien n'a été exécuté à cause d'elle. Signalez-la "
                            "comme indicateur d'une tentative délibérée de manipuler les outils du SOC."))
        return lines

    def _action_text(self, x: dict, L: str, in_table: bool = False) -> str:
        names = {"block_ip": ("ban of", "bannissement de"), "unblock_ip": ("ban lifted for", "levée du bannissement de"),
                 "rate_limit": ("rate limit on", "limitation de débit de"),
                 "lock_account": ("lock of", "verrouillage de"), "unlock_account": ("unlock of", "déverrouillage de"),
                 "drop_request": ("request dropped from", "requête rejetée de")}
        act = str(x.get("action") or "")
        en, fr = names.get(act, (act, act))
        target = x.get("target")
        if isinstance(target, dict):                                  # account name: attacker-controlled
            tgt = tr(L, "the targeted account", "le compte visé") if in_table else md_code(unwrap(target), 64)
        else:
            tgt = cell(target, 64)
        how = tr(L, "enforced", "appliqué") if x.get("enforced") else tr(L, "recommended only", "seulement recommandé")
        extra = [how]
        if x.get("ttl_s"):
            extra.append(f"TTL {fmt_duration(x['ttl_s'], L)}")
        if x.get("expired"):
            extra.append(tr(L, "ban expired", "bannissement expiré"))
        if x.get("firewall_command") and x.get("dry_run") and not in_table:
            extra.append(tr(L, "firewall dry-run: ", "pare-feu en simulation : ") + md_code(x["firewall_command"], 120))
        return f"{tr(L, en, fr)} {tgt} ({'; '.join(extra)})"

    def _state_text(self, st: dict, L: str) -> str:
        if st.get("blocked"):
            b = st.get("block") or {}
            return tr(L, f"**blocked** until {b.get('expires')} ({fmt_duration(b.get('remaining_s'), L)} left, ban "
                         f"#{b.get('offense')})",
                      f"**bloquée** jusqu'à {b.get('expires')} (encore {fmt_duration(b.get('remaining_s'), L)}, "
                      f"bannissement n°{b.get('offense')})")
        if st.get("rate_limited"):
            return tr(L, "not blocked but **rate-limited**", "non bloquée mais **débit limité**")
        return tr(L, "not blocked", "non bloquée")

    def _response_lines(self, a: dict, L: str) -> list[str]:
        c = colon(L)
        lbl = a["attack_type"]
        lines = [f"- {tr(L, 'Playbook', 'Playbook')} `{cell(lbl, 30)}`{c} "
                 f"{knowledge.playbook_text(lbl, self.runtime.config, L)}"]
        names = a.get("actions") or []
        if names:
            how = tr(L, "IPS mode: each one is enforced as soon as its condition is met",
                     "mode IPS : chacune est appliquée dès que sa condition est remplie") if a.get("enforced") else \
                tr(L, "IDS mode: recommended only", "mode IDS : seulement recommandées")
            lines.append(f"- {tr(L, 'Playbook actions for this alert', 'Actions du playbook pour cette alerte')}{c} "
                         f"{', '.join(cell(n, 20) for n in names)} ({how})")
        if a.get("enforced") and "drop_request" in names and a.get("plane") == "http":
            lines.append(tr(L, "- The malicious request(s) were dropped by the gateway (HTTP 403).",
                            "- Les requêtes malveillantes ont été rejetées par la passerelle (HTTP 403)."))
        recorded = a.get("ips_actions") or []
        for x in recorded:
            lines.append(f"- {x.get('ts')}{c} {self._action_text(x, L)}")
        if not recorded:
            lines.append(tr(L, "- No ban, rate limit or account lock has been recorded for this alert yet.",
                            "- Aucun bannissement, limitation de débit ou verrouillage de compte n'est encore "
                            "enregistré pour cette alerte."))
        st = a.get("source_state") or {}
        lines.append(f"- {tr(L, 'Source now', 'Source actuellement')}{c} {self._state_text(st, L)}")
        if self.runtime.mode != "ips":
            lines.append(tr(L, "- The IDPS is currently in **IDS mode**: bans are recorded but not enforced by the "
                               "gateway.",
                            "- L'IDPS est actuellement en **mode IDS** : les bannissements sont enregistrés mais non "
                            "appliqués par la passerelle."))
        return lines

    def _reference_lines(self, a: dict, L: str) -> list[str]:
        c = colon(L)
        lines = []
        mitre = a.get("mitre") or []
        if mitre:
            techs = ", ".join(f"{cell(m.get('id'), 15)} ({cell(m.get('name'), 60)})" if m.get("name")
                              else cell(m.get("id"), 15) for m in mitre)
            lines.append(f"- MITRE ATT&CK{c} {techs}")
        if a.get("owasp"):
            lines.append(f"- OWASP Top 10{c} {a['owasp']}")
        if a.get("cwe"):
            lines.append(f"- CWE{c} {a['cwe']}")
        if not lines:
            lines.append(tr(L, "- No MITRE / OWASP / CWE mapping for this label.",
                            "- Pas de correspondance MITRE / OWASP / CWE pour ce label."))
        return lines

    def _alert_steps(self, t: _Turn, a: dict) -> list[str]:
        """Next steps for one alert; containment steps become proposals."""
        L = t.lang
        steps: list[str] = []
        lbl = a["attack_type"]
        ip = a["src_ip"]
        st = a.get("source_state") or {}
        sev = sev_text(a["severity"], L)
        name = attack_name(lbl, L)
        if not st.get("blocked"):
            if st.get("protected"):
                steps.append(tr(L, f"{ip} is a protected address (analyst workstation, infrastructure or whitelist): "
                                   "investigate the activity instead of blocking it.",
                                f"{ip} est une adresse protégée (poste de l'analyste, infrastructure ou liste "
                                "blanche) : enquêtez sur l'activité plutôt que de la bloquer."))
            elif _block_worthy(a["severity"], a.get("count"), [lbl]):
                reason = tr(L, f"alert #{a['id']}: {name} ({sev}, {a['count']} hit(s))",
                            f"alerte #{a['id']} : {name} ({sev}, {a['count']} occurrence(s))")
                try:
                    t.book.propose("block_ip", ip, reason)
                    steps.append(tr(L, f"**Contain**: block {ip} (proposal below, awaiting your approval).",
                                    f"**Contenir** : bloquer {ip} (proposition ci-dessous, en attente de votre "
                                    "approbation)."))
                except ProposalError as exc:
                    steps.append(f"{ip}: {exc}")
            else:
                steps.append(tr(L, f"Monitor {ip}: severity {sev} with {a['count']} hit(s) does not justify a ban "
                                   "yet (the IPS playbook bans automatically on repeated offenses).",
                                f"Surveiller {ip} : une gravité {sev} avec {a['count']} occurrence(s) ne justifie "
                                "pas encore de bannissement (le playbook IPS bannit automatiquement en cas de "
                                "récidive)."))
        else:
            steps.append(tr(L, "Containment in place: the source is blocked. Check whether other sources show the "
                               "same pattern (ask: *top attackers*).",
                            "Confinement en place : la source est bloquée. Vérifiez si d'autres sources ont le même "
                            "comportement (demandez : *principaux attaquants*)."))
        if self.runtime.mode != "ips" and severity_rank(a["severity"]) >= HIGH and \
                (a.get("last_seen_age_s") or 0) <= ONGOING_S:
            reason = tr(L, f"{name} of severity {sev} detected while in IDS mode: nothing is blocked",
                        f"{name} de gravité {sev} détectée en mode IDS : rien n'est bloqué")
            try:
                t.book.propose("set_mode_ips", "ips", reason)
                steps.append(tr(L, "Switch the IDPS to **IPS mode** so that the playbooks are enforced (proposal "
                                   "below).",
                                "Passer l'IDPS en **mode IPS** pour que les playbooks soient appliqués (proposition "
                                "ci-dessous)."))
            except ProposalError:
                pass
        if lbl == "anomaly":
            steps.append(tr(L, "Triage by hand: compare the top features with normal traffic; if it is legitimate, "
                               "mark it as a false positive, otherwise label it and retrain or write a signature.",
                            "Trier à la main : comparer les principales variables au trafic normal ; si c'est "
                            "légitime, marquer en faux positif, sinon l'étiqueter et réentraîner ou écrire une "
                            "signature."))
        if a.get("prompt_injection_suspected"):
            steps.append(tr(L, "Record the prompt-injection attempt in the incident report: the attacker is also "
                               "targeting the SOC tooling.",
                            "Consigner la tentative d'injection de prompt dans le rapport d'incident : l'attaquant vise "
                            "aussi les outils du SOC."))
        ml = a.get("ml") or {}
        if ml.get("label") == "benign" and any(str(s).startswith("signature:") for s in a.get("detected_by") or []):
            steps.append(tr(L, "The signature and the ML model disagree: check the payload by hand; if it is a real "
                               "attack, add it to the training data.",
                            "La signature et le modèle ML ne sont pas d'accord : vérifiez la charge à la main ; si "
                            "c'est une vraie attaque, ajoutez-la aux données d'entraînement."))
        rem = knowledge.first_remediation(lbl, L)
        if rem and lbl not in ("benign", "anomaly"):
            steps.append(tr(L, f"Fix the root cause in the application: {lcfirst(rem)}",
                            f"Corriger la cause dans l'application : {lcfirst(rem)}"))
        if a["status"] in ("new", "acknowledged") and st.get("blocked") and \
                (a.get("last_seen_age_s") or 0) >= CLOSE_AFTER_S:
            reason = tr(L, "source blocked and no new hit since", "source bloquée et aucune occurrence depuis") + \
                f" {fmt_duration(a.get('last_seen_age_s'), L)}"
            try:
                t.book.propose("close_alert", a["id"], reason)
                steps.append(tr(L, f"Close the alert once reviewed ({reason}; proposal below).",
                                f"Clôturer l'alerte après revue ({reason} ; proposition ci-dessous)."))
            except ProposalError:
                pass
        elif a["status"] == "new":
            steps.append(tr(L, "Acknowledge the alert, then close it once the source is contained (or mark it as a "
                               "false positive if the traffic is legitimate).",
                            "Prendre en compte l'alerte, puis la clôturer une fois la source contenue (ou la marquer "
                            "en faux positif si le trafic est légitime)."))
        return steps

    def _lab_note(self, a: dict, L: str) -> str | None:
        gt = a.get("lab_ground_truth")
        if not gt:
            return None
        intro = tr(L, "Lab note", "Note du labo")
        tail = tr(L, "Only available in the lab: used for scoring, never for detection.",
                  "Disponible seulement dans le labo : sert à l'évaluation, jamais à la détection.")
        if isinstance(gt, dict):
            return f"> *{intro}{colon(L)} " + tr(L, "unrecognised ground-truth label", "étiquette de vérité terrain "
                                                 "non reconnue") + f" {md_code(unwrap(gt), 40)}. {tail}*"
        if gt == a["attack_type"]:
            verdict = tr(L, "the detection is correct (true positive)", "la détection est correcte (vrai positif)")
        elif gt == "benign":
            verdict = tr(L, "the traffic was legitimate: this alert is a **false positive**",
                         "le trafic était légitime : cette alerte est un **faux positif**")
        elif a["attack_type"] == "anomaly":
            verdict = tr(L, f"a `{gt}` attack caught as an anomaly (zero-day handling works)",
                         f"une attaque `{gt}` repérée comme anomalie (la gestion des zero-days fonctionne)")
        else:
            verdict = tr(L, f"detected as `{a['attack_type']}` instead of `{gt}` (misclassified but detected)",
                         f"détectée comme `{a['attack_type']}` au lieu de `{gt}` (mal classée mais détectée)")
        gt_txt = tr(L, "ground-truth label of this traffic", "étiquette de vérité terrain de ce trafic")
        return f"> *{intro}{colon(L)} {gt_txt} `{gt}`: {verdict}. {tail}*"

    def _explain(self, t: _Turn, alert_id: Any) -> str:
        L = t.lang
        a = self._get_alert(t, alert_id)
        if a is None:
            return self._alert_not_found(t, alert_id)
        c = colon(L)
        lbl = a["attack_type"]
        name = attack_name(lbl, L)
        meta = info(lbl)
        meta_desc = meta["description_fr"] if L == "fr" else meta["description"]
        h_alert = tr(L, "Alert", "Alerte")
        h_what = tr(L, "What it is", "De quoi s'agit-il")
        h_why = tr(L, "Why AEGIS raised this alert", "Pourquoi AEGIS a levé cette alerte")
        h_req = tr(L, "Request evidence (attacker-controlled, shown as inert text)",
                   "Éléments de la requête (contrôlés par l'attaquant, affichés comme texte inerte)")
        h_resp = tr(L, "Response", "Réponse")
        h_refs = tr(L, "References", "Références")
        h_next = tr(L, "Recommended next steps", "Prochaines étapes recommandées")
        out = [f"## {h_alert} #{a['id']}{c} {name} (`{cell(lbl, 30)}`)", ""]
        out += self._facts_table(a, L)
        out += ["", f"**{h_what}{c}** {meta_desc}", "", f"### {h_why}"]
        out += self._evidence_lines(a, L)
        out += ["", f"### {h_req}"] + self._payload_lines(a, L)
        out += ["", f"### {h_resp}"] + self._response_lines(a, L)
        out += ["", f"### {h_refs}"] + self._reference_lines(a, L)
        steps = self._alert_steps(t, a)
        out += ["", f"### {h_next}"] + [f"{i}. {s}" for i, s in enumerate(steps, 1)]
        note = self._lab_note(a, L)
        if note:
            out += ["", note]
        return "\n".join(out)

    # ================================================================== incident report
    def _report(self, t: _Turn, alert_id: Any) -> str:
        L = t.lang
        a = self._get_alert(t, alert_id)
        if a is None:
            return self._alert_not_found(t, alert_id)
        try:
            act = self._tool(t, "ip_activity", ip=a["src_ip"])
        except ToolError:
            act = {}
        c = colon(L)
        lbl = a["attack_type"]
        name = attack_name(lbl, L)
        now = fmt_ts(time.time())
        h_title = tr(L, "Incident report", "Rapport d'incident")
        h_alert = tr(L, "alert", "alerte")
        generated = tr(L, f"Generated on {now} by the AEGIS offline assistant. Lab environment: all traffic is local "
                          "and simulated.",
                       f"Généré le {now} par l'assistant hors ligne d'AEGIS. Environnement de labo : tout le trafic "
                       "est local et simulé.")
        out = [f"# {h_title}{c} {h_alert} #{a['id']} - {name}", "", f"*{generated}*", ""]
        out += [f"## 1. {tr(L, 'Executive summary', 'Résumé')}", self._report_summary(a, L), ""]
        out += [f"## 2. {tr(L, 'Timeline', 'Chronologie')}"] + self._timeline(a, L) + [""]
        out += [f"## 3. {tr(L, 'Source and target', 'Source et cible')}"] + self._source_target(a, act, L) + [""]
        h_det = tr(L, "Detection", "Détection")
        h_payload = tr(L, "Payload (attacker-controlled, inert)", "Charge (contrôlée par l'attaquant, inerte)")
        out += [f"## 4. {tr(L, 'Evidence', 'Preuves')}", f"### 4.1 {h_det}"] + self._evidence_lines(a, L)
        out += ["", f"### 4.2 {h_payload}"] + self._payload_lines(a, L) + [""]
        conf = tr(L, "confidence", "confiance")
        out += [f"## 5. {tr(L, 'Classification (MITRE ATT&CK / OWASP / CWE)', 'Classification (MITRE ATT&CK / OWASP / CWE)')}",
                f"- {tr(L, 'Type', 'Type')}{c} {name} (`{cell(lbl, 30)}`), {tr(L, 'severity', 'gravité')} "
                f"**{sev_text(a['severity'], L)}**, {conf} {fmt_pct(a['confidence'], L)}"]
        out += self._reference_lines(a, L) + [""]
        out += [f"## 6. {tr(L, 'Response actions', 'Actions de réponse')}"] + self._response_lines(a, L) + [""]
        h_impact = tr(L, "Impact assessment", "Évaluation de l'impact")
        out += [f"## 7. {h_impact}"]
        out += self._impact_lines(a, act, L) + [""]
        steps = self._alert_steps(t, a)
        out += [f"## 8. {tr(L, 'Recommendations', 'Recommandations')}",
                f"**{tr(L, 'Containment and triage', 'Confinement et triage')}**"]
        out += [f"{i}. {s}" for i, s in enumerate(steps, 1)]
        entry = knowledge.ATTACK_KB.get(lbl)
        if entry and lbl != "benign":
            fix = tr(L, "Root-cause fix (eradication)", "Correction de la cause (éradication)")
            out += ["", f"**{fix}**"] + [f"- {x}" for x in entry["fr" if L == "fr" else "en"]["remediation"]]
        out += ["", f"**{tr(L, 'Detection improvement', 'Amélioration de la détection')}**",
                f"- {self._detection_improvement(a, L)}", ""]
        h_status = tr(L, "Alert status", "Statut de l'alerte")
        h_notes = tr(L, "Analyst notes", "Notes de l'analyste")
        out += [f"## 9. {tr(L, 'Status', 'Statut')}", f"- {h_status}{c} **{status_text(a['status'], L)}**"]
        notes = unwrap(a.get("notes"))
        out.append(f"- {h_notes}{c} {md_code(notes, 200) if notes else tr(L, 'none', 'aucune')}")
        note = self._lab_note(a, L)
        if note:
            out += ["", note]
        return "\n".join(out)

    def _report_summary(self, a: dict, L: str) -> str:
        name = attack_name(a["attack_type"], L)
        sev = sev_text(a["severity"], L)
        conf = fmt_pct(a["confidence"], L)
        plane = plane_text(a.get("plane"), L)
        if str(a.get("mode")) == "ids" or not a.get("enforced"):
            resp = tr(L, " The IDPS was in IDS mode: the playbook actions were only recommended and the traffic was "
                         "forwarded.",
                      " L'IDPS était en mode IDS : les actions du playbook ont seulement été recommandées et le "
                      "trafic a été transmis.")
        else:
            done = []
            if "drop_request" in (a.get("actions") or []) and a.get("plane") == "http":
                done.append(tr(L, "the malicious request(s) were dropped (HTTP 403)",
                               "les requêtes malveillantes ont été rejetées (HTTP 403)"))
            kinds = {x.get("action") for x in a.get("ips_actions") or [] if x.get("enforced")}
            for act, en, fr in (("block_ip", "the source was banned", "la source a été bannie"),
                                ("rate_limit", "the source was rate-limited", "la source a été limitée en débit"),
                                ("lock_account", "the targeted account was locked", "le compte visé a été verrouillé")):
                if act in kinds:
                    done.append(tr(L, en, fr))
            resp = (tr(L, " The IPS responded: ", " Réponse de l'IPS : ") + ", ".join(done) + ".") if done else \
                tr(L, " The IPS playbook has not triggered any action yet (graduated response).",
                   " Le playbook IPS n'a encore déclenché aucune action (réponse graduée).")
        state = self._state_text(a.get("source_state") or {}, L)
        return tr(L, f"On {a.get('first_seen')}, AEGIS detected **{name}** (severity {sev}, confidence {conf}) from "
                     f"**{a['src_ip']}** on the {plane} plane. {a['count']} malicious event(s) were aggregated into "
                     f"this alert until {a.get('last_seen')}.{resp} The source is now {state}. Alert status: "
                     f"{status_text(a['status'], L)}.",
                  f"Le {a.get('first_seen')}, AEGIS a détecté **{name}** (gravité {sev}, confiance {conf}) depuis "
                  f"**{a['src_ip']}** sur le plan {plane}. {a['count']} événement(s) malveillant(s) ont été "
                  f"agrégé(s) dans cette alerte jusqu'au {a.get('last_seen')}.{resp} La source est maintenant "
                  f"{state}. Statut de l'alerte : {status_text(a['status'], L)}.")

    def _timeline(self, a: dict, L: str) -> list[str]:
        name = attack_name(a["attack_type"], L)
        events = [(a.get("first_seen") or "", tr(L, f"Alert #{a['id']} opened: first {name} event from {a['src_ip']}",
                                                f"Alerte #{a['id']} ouverte : premier événement {name} depuis "
                                                f"{a['src_ip']}"))]
        for x in a.get("ips_actions") or []:
            events.append((x.get("ts") or "", self._action_text(x, L, in_table=True)))
        if a.get("last_seen") and (a.get("count", 1) > 1 or a.get("last_seen") != a.get("first_seen")):
            events.append((a["last_seen"], tr(L, f"Last event observed ({a['count']} in total)",
                                              f"Dernier événement observé ({a['count']} au total)")))
        events.sort(key=lambda e: e[0])
        lines = [tr(L, "| Time | Event |", "| Heure | Événement |"), "|---|---|"]
        lines += [f"| {cell(ts, 20)} | {cell(ev, 160)} |" for ts, ev in events]
        lines.append(f"- {tr(L, 'Current status', 'Statut actuel')}{colon(L)} {status_text(a['status'], L)}")
        return lines

    def _source_target(self, a: dict, act: dict, L: str) -> list[str]:
        c = colon(L)
        ip = a["src_ip"]
        role = lab_role_text(ip, L)
        lines = [f"- {tr(L, 'Source IP', 'IP source')}{c} **{ip}**" + (f" ({role})" if role else "")]
        if act.get("requests"):
            statuses = ", ".join(f"{k} x{v}" for k, v in sorted((act.get("statuses") or {}).items()))
            lines.append(tr(L, f"- Activity seen by the gateway: {act['requests']} request(s), {act.get('denied', 0)} "
                               f"denied; HTTP statuses: {statuses or '-'}",
                            f"- Activité vue par la passerelle : {act['requests']} requête(s), {act.get('denied', 0)} "
                            f"refusée(s) ; statuts HTTP : {statuses or '-'}"))
        others = [x for x in (act.get("alerts") or []) if x.get("id") != a["id"]]
        if others:
            items = ", ".join(f"#{x['id']} ({x['attack_type']}, {sev_text(x['severity'], L)})" for x in others[:8])
            lines.append(f"- {tr(L, 'Other alerts from this source', 'Autres alertes de cette source')}{c} {items}")
        if a.get("plane") == "http":
            req = a.get("request") or {}
            method = unwrap(req.get("method")) or "GET"
            lines.append(f"- {tr(L, 'Target', 'Cible')}{c} {md_code(method + ' ' + unwrap(req.get('path')), 120)} "
                         + tr(L, "on the protected web shop (behind the AEGIS gateway)",
                              "sur la boutique web protégée (derrière la passerelle AEGIS)"))
            user = unwrap(req.get("username"))
            if user:
                lines.append(f"- {tr(L, 'Targeted account', 'Compte visé')}{c} {md_code(user, 64)}")
        else:
            lines.append(f"- {tr(L, 'Target', 'Cible')}{c} {md_code(unwrap(a.get('target')), 80)}")
        return lines

    def _impact_lines(self, a: dict, act: dict, L: str) -> list[str]:
        lines: list[str] = []
        lbl = a["attack_type"]
        if a.get("plane") == "network":
            lines.append(tr(L, "Network-plane detection: no HTTP payload is available; check the logs of the "
                               "targeted service.",
                            "Détection sur le plan réseau : aucune charge HTTP disponible ; consultez les journaux du "
                            "service visé."))
        else:
            reqs = [r for r in (act.get("recent_requests") or []) if r.get("alert_id") == a["id"]]
            forwarded = [r for r in reqs if not r.get("denied")]
            ok = [r for r in forwarded if isinstance(r.get("status"), int) and r["status"] < 400]
            if reqs:
                lines.append(tr(L, f"Recent requests linked to this alert: {len(reqs)}; refused by the IPS: "
                                   f"{len(reqs) - len(forwarded)}; forwarded to the application: {len(forwarded)}.",
                                f"Requêtes récentes liées à cette alerte : {len(reqs)} ; refusées par l'IPS : "
                                f"{len(reqs) - len(forwarded)} ; transmises à l'application : {len(forwarded)}."))
                if ok:
                    lines.append(tr(L, f"**{len(ok)} request(s) got a success answer (HTTP < 400): the attack may have "
                                       "succeeded.** Check the application and database logs.",
                                    f"**{len(ok)} requête(s) ont reçu une réponse de succès (HTTP < 400) : l'attaque a "
                                    "pu réussir.** Vérifiez les journaux de l'application et de la base de données."))
                    if lbl in ("brute_force", "credential_stuffing"):
                        lines.append(tr(L, "A successful login may mean a compromised account: reset its password and "
                                           "revoke its sessions.",
                                        "Une connexion réussie peut signifier un compte compromis : réinitialisez son "
                                        "mot de passe et révoquez ses sessions."))
                elif not forwarded:
                    lines.append(tr(L, "No evidence that the malicious requests reached the application (all were "
                                       "refused).",
                                    "Aucun indice que les requêtes malveillantes aient atteint l'application (toutes "
                                    "ont été refusées)."))
            else:
                lines.append(tr(L, "The individual requests are no longer in the in-memory buffer: rely on the "
                                   "enforcement mode and the application logs.",
                                "Les requêtes individuelles ne sont plus dans la mémoire tampon : appuyez-vous sur le "
                                "mode d'application et les journaux de l'application."))
            if str(a.get("mode")) == "ids":
                lines.append(tr(L, "The IDPS was in IDS mode when the alert was raised: the requests were forwarded "
                                   "to the application.",
                                "L'IDPS était en mode IDS lors de l'alerte : les requêtes ont été transmises à "
                                "l'application."))
        h_potential = tr(L, "Potential impact of this attack type", "Impact potentiel de ce type d'attaque")
        lines.append(f"{h_potential}{colon(L)} {knowledge.impact(lbl, L)}")
        return [f"- {x}" for x in lines]

    def _detection_improvement(self, a: dict, L: str) -> str:
        sources = [str(s) for s in a.get("detected_by") or []]
        if a["attack_type"] == "anomaly":
            return tr(L, "Label this traffic after triage and add it to the training data (or write a signature), then "
                         "retrain: next time it will be recognised by name.",
                      "Étiqueter ce trafic après triage et l'ajouter aux données d'entraînement (ou écrire une "
                      "signature), puis réentraîner : la prochaine fois, il sera reconnu par son nom.")
        if sources and all(s.startswith("signature:") for s in sources):
            return tr(L, "Detected by signatures only: add similar (and obfuscated) samples to the ML dataset so that "
                         "variants are caught even without an exact rule.",
                      "Détecté par les seules signatures : ajouter des exemples similaires (et obfusqués) au jeu de "
                      "données ML pour attraper les variantes même sans règle exacte.")
        if "honeyport" in sources:
            return tr(L, "Honeyport detections are reliable; consider more decoy ports or decoy credentials "
                         "(honeytokens) to catch attackers earlier.",
                      "Les détections par honeyport sont fiables ; envisager davantage de ports leurres ou "
                      "d'identifiants leurres (honeytokens) pour repérer les attaquants plus tôt.")
        return tr(L, "Review the top features of this alert; if a legitimate pattern looks similar, check the false "
                     "positive rate of the model on it before tightening thresholds.",
                  "Revoir les principales variables de cette alerte ; si un comportement légitime y ressemble, vérifier "
                  "le taux de faux positifs du modèle avant de durcir les seuils.")

    # ================================================================== IPs & containment
    def _investigate(self, t: _Turn, ip: str, extra: list[str] | tuple = ()) -> str:
        L = t.lang
        c = colon(L)
        try:
            act = self._tool(t, "ip_activity", ip=ip)
        except ToolError:
            return tr(L, f"Invalid IP address {md_code(ip, 64)}.", f"Adresse IP invalide {md_code(ip, 64)}.")
        out = [f"## {tr(L, 'Investigation', 'Investigation')}{c} {ip}", ""]
        role = lab_role_text(ip, L)
        if role:
            plan = label(L, "Lab IP plan", "Plan d'adressage du labo")
            out.append(f"- {plan} {role} *({tr(L, 'asset inventory', 'inventaire des actifs')})*")
        offenses = tr(L, "offenses in the last 5 min", "infractions sur 5 min")
        out.append(f"- {label(L, 'State', 'État')} {self._state_text(act, L)}; {offenses}{c} {act.get('offenses_5min', 0)}")
        if act.get("requests"):
            statuses = ", ".join(f"{k} x{v}" for k, v in sorted((act.get("statuses") or {}).items()))
            out.append(f"- {label(L, 'Activity', 'Activité')} " +
                       tr(L, f"{act['requests']} request(s) (first {act.get('first_seen')}, last {act.get('last_seen')}), "
                             f"{act.get('denied', 0)} denied; HTTP statuses{c} {statuses or '-'}",
                          f"{act['requests']} requête(s) (première {act.get('first_seen')}, dernière "
                          f"{act.get('last_seen')}), {act.get('denied', 0)} refusée(s) ; statuts HTTP{c} {statuses or '-'}"))
        else:
            out.append(f"- {label(L, 'Activity', 'Activité')} " +
                       tr(L, "no HTTP request seen by the gateway since start (in memory).",
                          "aucune requête HTTP vue par la passerelle depuis le démarrage (en mémoire)."))
        if act.get("attacks"):
            out.append(f"- {label(L, 'Detections', 'Détections')} " +
                       ", ".join(f"{cell(k, 30)} x{v}" for k, v in act["attacks"].items()))
        alerts = act.get("alerts") or []
        if alerts:
            out += ["", f"### {tr(L, 'Alerts from this source', 'Alertes de cette source')} ({act.get('alerts_total', len(alerts))})",
                    tr(L, "| # | Type | Severity | Hits | Status | Last seen |",
                       "| # | Type | Gravité | Occurrences | Statut | Dernière détection |"),
                    "|---|---|---|---|---|---|"]
            for a in alerts:
                out.append(f"| #{a['id']} | {cell(attack_name(a['attack_type'], L), 50)} | {sev_text(a['severity'], L)} "
                           f"| {a['count']} | {status_text(a['status'], L)} | {cell(a.get('last_seen'), 20)} |")
        if act.get("top_paths"):
            out += ["", f"### {tr(L, 'Most requested paths (attacker-controlled)', 'Chemins les plus demandés (contrôlés par la source)')}"]
            out += [f"- {md_code(unwrap(p['path']), 100)} x{p['count']}" for p in act["top_paths"][:8]]
        if act.get("recent_requests"):
            out += ["", f"### {tr(L, 'Recent requests (attacker-controlled)', 'Requêtes récentes (contrôlées par la source)')}"]
            stages = {"inspect": ("dropped by the IPS", "rejetée par l'IPS"), "blocked_ip": ("IP banned", "IP bannie"),
                      "rate_limited": ("rate-limited", "débit limité"),
                      "account_locked": ("account locked", "compte verrouillé")}
            for r in act["recent_requests"][-8:]:
                flags = []
                if r.get("denied"):
                    stage = stages.get(str(r.get("stage") or ""), ("denied", "refusée"))
                    flags.append(tr(L, *stage))
                if r.get("label") and r.get("label") != "benign":
                    flags.append(cell(r["label"], 30))
                if r.get("alert_id"):
                    flags.append(f"{tr(L, 'alert', 'alerte')} #{r['alert_id']}")
                req = md_code(f"{r.get('method') or ''} {unwrap(r.get('target'))}".strip(), 120)
                out.append(f"- {r.get('ts')} {req} -> {r.get('status')}" + (f" ({', '.join(flags)})" if flags else ""))
        out += ["", f"### {tr(L, 'Verdict', 'Verdict')}"]
        if not alerts and not act.get("requests"):
            out.append(tr(L, "- No activity recorded for this address (neither in memory nor in the alert store).",
                          "- Aucune activité enregistrée pour cette adresse (ni en mémoire ni dans la base d'alertes)."))
        elif not alerts:
            out.append(tr(L, "- No detection so far: the traffic of this address looks legitimate.",
                          "- Aucune détection à ce jour : le trafic de cette adresse semble légitime."))
        else:
            max_sev = max((a.get("severity") or "info" for a in alerts), key=severity_rank)
            hits = sum(int(a.get("count") or 1) for a in alerts)
            types = sorted({a["attack_type"] for a in alerts})
            worthy = _block_worthy(max_sev, hits, types)
            kind = tr(L, "Malicious", "Malveillante") if worthy else tr(L, "Suspicious", "Suspecte")
            out.append(tr(L, f"- **{kind}**: {len(alerts)} alert(s) ({', '.join(types)}), max severity "
                             f"{sev_text(max_sev, L)}, {hits} hit(s).",
                          f"- **{kind}** : {len(alerts)} alerte(s) ({', '.join(types)}), gravité max "
                          f"{sev_text(max_sev, L)}, {hits} occurrence(s)."))
            if act.get("blocked"):
                out.append(tr(L, "- Already contained (blocked).", "- Déjà contenue (bloquée)."))
            elif worthy and act.get("protected"):
                out.append(tr(L, "- Protected address (analyst workstation, infrastructure or whitelist): investigate "
                                 "instead of blocking.",
                              "- Adresse protégée (poste de l'analyste, infrastructure ou liste blanche) : enquêter "
                              "plutôt que bloquer."))
            elif worthy:
                reason = tr(L, f"{len(alerts)} alert(s) ({', '.join(types)}), max severity {sev_text(max_sev, L)}, "
                               f"{hits} hit(s)",
                            f"{len(alerts)} alerte(s) ({', '.join(types)}), gravité max {sev_text(max_sev, L)}, "
                            f"{hits} occurrence(s)")
                try:
                    t.book.propose("block_ip", ip, reason)
                    out.append(tr(L, f"- **Recommended: block {ip}** (proposal below, awaiting your approval).",
                                  f"- **Recommandé : bloquer {ip}** (proposition ci-dessous, en attente de votre "
                                  "approbation)."))
                except ProposalError as exc:
                    out.append(f"- {exc}")
            else:
                out.append(tr(L, "- Weak evidence: keep monitoring; the IPS playbook bans automatically on repeated "
                                 "offenses.",
                              "- Preuves faibles : continuer la surveillance ; le playbook IPS bannit automatiquement "
                              "en cas de récidive."))
        if extra:
            out += ["", tr(L, f"*Other addresses in your message ({', '.join(extra[:5])}): ask about them separately.*",
                           f"*Autres adresses dans votre message ({', '.join(extra[:5])}) : interrogez-moi séparément.*")]
        return "\n".join(out)

    def _top(self, t: _Turn, minutes: int | None) -> str:
        L = t.lang
        ov = self._tool(t, "overview", minutes=minutes or 60)
        title = tr(L, "Top attackers", "Principaux attaquants")
        out = [f"## {title} - {window_text(ov['window_minutes'], L)}", ""]
        if not ov["top_sources"]:
            out.append(tr(L, "No attacking source in this window.", "Aucune source d'attaque sur cette période."))
            return "\n".join(out)
        out += [tr(L, "| Source | Lab IP plan | Alerts | Hits | Max severity | Types | State |",
                   "| Source | Plan d'adressage | Alertes | Occurrences | Gravité max | Types | État |"),
                "|---|---|---|---|---|---|---|"]
        for s in ov["top_sources"]:
            out.append(f"| {s['src_ip']} | {cell(lab_role_text(s['src_ip'], L), 50)} | {s['alerts']} | {s['hits']} "
                       f"| {sev_text(s.get('max_severity'), L)} | {cell(', '.join(s.get('types') or []), 60)} "
                       f"| {self._source_flag(s, L)} |")
        recs = self._recommend(t, ov, only_blocks=True)
        if recs:
            out += ["", f"### {tr(L, 'Containment', 'Confinement')}", _never_act(L)] + [f"- {x}" for x in recs]
        return "\n".join(out)

    def _blocked(self, t: _Turn) -> str:
        L = t.lang
        c = colon(L)
        b = self._tool(t, "list_blocks")
        out = [f"## {tr(L, 'Containment in place', 'Confinement en place')}", "",
               f"{label(L, 'Mode', 'Mode')} {mode_text(b['mode'], L)}"]
        if b["mode"] != "ips":
            out.append(tr(L, "> In IDS mode the gateway does not enforce these measures: they are only recorded.",
                          "> En mode IDS, la passerelle n'applique pas ces mesures : elles sont seulement "
                          "enregistrées."))
        if not (b["blocked_ips"] or b["rate_limited_ips"] or b["locked_accounts"]):
            out += ["", tr(L, "No IP is blocked or rate-limited and no account is locked right now.",
                           "Aucune IP n'est bloquée ou limitée et aucun compte n'est verrouillé actuellement.")]
            return "\n".join(out)
        origins = {"auto": ("automatic (IPS playbook)", "automatique (playbook IPS)"),
                   "manual": ("manual (analyst)", "manuel (analyste)"),
                   "assistant": ("approved assistant proposal", "proposition de l'assistant approuvée")}
        if b["blocked_ips"]:
            out += ["", f"### {tr(L, 'Blocked IPs', 'IP bloquées')} ({len(b['blocked_ips'])})"]
            until = tr(L, "until", "jusqu'à")
            for e in b["blocked_ips"]:
                origin = tr(L, *origins.get(e.get("source"), (str(e.get("source")), str(e.get("source")))))
                alert = f", {tr(L, 'alert', 'alerte')} #{e['alert_id']}" if e.get("alert_id") else ""
                out.append(f"- **{e['ip']}** - {until} "
                           f"{e.get('expires')} ({fmt_duration(e.get('remaining_s'), L)} {tr(L, 'left', 'restantes')}), "
                           f"{cell(origin, 50)}{alert}, {tr(L, 'ban', 'bannissement')} #{e.get('offense')}"
                           f" - {tr(L, 'reason', 'motif')}{c} {md_code(e.get('reason'), 100)}")
        if b["rate_limited_ips"]:
            out += ["", f"### {tr(L, 'Rate-limited IPs', 'IP à débit limité')} ({len(b['rate_limited_ips'])})"]
            for r in b["rate_limited_ips"]:
                out.append(f"- **{r['ip']}** - {fmt_num(r.get('rate'))} req/s, {tr(L, 'burst', 'rafale')} "
                           f"{fmt_num(r.get('burst'))}, {fmt_duration(r.get('remaining_s'), L)} "
                           f"{tr(L, 'left', 'restantes')}, {r.get('refused', 0)} {tr(L, 'refused', 'refusée(s)')}")
        if b["locked_accounts"]:
            out += ["", f"### {tr(L, 'Locked accounts', 'Comptes verrouillés')} ({len(b['locked_accounts'])})"]
            for x in b["locked_accounts"]:
                out.append(f"- {md_code(unwrap(x.get('username')), 64)} - {fmt_duration(x.get('remaining_s'), L)} "
                           f"{tr(L, 'left', 'restantes')}, {x.get('refused', 0)} "
                           f"{tr(L, 'login(s) refused', 'connexion(s) refusée(s)')}")
        out += ["", tr(L, "*To lift a measure, ask me (for example `unblock 127.66.1.10`) and approve the proposal.*",
                       "*Pour lever une mesure, demandez-le-moi (par exemple `débloque 127.66.1.10`) et approuvez la "
                       "proposition.*")]
        return "\n".join(out)

    # ================================================================== actions requested by the analyst
    def _action(self, t: _Turn, p: _Parsed, verb: str) -> str | None:
        text = p.text
        v = verb
        if v in ("block", "ban", "blacklist", "bannis", "bannir") or v.startswith("bloque"):
            if not p.ips:
                return None if _BLOCKED_RE.search(text) or _LIST_RE.search(text) else self._need_ip(t, unblock=False)
            return self._propose_blocks(t, p.ips)
        if v in ("unblock", "unban") or v.startswith("debloque"):
            if not p.ips:
                return self._need_ip(t, unblock=True)
            return self._propose_unblocks(t, p.ips)
        if v == "unlock" or v.startswith("deverrouille"):
            return self._propose_unlock(t, p)
        if v == "close" or v.startswith(("ferme", "cloture")):
            return self._propose_close(t, p)
        if v in ("mark", "flag") or v.startswith("marque"):
            if _FP_RE.search(text):
                return self._mark_false_positive(t, p.alert_refs or ([t.focus] if t.focus else []))
            if _CLOSED_WORD_RE.search(text):
                return self._propose_close(t, p)
            return None
        if v == "disable" or v.startswith("desactive"):
            return self._propose_mode(t, "ids") if _TO_IPS_RE.search(text) else None
        to_ips, to_ids = bool(_TO_IPS_RE.search(text)), bool(_TO_IDS_RE.search(text))
        if to_ips and not to_ids:
            return self._propose_mode(t, "ips")
        if to_ids and not to_ips:
            return self._propose_mode(t, "ids")
        m = _MODE_TARGET_RE.search(text)
        if m:
            return self._propose_mode(t, next(g for g in m.groups() if g))
        return None

    def _proposals_header(self, L: str) -> list[str]:
        return [f"## {tr(L, 'Proposed action(s)', 'Action(s) proposée(s)')}", "", _never_act(L), ""]

    def _need_ip(self, t: _Turn, unblock: bool) -> str:
        L = t.lang
        if unblock:
            b = self._tool(t, "list_blocks")
            ips = [e["ip"] for e in b["blocked_ips"]]
            lines = [tr(L, "Which address should be unblocked? Name it explicitly, e.g. `unblock 127.66.1.10`. I never "
                           "propose lifting protections in bulk.",
                        "Quelle adresse faut-il débloquer ? Nommez-la explicitement, par ex. `débloque 127.66.1.10`. Je "
                        "ne propose jamais de lever des protections en masse.")]
            lines.append(tr(L, f"Currently blocked: {', '.join(ips) if ips else 'none'}.",
                            f"Actuellement bloquées : {', '.join(ips) if ips else 'aucune'}."))
            return "\n\n".join(lines)
        ov = self._tool(t, "overview", minutes=60)
        cands = [s["src_ip"] for s in ov["top_sources"] if not s["blocked"]]
        lines = [tr(L, "Which address should be blocked? Name it explicitly, e.g. `block 127.66.1.10`.",
                    "Quelle adresse faut-il bloquer ? Nommez-la explicitement, par ex. `bloque 127.66.1.10`.")]
        if cands:
            lines.append(tr(L, f"Unblocked sources with alerts in the last hour: {', '.join(cands[:8])}.",
                            f"Sources non bloquées avec des alertes dans la dernière heure : {', '.join(cands[:8])}."))
        return "\n\n".join(lines)

    def _propose_blocks(self, t: _Turn, ips: list[str]) -> str:
        L = t.lang
        c = colon(L)
        default_ttl = fmt_duration((self.runtime.config.get("prevention") or {}).get("block_ttl_s", 900), L)
        out = self._proposals_header(L)
        for ip in ips[:5]:
            try:
                act = self._tool(t, "ip_activity", ip=ip)
            except ToolError:
                act = {}
            if act.get("blocked"):
                out.append(f"- {ip}{c} {tr(L, 'already blocked', 'déjà bloquée')} ({self._state_text(act, L)}).")
                continue
            n = act.get("alerts_total", 0)
            types = sorted((act.get("attacks") or {}).keys())
            detail = f" ({', '.join(types)})" if types else ""
            reason = tr(L, f"requested by the analyst; {n} alert(s) for this source{detail}",
                        f"demandé par l'analyste ; {n} alerte(s) pour cette source{detail}")
            try:
                t.book.propose("block_ip", ip, reason)
            except ProposalError as exc:
                out.append(f"- {ip}{c} {tr(L, 'not proposed', 'non proposé')} - {exc}")
                continue
            out.append(f"- **{tr(L, 'Block', 'Bloquer')} {ip}** ({tr(L, 'default ban', 'bannissement par défaut')} "
                       f"{default_ttl}) - {reason}")
            if n == 0:
                out.append(tr(L, "  - Note: no alert is recorded for this address; make sure it is not a legitimate "
                                 "user before approving.",
                              "  - Remarque : aucune alerte n'est enregistrée pour cette adresse ; vérifiez que ce "
                              "n'est pas un utilisateur légitime avant d'approuver."))
        return "\n".join(out)

    def _propose_unblocks(self, t: _Turn, ips: list[str]) -> str:
        L = t.lang
        c = colon(L)
        out = self._proposals_header(L)
        for ip in ips[:5]:
            st = self.tools.source_state(ip)
            if not st["blocked"] and not st["rate_limited"]:
                out.append(f"- {ip}{c} {tr(L, 'not blocked: nothing to lift', 'non bloquée : rien à lever')}.")
                continue
            reason = tr(L, "requested by the analyst", "demandé par l'analyste")
            try:
                t.book.propose("unblock_ip", ip, reason)
                out.append(f"- **{tr(L, 'Unblock', 'Débloquer')} {ip}** - {reason}. " +
                           tr(L, "If the source is still attacking, the IPS will ban it again.",
                              "Si la source attaque encore, l'IPS la bannira de nouveau."))
            except ProposalError as exc:
                out.append(f"- {ip}{c} {tr(L, 'not proposed', 'non proposé')} - {exc}")
        return "\n".join(out)

    def _propose_unlock(self, t: _Turn, p: _Parsed) -> str:
        L = t.lang
        name = None
        for rx in (_USER_AFTER_RE, _USER_BEFORE_RE):
            for m in rx.finditer(p.raw):
                cand = m.group(1)
                if cand.lower() not in _USER_STOPWORDS:
                    name = cand
                    break
            if name:
                break
        b = self._tool(t, "list_blocks")
        locked = [unwrap(x.get("username")) for x in b["locked_accounts"]]
        if name is None and len(locked) == 1:
            name = locked[0]
        if name is None:
            listing = ", ".join(md_code(u, 40) for u in locked) if locked else tr(L, "none", "aucun")
            return tr(L, f"Which account should be unlocked? e.g. `unlock account admin`. Locked accounts: {listing}.",
                      f"Quel compte faut-il déverrouiller ? par ex. `déverrouille le compte admin`. Comptes "
                      f"verrouillés : {listing}.")
        out = self._proposals_header(L)
        reason = tr(L, "requested by the analyst (check with the account owner first)",
                    "demandé par l'analyste (vérifier d'abord avec le titulaire du compte)")
        try:
            t.book.propose("unlock_account", name, reason)
            out.append(f"- **{tr(L, 'Unlock account', 'Déverrouiller le compte')} {md_code(name, 64)}** - {reason}.")
            if name not in locked:
                out.append(tr(L, "  - Note: this account is not currently locked.",
                              "  - Remarque : ce compte n'est pas verrouillé actuellement."))
        except ProposalError as exc:
            out.append(f"- {md_code(name, 64)}{colon(L)} {tr(L, 'not proposed', 'non proposé')} - {exc}")
        return "\n".join(out)

    def _propose_close(self, t: _Turn, p: _Parsed) -> str:
        L = t.lang
        ids = list(p.alert_refs) or ([t.focus] if t.focus else [])
        if not ids and p.ips:
            res = self._tool(t, "list_alerts", limit=50, src_ip=p.ips[0])
            ids = [a["id"] for a in res["alerts"] if a["status"] in ("new", "acknowledged")][:10]
        if not ids:
            return tr(L, "Which alert should be closed? e.g. `close alert 12` (or `close alerts from 127.66.1.10`).",
                      "Quelle alerte faut-il clôturer ? par ex. `ferme l'alerte 12` (ou `ferme les alertes de "
                      "127.66.1.10`).")
        out = self._proposals_header(L)
        reason = tr(L, "requested by the analyst", "demandé par l'analyste")
        close_txt = tr(L, "Close alert", "Clôturer l'alerte")
        for aid in ids[:10]:
            try:
                t.book.propose("close_alert", aid, reason)
                out.append(f"- **{close_txt} #{aid}** - {reason}.")
            except ProposalError as exc:
                out.append(f"- #{aid}{colon(L)} {tr(L, 'not proposed', 'non proposé')} - {exc}")
        return "\n".join(out)

    def _mark_false_positive(self, t: _Turn, ids: list[int]) -> str:
        L = t.lang
        if not ids:
            return tr(L, "Which alert is a false positive? e.g. `mark alert 12 as false positive`.",
                      "Quelle alerte est un faux positif ? par ex. `l'alerte 12 est un faux positif`.")
        out = self._proposals_header(L)
        for aid in ids[:10]:
            reason = tr(L, "the analyst considers this alert a false positive (benign traffic)",
                        "l'analyste considère cette alerte comme un faux positif (trafic légitime)")
            try:
                t.book.propose("mark_false_positive", aid, reason)
            except ProposalError as exc:
                out.append(f"- #{aid}{colon(L)} {tr(L, 'not proposed', 'non proposé')} - {exc}")
                continue
            out.append(tr(L, f"- **Mark alert #{aid} as a false positive** - {reason}.",
                          f"- **Marquer l'alerte #{aid} comme faux positif** - {reason}."))
            alert = self.runtime.store.get_alert(aid) or {}
            ip = alert.get("src_ip")
            if ip and self.tools.source_state(ip)["blocked"]:
                why = tr(L, f"alert #{aid} was a false positive: the ban of {ip} is unjustified",
                         f"l'alerte #{aid} était un faux positif : le bannissement de {ip} n'est pas justifié")
                try:
                    t.book.propose("unblock_ip", ip, why)
                    out.append(tr(L, f"- **Unblock {ip}** - {why}.", f"- **Débloquer {ip}** - {why}."))
                except ProposalError:
                    pass
        out += ["", tr(L, "*Marking false positives documents detection errors: use them to tune thresholds or enrich "
                          "the benign training data.*",
                       "*Marquer les faux positifs documente les erreurs de détection : servez-vous-en pour régler les "
                       "seuils ou enrichir les données légitimes d'entraînement.*")]
        return "\n".join(out)

    def _propose_mode(self, t: _Turn, mode: str) -> str:
        L = t.lang
        if self.runtime.mode == mode:
            return tr(L, f"The IDPS is already in {mode_text(mode, L)} mode: nothing to change.",
                      f"L'IDPS est déjà en mode {mode_text(mode, L)} : rien à changer.")
        if mode == "ips":
            reason = tr(L, "switch to prevention: the playbooks will be enforced (drop, ban, rate-limit, lock)",
                        "passer en prévention : les playbooks seront appliqués (rejet, bannissement, limitation, "
                        "verrouillage)")
        else:
            reason = tr(L, "switch to detection only: nothing will be blocked any more (useful to test rules without "
                           "impacting users)",
                        "passer en détection seule : plus rien ne sera bloqué (utile pour tester des règles sans gêner "
                        "les utilisateurs)")
        out = self._proposals_header(L)
        t.book.propose(f"set_mode_{mode}", mode, reason)
        out.append(f"- **{tr(L, 'Switch to', 'Passer en mode')} {mode.upper()}** - {reason}.")
        if mode == "ids":
            out.append(tr(L, "- Warning: in IDS mode, ongoing attacks are no longer blocked.",
                          "- Attention : en mode IDS, les attaques en cours ne sont plus bloquées."))
        return "\n".join(out)

    # ================================================================== models, knowledge, lists
    def _plane_lines(self, mi: dict, L: str) -> list[str]:
        c = colon(L)
        plane = mi["plane"]
        title = tr(L, "HTTP plane (web requests)", "Plan HTTP (requêtes web)") if plane == "http" else \
            tr(L, "Network plane (flows)", "Plan réseau (flux)")
        lines = [f"### {title}"]
        sup, ano, card = mi.get("supervised_model"), mi.get("anomaly_model"), mi.get("model_card")
        for model, en, fr in ((sup, "Supervised model", "Modèle supervisé"), (ano, "Anomaly model", "Modèle d'anomalies")):
            if model:
                parts = [f"**{cell(model.get('display_name') or model.get('name'), 60)}**"]
                if model.get("classes"):
                    parts.append(f"{len(model['classes'])} classes")
                if model.get("threshold") is not None:
                    parts.append(f"{tr(L, 'threshold', 'seuil')} {fmt_num(model['threshold'])}")
                if model.get("trained_at"):
                    parts.append(f"{tr(L, 'trained', 'entraîné le')} {cell(model['trained_at'], 30)}")
                ds = model.get("dataset")
                if isinstance(ds, dict):
                    ds = ds.get("name") or ds.get("dataset")
                if ds:
                    parts.append(f"dataset {cell(ds, 40)}")
                lines.append(f"- {label(L, en, fr)} " + ", ".join(parts))
            else:
                lines.append(f"- {label(L, en, fr)} {tr(L, 'none loaded', 'aucun chargé')}")
        if plane == "http" and mi.get("signatures") is not None:
            lines.append(f"- {label(L, 'Signatures', 'Signatures')} {mi['signatures']} {tr(L, 'rules', 'règles')}")
        metrics: dict[str, Any] = {}
        if card:
            metrics.update(card.get("metrics") or {})
        if sup:
            for k, v in (sup.get("metrics") or {}).items():
                metrics.setdefault(k, v)
        if metrics:
            def priority(key: str) -> tuple:
                k = key.lower()
                hints = ("macro_f1", "f1", "recall", "precision", "fpr", "false_positive", "accuracy", "auc")
                rank = next((i for i, h in enumerate(hints) if h in k), len(hints))
                return (0 if "test" in k else 1, rank, k)
            lines += ["", tr(L, "| Metric | Value |", "| Métrique | Valeur |"), "|---|---|"]
            for k in sorted(metrics, key=priority)[:12]:
                lines.append(f"| `{cell(k, 60)}` | {fmt_num(metrics[k], 4)} |")
        elif card:
            lines.append(tr(L, "- Model card found, but it contains no recognised metric.",
                            "- Fiche de modèle trouvée, mais elle ne contient aucune métrique reconnue."))
        if not card:
            path = mi.get("model_card_path") or f"models/{plane}/model_card.json"
            lines.append(f"- {tr(L, 'No model card', 'Pas de fiche de modèle')} ({md_code(path, 160)}){c} " +
                         tr(L, "the ML engine has not trained / exported this plane yet.",
                            "le moteur ML n'a pas encore entraîné / exporté ce plan."))
        if not sup and not ano:
            lines.append("- " + (tr(L, "Detection currently relies on the signatures and the honeyports only.",
                                    "La détection repose actuellement sur les seules signatures et les honeyports.")
                                 if plane == "http" else
                                 tr(L, "Network flows are not classified (the honeyports still detect port scans).",
                                    "Les flux réseau ne sont pas classés (les honeyports détectent toujours les scans "
                                    "de ports).")))
        return lines

    def _models(self, t: _Turn) -> str:
        L = t.lang
        c = colon(L)
        http = self._tool(t, "model_info", plane="http")
        net = self._tool(t, "model_info", plane="network")
        sb = self._tool(t, "scoreboard")
        out = [f"## {tr(L, 'Detection models and performance', 'Modèles de détection et performances')}", ""]
        out += self._plane_lines(http, L) + [""] + self._plane_lines(net, L) + [""]
        out.append(f"### {tr(L, 'Live lab scoreboard (ground truth)', 'Tableau de score du labo (vérité terrain)')}")
        if sb.get("has_ground_truth"):
            out += [tr(L, "| Label | Requests | Detected | Rate | Denied |",
                       "| Label | Requêtes | Détectées | Taux | Refusées |"), "|---|---|---|---|---|"]
            for row in sb["per_label"]:
                lbl = row.get("label")
                name = tr(L, "(unknown label)", "(label inconnu)") if isinstance(lbl, dict) else f"`{cell(lbl, 40)}`"
                if "false_positive_rate" in row:
                    rate = f"FPR {fmt_pct(row['false_positive_rate'], L, 1)}"
                else:
                    rate = fmt_pct(row.get("detection_rate"), L, 1)
                out.append(f"| {name} | {row.get('requests')} | {row.get('detected')} | {rate} | {row.get('denied')} |")
            camps = sb.get("campaigns") or []
            if camps:
                h_camp = tr(L, "Attack campaigns", "Campagnes d'attaque")
                out += ["", f"**{h_camp}**"]
                for cp in camps[:6]:
                    ttd = cp.get("time_to_detect_s")
                    ttd_txt = fmt_duration(ttd, L) if ttd is not None else tr(L, "not detected", "non détectée")
                    lbl = cp.get("label")
                    lbl_txt = md_code(unwrap(lbl), 30) if isinstance(lbl, dict) else f"`{cell(lbl, 30)}`"
                    out.append(f"- {md_code(unwrap(cp.get('campaign')), 50)} ({lbl_txt}){c} "
                               f"{tr(L, 'time to detect', 'délai de détection')} {ttd_txt}, "
                               f"{cp.get('detected')}/{cp.get('requests')} {tr(L, 'requests detected', 'requêtes détectées')}")
        else:
            out.append(tr(L, "No labelled lab traffic yet: run the demo (`python -m aegis demo`) or attack simulations "
                             "with `--label` to measure detection rates live.",
                          "Pas encore de trafic de labo étiqueté : lancez la démo (`python -m aegis demo`) ou des "
                          "simulations d'attaque avec `--label` pour mesurer les taux de détection en direct."))
        lat = sb.get("detection_latency_ms") or {}
        if lat.get("n"):
            out.append(f"- {tr(L, 'Detection latency', 'Latence de détection')}{c} p50 {fmt_num(lat.get('p50'))} ms, "
                       f"p95 {fmt_num(lat.get('p95'))} ms ({lat['n']} {tr(L, 'requests', 'requêtes')})")
        figures = http.get("figures") or []
        if figures:
            out += ["", f"**{tr(L, 'Report figures', 'Figures des rapports')}**{c} " +
                    ", ".join(md_code(f, 80) for f in figures[:6])]
        out += ["", tr(L, "**How to read these numbers:** accuracy alone is misleading on imbalanced data. Look at the "
                          "recall per attack class (attacks caught), the precision and the false positive rate (false "
                          "alarms), the macro-F1 and the zero-day results. Ask me *why is accuracy not enough?*",
                       "**Comment lire ces chiffres :** l'exactitude seule est trompeuse sur des données déséquilibrées. "
                       "Regardez le rappel par classe d'attaque (attaques détectées), la précision et le taux de faux "
                       "positifs (fausses alertes), le F1 macro et les résultats sur les zero-days. Demandez-moi "
                       "*pourquoi l'exactitude ne suffit pas ?*")]
        return "\n".join(out)

    def _knowledge(self, t: _Turn, key: str) -> str:
        self._tool(t, "attack_knowledge", attack_type=key, lang=t.lang)
        return knowledge.render_topic(key, t.lang, self.runtime.config)

    def _list(self, t: _Turn, p: _Parsed) -> str:
        L = t.lang
        text = p.text
        severity = next((s for s, rx in _SEV_WORDS if rx.search(text)), None)
        status = next((s for s, rx in _STATUS_WORDS if rx.search(text)), None)
        found = knowledge.match_topic(text, kinds=("attack",), exclude_aliases=knowledge.AMBIGUOUS_ALIASES - {"sql"})
        attack = found[0] if found else None
        res = self._tool(t, "list_alerts", limit=50 if status == "open" else 20, severity=severity,
                         attack_type=attack, status=None if status == "open" else status)
        alerts = res["alerts"]
        if status == "open":
            alerts = [a for a in alerts if a["status"] in ("new", "acknowledged")][:20]
        filters = []
        if severity:
            filters.append(f"{tr(L, 'severity', 'gravité')} {sev_text(severity, L)}")
        if attack:
            filters.append(attack_name(attack, L))
        if status:
            filters.append(tr(L, "open", "ouvertes") if status == "open" else status_text(status, L))
        title = tr(L, "Alerts", "Alertes") + (f" ({', '.join(filters)})" if filters else "")
        out = [f"## {title}", ""]
        if not alerts:
            out.append(tr(L, "No matching alert.", "Aucune alerte correspondante."))
            return "\n".join(out)
        out += [tr(L, "| # | Type | Severity | Conf. | Source | Hits | Status | Last seen |",
                   "| # | Type | Gravité | Conf. | Source | Occurrences | Statut | Dernière détection |"),
                "|---|---|---|---|---|---|---|---|"]
        for a in alerts:
            out.append(f"| #{a['id']} | {cell(attack_name(a['attack_type'], L), 50)} | {sev_text(a['severity'], L)} "
                       f"| {fmt_pct(a['confidence'], L)} | {a['src_ip']} | {a['count']} | {status_text(a['status'], L)} "
                       f"| {cell(a.get('last_seen'), 20)} |")
        out += ["", tr(L, "*Ask `explain alert N` for the details of one alert.*",
                       "*Demandez `explique l'alerte N` pour le détail d'une alerte.*")]
        return "\n".join(out)

    # ================================================================== help & fallback
    def _help(self, t: _Turn, greeting: bool = False) -> str:
        L = t.lang
        topics = ", ".join(f"`{k}`" for k in knowledge.ATTACK_KEYS if k != "benign")
        if L == "fr":
            hello = "Bonjour ! " if greeting else ""
            return (f"## {hello}Assistant AEGIS (système expert hors ligne)\n\n"
                    "J'analyse les données du SOC sur ce PC, sans cloud. Exemples :\n"
                    "- **Situation :** `résumé des 15 dernières minutes`, `principaux attaquants`, `IP bloquées`\n"
                    "- **Alertes :** `explique l'alerte 12`, `pourquoi #12`, `dernière alerte`, "
                    "`alerte la plus critique`, `liste les alertes élevées`\n"
                    "- **Investigation :** `que fait 127.66.1.10 ?`\n"
                    "- **Réponse :** `que faire ?`, `bloque 127.66.1.10`, `passe en mode IPS`, `ferme l'alerte 12`, "
                    "`l'alerte 12 est un faux positif`\n"
                    "- **Rapports :** `rapport d'incident pour l'alerte 12`\n"
                    "- **Modèles :** `le modèle est-il fiable ?`\n"
                    "- **Apprendre :** `c'est quoi le XSS ?`, `différence entre IDS et IPS`, "
                    "`qu'est-ce qu'un faux positif ?`, `pourquoi l'exactitude ne suffit pas ?`, "
                    "`c'est quoi l'injection de prompt ?`\n\n"
                    f"Sujets d'attaque connus : {topics}.\n\n"
                    "Je n'agis jamais seul : les actions de confinement sont des *propositions* que vous approuvez "
                    "dans le tableau de bord.")
        hello = "Hello! " if greeting else ""
        return (f"## {hello}AEGIS assistant (offline expert system)\n\n"
                "I analyse the SOC data on this PC, without any cloud. Try:\n"
                "- **Situation:** `summary of the last 15 minutes`, `top attackers`, `blocked IPs`\n"
                "- **Alerts:** `explain alert 12`, `why #12`, `latest alert`, `most critical alert`, "
                "`list high alerts`\n"
                "- **Investigation:** `investigate 127.66.1.10`\n"
                "- **Response:** `what should I do?`, `block 127.66.1.10`, `switch to IPS`, `close alert 12`, "
                "`mark alert 12 as false positive`\n"
                "- **Reports:** `incident report for alert 12`\n"
                "- **Models:** `how accurate is the model?`\n"
                "- **Learning:** `what is XSS?`, `difference between IDS and IPS`, `what is a false positive?`, "
                "`why is accuracy not enough?`, `what is prompt injection?`\n\n"
                f"Known attack topics: {topics}.\n\n"
                "I never act on my own: containment actions are *proposals* that you approve in the dashboard.")

    def _fallback(self, t: _Turn) -> str:
        L = t.lang
        intro = tr(L, f"I did not understand {md_code(t.message, 80)}.", f"Je n'ai pas compris {md_code(t.message, 80)}.")
        return intro + "\n\n" + self._help(t)
