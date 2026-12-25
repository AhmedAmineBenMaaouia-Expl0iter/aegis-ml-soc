"""Locally trained language understanding for the SOC assistant (no cloud AI).

The assistant must understand free-text questions from an analyst, in English or
French ("explique l'alerte 12", "who is attacking us?"), and turn them into an
*intent* plus *entities* (IP address, alert number, time window, attack type).
The answer itself is then built from real SOC data by the expert system - so the
assistant can never "hallucinate" an alert that does not exist.

Everything here is TRAINED ON THIS PC:

1. A training corpus is generated from bilingual templates x slot values x noise
   (typos, missing accents, filler words, punctuation) - several thousand sentences.
2. Two intent classifiers are trained and compared:
     * TF-IDF (word 1-2-grams + character 2-5-grams) + logistic regression (CPU);
     * a fastText-style neural network (hashed character n-grams -> embedding bag
       -> linear layer) trained with PyTorch on the GPU.
   Generalisation is measured on templates NEVER seen in training and on a set of
   hand-written questions; the best model on the hand-written set is kept.
3. A language identifier (character n-gram naive Bayes, EN vs FR).

    python -m aegis.soc.assistant.nlu train      # trains + evaluates + exports models/assistant/
"""
from __future__ import annotations

import json
import random
import re
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from aegis.config import resolve_path

MODEL_DIR = "models/assistant"
INTENTS = ["greeting", "help", "summary", "explain_alert", "latest_alert", "investigate_ip", "top_attackers",
           "blocked", "recommend", "incident_report", "knowledge", "model_info", "mode", "real_traffic", "smalltalk"]

# --------------------------------------------------------------------------------------------- slots
IPS = ["127.66.1.5", "127.66.3.12", "127.200.0.44", "10.0.0.23", "192.168.1.54", "172.16.0.1", "8.8.8.8",
       "203.0.113.77", "127.0.1.20", "185.220.101.4", "198.51.100.23", "2001:db8::7"]
ATTACKS_EN = ["sql injection", "sqli", "xss", "cross-site scripting", "brute force", "password guessing",
              "credential stuffing", "ddos", "dos", "denial of service", "http flood", "port scan", "scanning",
              "path traversal", "command injection", "botnet", "web recon", "zero-day", "slowloris", "phishing"]
ATTACKS_FR = ["injection sql", "injection SQL", "xss", "force brute", "attaque par force brute",
              "bourrage d'identifiants", "credential stuffing", "déni de service", "ddos", "scan de ports",
              "traversée de répertoires", "injection de commandes", "botnet", "reconnaissance web", "zero-day",
              "inondation http"]
CONCEPTS_EN = ["an IDS", "an IPS", "the difference between IDS and IPS", "a false positive", "a false negative",
               "precision", "recall", "the F1 score", "the false positive rate", "anomaly detection",
               "signature-based detection", "supervised learning", "unsupervised learning", "isolation forest",
               "random forest", "xgboost", "a SOC", "MITRE ATT&CK", "OWASP", "prompt injection", "alert fatigue",
               "a honeypot", "a firewall", "a WAF", "the detection time"]
CONCEPTS_FR = ["un IDS", "un IPS", "la différence entre IDS et IPS", "un faux positif", "un faux négatif",
               "la précision", "le rappel", "le F1-score", "le taux de fausses alertes", "la détection d'anomalies",
               "la détection par signature", "l'apprentissage supervisé", "l'apprentissage non supervisé",
               "isolation forest", "random forest", "xgboost", "un SOC", "MITRE ATT&CK", "OWASP",
               "l'injection de prompt", "un pot de miel", "un pare-feu", "un WAF", "le temps de détection"]
DURATIONS_EN = ["5 minutes", "10 minutes", "15 minutes", "30 minutes", "hour", "2 hours", "day", "24 hours"]
DURATIONS_FR = ["5 minutes", "10 minutes", "15 minutes", "30 minutes", "heure", "2 heures", "journée", "24 heures"]

# --------------------------------------------------------------------------------------------- templates
# {ip} {n} {attack} {concept} {dur} are filled with slot values. Kept short and natural.
T: dict[str, dict[str, list[str]]] = {
    "greeting": {
        "en": ["hi", "hello", "hey there", "good morning", "hello assistant", "hey", "good evening", "hi aegis",
               "yo", "greetings", "hello, are you there?", "morning"],
        "fr": ["bonjour", "salut", "bonsoir", "coucou", "bonjour l'assistant", "salut aegis", "hello",
               "bonjour, tu es là ?", "bjr", "slt", "re bonjour", "hey salut"],
    },
    "help": {
        "en": ["what can you do", "help", "how can you help me", "list your commands", "what do you know",
               "how do i use you", "what questions can i ask", "show me what you can do", "i need help",
               "capabilities?", "how does this assistant work", "give me some examples of questions",
               "what are you able to answer", "what is your role", "what kind of things can i ask you"],
        "fr": ["aide", "que peux-tu faire", "comment tu peux m'aider", "liste des commandes", "à quoi tu sers",
               "comment t'utiliser", "quelles questions je peux poser", "j'ai besoin d'aide", "tes fonctionnalités ?",
               "montre-moi ce que tu sais faire", "comment fonctionne l'assistant", "donne des exemples de questions",
               "tu peux répondre à quoi", "quel est ton rôle", "qu'est-ce que je peux te demander"],
    },
    "summary": {
        "en": ["what happened in the last {dur}", "give me a summary", "summarize the last {dur}", "overview please",
               "what's going on", "status report", "any incidents in the last {dur}?", "brief me",
               "how is the situation", "what did i miss", "recap of the last {dur}", "summary of recent alerts",
               "is everything ok?", "are we under attack", "situation report for the past {dur}",
               "anything suspicious lately", "anything strange since yesterday", "is it quiet today",
               "how many alerts today", "has anything happened since this morning", "quick security update",
               "what's new on the network", "give me the highlights", "any attacks today?", "how bad is it right now"],
        "fr": ["que s'est-il passé ces dernières {dur}", "fais-moi un résumé", "résume la dernière {dur}",
               "vue d'ensemble", "quelle est la situation", "bilan de la sécurité", "des incidents depuis {dur} ?",
               "fais le point", "qu'est-ce que j'ai raté", "récapitulatif des alertes récentes", "tout va bien ?",
               "est-ce qu'on est attaqué", "rapport de situation sur les {dur}", "résumé des dernières {dur}",
               "état actuel du réseau", "rien d'anormal depuis ce matin ?", "c'est calme en ce moment ?",
               "il y a eu des attaques aujourd'hui", "combien d'alertes aujourd'hui", "quoi de neuf côté sécurité",
               "quelque chose de suspect récemment ?", "donne-moi les points importants", "ça se passe comment",
               "on en est où niveau sécurité", "y a du nouveau ?"],
    },
    "explain_alert": {
        "en": ["explain alert {n}", "why was alert #{n} raised", "what is alert {n} about", "details of alert {n}",
               "tell me about alert number {n}", "explain #{n}", "why did you flag alert {n}",
               "what triggered alert {n}", "is alert {n} a false positive?", "analyze alert {n}",
               "break down alert #{n} for me", "what does alert {n} mean"],
        "fr": ["explique l'alerte {n}", "pourquoi l'alerte {n} a été levée", "détaille l'alerte #{n}",
               "c'est quoi l'alerte {n}", "parle-moi de l'alerte numéro {n}", "explique #{n}",
               "qu'est-ce qui a déclenché l'alerte {n}", "l'alerte {n} est un faux positif ?", "analyse l'alerte {n}",
               "décortique l'alerte #{n}", "que signifie l'alerte {n}", "explique moi l alerte {n}"],
    },
    "latest_alert": {
        "en": ["what is the latest alert", "show the most recent critical alert", "last alert?",
               "what's the most severe alert right now", "newest alert", "most dangerous alert",
               "latest critical incident", "what just happened", "the last high severity alert",
               "explain the latest critical alert", "worst alert so far", "show me the top priority alert",
               "which alert needs attention first", "the most urgent alert", "biggest threat right now"],
        "fr": ["quelle est la dernière alerte", "montre la dernière alerte critique", "dernière alerte ?",
               "l'alerte la plus grave en ce moment", "alerte la plus récente", "l'alerte la plus dangereuse",
               "dernier incident critique", "qu'est-ce qui vient de se passer", "la dernière alerte grave",
               "explique la dernière alerte critique", "la pire alerte jusqu'ici", "l'alerte prioritaire",
               "quelle alerte traiter en premier", "l'alerte la plus urgente", "la plus grosse menace actuelle"],
    },
    "investigate_ip": {
        "en": ["what did {ip} do", "investigate {ip}", "tell me about {ip}", "who is {ip}", "is {ip} malicious",
               "activity of {ip}", "check ip {ip}", "what is {ip} doing", "history of {ip}",
               "should i worry about {ip}", "look up {ip}", "analyze the address {ip}"],
        "fr": ["qu'a fait {ip}", "enquête sur {ip}", "parle-moi de {ip}", "qui est {ip}", "{ip} est malveillante ?",
               "activité de {ip}", "vérifie l'ip {ip}", "que fait {ip}", "historique de {ip}",
               "dois-je m'inquiéter de {ip}", "analyse l'adresse {ip}", "infos sur l'ip {ip}"],
    },
    "top_attackers": {
        "en": ["who is attacking us", "top attackers", "which ips are attacking", "list the attacking sources",
               "most active attackers", "who are the bad guys", "top malicious ips", "where do the attacks come from",
               "which addresses generate the most alerts", "attack sources ranking", "who keeps attacking the shop",
               "noisiest sources", "which hosts are hostile", "show attacker addresses"],
        "fr": ["qui nous attaque", "principaux attaquants", "quelles ip attaquent", "liste des sources d'attaque",
               "attaquants les plus actifs", "top des ip malveillantes", "d'où viennent les attaques",
               "quelles adresses génèrent le plus d'alertes", "classement des sources d'attaque", "les ip hostiles",
               "qui attaque la boutique", "les sources les plus bruyantes", "quelles machines sont hostiles",
               "montre les adresses des attaquants"],
    },
    "blocked": {
        "en": ["which ips are blocked", "show blocked addresses", "what did the ips block", "list of bans",
               "who is banned", "current blocklist", "is anything blocked", "how many ips are blocked",
               "show rate limited ips", "which accounts are locked", "what has been banned so far",
               "list everything that was blocked", "banned addresses please", "show the ban list"],
        "fr": ["quelles ip sont bloquées", "affiche les adresses bloquées", "qu'est-ce que l'ips a bloqué",
               "liste des bannissements", "qui est banni", "liste de blocage actuelle", "il y a des blocages ?",
               "combien d'ip sont bloquées", "ip limitées en débit", "quels comptes sont verrouillés"],
    },
    "recommend": {
        "en": ["what should i do", "what do you recommend", "next steps?", "how should i respond",
               "any recommendations", "what actions should we take", "advise me", "how do i contain this",
               "what's your advice", "help me respond to this incident", "should i block it",
               "what would you do", "how would you handle this", "best course of action?", "how do we fix this",
               "what is the right response here", "what do i do now", "how can we stop this attack",
               "suggest a response plan", "which countermeasures do you suggest"],
        "fr": ["que dois-je faire", "que recommandes-tu", "prochaines étapes ?", "comment réagir",
               "des recommandations", "quelles actions prendre", "conseille-moi", "comment contenir l'attaque",
               "ton avis ?", "aide-moi à répondre à l'incident", "je dois bloquer ?", "que faire maintenant",
               "tu ferais quoi à ma place", "quelle est la meilleure réaction", "comment on règle ça",
               "comment arrêter cette attaque", "propose un plan de réponse", "quelles contre-mesures proposes-tu",
               "on fait quoi maintenant", "quelle réponse adopter"],
    },
    "incident_report": {
        "en": ["write an incident report for alert {n}", "incident report {n}", "generate a report for alert #{n}",
               "draft the incident report of alert {n}", "make a report about alert {n}", "report for #{n}",
               "document alert {n} as an incident", "prepare the incident write-up for alert {n}"],
        "fr": ["rédige un rapport d'incident pour l'alerte {n}", "rapport d'incident {n}",
               "génère un rapport pour l'alerte #{n}", "prépare le rapport de l'alerte {n}",
               "fais un rapport sur l'alerte {n}", "rapport pour #{n}", "documente l'alerte {n} comme incident",
               "rapport d incident alerte {n}"],
    },
    "knowledge": {
        "en": ["what is {concept}", "what is {attack}", "explain {attack}", "how does {attack} work",
               "define {concept}", "tell me about {attack} attacks", "how do you detect {attack}",
               "how to prevent {attack}", "explain {concept} to me", "what does {concept} mean", "{attack}?",
               "teach me about {concept}"],
        "fr": ["c'est quoi {concept}", "qu'est-ce que {attack}", "explique {attack}", "comment marche {attack}",
               "définis {concept}", "parle-moi des attaques par {attack}", "comment détecter {attack}",
               "comment se protéger de {attack}", "explique-moi {concept}", "que veut dire {concept}", "{attack} ?",
               "apprends-moi {concept}"],
    },
    "model_info": {
        "en": ["how accurate is the model", "which model do you use", "what algorithm detects attacks",
               "model performance", "what is the detection rate", "how many false positives does the model make",
               "f1 score of the model", "which ml model was selected", "how was the model trained",
               "show me the model metrics", "is the model reliable"],
        "fr": ["quelle est la précision du modèle", "quel modèle utilises-tu", "quel algorithme détecte les attaques",
               "performance du modèle", "quel est le taux de détection", "combien de faux positifs fait le modèle",
               "f1-score du modèle", "quel modèle a été sélectionné", "comment le modèle a été entraîné",
               "montre les métriques du modèle", "le modèle est fiable ?"],
    },
    "mode": {
        "en": ["are we in ips mode", "what mode is active", "is prevention enabled", "switch to ips",
               "enable prevention mode", "go to ids mode", "turn off blocking", "current idps mode",
               "is the ips blocking attacks", "activate ips", "are we only detecting or also blocking",
               "detection only or prevention?", "is blocking turned on", "start blocking attackers",
               "stop blocking, just monitor", "is it in monitoring mode"],
        "fr": ["on est en mode ips ?", "quel mode est actif", "la prévention est activée ?", "passe en ips",
               "active le mode prévention", "passe en mode ids", "désactive le blocage", "mode actuel de l'idps",
               "l'ips bloque les attaques ?", "active l'ips", "on détecte seulement ou on bloque aussi",
               "détection seule ou prévention ?", "le blocage est actif ?", "commence à bloquer les attaquants",
               "arrête de bloquer, surveille seulement", "est-ce qu'on est en simple surveillance"],
    },
    "real_traffic": {
        "en": ["what is my pc talking to", "which apps use the network", "show real traffic",
               "which programs connect to the internet", "top domains contacted", "what is my computer doing online",
               "which process uses the most bandwidth", "list outgoing connections", "any suspicious connection from my pc",
               "real network activity"],
        "fr": ["avec qui mon pc communique", "quelles applis utilisent le réseau", "montre le trafic réel",
               "quels programmes se connectent à internet", "domaines les plus contactés",
               "que fait mon ordinateur sur internet", "quel processus consomme le plus de bande passante",
               "liste des connexions sortantes", "une connexion suspecte depuis mon pc ?", "activité réseau réelle"],
    },
    "smalltalk": {
        "en": ["thanks", "thank you", "ok", "great", "cool", "bye", "goodbye", "nice", "perfect", "got it",
               "awesome thanks", "see you", "thanks for the info", "much appreciated", "good job", "well done",
               "that's helpful", "cheers"],
        "fr": ["merci", "merci beaucoup", "d'accord", "super", "cool", "au revoir", "parfait", "ok merci",
               "génial", "compris", "à plus", "nickel", "merci pour les infos", "merci pour tout", "bien joué",
               "c'est utile", "top merci", "bon travail"],
    },
}

# Hand-written questions, phrased differently from every template: the honest generalisation test.
HANDWRITTEN_TEST: list[tuple[str, str]] = [
    ("Could you walk me through what triggered alert 42?", "explain_alert"),
    ("Pourquoi est-ce que l'alerte 7 est apparue ?", "explain_alert"),
    ("I want to understand alert number 3", "explain_alert"),
    ("Give me the big picture of the last hour", "summary"),
    ("C'est calme aujourd'hui ou pas ?", "summary"),
    ("Anything unusual since this morning?", "summary"),
    ("Who keeps hitting our login page?", "top_attackers"),
    ("Montre moi les adresses qui nous attaquent le plus", "top_attackers"),
    ("Dig into 127.66.3.9 please", "investigate_ip"),
    ("L'adresse 10.0.0.4 est-elle dangereuse ?", "investigate_ip"),
    ("Which addresses are currently banned?", "blocked"),
    ("Est-ce que des IP ont été bannies ?", "blocked"),
    ("What would you do if you were me?", "recommend"),
    ("Tu me conseilles quoi comme réaction ?", "recommend"),
    ("Can you write up alert 15 as an incident?", "incident_report"),
    ("J'ai besoin du rapport d'incident de l'alerte 9", "incident_report"),
    ("How does credential stuffing differ from brute force?", "knowledge"),
    ("Explique-moi le principe d'une injection SQL", "knowledge"),
    ("What exactly is a false positive?", "knowledge"),
    ("Quelle est la différence entre un IDS et un IPS ?", "knowledge"),
    ("How good is your detection model?", "model_info"),
    ("Le modèle se trompe souvent ?", "model_info"),
    ("Is the system blocking or just watching?", "mode"),
    ("Mets le système en mode prévention", "mode"),
    ("What's the scariest alert we have?", "latest_alert"),
    ("Montre la dernière alerte importante", "latest_alert"),
    ("Which applications on this laptop are using the internet?", "real_traffic"),
    ("Mon PC parle à quels serveurs ?", "real_traffic"),
    ("Hello there!", "greeting"),
    ("Salut, ça va ?", "greeting"),
    ("What can I ask you?", "help"),
    ("Tu sais faire quoi exactement ?", "help"),
    ("Thanks a lot", "smalltalk"),
    ("Merci pour ton aide", "smalltalk"),
    # second batch, written independently of the templates
    ("Tell me what went down over the past 30 minutes", "summary"),
    ("Résume moi la situation de la dernière heure", "summary"),
    ("Is the shop being attacked right now?", "summary"),
    ("What's the story behind alert #128?", "explain_alert"),
    ("Donne moi les détails de l'alerte 64", "explain_alert"),
    ("Which IP generated the most alerts today?", "top_attackers"),
    ("C'est qui l'attaquant principal ?", "top_attackers"),
    ("Run an investigation on 172.16.0.5", "investigate_ip"),
    ("Que sais-tu sur 127.66.1.9 ?", "investigate_ip"),
    ("Show me everything the IPS has banned", "blocked"),
    ("Liste les comptes verrouillés et les IP bloquées", "blocked"),
    ("How do I stop this brute force?", "recommend"),
    ("Qu'est-ce que tu proposes pour contenir l'attaque ?", "recommend"),
    ("Produce the incident report of alert 31", "incident_report"),
    ("Écris le rapport d'incident de l'alerte 12", "incident_report"),
    ("What is cross-site scripting and why is it dangerous?", "knowledge"),
    ("Comment fonctionne un déni de service distribué ?", "knowledge"),
    ("Define recall in machine learning", "knowledge"),
    ("C'est quoi un pot de miel en sécurité ?", "knowledge"),
    ("Which algorithm won the model comparison?", "model_info"),
    ("Quel est le taux de faux positifs du modèle ?", "model_info"),
    ("Turn on prevention please", "mode"),
    ("On est en mode détection ou blocage ?", "mode"),
    ("Show the most critical alert right now", "latest_alert"),
    ("Quelle alerte est la plus grave ?", "latest_alert"),
    ("Is any program on my PC sending data somewhere weird?", "real_traffic"),
    ("Quels sites mon ordinateur contacte-t-il ?", "real_traffic"),
    ("Good morning AEGIS", "greeting"),
    ("Bonsoir !", "greeting"),
    ("How should I use this assistant?", "help"),
    ("Qu'est-ce que tu sais faire ?", "help"),
    ("Perfect, thank you", "smalltalk"),
    ("Super, merci", "smalltalk"),
]

FILLERS_EN = ["", "", "", "please ", "can you ", "could you ", "quickly ", "hey, ", "ok so ", "aegis, "]
FILLERS_FR = ["", "", "", "stp ", "peux-tu ", "est-ce que tu peux ", "vite ", "dis, ", "alors ", "aegis, "]


def strip_accents(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", text) if unicodedata.category(c) != "Mn")


def normalize(text: str) -> str:
    """Lower-case, strip accents and squeeze spaces (the models see this form)."""
    return re.sub(r"\s+", " ", strip_accents(text.lower())).strip()


def _typo(text: str, rng: random.Random) -> str:
    if len(text) < 6:
        return text
    i = rng.randrange(1, len(text) - 1)
    op = rng.random()
    if op < 0.33:
        return text[:i] + text[i + 1:]                       # deletion
    if op < 0.66:
        return text[:i] + text[i + 1] + text[i] + text[i + 2:]  # swap
    return text[:i] + text[i] + text[i:]                     # duplication


def _fill(template: str, lang: str, rng: random.Random) -> str:
    return template.format(
        ip=rng.choice(IPS), n=rng.randint(1, 999),
        attack=rng.choice(ATTACKS_EN if lang == "en" else ATTACKS_FR),
        concept=rng.choice(CONCEPTS_EN if lang == "en" else CONCEPTS_FR),
        dur=rng.choice(DURATIONS_EN if lang == "en" else DURATIONS_FR))


def generate_corpus(per_template: int = 30, holdout_frac: float = 0.2, seed: int = 7
                    ) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    """(train, template_test) lists of (text, intent, lang). Test templates never appear in train."""
    rng = random.Random(seed)
    train, test = [], []
    for intent, by_lang in T.items():
        for lang, templates in by_lang.items():
            ts = list(templates)
            rng.shuffle(ts)
            k = max(1, int(round(len(ts) * holdout_frac)))
            for idx, tpl in enumerate(ts):
                target = test if idx < k else train
                for _ in range(per_template if target is train else max(4, per_template // 4)):
                    text = _fill(tpl, lang, rng)
                    filler = rng.choice(FILLERS_EN if lang == "en" else FILLERS_FR)
                    text = filler + text
                    r = rng.random()
                    if r < 0.25:
                        text = strip_accents(text)
                    if rng.random() < 0.2:
                        text = _typo(text, rng)
                    if rng.random() < 0.3:
                        text = text.rstrip("?") + rng.choice(["?", " ?", "!", ".", ""])
                    if rng.random() < 0.15:
                        text = text.upper() if rng.random() < 0.3 else text.capitalize()
                    target.append((text, intent, lang))
    rng.shuffle(train)
    return train, test


# --------------------------------------------------------------------------------------------- fastText-style net
class _HashedNgrams:
    """Text -> list of hashed character n-gram ids + word ids (the fastText trick: robust to typos)."""

    def __init__(self, buckets: int = 2 ** 18, nmin: int = 2, nmax: int = 5) -> None:
        self.buckets, self.nmin, self.nmax = buckets, nmin, nmax

    @staticmethod
    def _h(s: str) -> int:                       # stable FNV-1a hash (Python's hash() is randomised per run)
        h = 2166136261
        for ch in s.encode("utf-8"):
            h = ((h ^ ch) * 16777619) & 0xFFFFFFFF
        return h

    def ids(self, text: str) -> list[int]:
        t = normalize(text)
        out = [self._h("w:" + w) % self.buckets for w in t.split()]
        padded = f" {t} "
        for n in range(self.nmin, self.nmax + 1):
            out.extend(self._h(padded[i:i + n]) % self.buckets for i in range(len(padded) - n + 1))
        return out or [0]


class FastTextIntent:
    """Embedding bag over hashed n-grams + linear layer. Trained on GPU, predicts on CPU. Picklable."""

    def __init__(self, classes: list[str], dim: int = 96, buckets: int = 2 ** 18, epochs: int = 25,
                 lr: float = 0.02, seed: int = 7) -> None:
        self.classes = list(classes)
        self.dim, self.buckets, self.epochs, self.lr, self.seed = dim, buckets, epochs, lr, seed
        self.hasher = _HashedNgrams(buckets)
        self.state: dict[str, np.ndarray] | None = None
        self._net = None
        self.device_used = "cpu"

    def _build(self):
        import torch.nn as nn

        class Net(nn.Module):
            def __init__(self, buckets: int, dim: int, k: int) -> None:
                super().__init__()
                self.emb = nn.EmbeddingBag(buckets, dim, mode="mean")
                self.drop = nn.Dropout(0.2)
                self.out = nn.Linear(dim, k)

            def forward(self, ids, offsets):
                return self.out(self.drop(self.emb(ids, offsets)))

        return Net(self.buckets, self.dim, len(self.classes))

    def _batch(self, texts: list[str], device):
        import torch
        ids, offsets = [], [0]
        for t in texts:
            v = self.hasher.ids(t)
            ids.extend(v)
            offsets.append(offsets[-1] + len(v))
        return (torch.tensor(ids, dtype=torch.long, device=device),
                torch.tensor(offsets[:-1], dtype=torch.long, device=device))

    def fit(self, texts: list[str], labels: list[str]) -> "FastTextIntent":
        import torch
        torch.manual_seed(self.seed)
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.device_used = str(device)
        net = self._build().to(device)
        opt = torch.optim.AdamW(net.parameters(), lr=self.lr, weight_decay=1e-5)
        y_all = torch.tensor([self.classes.index(l) for l in labels], dtype=torch.long, device=device)
        idx = np.arange(len(texts))
        rng = np.random.default_rng(self.seed)
        for _ in range(self.epochs):
            rng.shuffle(idx)
            net.train()
            for start in range(0, len(idx), 256):
                b = idx[start:start + 256]
                ids, offsets = self._batch([texts[i] for i in b], device)
                loss = torch.nn.functional.cross_entropy(net(ids, offsets), y_all[b])
                opt.zero_grad()
                loss.backward()
                opt.step()
        self.state = {k: v.detach().cpu().numpy() for k, v in net.state_dict().items()}
        self._net = None
        return self

    def _cpu_net(self):
        if self._net is None:
            import torch
            net = self._build()
            net.load_state_dict({k: torch.from_numpy(v) for k, v in self.state.items()})
            net.eval()
            self._net = net
        return self._net

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        import torch
        net = self._cpu_net()
        with torch.no_grad():
            ids, offsets = self._batch(list(texts), torch.device("cpu"))
            return torch.softmax(net(ids, offsets), dim=1).numpy()

    def __getstate__(self) -> dict:
        d = dict(self.__dict__)
        d["_net"] = None
        return d


class EnsembleIntent:
    """Average of the probabilities of several models (classes re-aligned to one order)."""

    def __init__(self, members: list[tuple[Any, list[str]]], classes: list[str]) -> None:
        self.members = members
        self.classes = list(classes)

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        total = np.zeros((len(texts), len(self.classes)))
        for model, mcls in self.members:
            p = model.predict_proba(texts)
            total += p[:, [list(mcls).index(c) for c in self.classes]]
        return total / len(self.members)


# --------------------------------------------------------------------------------------------- training
def _tfidf_logreg(classes: list[str]):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import FeatureUnion, Pipeline
    feats = FeatureUnion([
        ("word", TfidfVectorizer(preprocessor=normalize, analyzer="word", ngram_range=(1, 2), min_df=1,
                                 sublinear_tf=True)),
        ("char", TfidfVectorizer(preprocessor=normalize, analyzer="char_wb", ngram_range=(2, 5), min_df=2,
                                 sublinear_tf=True)),
    ])
    return Pipeline([("tfidf", feats), ("clf", LogisticRegression(C=8.0, max_iter=3000))])


def _evaluate(predict_proba, classes, texts, labels) -> dict[str, Any]:
    from sklearn.metrics import accuracy_score, f1_score
    t0 = time.perf_counter()
    proba = predict_proba(texts)
    ms = (time.perf_counter() - t0) * 1000 / max(1, len(texts))
    pred = [classes[i] for i in np.argmax(proba, axis=1)]
    errors = [(t, l, p) for t, l, p in zip(texts, labels, pred) if l != p]
    return {"accuracy": round(float(accuracy_score(labels, pred)), 4),
            "macro_f1": round(float(f1_score(labels, pred, average="macro", zero_division=0)), 4),
            "ms_per_query": round(ms, 3), "n": len(texts), "errors": errors[:15]}


def train(out_dir: str = MODEL_DIR, seed: int = 7) -> dict[str, Any]:
    """Generate the corpus, train both intent models + the language model, evaluate, export the best."""
    import joblib
    from sklearn.feature_extraction.text import CountVectorizer
    from sklearn.naive_bayes import MultinomialNB
    from sklearn.pipeline import Pipeline

    t_start = time.time()
    train_rows, tpl_test = generate_corpus(seed=seed)
    X, y, langs = [r[0] for r in train_rows], [r[1] for r in train_rows], [r[2] for r in train_rows]
    Xt, yt = [r[0] for r in tpl_test], [r[1] for r in tpl_test]
    Xh, yh = [q for q, _ in HANDWRITTEN_TEST], [i for _, i in HANDWRITTEN_TEST]
    classes = sorted(set(y))

    results: dict[str, Any] = {}
    t0 = time.time()
    lr_model = _tfidf_logreg(classes).fit(X, y)
    lr_classes = list(lr_model.classes_)
    results["tfidf_logreg"] = {"train_s": round(time.time() - t0, 2), "device": "cpu",
                               "template_holdout": _evaluate(lr_model.predict_proba, lr_classes, Xt, yt),
                               "handwritten": _evaluate(lr_model.predict_proba, lr_classes, Xh, yh)}
    t0 = time.time()
    ft = FastTextIntent(classes, seed=seed).fit(X, y)
    results["fasttext_gpu"] = {"train_s": round(time.time() - t0, 2), "device": ft.device_used,
                               "template_holdout": _evaluate(ft.predict_proba, classes, Xt, yt),
                               "handwritten": _evaluate(ft.predict_proba, classes, Xh, yh)}

    def score(name: str) -> float:
        # two independent generalisation tests, weighted equally (a single 67-question set is too small alone)
        r = results[name]
        return 0.5 * r["handwritten"]["macro_f1"] + 0.5 * r["template_holdout"]["macro_f1"]

    ensemble = EnsembleIntent([(lr_model, lr_classes), (ft, classes)], classes)
    results["ensemble"] = {"train_s": results["tfidf_logreg"]["train_s"] + results["fasttext_gpu"]["train_s"],
                           "device": "cpu+cuda",
                           "template_holdout": _evaluate(ensemble.predict_proba, classes, Xt, yt),
                           "handwritten": _evaluate(ensemble.predict_proba, classes, Xh, yh)}

    best = max(results, key=score)
    model, model_classes = {"tfidf_logreg": (lr_model, lr_classes), "fasttext_gpu": (ft, classes),
                            "ensemble": (ensemble, classes)}[best]

    # full pipeline = selected model + entity rules (what the assistant really runs)
    pipe_pred = [apply_entity_rules(model_classes[int(np.argmax(p))], q, extract_entities(q))
                 for q, p in zip(Xh, model.predict_proba(Xh))]
    pipeline_acc = float(np.mean([p == t for p, t in zip(pipe_pred, yh)]))
    pipeline_errors = [(q, t, p) for q, t, p in zip(Xh, yh, pipe_pred) if p != t]

    lang_model = Pipeline([("bow", CountVectorizer(preprocessor=normalize, analyzer="char_wb", ngram_range=(1, 3))),
                           ("nb", MultinomialNB(alpha=0.5))]).fit(X, langs)
    lang_handwritten = ["fr" if any(c in q for c in "éèàçù") or re.search(r"\b(le|la|les|est|qui|quel|mon|tu|moi)\b",
                                                                           q.lower()) else "en" for q in Xh]
    lang_acc = float(np.mean(lang_model.predict(Xh) == np.array(lang_handwritten)))

    out = resolve_path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    artifact = {"format": "aegis-nlu/1", "intent_model": model, "intent_model_name": best, "classes": model_classes,
                "lang_model": lang_model, "threshold": 0.45, "trained_at": time.strftime("%Y-%m-%d %H:%M:%S")}
    joblib.dump(artifact, out / "nlu.joblib")
    card = {"name": "AEGIS assistant language understanding", "selected_model": best,
            "selection_rule": "highest macro-F1 on hand-written questions (then on unseen templates)",
            "corpus": {"train_sentences": len(X), "template_holdout_sentences": len(Xt),
                       "handwritten_questions": len(Xh), "intents": classes, "languages": ["en", "fr"]},
            "results": {k: {kk: (vv if kk not in ("template_holdout", "handwritten") else
                                 {m: v for m, v in vv.items() if m != "errors"})
                            for kk, vv in r.items()} for k, r in results.items()},
            "errors_on_handwritten": [list(e) for e in results[best]["handwritten"]["errors"]],
            "pipeline_with_entity_rules": {"handwritten_accuracy": round(pipeline_acc, 4),
                                           "errors": [list(e) for e in pipeline_errors]},
            "language_id_accuracy_handwritten": round(lang_acc, 4),
            "trained_on": "this PC", "train_total_s": round(time.time() - t_start, 1)}
    (out / "model_card.json").write_text(json.dumps(card, indent=2, ensure_ascii=False), encoding="utf-8")
    return card


# --------------------------------------------------------------------------------------------- runtime
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(r"\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b", re.I)
_ALERT = re.compile(r"(?:#\s*(\d{1,7})\b)|(?:\b(?:alert|alerte|incident|n[o°º]|number|numero|num)\s*#?\s*(\d{1,7})\b)", re.I)
_DUR = re.compile(r"\b(\d{1,4})\s*(min|minute|minutes|h|heure|heures|hour|hours|jour|jours|day|days)\b", re.I)


_REPORT_WORDS = re.compile(r"\b(report|rapport|write[- ]?up|document)\b", re.I)
_IP_OVERRIDABLE = {"summary", "latest_alert", "top_attackers", "greeting", "smalltalk", "help", "knowledge"}


def apply_entity_rules(intent: str, text: str, ents: dict[str, Any]) -> str:
    """Rules on top of the model: an explicit alert number or IP address is a very strong signal."""
    if "alert_id" in ents and intent not in ("explain_alert", "incident_report"):
        return "incident_report" if _REPORT_WORDS.search(text) else "explain_alert"
    if "ip" in ents and intent in _IP_OVERRIDABLE:
        return "investigate_ip"
    return intent


@dataclass
class Parsed:
    intent: str
    confidence: float
    lang: str
    entities: dict[str, Any] = field(default_factory=dict)
    alternatives: list[tuple[str, float]] = field(default_factory=list)


def extract_entities(text: str) -> dict[str, Any]:
    import ipaddress
    ents: dict[str, Any] = {}
    for cand in _IPV4.findall(text) + _IPV6.findall(text):
        try:
            ents["ip"] = str(ipaddress.ip_address(cand))
            break
        except ValueError:
            continue
    m = _ALERT.search(text)
    if m:
        ents["alert_id"] = int(m.group(1) or m.group(2))
    else:
        nums = [int(n) for n in re.findall(r"\b\d{1,7}\b", _IPV4.sub(" ", text))]
        if len(nums) == 1 and not _DUR.search(text):
            ents["number"] = nums[0]
    d = _DUR.search(text)
    if d:
        v, unit = int(d.group(1)), d.group(2).lower()
        ents["minutes"] = v * (60 if unit[0] == "h" else 1440 if unit[0] in "jd" else 1)
    else:
        low = normalize(text)
        if re.search(r"\b(hour|heure)\b", low):
            ents["minutes"] = 60
        elif re.search(r"\b(today|day|journee|aujourd'hui|aujourdhui)\b", low):
            ents["minutes"] = 1440
    return ents


class LocalNLU:
    """Loads models/assistant/nlu.joblib and parses analyst messages."""

    def __init__(self, path: str | Path | None = None) -> None:
        import joblib
        p = resolve_path(path or f"{MODEL_DIR}/nlu.joblib")
        art = joblib.load(p)
        self.model = art["intent_model"]
        self.classes = list(art["classes"])
        self.lang_model = art["lang_model"]
        self.threshold = float(art.get("threshold", 0.45))
        self.name = art.get("intent_model_name", "?")

    @classmethod
    def load_or_none(cls, path: str | Path | None = None) -> "LocalNLU | None":
        try:
            return cls(path)
        except FileNotFoundError:
            return None                                   # not trained yet: the rules answer alone
        except Exception as exc:  # noqa: BLE001
            import logging
            logging.getLogger("aegis.soc.assistant.nlu").warning("could not load the local NLU model: %s", exc)
            return None

    def parse(self, text: str) -> Parsed:
        proba = self.model.predict_proba([text])[0]
        order = np.argsort(-proba)
        lang = str(self.lang_model.predict([text])[0])
        ents = extract_entities(text)
        intent, conf = str(self.classes[int(order[0])]), float(proba[order[0]])
        if "number" in ents and intent in ("explain_alert", "incident_report"):
            ents.setdefault("alert_id", ents["number"])
        ruled = apply_entity_rules(intent, text, ents)
        if ruled != intent:
            intent, conf = ruled, max(conf, 0.9)
        return Parsed(intent=intent, confidence=round(conf, 4), lang=lang, entities=ents,
                      alternatives=[(str(self.classes[int(i)]), round(float(proba[i]), 4)) for i in order[1:3]])


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys
    ap = argparse.ArgumentParser(description="Train / try the assistant's local language understanding")
    ap.add_argument("command", choices=["train", "try"])
    ap.add_argument("text", nargs="*")
    args = ap.parse_args(argv)
    if args.command == "train":
        card = train()
        print(json.dumps({k: card[k] for k in ("selected_model", "corpus", "results",
                                                "language_id_accuracy_handwritten", "train_total_s")},
                         indent=2, ensure_ascii=False))
        print("errors on hand-written questions:", card["errors_on_handwritten"])
        return 0
    nlu = LocalNLU()
    p = nlu.parse(" ".join(args.text))
    print(p)
    return 0 if p else 1


if __name__ == "__main__":
    # Re-enter through the real module name: objects pickled from "__main__" (e.g. the text
    # normaliser of the TF-IDF pipeline) could not be found by another process loading the model.
    import sys

    from aegis.soc.assistant.nlu import main as _main
    sys.exit(_main())
