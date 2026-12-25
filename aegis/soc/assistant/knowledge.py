"""Bilingual (English / French) knowledge base of the SOC assistant.

Two kinds of topics:

* **Attack labels** - every label of :data:`aegis.core.taxonomy.ATTACK_INFO` (which
  includes ``port_scan`` and ``anomaly``): how the attack works, its impact, how it
  shows up in AEGIS (features, signatures), how AEGIS detects it (signatures /
  supervised ML / anomaly detector / honeyports), how the IPS responds (computed from
  the LIVE playbook configuration ``prevention.playbooks``), how to fix the
  application, and the MITRE ATT&CK / OWASP / CWE references.
* **Concept notes** - IDS vs IPS, signature vs anomaly detection, supervised vs
  unsupervised learning, false positives / negatives, precision / recall / F1 / FPR,
  zero-day, alert fatigue, SOC tiers, why accuracy is not enough, prompt injection ...

The entries are rendered as markdown by :func:`render_topic` for the local assistant
(:func:`topic_entry` returns the same content as JSON for the read-only tools).
"""
from __future__ import annotations

import re
from typing import Any

from aegis.config import DEFAULTS
from aegis.core.taxonomy import ATTACK_INFO, MITRE_TECHNIQUES, info
from aegis.soc.assistant.base import colon, fmt_duration, fold, tr

# ===================================================================== attack entries
# Per label and language: how (mechanism), impact, indicators (list), detection, remediation (list).
ATTACK_KB: dict[str, dict[str, dict[str, Any]]] = {
    "benign": {
        "en": {
            "how": "Normal activity of legitimate users and bots: browsing the shop, searching, logging in "
                   "with the right password, monitoring probes.",
            "impact": "None. The challenge is to leave it alone: every benign request flagged as an attack is "
                      "a false positive (wasted analyst time and, in IPS mode, a legitimate user blocked).",
            "indicators": ["Payload features close to the benign baseline (few special characters, no SQL or "
                           "HTML keywords).",
                           "Moderate request rate, regular navigation, successful logins."],
            "detection": "The supervised model answers `benign`, no signature matches and the anomaly score "
                         "stays below its threshold.",
            "remediation": ["Nothing to fix. If benign traffic is flagged, mark the alert as a false positive "
                            "and use it to tune thresholds or enrich the training data."],
        },
        "fr": {
            "how": "Activité normale des utilisateurs et robots légitimes : navigation dans la boutique, "
                   "recherches, connexions avec le bon mot de passe, sondes de supervision.",
            "impact": "Aucun. Le défi est de ne pas y toucher : chaque requête légitime signalée comme attaque "
                      "est un faux positif (temps d'analyste perdu et, en mode IPS, un utilisateur légitime bloqué).",
            "indicators": ["Variables de contenu proches de la référence légitime (peu de caractères spéciaux, "
                           "pas de mots-clés SQL ou HTML).",
                           "Débit modéré, navigation régulière, connexions réussies."],
            "detection": "Le modèle supervisé répond `benign`, aucune signature ne correspond et le score "
                         "d'anomalie reste sous son seuil.",
            "remediation": ["Rien à corriger. Si du trafic légitime est signalé, marquez l'alerte comme faux "
                            "positif et servez-vous-en pour ajuster les seuils ou enrichir les données "
                            "d'entraînement."],
        },
    },
    "sqli": {
        "en": {
            "how": "The application builds a SQL query by concatenating user input. Input such as "
                   "`' OR '1'='1` or `' UNION SELECT username,password FROM users--` changes the structure "
                   "of the query: the attacker can bypass a login, dump tables (UNION-based), extract data "
                   "bit by bit (boolean or time-based blind injection with `SLEEP()`) or modify data with "
                   "stacked queries.",
            "impact": "Theft of the database (password hashes, personal data), authentication bypass, data "
                      "tampering or deletion; on some databases, command execution on the server.",
            "indicators": ["Payload features: `n_quotes`, `n_comment_tokens` (`--`, `/*`, `#`), "
                           "`n_sql_keywords`, `sql_tautology`, `n_parens`, a high `special_ratio`.",
                           "Signatures SIG-1001 to SIG-1006 (UNION SELECT, tautology, quote + comment, stacked "
                           "query, time-based, schema enumeration).",
                           "Scanner User-Agent such as sqlmap (SIG-3001) and many similar requests on the same "
                           "parameter."],
            "detection": "Signatures catch textbook payloads. The supervised HTTP model also recognises "
                         "obfuscated variants (`UNION/**/SELECT`, MySQL `/*!50000UNION*/`, URL or double "
                         "encoding) because features are computed after decoding and comment normalisation.",
            "remediation": ["Use parameterised queries (prepared statements) everywhere; never build SQL by "
                            "string concatenation.",
                            "Validate identifiers that cannot be parameterised (column names of an ORDER BY) "
                            "against an allow-list.",
                            "Give the application a least-privilege database account (no DROP, no access to "
                            "other schemas).",
                            "Return generic error messages (never SQL errors) and keep a WAF as defence in "
                            "depth."],
        },
        "fr": {
            "how": "L'application construit une requête SQL en concaténant l'entrée de l'utilisateur. Une "
                   "entrée comme `' OR '1'='1` ou `' UNION SELECT username,password FROM users--` modifie la "
                   "structure de la requête : l'attaquant peut contourner l'authentification, extraire des "
                   "tables (UNION), récupérer les données bit par bit (injection aveugle booléenne ou "
                   "temporelle avec `SLEEP()`) ou modifier les données avec des requêtes empilées.",
            "impact": "Vol de la base de données (empreintes de mots de passe, données personnelles), "
                      "contournement de l'authentification, altération ou suppression de données ; sur certains "
                      "SGBD, exécution de commandes sur le serveur.",
            "indicators": ["Variables de contenu : `n_quotes`, `n_comment_tokens` (`--`, `/*`, `#`), "
                           "`n_sql_keywords`, `sql_tautology`, `n_parens`, un `special_ratio` élevé.",
                           "Signatures SIG-1001 à SIG-1006 (UNION SELECT, tautologie, apostrophe + commentaire, "
                           "requête empilée, injection temporelle, énumération du schéma).",
                           "User-Agent d'outil comme sqlmap (SIG-3001) et nombreuses requêtes similaires sur le "
                           "même paramètre."],
            "detection": "Les signatures repèrent les charges classiques. Le modèle HTTP supervisé reconnaît "
                         "aussi les variantes obfusquées (`UNION/**/SELECT`, `/*!50000UNION*/` de MySQL, encodage "
                         "URL simple ou double) car les variables sont calculées après décodage et normalisation "
                         "des commentaires.",
            "remediation": ["Utiliser partout des requêtes paramétrées (requêtes préparées) ; ne jamais "
                            "construire le SQL par concaténation.",
                            "Valider par liste blanche les identifiants non paramétrables (noms de colonnes d'un "
                            "ORDER BY).",
                            "Donner à l'application un compte de base de données au moindre privilège (pas de "
                            "DROP, pas d'accès aux autres schémas).",
                            "Renvoyer des messages d'erreur génériques (jamais d'erreur SQL) et garder un WAF en "
                            "défense en profondeur."],
        },
    },
    "xss": {
        "en": {
            "how": "The application inserts user input into an HTML page without encoding it. A payload such "
                   "as `<script>...</script>` or `<img src=x onerror=...>` then runs as JavaScript in the "
                   "victim's browser, with the site's privileges. It can be reflected (crafted link), stored "
                   "(saved in a review or comment) or DOM-based.",
            "impact": "Session hijacking (cookie theft when cookies are not HttpOnly), actions performed on "
                      "behalf of the victim, fake login forms (phishing), defacement, keylogging.",
            "indicators": ["Payload features: `n_angle_brackets`, `n_html_tags`, `n_xss_keywords` (`<script`, "
                           "`onerror=`, `javascript:`, `document.cookie`, `alert(`), `n_parens`.",
                           "Signatures SIG-2001 to SIG-2004 (script tag, event handler, javascript: URI, cookie "
                           "theft).",
                           "Encoded variants: HTML entities (`&lt;script&gt;`), mixed case, SVG or event-handler "
                           "tricks."],
            "detection": "Signatures catch the classic patterns; the supervised model generalises to encoded or "
                         "obfuscated variants because the payload is URL-decoded and HTML-unescaped before the "
                         "features are computed.",
            "remediation": ["Encode output according to its context (HTML body, attribute, JavaScript, URL); "
                            "rely on the template engine's auto-escaping.",
                            "Deploy a strict Content-Security-Policy (no inline scripts, nonces or hashes).",
                            "Set cookies with HttpOnly, Secure and SameSite.",
                            "Sanitise user-supplied rich HTML with a vetted library (e.g. DOMPurify, bleach) and "
                            "validate input."],
        },
        "fr": {
            "how": "L'application insère l'entrée de l'utilisateur dans une page HTML sans l'encoder. Une "
                   "charge comme `<script>...</script>` ou `<img src=x onerror=...>` s'exécute alors en "
                   "JavaScript dans le navigateur de la victime, avec les privilèges du site. Elle peut être "
                   "réfléchie (lien piégé), stockée (avis, commentaire) ou basée sur le DOM.",
            "impact": "Vol de session (cookie dérobé s'il n'est pas HttpOnly), actions effectuées au nom de la "
                      "victime, faux formulaires de connexion (hameçonnage), défiguration, enregistrement des "
                      "frappes.",
            "indicators": ["Variables de contenu : `n_angle_brackets`, `n_html_tags`, `n_xss_keywords` "
                           "(`<script`, `onerror=`, `javascript:`, `document.cookie`, `alert(`), `n_parens`.",
                           "Signatures SIG-2001 à SIG-2004 (balise script, gestionnaire d'événement, URI "
                           "javascript:, vol de cookie).",
                           "Variantes encodées : entités HTML (`&lt;script&gt;`), casse mélangée, astuces SVG ou "
                           "gestionnaires d'événements."],
            "detection": "Les signatures repèrent les motifs classiques ; le modèle supervisé généralise aux "
                         "variantes encodées ou obfusquées car la charge est décodée (URL) et désencodée "
                         "(entités HTML) avant le calcul des variables.",
            "remediation": ["Encoder les sorties selon leur contexte (corps HTML, attribut, JavaScript, URL) ; "
                            "s'appuyer sur l'échappement automatique du moteur de templates.",
                            "Déployer une Content-Security-Policy stricte (pas de script inline, nonces ou "
                            "empreintes).",
                            "Positionner les attributs HttpOnly, Secure et SameSite sur les cookies.",
                            "Nettoyer le HTML riche fourni par les utilisateurs avec une bibliothèque éprouvée "
                            "(DOMPurify, bleach) et valider les entrées."],
        },
    },
    "brute_force": {
        "en": {
            "how": "An attacker tries many passwords against one or a few accounts (often `admin`) through the "
                   "login form, using wordlists of common passwords, until one works. Each request looks like "
                   "a normal login attempt.",
            "impact": "Account takeover (critical for administrator accounts) and lockouts of legitimate users.",
            "indicators": ["Behaviour features over 60 s: high `w60_login_attempts` and `w60_login_failures`, "
                           "`w60_fail_ratio` close to 1, few `w60_distinct_usernames` (1-2).",
                           "Very regular timing (low `w60_std_iat`) and a burst of POST /login (`is_login`, high "
                           "`w10_req_count`)."],
            "detection": "Invisible to signatures (no malicious payload). The supervised model learns the "
                         "behaviour windows; the anomaly detector can flag unusual login rates.",
            "remediation": ["Multi-factor authentication (MFA), at least for privileged accounts.",
                            "Rate limiting and progressive delays per account and per IP; short temporary "
                            "lockouts (careful: lockouts can be abused for denial of service).",
                            "Breached-password checks and a strong password policy; CAPTCHA after several "
                            "failures.",
                            "Identical error messages for unknown user and wrong password; alert on bursts of "
                            "failures."],
        },
        "fr": {
            "how": "L'attaquant essaie de nombreux mots de passe sur un ou quelques comptes (souvent `admin`) via "
                   "le formulaire de connexion, à partir de listes de mots de passe courants, jusqu'à trouver le "
                   "bon. Chaque requête ressemble à une tentative de connexion normale.",
            "impact": "Prise de contrôle de compte (critique pour un compte administrateur) et blocage des "
                      "utilisateurs légitimes.",
            "indicators": ["Variables de comportement sur 60 s : `w60_login_attempts` et `w60_login_failures` "
                           "élevés, `w60_fail_ratio` proche de 1, peu de `w60_distinct_usernames` (1 ou 2).",
                           "Rythme très régulier (`w60_std_iat` faible) et rafale de POST /login (`is_login`, "
                           "`w10_req_count` élevé)."],
            "detection": "Invisible pour les signatures (aucune charge malveillante). Le modèle supervisé "
                         "apprend les fenêtres de comportement ; le détecteur d'anomalies peut signaler un rythme "
                         "de connexion inhabituel.",
            "remediation": ["Authentification multifacteur (MFA), au minimum pour les comptes à privilèges.",
                            "Limitation de débit et délais progressifs par compte et par IP ; verrouillages "
                            "temporaires courts (attention : un verrouillage peut être détourné en déni de "
                            "service).",
                            "Vérification des mots de passe ayant fuité et politique de mots de passe robuste ; "
                            "CAPTCHA après plusieurs échecs.",
                            "Message d'erreur identique pour un utilisateur inconnu ou un mauvais mot de passe ; "
                            "alerte sur les rafales d'échecs."],
        },
    },
    "credential_stuffing": {
        "en": {
            "how": "Username/password pairs leaked from other sites are replayed against the login form, each "
                   "pair tried once, often spread over many IPs to stay under per-IP thresholds. It works "
                   "because people reuse passwords.",
            "impact": "Account takeover at scale, fraud with stored payment data, exposure of personal data.",
            "indicators": ["Many distinct usernames per source (`w60_distinct_usernames` high) with about one "
                           "attempt each.",
                           "High failure ratio with occasional successes; several sources showing the same "
                           "pattern at the same time (a campaign)."],
            "detection": "Behaviour-based: the supervised model looks at the 60 s windows (attempts, failures, "
                         "distinct usernames). Signatures are blind. In the SOC, several IPs with "
                         "credential_stuffing alerts at once reveal the distributed campaign.",
            "remediation": ["Multi-factor authentication.",
                            "Check passwords against breach corpora at login and registration (e.g. the Have I "
                            "Been Pwned k-anonymity API).",
                            "Rate limits per account and globally, not only per IP; bot detection and device "
                            "fingerprinting.",
                            "Notify users of new-device logins and encourage password managers."],
        },
        "fr": {
            "how": "Des couples identifiant/mot de passe ayant fuité d'autres sites sont rejoués sur le "
                   "formulaire de connexion, chacun une seule fois, souvent répartis sur de nombreuses IP pour "
                   "rester sous les seuils par IP. Cela fonctionne parce que les gens réutilisent leurs mots de "
                   "passe.",
            "impact": "Prise de contrôle de comptes à grande échelle, fraude avec les moyens de paiement "
                      "enregistrés, exposition de données personnelles.",
            "indicators": ["Beaucoup d'identifiants distincts par source (`w60_distinct_usernames` élevé), "
                           "environ une tentative chacun.",
                           "Fort taux d'échec avec quelques succès ; plusieurs sources au même comportement au "
                           "même moment (campagne)."],
            "detection": "Basée sur le comportement : le modèle supervisé observe les fenêtres de 60 s "
                         "(tentatives, échecs, identifiants distincts). Les signatures sont aveugles. Dans le SOC, "
                         "plusieurs IP en alerte credential_stuffing simultanément révèlent la campagne "
                         "distribuée.",
            "remediation": ["Authentification multifacteur.",
                            "Vérifier les mots de passe contre les bases de fuites à la connexion et à "
                            "l'inscription (par ex. l'API k-anonymat de Have I Been Pwned).",
                            "Limiter le débit par compte et globalement, pas seulement par IP ; détection de "
                            "robots et empreinte d'appareil.",
                            "Prévenir les utilisateurs des connexions depuis un nouvel appareil et encourager les "
                            "gestionnaires de mots de passe."],
        },
    },
    "dos": {
        "en": {
            "how": "One source floods the application with requests (HTTP flood) or with expensive requests "
                   "(searches, logins that hash passwords) to exhaust CPU, memory, connections or worker "
                   "threads. This is an application-layer (layer 7) denial of service.",
            "impact": "The shop becomes slow or unavailable for legitimate users; a flood can also hide other "
                      "attacks in the noise.",
            "indicators": ["Very high `w10_req_count` / `w60_req_count`, tiny `w10_mean_iat`, very regular "
                           "timing (low `w60_std_iat`).",
                           "Few distinct paths repeated, rising error ratio when the server saturates."],
            "detection": "The supervised model recognises flood behaviour from the sliding windows; signatures "
                         "cannot see it; the anomaly detector flags unusual rates.",
            "remediation": ["Rate limiting at the reverse proxy / API gateway and connection limits per client.",
                            "A CDN or WAF with DDoS protection in front of the application; caching of expensive "
                            "pages.",
                            "Timeouts, pagination and cheap error paths so that a single request cannot be "
                            "expensive.",
                            "Autoscaling and capacity planning; for volumetric attacks, upstream filtering by the "
                            "provider."],
        },
        "fr": {
            "how": "Une source inonde l'application de requêtes (flood HTTP) ou de requêtes coûteuses "
                   "(recherches, connexions qui hachent des mots de passe) pour épuiser le processeur, la "
                   "mémoire, les connexions ou les threads. C'est un déni de service applicatif (couche 7).",
            "impact": "La boutique devient lente ou indisponible pour les utilisateurs légitimes ; l'inondation "
                      "peut aussi masquer d'autres attaques dans le bruit.",
            "indicators": ["`w10_req_count` / `w60_req_count` très élevés, `w10_mean_iat` minuscule, rythme très "
                           "régulier (`w60_std_iat` faible).",
                           "Peu de chemins distincts répétés, taux d'erreur en hausse quand le serveur sature."],
            "detection": "Le modèle supervisé reconnaît le comportement d'inondation grâce aux fenêtres "
                         "glissantes ; les signatures ne le voient pas ; le détecteur d'anomalies signale les "
                         "débits inhabituels.",
            "remediation": ["Limitation de débit au reverse proxy / passerelle d'API et limite de connexions par "
                            "client.",
                            "CDN ou WAF avec protection anti-DDoS devant l'application ; mise en cache des pages "
                            "coûteuses.",
                            "Délais d'expiration, pagination et chemins d'erreur peu coûteux pour qu'une requête "
                            "ne puisse pas être chère.",
                            "Mise à l'échelle automatique et dimensionnement ; pour les attaques volumétriques, "
                            "filtrage en amont par le fournisseur."],
        },
    },
    "ddos": {
        "en": {
            "how": "Many machines (a botnet; 127.200.x.x in the lab) flood the target at the same time. Each "
                   "source may stay under per-IP limits, so blocking IPs one by one is not enough.",
            "impact": "Service outage, saturated links or servers, collateral damage for neighbours sharing the "
                      "infrastructure.",
            "indicators": ["Network-plane flow features (CICFlowMeter): very high packets/s and bytes/s, many "
                           "short flows, many sources towards one destination port, SYN-heavy flows.",
                           "Simultaneous alerts from many source IPs with the same label."],
            "detection": "The network-plane supervised model trained on CIC-IDS2017 / CSE-CIC-IDS2018 flows "
                         "classifies DDoS flows; the anomaly model flags unusual volumes.",
            "remediation": ["Anycast CDN / DDoS scrubbing service and upstream filtering with the ISP.",
                            "SYN cookies, connection and rate limits, aggregate (not only per-IP) thresholds.",
                            "Autoscaling, caching and graceful degradation; reduce the exposed attack surface."],
        },
        "fr": {
            "how": "De nombreuses machines (un botnet ; 127.200.x.x dans le labo) inondent la cible en même "
                   "temps. Chaque source peut rester sous les limites par IP : bloquer les IP une à une ne "
                   "suffit pas.",
            "impact": "Interruption du service, liens ou serveurs saturés, dommages collatéraux pour les voisins "
                      "partageant l'infrastructure.",
            "indicators": ["Variables de flux du plan réseau (CICFlowMeter) : paquets/s et octets/s très élevés, "
                           "nombreux flux courts, nombreuses sources vers un même port, flux riches en SYN.",
                           "Alertes simultanées de nombreuses IP sources avec le même label."],
            "detection": "Le modèle supervisé du plan réseau, entraîné sur les flux CIC-IDS2017 / "
                         "CSE-CIC-IDS2018, classe les flux DDoS ; le modèle d'anomalies signale les volumes "
                         "inhabituels.",
            "remediation": ["CDN anycast / service de nettoyage anti-DDoS et filtrage en amont avec le FAI.",
                            "SYN cookies, limites de connexions et de débit, seuils agrégés (pas seulement par "
                            "IP).",
                            "Mise à l'échelle automatique, cache et dégradation maîtrisée ; réduire la surface "
                            "d'attaque exposée."],
        },
    },
    "recon": {
        "en": {
            "how": "Automated forced browsing with wordlists (gobuster, dirbuster, ffuf) and vulnerability "
                   "scanners (nikto, nuclei) looking for hidden admin panels, backups (`backup.zip`), "
                   "configuration files (`.env`, `.git/`) and known vulnerable paths.",
            "impact": "Usually a precursor of a real attack; direct information disclosure if sensitive files "
                      "are reachable.",
            "indicators": ["Many 404s and 4xx (`w60_404_count`, `w60_4xx_count`, `w60_error_ratio`) and many "
                           "`w60_distinct_paths` in a short time.",
                           "Scanner User-Agent (SIG-3001) and probes of sensitive paths (SIG-3002)."],
            "detection": "Signatures recognise tool User-Agents and sensitive paths; the supervised model "
                         "recognises the behaviour (bursts of 404s on many paths), even with a browser "
                         "User-Agent.",
            "remediation": ["Never deploy `.git`, `.env`, backups or debug pages in the web root; deny by "
                            "default.",
                            "Protect admin interfaces (authentication, IP allow-list, VPN).",
                            "Return uniform 404s, rate-limit error responses and keep software patched.",
                            "Use honeytokens / decoy paths to detect enumeration early."],
        },
        "fr": {
            "how": "Navigation forcée automatisée avec des listes de mots (gobuster, dirbuster, ffuf) et "
                   "scanners de vulnérabilités (nikto, nuclei) à la recherche de panneaux d'administration "
                   "cachés, de sauvegardes (`backup.zip`), de fichiers de configuration (`.env`, `.git/`) et de "
                   "chemins vulnérables connus.",
            "impact": "Généralement le prélude d'une vraie attaque ; fuite d'informations directe si des "
                      "fichiers sensibles sont accessibles.",
            "indicators": ["Beaucoup de 404 et de 4xx (`w60_404_count`, `w60_4xx_count`, `w60_error_ratio`) et "
                           "de nombreux `w60_distinct_paths` en peu de temps.",
                           "User-Agent de scanner (SIG-3001) et sondes de chemins sensibles (SIG-3002)."],
            "detection": "Les signatures reconnaissent les User-Agents d'outils et les chemins sensibles ; le "
                         "modèle supervisé reconnaît le comportement (rafales de 404 sur de nombreux chemins), "
                         "même avec un User-Agent de navigateur.",
            "remediation": ["Ne jamais déployer `.git`, `.env`, sauvegardes ou pages de debug dans la racine "
                            "web ; refuser par défaut.",
                            "Protéger les interfaces d'administration (authentification, liste blanche d'IP, "
                            "VPN).",
                            "Renvoyer des 404 uniformes, limiter le débit des réponses en erreur et maintenir les "
                            "logiciels à jour.",
                            "Utiliser des honeytokens / chemins leurres pour détecter tôt l'énumération."],
        },
    },
    "port_scan": {
        "en": {
            "how": "The attacker connects to many TCP ports to discover which services are exposed (e.g. nmap "
                   "connect or SYN scans). AEGIS exposes decoy honeyports (2121, 2222, 2323, 4444, 5901, 6380, "
                   "9201, 27018): no legitimate client ever contacts them, so any connection is suspicious.",
            "impact": "Reconnaissance: it maps the attack surface before exploitation.",
            "indicators": ["Connections to decoy ports (`decoy_ports_60s` in the alert details); 3 or more "
                           "distinct decoy ports within 60 s raise the severity to high.",
                           "At flow level: many destination ports from one source, very short flows, resets."],
            "detection": "A deception sensor (honeyports), not ML: near-zero false positives because nobody "
                         "should touch a decoy. The network-plane model can also classify scans from flows.",
            "remediation": ["Expose only the services you need; default-deny firewall rules.",
                            "Network segmentation and filtering of internal scans.",
                            "Keep exposed services patched and monitored."],
        },
        "fr": {
            "how": "L'attaquant se connecte à de nombreux ports TCP pour découvrir les services exposés (scans "
                   "connect ou SYN de nmap, par ex.). AEGIS expose des ports leurres, les honeyports (2121, "
                   "2222, 2323, 4444, 5901, 6380, 9201, 27018) : aucun client légitime ne les contacte, donc "
                   "toute connexion est suspecte.",
            "impact": "Reconnaissance : cartographie de la surface d'attaque avant l'exploitation.",
            "indicators": ["Connexions vers des ports leurres (`decoy_ports_60s` dans les détails de l'alerte) ; "
                           "3 ports leurres distincts ou plus en 60 s font passer la gravité à élevée.",
                           "Au niveau flux : nombreux ports de destination depuis une source, flux très courts, "
                           "réinitialisations."],
            "detection": "Un capteur de leurre (honeyports), pas du ML : quasiment aucun faux positif puisque "
                         "personne ne devrait toucher un leurre. Le modèle du plan réseau peut aussi classer les "
                         "scans à partir des flux.",
            "remediation": ["N'exposer que les services nécessaires ; règles de pare-feu en refus par défaut.",
                            "Segmentation réseau et filtrage des scans internes.",
                            "Maintenir à jour et surveiller les services exposés."],
        },
    },
    "path_traversal": {
        "en": {
            "how": "`../` sequences (or encoded variants such as `%2e%2e%2f`, `..%252f`) in a file parameter "
                   "escape the web root to read arbitrary files: `/etc/passwd`, `C:\\Windows\\win.ini`, "
                   "configuration files with secrets.",
            "impact": "Disclosure of sensitive files, source code and credentials; sometimes file writes leading "
                      "to code execution.",
            "indicators": ["Payload features: `n_dots`, `n_slashes`, `pct_encoded`, `double_encoded`, unusual "
                           "path depth.",
                           "System file names inside parameters."],
            "detection": "In AEGIS this family is a deliberate zero-day: no signature and never shown to the "
                         "supervised model. It is expected to be caught by the anomaly detector (label "
                         "`anomaly`).",
            "remediation": ["Never build file paths from user input: map identifiers to files on the server "
                            "side (allow-list).",
                            "Canonicalise the path and check that it stays inside the base directory.",
                            "Run the application with least privilege (chroot / container, read-only file "
                            "system)."],
        },
        "fr": {
            "how": "Des séquences `../` (ou leurs variantes encodées `%2e%2e%2f`, `..%252f`) dans un paramètre "
                   "de fichier sortent de la racine web pour lire des fichiers arbitraires : `/etc/passwd`, "
                   "`C:\\Windows\\win.ini`, fichiers de configuration contenant des secrets.",
            "impact": "Divulgation de fichiers sensibles, de code source et d'identifiants ; parfois écriture de "
                      "fichiers menant à l'exécution de code.",
            "indicators": ["Variables de contenu : `n_dots`, `n_slashes`, `pct_encoded`, `double_encoded`, "
                           "profondeur de chemin inhabituelle.",
                           "Noms de fichiers système dans les paramètres."],
            "detection": "Dans AEGIS, cette famille est un zero-day volontaire : aucune signature et jamais "
                         "montrée au modèle supervisé. Elle doit être repérée par le détecteur d'anomalies (label "
                         "`anomaly`).",
            "remediation": ["Ne jamais construire un chemin de fichier à partir de l'entrée utilisateur : "
                            "associer des identifiants à des fichiers côté serveur (liste blanche).",
                            "Canonicaliser le chemin et vérifier qu'il reste dans le répertoire de base.",
                            "Exécuter l'application au moindre privilège (chroot / conteneur, système de fichiers "
                            "en lecture seule)."],
        },
    },
    "cmd_injection": {
        "en": {
            "how": "User input reaches a shell command (e.g. a 'ping this host' feature built with "
                   "`os.system`). Shell metacharacters (`;`, `|`, `&&`, `$()`, backticks) append the attacker's "
                   "own commands, which run with the application's privileges.",
            "impact": "Remote code execution: full server compromise, data theft, pivoting into the internal "
                      "network.",
            "indicators": ["Payload features: `n_shell_chars` (pipe, ampersand, dollar, backtick), "
                           "`n_semicolons`, `n_parens`, high `special_ratio`.",
                           "Command names (`cat`, `whoami`, `id`, `curl`) inside parameters."],
            "detection": "Another deliberate zero-day family in AEGIS (no signature, not in the training set): "
                         "the anomaly detector is the expected line of defence.",
            "remediation": ["Avoid the shell: use library functions instead of system commands.",
                            "If a command is unavoidable, pass an argument list without a shell "
                            "(`subprocess.run([...], shell=False)`) and validate inputs against a strict "
                            "allow-list.",
                            "Least privilege and sandboxing for the application account."],
        },
        "fr": {
            "how": "L'entrée utilisateur atteint une commande shell (par ex. une fonction « pinger cet hôte » "
                   "écrite avec `os.system`). Les métacaractères shell (`;`, `|`, `&&`, `$()`, accents graves) "
                   "ajoutent les commandes de l'attaquant, exécutées avec les privilèges de l'application.",
            "impact": "Exécution de code à distance : compromission complète du serveur, vol de données, rebond "
                      "vers le réseau interne.",
            "indicators": ["Variables de contenu : `n_shell_chars` (barre verticale, esperluette, dollar, accent "
                           "grave), `n_semicolons`, `n_parens`, `special_ratio` élevé.",
                           "Noms de commandes (`cat`, `whoami`, `id`, `curl`) dans les paramètres."],
            "detection": "Autre famille zero-day volontaire dans AEGIS (pas de signature, absente de "
                         "l'entraînement) : le détecteur d'anomalies est la ligne de défense attendue.",
            "remediation": ["Éviter le shell : utiliser des fonctions de bibliothèque plutôt que des commandes "
                            "système.",
                            "Si une commande est indispensable, passer une liste d'arguments sans shell "
                            "(`subprocess.run([...], shell=False)`) et valider les entrées par une liste blanche "
                            "stricte.",
                            "Moindre privilège et bac à sable pour le compte de l'application."],
        },
    },
    "web_attack": {
        "en": {
            "how": "Web attacks (SQL injection, XSS, web brute force) observed at network level in the CIC "
                   "datasets. The flow model only sees sizes, counts and timings of packets, not the HTTP "
                   "payload.",
            "impact": "Same as the underlying web attack (data theft, account takeover ...).",
            "indicators": ["Flow features: many short flows to port 80/443 from one source, unusual "
                           "forward/backward byte ratios, regular timing."],
            "detection": "Network-plane supervised model (CIC-IDS2017 / CSE-CIC-IDS2018). Coarse by nature: "
                         "correlate with HTTP-plane alerts, which see the actual payload.",
            "remediation": ["Fix the underlying vulnerability (see sqli, xss, brute_force).",
                            "Put a WAF in front of the application and keep HTTP-level inspection (the AEGIS "
                            "gateway) in place."],
        },
        "fr": {
            "how": "Attaques web (injection SQL, XSS, force brute web) observées au niveau réseau dans les jeux "
                   "CIC. Le modèle de flux ne voit que des tailles, des comptes et des durées de paquets, pas "
                   "le contenu HTTP.",
            "impact": "Celui de l'attaque web sous-jacente (vol de données, prise de contrôle de comptes ...).",
            "indicators": ["Variables de flux : nombreux flux courts vers le port 80/443 depuis une source, "
                           "ratios d'octets aller/retour inhabituels, rythme régulier."],
            "detection": "Modèle supervisé du plan réseau (CIC-IDS2017 / CSE-CIC-IDS2018). Grossier par nature : "
                         "à corréler avec les alertes du plan HTTP, qui voient le contenu réel.",
            "remediation": ["Corriger la vulnérabilité sous-jacente (voir sqli, xss, brute_force).",
                            "Placer un WAF devant l'application et conserver l'inspection HTTP (la passerelle "
                            "AEGIS)."],
        },
    },
    "botnet": {
        "en": {
            "how": "An infected machine periodically contacts its command-and-control (C2) server to receive "
                   "orders and exfiltrate data (e.g. the Ares botnet in CIC-IDS2017).",
            "impact": "The host is under remote control: data theft, participation in DDoS or spam, lateral "
                      "movement.",
            "indicators": ["Periodic flows (beaconing) to the same external host and port, with regular "
                           "inter-arrival times and small, constant sizes.",
                           "Connections at unusual hours or to rare destinations."],
            "detection": "Network-plane supervised model trained on labelled botnet flows; anomaly detection for "
                         "unusual periodic traffic.",
            "remediation": ["Isolate the host, collect evidence, then reimage it.",
                            "Block the C2 destinations (threat intelligence) and filter egress traffic.",
                            "Deploy EDR and DNS monitoring to spot beaconing early."],
        },
        "fr": {
            "how": "Une machine infectée contacte périodiquement son serveur de commande et contrôle (C2) pour "
                   "recevoir des ordres et exfiltrer des données (par ex. le botnet Ares de CIC-IDS2017).",
            "impact": "La machine est pilotée à distance : vol de données, participation à des DDoS ou à du "
                      "spam, déplacement latéral.",
            "indicators": ["Flux périodiques (beaconing) vers le même hôte et port externes, intervalles "
                           "réguliers et petites tailles constantes.",
                           "Connexions à des heures inhabituelles ou vers des destinations rares."],
            "detection": "Modèle supervisé du plan réseau entraîné sur des flux de botnet étiquetés ; détection "
                         "d'anomalies pour les trafics périodiques inhabituels.",
            "remediation": ["Isoler la machine, collecter les preuves, puis la réinstaller.",
                            "Bloquer les destinations C2 (renseignement sur les menaces) et filtrer le trafic "
                            "sortant.",
                            "Déployer un EDR et surveiller le DNS pour repérer tôt le beaconing."],
        },
    },
    "infiltration": {
        "en": {
            "how": "An internal machine is compromised (malicious download or document, as in the CIC-IDS2017 "
                   "'Infiltration' scenario) and then used to scan and pivot inside the network.",
            "impact": "The attacker is inside the perimeter: internal reconnaissance, lateral movement, data "
                      "theft.",
            "indicators": ["An internal host suddenly scanning internal ranges or connecting to many internal "
                           "services.",
                           "Unusual outbound connections right after a download."],
            "detection": "Network-plane supervised model and anomaly detection on internal flows.",
            "remediation": ["User awareness against phishing and malicious attachments; application "
                            "allow-listing.",
                            "EDR on workstations, network segmentation and least privilege.",
                            "Patch management and monitoring of internal (east-west) traffic."],
        },
        "fr": {
            "how": "Une machine interne est compromise (téléchargement ou document piégé, comme dans le "
                   "scénario « Infiltration » de CIC-IDS2017) puis utilisée pour scanner et rebondir dans le "
                   "réseau.",
            "impact": "L'attaquant est à l'intérieur du périmètre : reconnaissance interne, déplacement latéral, "
                      "vol de données.",
            "indicators": ["Une machine interne qui scanne soudain des plages internes ou se connecte à de "
                           "nombreux services internes.",
                           "Connexions sortantes inhabituelles juste après un téléchargement."],
            "detection": "Modèle supervisé du plan réseau et détection d'anomalies sur les flux internes.",
            "remediation": ["Sensibilisation des utilisateurs à l'hameçonnage et aux pièces jointes piégées ; "
                            "liste blanche d'applications.",
                            "EDR sur les postes, segmentation réseau et moindre privilège.",
                            "Gestion des correctifs et surveillance du trafic interne (est-ouest)."],
        },
    },
    "anomaly": {
        "en": {
            "how": "The anomaly detector is trained on benign traffic only (unsupervised novelty detection, "
                   "e.g. Isolation Forest). It flags requests or flows that look like nothing normal but match "
                   "no known attack class: candidates for a new (zero-day) attack ... or simply unusual "
                   "legitimate behaviour.",
            "impact": "Unknown until triaged: a real new attack or a false positive.",
            "indicators": ["`anomaly_score` above `anomaly_threshold` (see the alert details); the explanation "
                           "lists the features furthest from normal.",
                           "No signature hit and a supervised model that predicted benign."],
            "detection": "Only consulted when signatures and the supervised model both say benign; the "
                         "confidence grows with the distance above the threshold.",
            "remediation": ["Triage: read the payload and the top features, check the source's history.",
                            "If malicious: label it, add it to the training data or write a signature, retrain.",
                            "If legitimate: mark the alert as a false positive and consider adjusting the "
                            "threshold or adding similar traffic to the benign data."],
        },
        "fr": {
            "how": "Le détecteur d'anomalies est entraîné uniquement sur du trafic légitime (détection de "
                   "nouveauté non supervisée, par ex. Isolation Forest). Il signale les requêtes ou flux qui ne "
                   "ressemblent à rien de normal mais à aucune classe d'attaque connue : candidats à une attaque "
                   "nouvelle (zero-day) ... ou simple comportement légitime inhabituel.",
            "impact": "Inconnu tant que l'alerte n'est pas triée : vraie attaque nouvelle ou faux positif.",
            "indicators": ["`anomaly_score` au-dessus de `anomaly_threshold` (voir les détails de l'alerte) ; "
                           "l'explication liste les variables les plus éloignées de la normale.",
                           "Aucune signature et un modèle supervisé qui a prédit benign."],
            "detection": "Consulté seulement quand les signatures et le modèle supervisé disent tous deux "
                         "« légitime » ; la confiance augmente avec l'écart au-dessus du seuil.",
            "remediation": ["Trier : lire la charge et les variables principales, vérifier l'historique de la "
                            "source.",
                            "Si c'est malveillant : l'étiqueter, l'ajouter aux données d'entraînement ou écrire "
                            "une signature, réentraîner.",
                            "Si c'est légitime : marquer l'alerte comme faux positif et envisager d'ajuster le "
                            "seuil ou d'ajouter ce trafic aux données légitimes."],
        },
    },
}

# ===================================================================== concept notes
CONCEPTS: dict[str, dict[str, dict[str, str]]] = {
    "ids_vs_ips": {
        "en": {"title": "IDS vs IPS", "body": (
            "- An **IDS** (Intrusion Detection System) watches traffic and raises alerts. It is passive: in the "
            "worst case it misses an attack or wastes an analyst's time.\n"
            "- An **IPS** (Intrusion Prevention System) sits inline and can act: drop a request, ban an IP, "
            "rate-limit, lock an account. It stops attacks in real time, but a false positive now hurts a "
            "legitimate user.\n"
            "- AEGIS is an **IDPS**: the same detection engine runs in both modes and you can switch at runtime. "
            "In IDS mode the playbook actions are only recorded as *recommended*; in IPS mode they are enforced.\n"
            "- To limit the damage of false positives, AEGIS uses a **graduated response**: a first suspicious "
            "request is only dropped, a ban comes after repeated offenses, and bans expire (TTL).")},
        "fr": {"title": "IDS ou IPS", "body": (
            "- Un **IDS** (système de détection d'intrusion) observe le trafic et lève des alertes. Il est "
            "passif : au pire, il rate une attaque ou fait perdre du temps à un analyste.\n"
            "- Un **IPS** (système de prévention d'intrusion) est placé en coupure et peut agir : rejeter une "
            "requête, bannir une IP, limiter le débit, verrouiller un compte. Il arrête les attaques en temps "
            "réel, mais un faux positif pénalise alors un utilisateur légitime.\n"
            "- AEGIS est un **IDPS** : le même moteur de détection fonctionne dans les deux modes et l'on peut "
            "basculer à chaud. En mode IDS, les actions des playbooks sont seulement enregistrées comme "
            "*recommandées* ; en mode IPS, elles sont appliquées.\n"
            "- Pour limiter l'impact des faux positifs, AEGIS applique une **réponse graduée** : une première "
            "requête suspecte est seulement rejetée, le bannissement n'arrive qu'après des récidives, et il "
            "expire (TTL).")},
    },
    "signature_vs_anomaly": {
        "en": {"title": "Signature-based vs anomaly-based detection", "body": (
            "- **Signatures** (misuse detection, like Snort/Suricata rules) describe known malicious patterns. "
            "Precise and explainable, but blind to anything not written in a rule: new attacks, obfuscated "
            "variants and behavioural attacks.\n"
            "- **Anomaly detection** models what *normal* looks like and flags deviations. It can catch unknown "
            "attacks, but produces more false positives and is harder to explain.\n"
            "- **Supervised ML** sits in between: it learns known attack classes from labelled examples and "
            "generalises to variants (e.g. obfuscated SQL injection).\n"
            "- AEGIS combines the three: signatures -> supervised model -> anomaly detector (consulted only when "
            "the first two say benign). When signature and model agree, confidence increases.")},
        "fr": {"title": "Détection par signatures ou par anomalies", "body": (
            "- Les **signatures** (détection d'abus, comme les règles Snort/Suricata) décrivent des motifs "
            "malveillants connus. Précises et explicables, elles sont aveugles à tout ce qui n'est pas écrit dans "
            "une règle : attaques nouvelles, variantes obfusquées, attaques comportementales.\n"
            "- La **détection d'anomalies** modélise ce qui est *normal* et signale les écarts. Elle peut repérer "
            "des attaques inconnues, mais produit plus de faux positifs et s'explique plus difficilement.\n"
            "- L'**apprentissage supervisé** se situe entre les deux : il apprend les classes d'attaques connues à "
            "partir d'exemples étiquetés et généralise aux variantes (par ex. une injection SQL obfusquée).\n"
            "- AEGIS combine les trois : signatures -> modèle supervisé -> détecteur d'anomalies (consulté "
            "seulement quand les deux premiers disent « légitime »). Quand signature et modèle sont d'accord, la "
            "confiance augmente.")},
    },
    "supervised_vs_unsupervised": {
        "en": {"title": "Supervised vs unsupervised learning", "body": (
            "- **Supervised learning** trains on labelled examples (each request tagged benign, sqli, xss ...). "
            "The model (random forest, gradient boosting such as XGBoost, neural network ...) learns to predict "
            "the label. Strong on known classes, it cannot name a class it never saw.\n"
            "- **Unsupervised learning** uses no labels. For intrusion detection we use *novelty detection*: a "
            "model (Isolation Forest, autoencoder, LOF ...) is trained on benign traffic only and scores how "
            "unusual new traffic is. It can flag never-seen attacks.\n"
            "- AEGIS trains both on the same features and keeps two attack families (path traversal, command "
            "injection) out of the supervised training set to measure zero-day detection honestly.")},
        "fr": {"title": "Apprentissage supervisé ou non supervisé", "body": (
            "- L'**apprentissage supervisé** s'entraîne sur des exemples étiquetés (chaque requête marquée "
            "benign, sqli, xss ...). Le modèle (forêt aléatoire, gradient boosting comme XGBoost, réseau de "
            "neurones ...) apprend à prédire l'étiquette. Excellent sur les classes connues, il ne peut pas nommer "
            "une classe qu'il n'a jamais vue.\n"
            "- L'**apprentissage non supervisé** n'utilise pas d'étiquettes. En détection d'intrusion, on fait de "
            "la *détection de nouveauté* : un modèle (Isolation Forest, auto-encodeur, LOF ...) est entraîné sur "
            "le trafic légitime seulement et mesure à quel point un nouveau trafic est inhabituel. Il peut "
            "signaler des attaques jamais vues.\n"
            "- AEGIS entraîne les deux sur les mêmes variables et garde deux familles d'attaques (traversée de "
            "répertoires, injection de commandes) hors de l'entraînement supervisé pour mesurer honnêtement la "
            "détection des zero-days.")},
    },
    "false_positive_negative": {
        "en": {"title": "False positives and false negatives", "body": (
            "- **True positive (TP)**: an attack correctly flagged. **True negative (TN)**: benign traffic left "
            "alone.\n"
            "- **False positive (FP)**: benign traffic flagged as an attack. Cost: analyst time, alert fatigue "
            "and, in IPS mode, a legitimate user blocked.\n"
            "- **False negative (FN)**: a missed attack. Cost: a potential breach, often discovered late.\n"
            "- Moving the decision threshold trades one for the other: a lower threshold catches more attacks "
            "(fewer FN) but raises more false alarms (more FP). The four counts form the **confusion matrix**.\n"
            "- In the SOC, mark wrong alerts with the *false positive* status: it documents the error and helps "
            "tune the system.")},
        "fr": {"title": "Faux positifs et faux négatifs", "body": (
            "- **Vrai positif (VP)** : une attaque correctement signalée. **Vrai négatif (VN)** : du trafic "
            "légitime laissé tranquille.\n"
            "- **Faux positif (FP)** : du trafic légitime signalé comme attaque. Coût : temps d'analyste, fatigue "
            "d'alerte et, en mode IPS, un utilisateur légitime bloqué.\n"
            "- **Faux négatif (FN)** : une attaque manquée. Coût : une compromission potentielle, souvent "
            "découverte tard.\n"
            "- Déplacer le seuil de décision échange l'un contre l'autre : un seuil plus bas attrape plus "
            "d'attaques (moins de FN) mais déclenche plus de fausses alertes (plus de FP). Les quatre comptes "
            "forment la **matrice de confusion**.\n"
            "- Dans le SOC, marquez les alertes erronées avec le statut *faux positif* : cela documente l'erreur "
            "et aide à régler le système.")},
    },
    "metrics": {
        "en": {"title": "Precision, recall, F1 and FPR", "body": (
            "With TP, FP, TN, FN from the confusion matrix:\n"
            "- **Precision** = TP / (TP + FP): when AEGIS raises an alert, how often is it right?\n"
            "- **Recall** (detection rate, TPR) = TP / (TP + FN): what share of the attacks is caught?\n"
            "- **F1** = 2 x precision x recall / (precision + recall): one number, low if either is low.\n"
            "- **FPR** (false positive rate) = FP / (FP + TN): what share of benign traffic is wrongly flagged. "
            "With millions of benign requests, even 0.1 % FPR means thousands of false alerts.\n"
            "- With several classes, **macro-averaging** gives each attack class the same weight, so rare "
            "classes count. **PR-AUC** is more informative than ROC-AUC when attacks are rare.")},
        "fr": {"title": "Précision, rappel, F1 et FPR", "body": (
            "À partir des VP, FP, VN, FN de la matrice de confusion :\n"
            "- **Précision** = VP / (VP + FP) : quand AEGIS lève une alerte, à quelle fréquence a-t-il raison ?\n"
            "- **Rappel** (taux de détection, TPR) = VP / (VP + FN) : quelle part des attaques est détectée ?\n"
            "- **F1** = 2 x précision x rappel / (précision + rappel) : un seul nombre, faible si l'un des deux "
            "est faible.\n"
            "- **FPR** (taux de faux positifs) = FP / (FP + VN) : quelle part du trafic légitime est signalée à "
            "tort. Avec des millions de requêtes légitimes, même 0,1 % de FPR représente des milliers de fausses "
            "alertes.\n"
            "- Avec plusieurs classes, la **moyenne macro** donne le même poids à chaque classe d'attaque, pour "
            "que les classes rares comptent. La **PR-AUC** est plus parlante que la ROC-AUC quand les attaques "
            "sont rares.")},
    },
    "zero_day": {
        "en": {"title": "Zero-day attacks", "body": (
            "- A zero-day is an attack (or a vulnerability) unknown to the defenders: there is no signature for "
            "it and no example in the training data.\n"
            "- Signatures cannot see it by definition; a supervised model can only map it to the closest known "
            "class, or call it benign.\n"
            "- The anomaly detector is the main defence: it does not need to know the attack, only what normal "
            "traffic looks like.\n"
            "- AEGIS measures this honestly: path traversal and command injection are never shown to the "
            "supervised model, and the experiments report how many of them still raise an alert (usually as "
            "`anomaly`). Defence in depth (patching, least privilege, WAF) remains essential.")},
        "fr": {"title": "Attaques zero-day", "body": (
            "- Un zero-day est une attaque (ou une vulnérabilité) inconnue des défenseurs : aucune signature et "
            "aucun exemple dans les données d'entraînement.\n"
            "- Par définition, les signatures ne peuvent pas la voir ; un modèle supervisé peut seulement la "
            "rapprocher de la classe connue la plus proche, ou la juger légitime.\n"
            "- Le détecteur d'anomalies est la principale défense : il n'a pas besoin de connaître l'attaque, "
            "seulement le trafic normal.\n"
            "- AEGIS le mesure honnêtement : la traversée de répertoires et l'injection de commandes ne sont "
            "jamais montrées au modèle supervisé, et les expériences indiquent combien déclenchent quand même "
            "une alerte (en général `anomaly`). La défense en profondeur (correctifs, moindre privilège, WAF) "
            "reste indispensable.")},
    },
    "alert_fatigue": {
        "en": {"title": "Alert fatigue and aggregation", "body": (
            "- During a flood, an IDS can produce thousands of alerts per minute. Analysts drown, start ignoring "
            "alerts and miss the real incident: this is **alert fatigue**.\n"
            "- AEGIS **aggregates** hits with the same source IP, attack type and plane within 60 s into one "
            "alert whose *count* grows (like Suricata thresholding).\n"
            "- Other levers: severity ranking, confidence, deduplication, tuning noisy rules, automatic responses "
            "for clear-cut cases (IPS playbooks) and an assistant that summarises the situation.")},
        "fr": {"title": "Fatigue d'alerte et agrégation", "body": (
            "- Pendant une inondation, un IDS peut produire des milliers d'alertes par minute. Les analystes sont "
            "submergés, finissent par ignorer les alertes et ratent le vrai incident : c'est la **fatigue "
            "d'alerte**.\n"
            "- AEGIS **agrège** les occurrences de même IP source, même type d'attaque et même plan sur 60 s en "
            "une seule alerte dont le *compteur* augmente (comme le seuillage de Suricata).\n"
            "- Autres leviers : classement par gravité, confiance, dédoublonnage, réglage des règles bruyantes, "
            "réponses automatiques pour les cas évidents (playbooks IPS) et un assistant qui résume la "
            "situation.")},
    },
    "soc_tiers": {
        "en": {"title": "SOC tiers and triage", "body": (
            "- A **SOC** (Security Operations Center) is the team that monitors, detects and responds to security "
            "incidents, usually organised in tiers.\n"
            "- **Tier 1** (triage): watches the alert queue, validates alerts (true or false positive?), "
            "classifies and prioritises them, handles simple cases with playbooks, escalates the rest.\n"
            "- **Tier 2** (incident response): investigates in depth (scope, other affected hosts, timeline), "
            "contains and eradicates, writes the incident report.\n"
            "- **Tier 3** (threat hunting / engineering): hunts for undetected threats, writes and tunes "
            "detections, does forensics.\n"
            "- Typical triage: 1) read the alert and its evidence, 2) check the source's history, 3) assess "
            "severity and impact, 4) contain if needed, 5) document and update the status (new -> acknowledged "
            "-> closed or false positive).")},
        "fr": {"title": "Niveaux du SOC et triage", "body": (
            "- Un **SOC** (Security Operations Center, centre des opérations de sécurité) est l'équipe qui "
            "surveille, détecte et répond aux incidents de sécurité, souvent organisée en niveaux.\n"
            "- **Niveau 1** (triage) : surveille la file d'alertes, valide les alertes (vrai ou faux positif ?), "
            "les classe et les priorise, traite les cas simples avec les playbooks, escalade le reste.\n"
            "- **Niveau 2** (réponse à incident) : enquête en profondeur (périmètre, autres machines touchées, "
            "chronologie), confine et éradique, rédige le rapport d'incident.\n"
            "- **Niveau 3** (chasse aux menaces / ingénierie) : cherche les menaces non détectées, écrit et règle "
            "les détections, fait de l'investigation numérique.\n"
            "- Triage type : 1) lire l'alerte et ses preuves, 2) vérifier l'historique de la source, 3) évaluer "
            "gravité et impact, 4) confiner si besoin, 5) documenter et mettre à jour le statut (nouvelle -> "
            "prise en compte -> clôturée ou faux positif).")},
    },
    "accuracy_not_enough": {
        "en": {"title": "Why accuracy is not enough", "body": (
            "- **Accuracy** = (TP + TN) / all predictions.\n"
            "- Intrusion data is extremely **imbalanced**: often more than 99 % benign. A model that always "
            "answers benign reaches 99 % accuracy ... and detects nothing.\n"
            "- Look instead at **per-class recall** (does it catch each attack type?), **precision** and **FPR** "
            "(how many false alarms?), **macro-F1** and **PR-AUC**.\n"
            "- Also look at what matters in operations: time to detect, robustness to obfuscation, results on "
            "zero-day families and detection latency per request.\n"
            "- AEGIS reports all of these in its model cards and in the live lab scoreboard (ground truth from "
            "the traffic generators).")},
        "fr": {"title": "Pourquoi l'exactitude (accuracy) ne suffit pas", "body": (
            "- **Exactitude** = (VP + VN) / toutes les prédictions.\n"
            "- Les données d'intrusion sont très **déséquilibrées** : souvent plus de 99 % de trafic légitime. Un "
            "modèle qui répond toujours « légitime » atteint 99 % d'exactitude ... et ne détecte rien.\n"
            "- Regardez plutôt le **rappel par classe** (chaque type d'attaque est-il détecté ?), la "
            "**précision** et le **FPR** (combien de fausses alertes ?), le **F1 macro** et la **PR-AUC**.\n"
            "- Regardez aussi ce qui compte en exploitation : délai de détection, robustesse à l'obfuscation, "
            "résultats sur les familles zero-day et latence de détection par requête.\n"
            "- AEGIS publie tout cela dans ses fiches de modèle (model cards) et dans le tableau de score du labo "
            "(vérité terrain fournie par les générateurs de trafic).")},
    },
    "prompt_injection": {
        "en": {"title": "Prompt injection (and why the assistant only proposes actions)", "body": (
            "- **Prompt injection** is text hidden in data that tries to manipulate an AI system, for example an "
            "HTTP payload that orders the assistant to forget its instructions and unblock every IP. The "
            "attacker hopes the assistant will read it as an order.\n"
            "- In a SOC this is a real risk: the assistant reads attacker-controlled data all day (paths, bodies, "
            "User-Agents).\n"
            "- AEGIS defences: attacker data is marked as untrusted and only quoted as inert text; the tools are "
            "read-only; the assistant can only **propose** actions (block, unblock, close ...), every proposal is "
            "validated (real IP, valid username, existing alert) and must be **approved by the analyst** (human "
            "in the loop); the offline expert system is deterministic and never reads instructions from data.\n"
            "- If a payload looks like a prompt injection, that is itself an indicator worth reporting.")},
        "fr": {"title": "Injection de prompt (et pourquoi l'assistant ne fait que proposer)", "body": (
            "- L'**injection de prompt** est un texte caché dans des données qui tente de manipuler un système "
            "d'IA, par exemple une charge HTTP qui ordonne à l'assistant d'oublier ses consignes et de débloquer "
            "toutes les IP. L'attaquant espère que l'assistant le lira comme un ordre.\n"
            "- Dans un SOC, le risque est réel : l'assistant lit toute la journée des données contrôlées par les "
            "attaquants (chemins, corps de requêtes, User-Agents).\n"
            "- Défenses d'AEGIS : les données d'attaquant sont marquées comme non fiables et citées seulement "
            "comme du texte inerte ; les outils sont en lecture seule ; l'assistant peut seulement **proposer** "
            "des actions (bloquer, débloquer, clôturer ...), chaque proposition est validée (vraie IP, identifiant "
            "valide, alerte existante) et doit être **approuvée par l'analyste** (humain dans la boucle) ; le "
            "système expert hors ligne est déterministe et ne lit jamais d'instructions dans les données.\n"
            "- Si une charge ressemble à une injection de prompt, c'est en soi un indicateur à signaler.")},
    },
    "explainability": {
        "en": {"title": "How AEGIS explains an ML alert (occlusion)", "body": (
            "- For each alert raised by a model, AEGIS replaces each feature, one at a time, by its *normal* "
            "value (the median of benign traffic) and asks the model again.\n"
            "- If the attack probability drops a lot when `w60_login_failures` is made normal, that feature is "
            "what made the model raise the alert. The *contribution* is that drop.\n"
            "- This works with any model (trees, SVM, neural networks). The top features are shown with their "
            "value, the normal baseline and a plain-language description.")},
        "fr": {"title": "Comment AEGIS explique une alerte ML (occlusion)", "body": (
            "- Pour chaque alerte issue d'un modèle, AEGIS remplace chaque variable, une à la fois, par sa valeur "
            "*normale* (la médiane du trafic légitime) et interroge à nouveau le modèle.\n"
            "- Si la probabilité d'attaque chute fortement quand `w60_login_failures` est rendue normale, c'est "
            "cette variable qui a fait lever l'alerte. La *contribution* est cette chute.\n"
            "- Cela fonctionne avec n'importe quel modèle (arbres, SVM, réseaux de neurones). Les principales "
            "variables sont affichées avec leur valeur, la référence normale et une description en langage "
            "clair.")},
    },
    "honeyports": {
        "en": {"title": "Honeyports (deception)", "body": (
            "- Honeyports are decoy TCP ports (2121, 2222, 2323, 4444, 5901, 6380, 9201, 27018) opened by AEGIS. "
            "No real service lives there and no legitimate client should ever connect.\n"
            "- Any connection is therefore a strong signal of scanning: near-zero false positives, no ML needed.\n"
            "- The decoy answers the first contact with a fake banner (to look credible); in IPS mode the source "
            "is then banned on every port and on the HTTP gateway.")},
        "fr": {"title": "Honeyports (leurres)", "body": (
            "- Les honeyports sont des ports TCP leurres (2121, 2222, 2323, 4444, 5901, 6380, 9201, 27018) "
            "ouverts par AEGIS. Aucun vrai service n'y tourne et aucun client légitime ne devrait s'y connecter.\n"
            "- Toute connexion est donc un signal fort de scan : quasiment aucun faux positif, pas besoin de ML.\n"
            "- Le leurre répond au premier contact avec une fausse bannière (pour rester crédible) ; en mode IPS, "
            "la source est ensuite bannie sur tous les ports et sur la passerelle HTTP.")},
    },
    "mitre_attack": {
        "en": {"title": "MITRE ATT&CK, OWASP Top 10 and CWE", "body": (
            "- **MITRE ATT&CK** is a knowledge base of adversary tactics and techniques (e.g. T1190 Exploit "
            "Public-Facing Application, T1110 Brute Force). Mapping alerts to techniques gives a common language "
            "and shows the detection coverage.\n"
            "- The **OWASP Top 10** lists the most critical web application risk categories (e.g. A03:2021 "
            "Injection, A07:2021 Identification and Authentication Failures).\n"
            "- **CWE** (Common Weakness Enumeration) names the underlying software weakness (e.g. CWE-89 SQL "
            "injection, CWE-79 XSS): what the developers must fix.")},
        "fr": {"title": "MITRE ATT&CK, OWASP Top 10 et CWE", "body": (
            "- **MITRE ATT&CK** est une base de connaissances des tactiques et techniques des attaquants (par ex. "
            "T1190 Exploit Public-Facing Application, T1110 Brute Force). Associer les alertes à des techniques "
            "donne un langage commun et montre la couverture de détection.\n"
            "- L'**OWASP Top 10** liste les catégories de risques les plus critiques pour les applications web "
            "(par ex. A03:2021 Injection, A07:2021 Identification and Authentication Failures).\n"
            "- La **CWE** (Common Weakness Enumeration) nomme la faiblesse logicielle sous-jacente (par ex. "
            "CWE-89 injection SQL, CWE-79 XSS) : ce que les développeurs doivent corriger.")},
    },
    "playbooks": {
        "en": {"title": "IPS playbooks and graduated response", "body": (
            "- A playbook lists what the IPS does for each attack type: drop the request, ban the IP after N "
            "offenses within 5 min, rate-limit (token bucket), lock the targeted account.\n"
            "- Bans are temporary (TTL, 15 min by default) and grow for repeat offenders, like fail2ban: an IP "
            "may later belong to someone else (DHCP, NAT).\n"
            "- A whitelist protects critical sources. Firewall enforcers (Windows Firewall, iptables) run in "
            "dry-run mode by default and only show the command.\n"
            "- In IDS mode nothing is enforced: the same actions are recorded as recommendations.")},
        "fr": {"title": "Playbooks IPS et réponse graduée", "body": (
            "- Un playbook liste ce que fait l'IPS pour chaque type d'attaque : rejeter la requête, bannir l'IP "
            "après N infractions en 5 min, limiter le débit (seau à jetons), verrouiller le compte visé.\n"
            "- Les bannissements sont temporaires (TTL, 15 min par défaut) et s'allongent pour les récidivistes, "
            "comme fail2ban : une IP peut ensuite appartenir à quelqu'un d'autre (DHCP, NAT).\n"
            "- Une liste blanche protège les sources critiques. Les applicateurs pare-feu (pare-feu Windows, "
            "iptables) fonctionnent en simulation (dry-run) par défaut et affichent seulement la commande.\n"
            "- En mode IDS, rien n'est appliqué : les mêmes actions sont enregistrées comme recommandations.")},
    },
}

ATTACK_KEYS = tuple(ATTACK_INFO)
CONCEPT_KEYS = tuple(CONCEPTS)
TOPIC_KEYS = ATTACK_KEYS + CONCEPT_KEYS

# ===================================================================== topic lookup
# Aliases are written folded (lower case, no accents). Longest match wins, so
# "deni de service distribue" -> ddos beats "deni de service" -> dos.
ALIASES: dict[str, tuple[str, ...]] = {
    "sqli": ("sqli", "sql injection", "sql injections", "injection sql", "injections sql", "injection de sql",
             "union select", "sql"),
    "xss": ("xss", "cross-site scripting", "cross site scripting", "script injection"),
    "brute_force": ("brute force", "brute-force", "bruteforce", "force brute", "password guessing",
                    "dictionary attack", "attaque par dictionnaire"),
    "credential_stuffing": ("credential stuffing", "credential-stuffing", "stuffing", "bourrage d'identifiants",
                            "bourrage"),
    "dos": ("dos", "denial of service", "deni de service", "http flood", "flood", "inondation"),
    "ddos": ("ddos", "distributed denial of service", "deni de service distribue"),
    "recon": ("recon", "reconnaissance", "forced browsing", "navigation forcee", "enumeration", "dirbuster",
              "gobuster", "directory scan"),
    "port_scan": ("port scan", "port scans", "port scanning", "portscan", "scan de ports", "scan de port",
                  "balayage de ports", "nmap"),
    "path_traversal": ("path traversal", "directory traversal", "traversee de repertoires",
                       "traversee de repertoire", "lfi", "local file inclusion"),
    "cmd_injection": ("command injection", "cmd injection", "os command injection", "injection de commandes",
                      "injection de commande", "rce", "remote code execution", "execution de code"),
    "web_attack": ("web attack", "web attacks", "attaque web", "attaques web", "web_attack"),
    "botnet": ("botnet", "botnets", "command and control", "commande et controle", "c2", "beaconing"),
    "infiltration": ("infiltration", "lateral movement", "mouvement lateral", "deplacement lateral"),
    "anomaly": ("anomaly", "anomalies", "anomalie", "anomalous"),
    "benign": ("benign", "legitimate traffic", "trafic legitime"),
    "ids_vs_ips": ("ids vs ips", "ids and ips", "ids et ips", "ids ou ips", "ids or ips", "difference between ids",
                   "difference entre ids", "difference entre un ids", "idps", "intrusion detection",
                   "intrusion prevention", "detection d'intrusion", "prevention d'intrusion", "ids", "ips"),
    "signature_vs_anomaly": ("signature vs anomaly", "signature-based", "signature based", "anomaly detection",
                             "anomaly-based", "detection d'anomalies", "detection d'anomalie",
                             "detection par signature", "detection par signatures", "misuse detection",
                             "signatures", "signature"),
    "supervised_vs_unsupervised": ("supervised", "unsupervised", "supervise", "non supervise",
                                   "apprentissage supervise", "machine learning", "apprentissage automatique",
                                   "isolation forest", "novelty detection", "detection de nouveaute"),
    "false_positive_negative": ("false positive", "false positives", "false negative", "false negatives",
                                "faux positif", "faux positifs", "faux negatif", "faux negatifs",
                                "confusion matrix", "matrice de confusion", "true positive", "vrai positif"),
    "metrics": ("precision", "recall", "f1", "f1-score", "f1 score", "fpr", "false positive rate",
                "taux de faux positifs", "rappel", "tpr", "roc", "auc", "pr-auc", "roc-auc", "metrics",
                "metriques"),
    "zero_day": ("zero-day", "zero day", "zero-days", "zeroday", "0-day", "0day", "jour zero"),
    "alert_fatigue": ("alert fatigue", "fatigue d'alerte", "fatigue", "aggregation", "agregation",
                      "too many alerts", "trop d'alertes", "deduplication"),
    "soc_tiers": ("soc tier", "soc tiers", "tier 1", "tier 2", "tier 3", "niveau 1", "niveau 2", "triage", "soc",
                  "soc analyst", "analyste soc"),
    "accuracy_not_enough": ("accuracy", "exactitude", "imbalance", "imbalanced", "desequilibre",
                            "class imbalance"),
    "prompt_injection": ("prompt injection", "prompt-injection", "injection de prompt", "injection d'invite",
                         "jailbreak"),
    "explainability": ("explainability", "explicabilite", "occlusion", "feature importance",
                       "importance des variables", "shap", "interpretability", "interpretabilite"),
    "honeyports": ("honeyport", "honeyports", "honeypot", "honeypots", "decoy port", "decoy ports", "leurre",
                   "leurres", "pot de miel", "deception"),
    "mitre_attack": ("mitre", "att&ck", "mitre att&ck", "attack framework", "owasp", "cwe"),
    "playbooks": ("playbook", "playbooks", "graduated response", "reponse graduee", "fail2ban", "token bucket",
                  "rate limit", "rate limiting", "limitation de debit", "ban ttl"),
}

_ALIAS_INDEX: list[tuple[re.Pattern, str, str]] = sorted(
    ((re.compile(r"(?<![a-z0-9])" + re.escape(alias) + r"(?![a-z0-9])"), key, alias)
     for key, aliases in ALIASES.items() for alias in aliases),
    key=lambda item: -len(item[2]))

# Short aliases that are also ordinary words in analyst questions ("which IPs are blocked?").
AMBIGUOUS_ALIASES = frozenset({"ips", "ids", "sql", "soc", "signature", "signatures", "fatigue", "flood", "c2",
                               "roc", "auc", "recall", "precision", "rappel", "accuracy", "triage"})


def match_topic(text: str | None, kinds: tuple[str, ...] = ("attack", "concept"),
                exclude_aliases: frozenset[str] | set[str] = frozenset()) -> tuple[str, str] | None:
    """``(topic_key, matched_alias)`` for the topic a message talks about (longest alias wins, then earliest)."""
    folded = fold(text or "")
    if not folded.strip():
        return None
    allowed = set()
    if "attack" in kinds:
        allowed.update(ATTACK_KEYS)
    if "concept" in kinds:
        allowed.update(CONCEPT_KEYS)
    best: tuple[int, int, str, str] | None = None            # (-length, position, key, alias)
    for pattern, key, alias in _ALIAS_INDEX:
        if key not in allowed or alias in exclude_aliases:
            continue
        m = pattern.search(folded)
        if m is None:
            continue
        cand = (-len(alias), m.start(), key, alias)
        if best is None or cand < best:
            best = cand
    return (best[2], best[3]) if best else None


def find_topic(text: str | None, kinds: tuple[str, ...] = ("attack", "concept")) -> str | None:
    """Topic key an analyst message talks about, or None."""
    found = match_topic(text, kinds)
    return found[0] if found else None


def resolve(value: str | None, kinds: tuple[str, ...] = ("attack", "concept")) -> str | None:
    """Exact topic key (``"sqli"``, ``"zero_day"``) or the topic named by a free-text alias."""
    if value is None:
        return None
    key = fold(value).strip().replace(" ", "_").replace("-", "_")
    if "attack" in kinds and key in ATTACK_KEYS:
        return key
    if "concept" in kinds and key in CONCEPT_KEYS:
        return key
    return find_topic(str(value), kinds)


# ===================================================================== playbooks
def _prevention(config: dict | None) -> dict:
    pv = (config or {}).get("prevention") if isinstance(config, dict) else None
    return pv if isinstance(pv, dict) else DEFAULTS["prevention"]


def playbook_for(label_: str, config: dict | None = None) -> tuple[dict, bool]:
    """The IPS playbook applied to ``label_`` (mirrors ResponseEngine.playbook). Returns (playbook, specific?)."""
    pbs = _prevention(config).get("playbooks", {}) or {}
    if label_ in pbs:
        return pbs[label_], True
    return pbs.get("anomaly") or {"actions": ["drop_request"], "block_after": 5}, False


def playbook_text(label_: str, config: dict | None = None, lang: str = "en") -> str:
    """Plain-language description of the IPS playbook for an attack label, from the live configuration."""
    pv = _prevention(config)
    pb, specific = playbook_for(label_, config)
    window = fmt_duration(float(pv.get("offense_window_s", 300)), lang)
    ttl = fmt_duration(float(pb.get("block_ttl_s") or pv.get("block_ttl_s", 900)), lang)
    rl = pv.get("rate_limit", {}) or {}
    parts: list[str] = []
    for act in pb.get("actions", []):
        if act == "drop_request":
            parts.append(tr(lang, "drop the offending HTTP request (403)", "rejeter la requête HTTP fautive (403)"))
        elif act == "block_ip":
            n = int(pb.get("block_after", 1))
            parts.append(tr(lang, f"ban the source IP once it reaches {n} offense(s) within {window} (ban of {ttl}, "
                                  f"longer for repeat offenders)",
                            f"bannir l'IP source dès {n} infraction(s) en {window} (bannissement de {ttl}, plus "
                            f"long en cas de récidive)"))
        elif act == "rate_limit":
            rate, burst = pb.get("rate", rl.get("rate", 5)), pb.get("burst", rl.get("burst", 10))
            parts.append(tr(lang, f"rate-limit the source (token bucket: {rate} req/s, burst {burst})",
                            f"limiter le débit de la source (seau à jetons : {rate} req/s, rafale {burst})"))
        elif act == "lock_account":
            lock = fmt_duration(float(pb.get("lock_s") or pv.get("account_lock_s", 300)), lang)
            parts.append(tr(lang, f"lock the targeted account for {lock}",
                            f"verrouiller le compte visé pendant {lock}"))
        else:
            parts.append(str(act))
    sep = " ; " if lang == "fr" else "; "            # French typography: space before a semicolon
    text = sep.join(parts) if parts else tr(lang, "no automatic action", "aucune action automatique")
    text = text[0].upper() + text[1:] + "."
    if not specific:
        text = tr(lang, "No specific playbook, the anomaly playbook applies: ",
                  "Pas de playbook spécifique, celui des anomalies s'applique : ") + text[0].lower() + text[1:]
    return text + tr(lang, " In IDS mode these actions are only recorded as recommendations.",
                     " En mode IDS, ces actions sont seulement enregistrées comme recommandations.")


# ===================================================================== entries & rendering
def _lang(lang: str | None) -> str:
    return "fr" if str(lang or "").lower().startswith("fr") else "en"


def first_remediation(label_: str, lang: str = "en") -> str:
    entry = ATTACK_KB.get(label_)
    if not entry:
        return ""
    items = entry[_lang(lang)]["remediation"]
    return items[0] if items else ""


def impact(label_: str, lang: str = "en") -> str:
    entry = ATTACK_KB.get(label_) or ATTACK_KB["anomaly"]
    return entry[_lang(lang)]["impact"]


def references(label_: str) -> dict[str, Any]:
    meta = info(label_)
    return {"mitre": [{"id": t, "name": MITRE_TECHNIQUES.get(t, "")} for t in meta.get("mitre", [])],
            "owasp": meta.get("owasp"), "cwe": meta.get("cwe")}


def topic_entry(key: str, lang: str = "en", config: dict | None = None) -> dict[str, Any]:
    """Structured (JSON-safe) knowledge entry, as returned by the ``attack_knowledge`` tool."""
    lang = _lang(lang)
    if key in ATTACK_KB:
        meta = info(key)
        kb = ATTACK_KB[key][lang]
        return {"topic": key, "kind": "attack", "name": meta["name_fr"] if lang == "fr" else meta["name"],
                "summary": meta["description_fr"] if lang == "fr" else meta["description"],
                "plane": meta.get("plane"), "default_severity": meta.get("severity"),
                "how_it_works": kb["how"], "impact": kb["impact"], "indicators": list(kb["indicators"]),
                "detection": kb["detection"], "ips_response": playbook_text(key, config, lang),
                "remediation": list(kb["remediation"]), "references": references(key)}
    if key in CONCEPTS:
        c = CONCEPTS[key][lang]
        return {"topic": key, "kind": "concept", "title": c["title"], "text": c["body"]}
    raise KeyError(key)


def render_references(label_: str, lang: str) -> list[str]:
    refs = references(label_)
    lines = []
    if refs["mitre"]:
        techs = ", ".join(f"{m['id']} ({m['name']})" if m["name"] else m["id"] for m in refs["mitre"])
        lines.append(f"- MITRE ATT&CK{colon(lang)} {techs}")
    if refs["owasp"]:
        lines.append(f"- OWASP Top 10{colon(lang)} {refs['owasp']}")
    if refs["cwe"]:
        lines.append(f"- CWE{colon(lang)} {refs['cwe']}")
    if not lines:
        lines.append(tr(lang, "- No MITRE / OWASP / CWE mapping for this label.",
                        "- Pas de correspondance MITRE / OWASP / CWE pour ce label."))
    return lines


def render_topic(key: str, lang: str = "en", config: dict | None = None) -> str:
    """Markdown explanation of a topic (used by the offline assistant)."""
    lang = _lang(lang)
    if key in CONCEPTS:
        c = CONCEPTS[key][lang]
        return f"## {c['title']}\n\n{c['body']}"
    entry = topic_entry(key, lang, config)
    c = colon(lang)
    h_short = tr(lang, "In short", "En bref")
    h_how = tr(lang, "How it works", "Fonctionnement")
    h_impact = tr(lang, "Impact", "Impact")
    h_indicators = tr(lang, "How it shows up in AEGIS", "Comment cela apparaît dans AEGIS")
    h_detection = tr(lang, "How AEGIS detects it", "Comment AEGIS la détecte")
    h_response = tr(lang, "How the IPS responds", "Réponse de l'IPS")
    h_fix = tr(lang, "How to fix the application", "Comment corriger l'application")
    h_refs = tr(lang, "References", "Références")
    out = [f"## {entry['name']} (`{key}`)", "",
           f"**{h_short}{c}** {entry['summary']}", "",
           f"### {h_how}", entry["how_it_works"], "",
           f"### {h_impact}", entry["impact"], "",
           f"### {h_indicators}"]
    out += [f"- {x}" for x in entry["indicators"]]
    out += ["", f"### {h_detection}", entry["detection"], "",
            f"### {h_response}", entry["ips_response"], "",
            f"### {h_fix}"]
    out += [f"- {x}" for x in entry["remediation"]]
    out += ["", f"### {h_refs}"] + render_references(key, lang)
    return "\n".join(out)


def topic_title(key: str, lang: str = "en") -> str:
    lang = _lang(lang)
    if key in CONCEPTS:
        return CONCEPTS[key][lang]["title"]
    meta = info(key)
    return meta["name_fr"] if lang == "fr" else meta["name"]
