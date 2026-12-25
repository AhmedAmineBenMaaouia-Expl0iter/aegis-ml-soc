"""Attack taxonomy shared by every component (detection, IPS, SOC, assistant).

AEGIS watches two "planes":

* HTTP plane (layer 7) - every HTTP request that crosses the IDPS gateway.
  Model trained on the AEGIS-Lab dataset that we generate ourselves.
* Network plane (layers 3/4) - network flows (CICFlowMeter features).
  Model trained on the public CIC-IDS2017 / CSE-CIC-IDS2018 datasets.

Each label below has a human description plus references to:
  * MITRE ATT&CK techniques (https://attack.mitre.org),
  * OWASP Top 10 (2021) categories for web attacks,
  * CWE weaknesses.
"""
from __future__ import annotations

BENIGN = "benign"
ANOMALY = "anomaly"          # unknown behaviour flagged by the anomaly detector (zero-day candidate)

# --- HTTP plane (live lab) -------------------------------------------------
HTTP_KNOWN_ATTACKS = ("sqli", "xss", "brute_force", "credential_stuffing", "dos", "recon")
HTTP_TRAIN_CLASSES = (BENIGN,) + HTTP_KNOWN_ATTACKS
# Families that are NEVER shown to the supervised model during training.
# They are used to measure how well the system copes with "zero-day" attacks.
HTTP_ZERO_DAY_ATTACKS = ("path_traversal", "cmd_injection")

# --- Network plane (public flow datasets) ----------------------------------
FLOW_CLASSES = (BENIGN, "dos", "ddos", "port_scan", "brute_force", "web_attack", "botnet", "infiltration")

# --- Network sensors without ML ---------------------------------------------
PORT_SCAN = "port_scan"      # honeyport hits (deception sensor)

SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")

MITRE_TECHNIQUES = {
    "T1190": "Exploit Public-Facing Application",
    "T1059": "Command and Scripting Interpreter",
    "T1059.007": "Command and Scripting Interpreter: JavaScript",
    "T1083": "File and Directory Discovery",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.004": "Brute Force: Credential Stuffing",
    "T1498": "Network Denial of Service",
    "T1499": "Endpoint Denial of Service",
    "T1499.002": "Endpoint Denial of Service: Service Exhaustion Flood",
    "T1499.003": "Endpoint Denial of Service: Application Exhaustion Flood",
    "T1595.001": "Active Scanning: Scanning IP Blocks",
    "T1595.002": "Active Scanning: Vulnerability Scanning",
    "T1595.003": "Active Scanning: Wordlist Scanning",
    "T1046": "Network Service Discovery",
    "T1071.001": "Application Layer Protocol: Web Protocols (C2)",
    "T1204": "User Execution",
}

ATTACK_INFO: dict[str, dict] = {
    BENIGN: {
        "name": "Benign traffic", "name_fr": "Trafic légitime", "plane": "both",
        "severity": "info", "mitre": [], "owasp": None, "cwe": None,
        "description": "Normal, legitimate activity.",
        "description_fr": "Activité normale et légitime.",
    },
    "sqli": {
        "name": "SQL injection", "name_fr": "Injection SQL", "plane": "http",
        "severity": "high", "mitre": ["T1190"], "owasp": "A03:2021-Injection", "cwe": "CWE-89",
        "description": "Attacker-controlled input is concatenated into a SQL query, letting the attacker "
                       "bypass authentication or read/modify the database.",
        "description_fr": "Une entrée contrôlée par l'attaquant est concaténée dans une requête SQL, ce qui "
                          "permet de contourner l'authentification ou de lire/modifier la base de données.",
    },
    "xss": {
        "name": "Cross-site scripting", "name_fr": "Cross-Site Scripting (XSS)", "plane": "http",
        "severity": "medium", "mitre": ["T1190", "T1059.007"], "owasp": "A03:2021-Injection", "cwe": "CWE-79",
        "description": "Malicious JavaScript is injected into a page and executed in other users' browsers "
                       "(session theft, defacement, phishing).",
        "description_fr": "Du JavaScript malveillant est injecté dans une page et exécuté dans le navigateur "
                          "des autres utilisateurs (vol de session, défiguration, hameçonnage).",
    },
    "brute_force": {
        "name": "Brute force (password guessing)", "name_fr": "Force brute (devinette de mot de passe)",
        "plane": "both", "severity": "high", "mitre": ["T1110.001"],
        "owasp": "A07:2021-Identification and Authentication Failures", "cwe": "CWE-307",
        "description": "Many passwords are tried against one or a few accounts until one works.",
        "description_fr": "De nombreux mots de passe sont essayés sur un ou quelques comptes jusqu'à trouver le bon.",
    },
    "credential_stuffing": {
        "name": "Credential stuffing", "name_fr": "Credential stuffing (bourrage d'identifiants)",
        "plane": "http", "severity": "high", "mitre": ["T1110.004"],
        "owasp": "A07:2021-Identification and Authentication Failures", "cwe": "CWE-307",
        "description": "Username/password pairs leaked from other sites are replayed, each tried once, often "
                       "from many IPs, hoping users reused their passwords.",
        "description_fr": "Des couples identifiant/mot de passe ayant fuité d'autres sites sont rejoués, chacun "
                          "une seule fois, souvent depuis plusieurs IP, en espérant une réutilisation.",
    },
    "dos": {
        "name": "Denial of service (flood)", "name_fr": "Déni de service (inondation)", "plane": "both",
        "severity": "high", "mitre": ["T1499.002", "T1499.003"], "owasp": None, "cwe": "CWE-400",
        "description": "A source floods the service with requests to exhaust its resources and make it "
                       "unavailable to legitimate users.",
        "description_fr": "Une source inonde le service de requêtes pour épuiser ses ressources et le rendre "
                          "indisponible pour les utilisateurs légitimes.",
    },
    "ddos": {
        "name": "Distributed denial of service", "name_fr": "Déni de service distribué (DDoS)", "plane": "network",
        "severity": "critical", "mitre": ["T1498", "T1499"], "owasp": None, "cwe": "CWE-400",
        "description": "Many machines (a botnet) flood the target at the same time.",
        "description_fr": "De nombreuses machines (un botnet) inondent la cible simultanément.",
    },
    "recon": {
        "name": "Web reconnaissance / forced browsing", "name_fr": "Reconnaissance web / énumération",
        "plane": "http", "severity": "low", "mitre": ["T1595.003", "T1595.002"],
        "owasp": "A01:2021-Broken Access Control", "cwe": "CWE-425",
        "description": "Automated enumeration of hidden files, admin panels and backups (many 404s).",
        "description_fr": "Énumération automatisée de fichiers cachés, panneaux d'administration et "
                          "sauvegardes (beaucoup de réponses 404).",
    },
    "port_scan": {
        "name": "Port scan", "name_fr": "Scan de ports", "plane": "network",
        "severity": "medium", "mitre": ["T1595.001", "T1046"], "owasp": None, "cwe": None,
        "description": "Connections to many ports to discover which services are exposed.",
        "description_fr": "Connexions vers de nombreux ports pour découvrir les services exposés.",
    },
    "path_traversal": {
        "name": "Path traversal", "name_fr": "Traversée de répertoires", "plane": "http",
        "severity": "high", "mitre": ["T1190", "T1083"], "owasp": "A01:2021-Broken Access Control",
        "cwe": "CWE-22",
        "description": "'../' sequences escape the web root to read arbitrary files (e.g. /etc/passwd).",
        "description_fr": "Des séquences '../' sortent de la racine web pour lire des fichiers arbitraires.",
    },
    "cmd_injection": {
        "name": "OS command injection", "name_fr": "Injection de commandes système", "plane": "http",
        "severity": "critical", "mitre": ["T1190", "T1059"], "owasp": "A03:2021-Injection", "cwe": "CWE-78",
        "description": "Shell metacharacters (; | && $()) smuggle extra commands into a system call.",
        "description_fr": "Des métacaractères shell (; | && $()) injectent des commandes supplémentaires.",
    },
    "web_attack": {
        "name": "Web application attack", "name_fr": "Attaque applicative web", "plane": "network",
        "severity": "high", "mitre": ["T1190"], "owasp": "A03:2021-Injection", "cwe": None,
        "description": "Web attacks seen at flow level (SQLi, XSS, web brute force) in the CIC datasets.",
        "description_fr": "Attaques web vues au niveau flux (SQLi, XSS, force brute web) dans les jeux CIC.",
    },
    "botnet": {
        "name": "Botnet command & control", "name_fr": "Botnet (commande et contrôle)", "plane": "network",
        "severity": "high", "mitre": ["T1071.001"], "owasp": None, "cwe": None,
        "description": "An infected host periodically talks to its command-and-control server.",
        "description_fr": "Une machine infectée communique périodiquement avec son serveur de commande.",
    },
    "infiltration": {
        "name": "Infiltration", "name_fr": "Infiltration", "plane": "network",
        "severity": "high", "mitre": ["T1204", "T1046"], "owasp": None, "cwe": None,
        "description": "A compromised internal host (malicious download) used to scan and pivot internally.",
        "description_fr": "Une machine interne compromise (téléchargement piégé) utilisée pour scanner et pivoter.",
    },
    ANOMALY: {
        "name": "Unknown anomaly (possible zero-day)", "name_fr": "Anomalie inconnue (zero-day possible)",
        "plane": "both", "severity": "medium", "mitre": [], "owasp": None, "cwe": None,
        "description": "Traffic that does not look like anything learned as normal, but matches no known "
                       "attack class either. Needs analyst review.",
        "description_fr": "Trafic qui ne ressemble ni au trafic normal appris ni à une attaque connue. "
                          "Nécessite l'analyse d'un analyste.",
    },
}


def info(label: str) -> dict:
    """Metadata for a label (falls back to the anomaly entry for unknown labels)."""
    return ATTACK_INFO.get(label, ATTACK_INFO[ANOMALY])


def severity_rank(severity: str) -> int:
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return 0


def max_severity(*severities: str) -> str:
    return max(severities, key=severity_rank) if severities else "info"
