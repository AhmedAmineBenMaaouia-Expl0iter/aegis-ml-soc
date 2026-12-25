### 4.1 Présentation des types d'attaques

AEGIS embarque neuf simulateurs d'attaques (`aegis/attacks/`), lancés par `python -m aegis attack <nom>`, qui visent la boutique vulnérable (`aegis/lab/target_app.py`) à travers la passerelle IDPS `http://127.0.0.1:8000`. Avant tout envoi, des garde-fous (`aegis/core/safety.py`) vérifient que la cible et chaque adresse source appartiennent à 127.0.0.0/8 ; les débits sont plafonnés (400 requêtes/s). Chaque famille d'attaque a sa propre plage source (127.66.F.x, botnet en 127.200.x.y), distincte des utilisateurs légitimes : l'IPS peut bannir un attaquant sans pénaliser les autres.

La boutique contient de **vraies** injections SQL (`/login`, `/search`, `/product`) et de **vraies** failles XSS (réfléchie sur `/search`, stockée sur `/comment`). La traversée de répertoires et l'injection de commandes sont **simulées** : la première lit un système de fichiers virtuel en mémoire, la seconde est imitée par `FakeShell`, un pseudo-shell en Python pur qui ne crée aucun processus.

#### 4.1.1 Tableau récapitulatif

| Attaque (simulateur) | Catégorie du cahier | MITRE ATT&CK | OWASP 2021 / CWE | Gravité |
|---|---|---|---|---|
| Injection SQL (`sqli`) | applicative | T1190 | A03 Injection / CWE-89 | élevée |
| XSS réfléchi et stocké (`xss`) | applicative | T1190, T1059.007 | A03 / CWE-79 | moyenne |
| Force brute (`bruteforce`) | identifiants | T1110.001 | A07 / CWE-307 | élevée |
| Credential stuffing (`stuffing`) | identifiants | T1110.004 | A07 / CWE-307 | élevée |
| DoS, DDoS, slowloris (`flood`) | disponibilité | T1499.002, T1499.003 (DDoS réseau : T1498) | — / CWE-400 | élevée |
| Reconnaissance web (`recon`) | applicative (reconnaissance) | T1595.003, T1595.002 | A01 / CWE-425 | faible |
| Scan de ports (`portscan`) | réseau | T1595.001, T1046 | — | moyenne |
| Traversée de répertoires (`traversal`) | applicative, zero-day | T1190, T1083 | A01 / CWE-22 | élevée |
| Injection de commandes (`cmdi`) | applicative, zero-day | T1190, T1059 | A03 / CWE-78 | critique |

#### 4.1.2 Injection SQL (`sqli`)

- **Principe et objectif** : une entrée concaténée dans une requête SQL en modifie la logique. Le simulateur couvre le contournement d'authentification (`admin' --`), l'extraction par `UNION SELECT`, les injections aveugles (booléennes, par erreur, temporelles via `randomblob`) et les requêtes empilées.
- **Conséquences** : usurpation du compte administrateur, vol de la base (mots de passe en clair dans la boutique), altération des données.
- **Démonstration** : `python -m aegis attack sqli --count 50` ; variantes `tool` (60 req/s, User-Agent sqlmap), `manual` (0,6 req/s) et `evasion`. Succès : page « Welcome », mot de passe divulgué, erreur SQL ou délai d'au moins 1 s.
- **Détection** : signatures SIG-1001 à SIG-1006 (`UNION SELECT`, tautologie, commentaire, requête empilée, temporisation, schéma) ; caractéristiques `n_quotes`, `n_comment_tokens`, `n_sql_keywords`, `sql_tautology`, `special_ratio`, calculées après décodage.
- **Contre-mesures** : rejet de la requête, bannissement dès la deuxième infraction ; correctifs : requêtes paramétrées (`WHERE id = ?`), hachage des mots de passe (bcrypt, Argon2), erreurs génériques, compte SQL à privilèges minimaux.

![Alerte d'injection SQL pendant la démonstration en mode IPS. À gauche : résumé (source bloquée, détecteurs, réponse appliquée) et requête affichée comme texte inerte. À droite : signature SIG-1003 déclenchée, verdict du modèle, référentiels MITRE ATT&CK, OWASP et CWE, bannissement appliqué et vérité terrain du laboratoire. Cette variante à double encodage (%2527) trompe le modèle (67,5 % « trafic légitime ») mais pas la signature : les deux couches se complètent](rapport/figures/alerte_sqli.png "w=16.4")

#### 4.1.3 Cross-site scripting (`xss`)

- **Principe et objectif** : faire exécuter du JavaScript dans le navigateur d'autres utilisateurs. Réfléchi : `/search?q=` renvoie `q` sans échappement ; stocké : un commentaire posté s'affiche brut sur `/comments` pour chaque visiteur.
- **Conséquences** : vol de session, défiguration, hameçonnage des clients.
- **Démonstration** : `python -m aegis attack xss` (variantes `classic`, `evasion`, `tool`) ; moitié réfléchi, moitié stocké ; succès = charge renvoyée telle quelle.
- **Détection** : SIG-2001 à SIG-2004 (`<script`, gestionnaires `onerror=`, URI `javascript:`, `document.cookie`) ; caractéristiques `n_xss_keywords`, `n_html_tags`, `n_angle_brackets`.
- **Contre-mesures** : rejet, bannissement à la troisième infraction ; correctifs : échappement en sortie, assainisseur HTML, en-tête Content-Security-Policy, cookies `HttpOnly`.

#### 4.1.4 Force brute (`bruteforce`)

- **Principe et objectif** : essayer dans l'ordre la liste publique des 10 000 mots de passe les plus courants contre un compte (`admin` par défaut), dont le mot de passe figure en 100e position.
- **Conséquences** : prise de contrôle d'un compte privilégié.
- **Démonstration** : `python -m aegis attack bruteforce --variant fast` (20 req/s, User-Agent hydra) ou `--variant slow` (0,6 req/s, « low and slow »).
- **Détection** : chaque requête isolée est une connexion ordinaire ; seules les fenêtres comportementales par IP la trahissent : `w60_login_attempts`, `w60_login_failures` (réponses 401), `w60_fail_ratio`, `w10_req_count`.
- **Contre-mesures** : rejet, bannissement dès la première infraction et verrouillage du compte visé 300 s (HTTP 423), efficace même si l'attaquant change d'adresse ; correctifs : authentification multifacteur (MFA), politique de mots de passe, hachage lent.

#### 4.1.5 Credential stuffing (`stuffing`)

- **Principe et objectif** : rejouer des couples identifiant/mot de passe issus de fuites, une seule fois chacun, en pariant sur leur réutilisation. La liste, synthétique, contient environ 3 % de couples valides.
- **Conséquences** : prises de contrôle multiples, fraude.
- **Démonstration** : `python -m aegis attack stuffing --variant distributed` (20 adresses, chacune lente) ou `single`.
- **Détection** : `w60_distinct_usernames` élevé, `w60_fail_ratio` proche de 1 ; la variante distribuée est la plus difficile, chaque IP restant sous les seuils de débit.
- **Contre-mesures** : rejet et bannissement dès la première infraction ; correctifs : MFA, refus des mots de passe compromis, défi adaptatif.

#### 4.1.6 Déni de service (`flood`)

- **Principe et objectif** : épuiser les ressources du service. Variantes : `dos` (une source, 120 req/s), `ddos` (botnet de 30 adresses), `slowloris` (80 connexions dont les en-têtes ne sont jamais terminés), `nokeepalive` (une connexion TCP neuve par requête).
- **Conséquences** : indisponibilité pour les utilisateurs légitimes.
- **Démonstration** : `python -m aegis attack flood --variant ddos --duration 15`.
- **Détection** : débit et régularité (`w10_req_count`, `w10_mean_iat`, `w60_req_count`, `w60_std_iat`). Slowloris, qui n'achève jamais ses requêtes, échappe à la passerelle HTTP et relève du plan réseau (la classe `dos` des jeux CIC inclut Slowloris).
- **Contre-mesures** : limitation de débit (seau à jetons, 5 req/s, rafale de 10, réponse 429) puis bannissement à la troisième infraction ; correctifs : délais de lecture des en-têtes, plafond de connexions par IP, protection anti-DDoS en amont.

#### 4.1.7 Reconnaissance web (`recon`)

- **Principe et objectif** : énumérer des chemins (SecLists) et des fichiers sensibles (`/.env`, `/.git/config`, `/backup.zip`) ; toute réponse autre que 404 est une découverte.
- **Conséquences** : fuite de secrets ou de sauvegardes, préparation des attaques suivantes.
- **Démonstration** : `python -m aegis attack recon --variant tool` (25 req/s, User-Agent gobuster) ou `stealth` (1,2 req/s, ordre aléatoire).
- **Détection** : SIG-3001 (User-Agent d'outils) et SIG-3002 (fichiers sensibles) ; `w60_404_count`, `w60_distinct_paths`, `w60_error_ratio`.
- **Contre-mesures** : rejet, bannissement après cinq infractions et pour 600 s seulement (gravité faible, risque de faux positif) ; correctifs : rien de sensible sous la racine web, contrôle d'accès.

#### 4.1.8 Scan de ports (`portscan`)

- **Principe et objectif** : scan TCP *connect* de ports connus et de leurres ; variantes `fast` (200 connexions simultanées) et `slow` (3 ports/s).
- **Conséquences** : cartographie des services exposés, première étape d'une intrusion.
- **Démonstration** : `python -m aegis attack portscan --variant slow`.
- **Détection** : hors HTTP. Les **honeyports** (2121, 2222, 2323, 4444, 5901, 6380, 9201, 27018) n'ont aucun usage légitime : toute connexion est suspecte. Le leurre répond une fois avec une bannière crédible (SSH, FTP, Redis) ; la gravité devient « élevée » à partir de trois ports en 60 s. Le modèle de flux a aussi une classe `port_scan`.
- **Contre-mesures** : bannissement dès la première connexion, valable sur tous les ports et sur la passerelle ; correctifs : fermer les services inutiles, pare-feu en refus par défaut.

#### 4.1.9 Traversée de répertoires (`traversal`, simulée)

- **Principe et objectif** : des séquences `../` font sortir `GET /download?file=` de la racine publique. Variantes : profondeurs 1 à 8, `..%2f`, double encodage `%252e`, `....//`, antislashs, octet nul `%00`. La boutique reproduit trois bogues réels (double décodage, troncature au NUL, normalisation sans contrôle) ; succès = lecture d'un faux `/etc/passwd`.
- **Conséquences** : lecture de fichiers de configuration et de secrets.
- **Démonstration** : `python -m aegis attack traversal`.
- **Détection** : famille zero-day, sans signature ni apprentissage supervisé : seul le modèle d'anomalies peut la signaler (`n_dots`, `n_slashes`, `pct_encoded`, `double_encoded`).
- **Contre-mesures** : un playbook dédié (rejet, ban à la deuxième infraction) est configuré, mais tant qu'aucun détecteur ne nomme cette classe, le playbook `anomaly` s'applique (rejet, ban après cinq infractions) ; correctif : refuser `/`, `\` et `..`, ou vérifier `os.path.commonpath` après résolution.

#### 4.1.10 Injection de commandes (`cmdi`, simulée)

- **Principe et objectif** : des métacaractères shell (`;`, `|`, `&&`, `$()`) ajoutent des commandes à l'outil `GET /tools/ping?host=` ; `FakeShell` renvoie de fausses sorties (`uid=33(www-data)`).
- **Conséquences** (sur un système réel) : exécution de code arbitraire, d'où la gravité critique.
- **Démonstration** : `python -m aegis attack cmdi`.
- **Détection** : famille zero-day, comme la précédente : `n_shell_chars`, `n_semicolons`, `n_parens`, `entropy`.
- **Contre-mesures** : playbook dédié configuré (ban dès la première infraction), playbook `anomaly` en pratique ; correctif : validation stricte de l'hôte et appel sans shell (`subprocess.run([...], shell=False)`).

#### 4.1.11 Variantes d'évasion et familles zero-day

Les variantes `evasion` (`aegis/attacks/payloads.py`) reproduisent les obfuscations courantes. SQLi : casse aléatoire (`SeLeCt`), commentaires en guise d'espaces (`UNION/**/SELECT`), espaces encodés (`%09`), commentaires exécutables MySQL (`/*!50000UNION*/`), double encodage (`%2527`). XSS : balises imbriquées (`<scr<script>ipt>`), entités HTML, `String.fromCharCode`, balises rares (`<svg onload>`). Les signatures, volontairement naïves, décodent l'URL mais ne neutralisent ni les commentaires SQL ni les entités HTML : elles jouent le rôle d'un IDS classique que l'on contourne. Les caractéristiques ML sont calculées sur un texte normalisé (entités décodées, commentaires SQL retirés). Ces requêtes forment la partition *evasion* (1 450 SQLi, 1 657 XSS), jamais vue à l'entraînement.

La traversée et l'injection de commandes (`HTTP_ZERO_DAY_ATTACKS`, `aegis/core/taxonomy.py`) ne sont **jamais montrées au modèle supervisé** et n'ont aucune signature. Un classifieur ne reconnaît que les classes apprises : l'évaluer sur des familles connues surestimerait sa capacité face à l'inconnu. Les tenir à l'écart (partition *zero-day* : 1 462 et 1 432 requêtes) simule une attaque nouvelle et mesure ce que le modèle d'anomalies, appris sur le seul trafic normal, rattrape.

### 4.2 Présentation du framework IDPS

#### 4.2.1 Architecture générale

AEGIS est un IDPS hybride en Python : un seul processus `asyncio` héberge capteurs, détection, réponse et SOC (`python -m aegis idps --mode ips --flows`). Les modèles, entraînés hors ligne sur le PC (GPU RTX 3050, 16 threads CPU), sont exportés dans `models/<plan>/` avec une carte de modèle.

```
 utilisateurs 127.0.1-9.x --+
 attaquants   127.66.F.x  --+--> PASSERELLE IDPS 127.0.0.1:8000 --> boutique vulnérable
 botnet       127.200.x.y --+    (proxy inverse, en ligne)           127.0.0.1:8080
                                    | requête + 46 caractéristiques
 HONEYPORTS (8 ports leurres) ------+
 CAPTEUR DE FLUX labo (Npcap) ------+--> MOTEUR DE DÉTECTION
 CAPTEUR DU TRAFIC RÉEL (Wi-Fi) ----+    signatures | supervisé | anomalies
                                         (+ modèle de normalité du PC)
                                            | verdict
                    +-----------------------+-----------------------+
                    v                                               v
          ALERTES agrégées                            MOTEUR DE RÉPONSE (playbooks)
          SQLite + JSONL (SIEM)                       rejet | ban | débit | compte | pare-feu
                    |
                    v
          SOC 127.0.0.1:8800 : API REST, flux temps réel, tableau de bord,
          assistant IA local (propose ; l'analyste valide)
```

Code : `aegis/idps` (passerelle, honeyports, capteurs), `aegis/features` (46 caractéristiques HTTP, dont 16 comportementales par IP sur 10 s et 60 s ; 73 de flux), `aegis/detection`, `aegis/prevention`, `aegis/events` et `aegis/soc`.

#### 4.2.2 Fonctionnement de la détection

Pour chaque requête, la passerelle refuse d'emblée une IP bannie (403) ou limitée (429), lit le chemin brut et le corps (64 Ko au plus), calcule les caractéristiques, interroge les détecteurs, lève l'alerte, applique le playbook, puis transmet ou refuse ; le code de réponse (401, 404) alimente ensuite les fenêtres comportementales. Le **temps de détection** affiché au SOC couvre caractéristiques et détecteurs.

La **fusion** (`aegis/detection/engine.py`) combine trois détecteurs :

1. **Signatures** : 12 expressions régulières (`config/signatures.yaml`) appliquées à la requête et au chemin décodés, et au User-Agent.
2. **Modèle supervisé** : attaque si P(attaque) = 1 - P(bénin) >= seuil, seuil calibré sur la validation pour un taux de faux positifs cible (1 % par défaut, jamais sous 0,5) et stocké dans l'artefact ; l'étiquette est la classe d'attaque la plus probable.
3. **Modèle d'anomalies** : consulté seulement si les deux premiers concluent « bénin » ; appris sur du trafic normal uniquement, seuil au quantile (1 - FPR cible) des scores bénins de validation ; étiquette `anomaly`.

La **confiance** vaut P(attaque) pour le modèle, la confiance de la règle pour une signature seule, et 1 - (1 - c1)(1 - c2) quand les deux détecteurs désignent la même classe ; pour une anomalie, elle croît de 0,5 à 0,99 avec l'écart au seuil. La **gravité** provient de la taxonomie et baisse d'un niveau si la confiance est inférieure à 0,6.

Sur le plan réseau, chaque flux terminé passe par le classifieur de flux (6 classes : bénin, DoS, DDoS, scan de ports, force brute, botnet ; appris sur CIC-IDS2017/2018) puis par un modèle d'anomalies ; les flux du trafic réel sont comparés au **modèle de normalité du PC** (`models/real/`), appris sans étiquettes sur `pc_real_flows` et calibré pour environ 1 % d'alertes.

L'**agrégation** fusionne les détections de même triplet (IP source, type d'attaque, plan) espacées de moins de 60 s en une alerte dont le compteur augmente : une inondation ne submerge pas l'analyste. L'**explication par occlusion**, calculée une fois par alerte et valable pour tout modèle, remplace chaque caractéristique par sa médiane bénigne : la baisse de P(attaque) (ou du score d'anomalie) mesure sa contribution, et les cinq premières sont affichées.

#### 4.2.3 Prévention et mitigation

| Classe | Actions du playbook | Ban à partir de |
|---|---|---|
| sqli / xss | rejet, ban | 2 / 3 infractions |
| brute_force | rejet, ban, verrouillage du compte (300 s) | 1 |
| credential_stuffing | rejet, ban | 1 |
| dos | limitation de débit, ban | 3 |
| recon | rejet, ban de 600 s | 5 |
| port_scan | ban | 1 |
| anomaly | rejet, ban | 5 |

Les infractions sont comptées par IP sur 5 minutes. Le bannissement est temporaire : 15 minutes, doublées à chaque récidive sur 24 h, plafonnées à 24 h, avec liste blanche. Cette gradation limite le coût d'un faux positif : seul un comportement répété conduit au bannissement. Le blocage est appliqué par la passerelle (exécuteur `inline`) ; les exécuteurs `windows` (`netsh advfirewall`) et `iptables` produisent la règle de pare-feu équivalente, **en simulation par défaut**, car l'appliquer exige des droits administrateur et le pare-feu Windows ne filtre pas la boucle locale. En mode IDS, les actions sont seulement enregistrées comme « recommandées ». L'analyste peut aussi bannir, débannir, déverrouiller un compte ou basculer IDS/IPS.

#### 4.2.4 Déploiement en ligne ou passif

Le plan HTTP est **en ligne** : comme un WAF ou Suricata en mode IPS, la passerelle est sur le chemin des requêtes et peut refuser de les transmettre. Devenue critique pour la disponibilité, elle doit être rapide (fenêtres glissantes mises à jour en O(1)) et **laisser passer en cas d'erreur interne**. Le plan réseau est **passif** : les capteurs Npcap observent des flux terminés et la réaction consiste à bannir l'auteur pour ses connexions suivantes ; pour un flux sortant du PC, le suspect est le serveur distant. Le capteur du trafic réel ne conserve que des métadonnées (adresses, volumes, programme, nom de serveur issu du DNS ou du SNI TLS), jamais le contenu des paquets ; un blocage effectif y passerait par la règle de pare-feu générée.

#### 4.2.5 Sécurité du framework

- **Confinement** : tous les services écoutent sur 127.0.0.1 ; les requêtes injectables de la boutique s'exécutent sur une base SQLite jetable, sous un autorisateur en lecture seule, avec limites de temps et de taille.
- **Intégrité des modèles** : un fichier `joblib` (pickle) peut exécuter du code au chargement ; son SHA-256 est comparé à la carte de modèle et un modèle altéré est refusé.
- **Exécuteurs** : adresses validées, commandes passées en liste d'arguments, sans shell.
- **SOC** : Content-Security-Policy sans script en ligne, pas d'`innerHTML` avec des données, en-tête anti-CSRF, liste blanche de l'en-tête Host contre le *DNS rebinding*. Un déploiement réel ajouterait authentification, rôles et TLS.
- **Assistant** : 100 % local (modèle de compréhension du langage entraîné sur le PC et système expert), en lecture seule ; il ne fait que **proposer** des actions que l'analyste valide, et les chaînes venant de l'attaquant sont marquées non fiables (défense contre l'injection de prompt).

#### 4.2.6 Raisons du choix

Le cahier des charges impose d'intégrer un modèle d'apprentissage dans l'IDPS. Construire le framework garantit que **le même code** calcule les caractéristiques à l'entraînement et en production, le jeu AEGIS-Lab étant capturé par la passerelle elle-même. Les fenêtres comportementales par IP rendent visibles la force brute et le credential stuffing, que des règles par requête décrivent mal. Le poste (Windows, sans Linux ni Docker) rend malaisé un déploiement en ligne de Snort ou Suricata sur la boucle locale. Enfin, chaque mécanisme reste lisible en Python ; la couche de signatures reproduit volontairement l'approche de Snort et Suricata comme référence.

#### 4.2.7 Étude comparative

| Critère | Snort | Suricata | Zeek | AEGIS |
|---|---|---|---|---|
| Approche de détection | signatures et inspecteurs de protocoles | signatures compatibles Snort, scripts Lua | analyse comportementale scriptée, journaux de métadonnées | hybride : signatures, supervisé, anomalies, honeyports |
| Prévention en ligne | oui (mode inline) | oui (NFQUEUE, AF_PACKET, WinDivert) | non (passif) ; réaction via NetControl | oui pour HTTP (proxy inverse) ; ban a posteriori pour les flux |
| Profondeur protocolaire | élevée (HTTP, DNS, SMB, SMTP) | très élevée (nombreux analyseurs, métadonnées TLS, fichiers) | très élevée (journaux par protocole) | HTTP et flux L3/L4 seulement |
| Capacité zero-day | faible : ce que décrivent les règles | faible à moyenne | moyenne : scripts, chasse a posteriori | conçue et mesurée : anomalies, normalité du PC |
| Explicabilité | élevée (règle, message) | élevée (règle, journaux EVE JSON) | élevée (journaux), interprétation par l'analyste | règle, contributions par occlusion, MITRE, assistant |
| Maintenance | mises à jour des règles (Talos, communauté) | jeux de règles ET Open/Pro | écriture et maintien de scripts | réentraînement face à la dérive, règles YAML |
| Déploiement | C/C++, plusieurs Gbit/s | multi-thread, très haut débit | capteur passif (SPAN/TAP), grappe | Python, un hôte, débit limité, laboratoire |

**Discussion.** Snort et Suricata restent nettement supérieurs pour les menaces **connues** : moteurs compilés, débits de plusieurs Gbit/s, jeux de règles maintenus par des équipes professionnelles, très peu de faux positifs sur des signatures éprouvées ; Suricata y ajoute le multi-thread, une large couverture protocolaire et des journaux faciles à intégrer à un SIEM. Zeek excelle en visibilité et en investigation, matière première de la chasse aux menaces, mais ne bloque rien par lui-même. AEGIS n'est pas un substitut : c'est un prototype de laboratoire, limité au HTTP et aux flux, au débit borné par Python, dont les modèles doivent être réentraînés quand le trafic dérive et constituent eux-mêmes une surface d'attaque (évasion adverse, empoisonnement). Son apport est complémentaire : détection comportementale à la couche 7, mesure explicite des attaques inconnues, explications, réponses graduées, intégration au SOC. Une architecture réaliste associerait Suricata en ligne au périmètre, Zeek pour les métadonnées et une couche d'apprentissage de type AEGIS consommant leurs journaux. Les performances mesurées figurent aux sections 4.5 (comparaison des modèles) et 4.6 (démonstration IDS/IPS).

![Mini-SOC en mode IPS à la fin de la démonstration : à la question « Que dois-je faire ? », l'analyste IA local résume les alertes agrégées par source et propose des actions (bannir une IP 15 min, clôturer une alerte) que l'analyste humain valide ou non](reports/demo/20261219_044952/screenshots/soc_assistant_todo.png "w=15")
