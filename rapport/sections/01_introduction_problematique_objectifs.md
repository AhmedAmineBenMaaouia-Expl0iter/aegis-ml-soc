## 1. Introduction

### 1.1 La cybersécurité

La cybersécurité désigne l'ensemble des moyens techniques, organisationnels et humains mis en œuvre pour protéger les systèmes d'information, les réseaux et les données contre les actions malveillantes. Elle vise à garantir trois propriétés (triade CID) : la **confidentialité** (seules les personnes autorisées accèdent à l'information), l'**intégrité** (l'information n'est pas altérée illégitimement) et la **disponibilité** (les services restent accessibles). Une cyberattaque est toute action portant atteinte à l'une de ces propriétés.

### 1.2 Des systèmes et des réseaux exposés

Plusieurs facteurs expliquent l'exposition permanente des systèmes :

- une **surface d'attaque** croissante : applications web ouvertes sur Internet, services distants, objets connectés ;
- des **vulnérabilités logicielles** récurrentes, dont les injections, en tête du Top 10 de l'OWASP ;
- des **faiblesses humaines et de configuration** : mots de passe faibles ou réutilisés, services inutiles actifs ;
- l'**industrialisation** des attaques : outils automatisés, réseaux de machines compromises (botnets).

S'y ajoute une asymétrie structurelle : le défenseur doit tout protéger, alors qu'une seule faille suffit à l'attaquant.

### 1.3 Apport de l'intelligence artificielle

Le volume de requêtes, de flux et de journaux dépasse largement ce qu'un analyste peut examiner. L'apprentissage automatique (*machine learning*) apprend, à partir d'exemples, les régularités qui distinguent une activité légitime d'une activité malveillante. L'apprentissage **supervisé** reconnaît des familles d'attaques connues à partir de données étiquetées ; l'apprentissage **non supervisé** modélise le comportement normal et signale ce qui s'en écarte, ce qui ouvre la voie à la détection d'attaques inédites. L'IA peut aussi aider l'analyste à trier et comprendre les alertes. Elle reste toutefois dépendante de la qualité des données et produit, elle aussi, de fausses alertes.

### 1.4 Pourquoi un IDPS

Un **IDS** (*Intrusion Detection System*) observe le trafic et lève des alertes sans agir ; un **IPS** (*Intrusion Prevention System*), placé en coupure du trafic, peut bloquer une action malveillante. Un **IDPS** réunit les deux fonctions. La détection seule laisse l'attaque se poursuivre pendant le délai de réaction humain ; la prévention sans détection fiable bloque des utilisateurs légitimes. Coupler détection précise et réponse proportionnée est donc au cœur du projet.

### 1.5 Périmètre du projet AEGIS

AEGIS est un **mini-SOC** (*Security Operations Center*) bâti autour d'un **IDPS à base d'apprentissage automatique**, écrit en Python et exécuté entièrement sur un ordinateur portable (GPU RTX 3050, 16 threads CPU), sur lequel tous les modèles sont entraînés. Il couvre deux terrains :

- un **laboratoire contrôlé**, confiné à la boucle locale 127.0.0.0/8 : une boutique web volontairement vulnérable (injections SQL et XSS réelles ; traversée de répertoires et injection de commandes simulées, sans accès au disque ni exécution de commande), des utilisateurs légitimes simulés et des outils d'attaque qui refusent toute cible hors boucle locale ; chaque acteur a sa propre plage d'adresses (127.0.1.x à 127.0.9.x pour les utilisateurs, 127.66.x.x pour les attaquants, 127.200.x.x pour un botnet) ;
- le **trafic réel du PC**, observé passivement : seules les métadonnées des flux sont conservées (programme, nom du serveur contacté), jamais le contenu des paquets.

Rien n'est exposé à Internet ; les règles de pare-feu sont générées en simulation.

![Architecture d'AEGIS : laboratoire en boucle locale, passerelle IDPS en coupure (trois détecteurs, playbooks), plan réseau (flux du laboratoire et trafic réel du PC) et mini-SOC](rapport/figures/architecture.png "w=16.4")

## 2. Problématique

La question centrale est : *comment détecter automatiquement, en temps réel et avec peu de fausses alertes, des activités malveillantes connues ou inconnues, puis y répondre de façon proportionnée sans pénaliser les utilisateurs légitimes ?*

### 2.1 Distinguer le normal de l'anormal

- **Détection automatique et rapide.** Placé en ligne, l'IDPS retarde chaque requête inspectée : son verdict doit tomber en quelques millisecondes.
- **Frontière floue.** Des requêtes légitimes ressemblent à des attaques (la recherche « union jack flag » contient le mot-clé SQL *union*) ; à l'inverse, certaines attaques sont invisibles à l'échelle d'une requête : une connexion échouée est banale, trente en quinze secondes depuis la même adresse ne le sont pas.
- **Attaques inconnues (zero-day).** Un modèle supervisé ne reconnaît que les classes apprises ; une attaque nouvelle doit apparaître comme un écart à la normalité.
- **Fausses alertes.** Le trafic bénin étant très majoritaire, 1 % de faux positifs sur des millions de flux représente des milliers d'alertes inutiles ; en mode prévention, chaque faux positif est un utilisateur bloqué.
- **Réaction automatique.** L'humain est trop lent face à une attaque automatisée ; la réponse automatique doit toutefois rester graduée et réversible.

### 2.2 Limites des solutions traditionnelles

| Approche | Atouts | Limites |
|---|---|---|
| Signatures (type Snort, Suricata) | précises, explicables | aveugles aux attaques nouvelles ; contournables par obfuscation (encodage, commentaires SQL) |
| Seuils statiques | simples | fixés a priori, inadaptés à la diversité des usages (un bureau derrière une même adresse NAT) ; contournables en restant sous le seuil |
| Apprentissage automatique seul | généralise à partir d'exemples | dépend des données, peu explicable, sans levier d'action s'il n'est pas intégré |

Ces approches étant complémentaires, AEGIS adopte une **approche hybride** : signatures pour les motifs connus, modèle supervisé pour les familles d'attaques (y compris comportementales), modèle d'anomalies pour l'inconnu, le tout intégré dans un IDPS qui leur donne un moyen d'agir.

### 2.3 Difficultés propres aux données

- **Déséquilibre des classes.** La partition d'entraînement de CIC-IDS2017 compte 997 828 flux bénins pour 515 flux de botnet. Un modèle répondant toujours « bénin » y atteindrait 78 % d'exactitude : cette métrique seule est trompeuse, d'où le recours au rappel, à la F1 par classe et au taux de faux positifs.
- **Fuite de données.** Un découpage aléatoire placerait des requêtes quasi identiques d'une même campagne en entraînement et en test, surestimant les scores. Les doublons (263 361 retirés de CIC-IDS2017) et certains raccourcis posent le même problème : dans CIC-IDS2017, les attaques DoS ne visent que le port 80, si bien qu'un modèle peut apprendre le port plutôt que le comportement.
- **Décalage de domaine.** Les jeux publics ont été enregistrés sur d'autres réseaux, en 2017 et 2018 : un modèle excellent sur leur partition de test peut multiplier les fausses alertes sur un réseau réel, dont le trafic n'est ni étiqueté ni présumé bénin.
- **Qualité des étiquettes.** Les jeux CIC originaux comportent des erreurs d'étiquetage connues ; et considérer comme bénins les flux marqués « Attempted » reviendrait à déclarer normal un trafic d'attaque.

## 3. Objectifs

L'objectif général est de concevoir, réaliser et évaluer un IDPS fondé sur l'apprentissage automatique, capable de détecter puis de prévenir des cyberattaques en environnement contrôlé. Le tableau reprend les objectifs du cahier des charges (lignes 1 à 9) et les extensions d'AEGIS (lignes 10 et 11).

| # | Objectif | Réalisation dans AEGIS | Où dans le projet |
|---|---|---|---|
| 1 | Choisir et expliquer des attaques (réseau, applicatives, disponibilité, identifiants) | SQLi, XSS, force brute, bourrage d'identifiants, DoS/DDoS/slowloris, reconnaissance web, balayage de ports, traversée de répertoires, injection de commandes ; correspondance MITRE ATT&CK, OWASP, CWE | `aegis/attacks/`, `aegis/core/taxonomy.py` |
| 2 | Implémenter des attaques fonctionnelles en environnement contrôlé | boutique vulnérable ; outils bridés à la boucle locale | `aegis/lab/target_app.py`, `aegis/core/safety.py` |
| 3 | Présenter et mettre en œuvre le cadre IDPS | passerelle en ligne (proxy inverse 127.0.0.1:8000), trois détecteurs par requête HTTP, ports leurres, capteur de flux Npcap | `aegis/idps/`, `aegis/detection/` |
| 4 | Construire et documenter un jeu de données (synthétique ou public) | les deux : capture étiquetée du laboratoire (46 caractéristiques HTTP, 73 de flux), CIC-IDS2017 et CSE-CIC-IDS2018 corrigés, NSL-KDD ; trafic réel non étiqueté | `aegis/datasets/`, `data/prepared/*/card.json`, `docs/03_DATASETS.md` |
| 5 | Appliquer l'apprentissage supervisé (DT, RF, KNN, SVM, LR, XGBoost) | ces six modèles, plus Extra Trees, SVM linéaire, LightGBM et un réseau de neurones PyTorch ; hyperparamètres optimisés (Optuna) | `aegis/ml/zoo.py`, `aegis/ml/tuning.py` |
| 6 | Appliquer l'apprentissage non supervisé (K-Means, DBSCAN, Isolation Forest, One-Class SVM, LOF) | ces cinq méthodes plus un autoencodeur, entraînés sur le seul trafic bénin | `aegis/ml/zoo.py` |
| 7 | Évaluer (exactitude, précision, rappel, F1, taux de faux positifs, temps de détection) | latence par requête ; tests zero-day, évasion, « Attempted » et croisés 2017/2018 | `aegis/ml/evaluate.py`, `aegis/ml/cross.py`, `reports/ml/` |
| 8 | Choisir le meilleur modèle du point de vue sécurité | contraintes (faux positifs ≤ 1 %, latence p99 ≤ 5 ms), puis F1 macro sur les classes d'attaque, mesurées sur la partition de validation (le test ne fait que rendre compte) | `aegis/ml/selection.py` |
| 9 | Intégrer le modèle : IDS (alerte, journalisation) et IPS (blocage, filtrage, isolement) | modes `ids`/`ips` ; règle P(attaque) = 1 − P(bénin) ≥ seuil ; playbooks gradués (rejet, bannissement à durée croissante, limitation de débit, verrouillage de compte) ; journaux SQLite et JSONL ; vérification SHA-256 des modèles | `aegis/idps/`, `aegis/prevention/`, `aegis/events/` |
| 10 | Extension : mini-SOC assisté par IA | tableau de bord (127.0.0.1:8800) ; assistant 100 % local (modèle de compréhension du langage entraîné sur le PC et système expert) qui propose des actions, validées par l'analyste | `aegis/soc/` |
| 11 | Extension : surveiller le trafic réel du PC | capteur passif de métadonnées ; modèle de normalité propre au PC, appris sans étiquettes | `aegis/idps/realtraffic.py`, `aegis/ml/realbaseline.py` |

Trois exigences transversales s'y ajoutent : une **évaluation honnête** (familles zero-day jamais montrées au modèle supervisé, découpages par campagne ou temporels, attaques « Attempted » jamais réétiquetées bénignes) ; la **sécurité d'AEGIS lui-même** (confinement à la boucle locale, intégrité des modèles, assistant sans pouvoir d'action) ; la **reproductibilité** (fiche par jeu de données, démonstration `python -m aegis demo`).
