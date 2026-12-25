### 4.3 Constitution et préparation des jeux de données

AEGIS utilise conjointement les deux options du cahier des charges : des jeux **synthétiques** générés dans notre laboratoire (option A) et des jeux **publics** (option B), complétés par le trafic réel, non étiqueté, du PC. Chaque jeu préparé (`data/prepared/<nom>/`, un fichier Parquet par partition) possède une fiche `card.json` traçant provenance, nettoyage et effectifs, source des chiffres ci-dessous.

| Jeu | Plan | Origine | Caract. | Entraîn. / Valid. / Test | Tests spéciaux |
|---|---|---|---|---|---|
| `aegis_lab_http` | HTTP | laboratoire (A) | 46 | 36 954 / 6 988 / 7 406 | zero-day 2 894 ; évasion 3 107 |
| `aegis_lab_flows` | réseau | laboratoire (A) | 73 | 5 290 / 998 / 480 | — |
| `cicids2017` | réseau | public, *improved* | 73 | 1 279 133 / 274 103 / 274 108 | zero-day 151 ; attempted 9 106 |
| `csecicids2018` | réseau | public, *improved* | 73 | 2 723 972 / 583 711 / 583 722 | zero-day 572 ; attempted 371 |
| `cic_combined` | réseau | union des deux CIC | 73 | 4 003 105 / 857 814 / 857 830 | zero-day 723 ; attempted 9 477 |
| `nsl_kdd` | référence | public | 122 | 107 076 / 18 897 / 22 544 | zero-day 3 750 |
| `pc_real_flows` | réseau | PC réel, **non étiqueté** | 73 | temporel 70 / 15 / 15 % | — |

#### 4.3.1 Option A : jeux synthétiques du laboratoire

**Génération.** La commande `python -m aegis capture --duration 900 --users 60` lance la boutique vulnérable (127.0.0.1:8080), la passerelle IDPS en mode IDS avec capture (127.0.0.1:8000) et le capteur de flux Npcap sur l'interface de bouclage. Pendant 15 minutes (graine 42), tout le trafic reste dans 127.0.0.0/8 :

- **60 utilisateurs simulés** selon **8 profils** (acheteur, titulaire de compte, commentateur, client d'API, sonde de disponibilité, robot d'indexation, bureau derrière une adresse NAT, utilisateur avancé), avec des **négatifs difficiles** : requêtes légitimes d'apparence suspecte (« select comfort mattress », `<b>bold</b>` dans un commentaire) ;
- **59 campagnes d'attaque** : 8 par famille (injection SQL, XSS, force brute, bourrage d'identifiants, inondations DoS/DDoS/slowloris, reconnaissance web), 4 de traversée de répertoires, 4 d'injection de commandes et 3 balayages de ports, chacune avec ses propres adresses sources, son débit et une portion disjointe des listes de charges utiles.

**Vérité terrain.** Nos générateurs ajoutent des en-têtes `X-Lab-Truth-*` (classe, variante, campagne) que la passerelle enregistre puis retire : ils ne sont **jamais** des caractéristiques. Chaque requête est stockée avec les **46 caractéristiques calculées à l'arrivée** par le code même de production (`aegis/features/http.py`), d'où aucun décalage entre entraînement et production.

**`aegis_lab_http`** : 57 368 requêtes brutes, 7 classes apprises.

| Partition | benign | dos | xss | sqli | credential_stuffing | recon | brute_force |
|---|---|---|---|---|---|---|---|
| Entraînement | 10 131 | 13 457 | 3 065 | 2 636 | 2 609 | 2 586 | 2 470 |
| Validation | 2 169 | 1 972 | 591 | 398 | 551 | 543 | 764 |
| Test | 2 156 | 3 065 | 496 | 311 | 617 | 340 | 421 |

*Nettoyage* : 19 requêtes sans vérité terrain supprimées, valeurs non finies remplacées par 0, plafond de 60 000 lignes par classe d'attaque (non atteint) ; 123 doublons et 2 vecteurs contradictoires sont signalés mais conservés (répétitions normales du trafic).

*Découpage par campagne* : les 90 groupes (40 campagnes d'attaque, 50 groupes bénins) sont affectés en bloc à une partition, pour environ 70/15/15 % des lignes de chaque classe. Un découpage aléatoire placerait des requêtes quasi identiques d'une même attaque en entraînement et en test, surestimant les scores (fuite de données).

**`aegis_lab_flows`** est la vue réseau des mêmes 15 minutes : 6 768 flux (après retrait de 38 flux internes) décrits par les 73 caractéristiques des jeux CIC et étiquetés d'après le plan d'adressage : benign 1 365, dos 3 531, port_scan 1 585, web_attack 118, brute_force 109, ddos 60. Découpé par adresse cliente (272 groupes), petit et déséquilibré (2 flux port_scan en test), il évalue les modèles réseau sur *notre* trafic.

#### 4.3.2 Option B : jeux publics

**Pourquoi les versions « improved ».** Les CIC-IDS2017 et CSE-CIC-IDS2018 originaux contiennent des erreurs d'étiquetage et de construction des flux (Engelen et al., 2021 ; Liu et al., 2022). KU Leuven DistriNet a régénéré les flux avec un CICFlowMeter corrigé et ré-étiqueté les données ; nous utilisons ces versions, vérifiées par SHA-256.

- **CIC-IDS2017** : 5 jours de juillet 2017 (Canadian Institute for Cybersecurity), 2 099 976 flux bruts.
- **CSE-CIC-IDS2018** : 10 jours de 2018 sur AWS, 63 195 145 flux ; échantillonnage uniforme dans le temps (bénin plafonné à 2,5 millions, chaque attaque à 800 000, attaques rares conservées).

Les étiquettes d'origine sont harmonisées vers une taxonomie commune (« DoS Hulk » vers dos, par exemple).

| Classe (entr. + valid. + test) | CIC-IDS2017 | % | CSE-CIC-IDS2018 | % |
|---|---|---|---|---|
| benign | 1 425 473 | 78,0 | 2 002 742 | 51,5 |
| dos | 171 634 | 9,4 | 800 000 | 20,6 |
| ddos | 95 144 | 5,2 | 800 000 | 20,6 |
| port_scan | 127 424 | 7,0 | 51 545 | 1,3 |
| brute_force | 6 933 | 0,4 | 94 197 | 2,4 |
| botnet | 736 | 0,04 | 142 921 | 3,7 |
| **Total** | **1 827 344** | | **3 891 405** | |

![Répartition des classes de cic_combined (CIC-IDS2017 + CSE-CIC-IDS2018) par partition, échelle logarithmique : les classes rares (Heartbleed, infiltration, web_attack) forment l'ensemble zero-day, les attaques « Attempted » leur propre partition](reports/datasets/figures/cic_combined_classes.png "w=16.4")

*Nettoyage* : adresses IP, ports source et horodatages exclus des caractéristiques (raccourcis non généralisables) ; valeurs infinies remplacées par 0 ; négatifs impossibles (débordement 16 bits des longueurs d'en-tête) ramenés à 0 ; doublons exacts supprimés (263 361 en 2017, 534 716 en 2018) ; 14 lignes à étiquettes contradictoires supprimées (2017) ; classes de moins de 300 lignes (web_attack, infiltration, Heartbleed) déplacées vers **zero-day**.

*Attaques « Attempted »* : les flux d'attaque sans comportement malveillant visible sont marqués `<attaque> - Attempted`, et les auteurs suggèrent de les ré-étiqueter bénins. AEGIS ne le fait pas (« rien n'est bénin sans preuve ») : retirés de l'apprentissage, ils gardent leur vraie classe et forment la partition **attempted**.

*Découpage temporel* : pour chaque couple (fichier, étiquette d'origine), les 70 % de flux les plus anciens vont en entraînement, les 15 % suivants en validation, les 15 % les plus récents en test. Un tirage aléatoire mêlerait les flux quasi identiques d'une même rafale (fuite) ; ici le modèle est évalué sur du trafic *postérieur*, comme en production, chaque outil d'attaque restant présent partout. Le port destination étant une caractéristique (les DoS de 2017 visent uniquement le port 80), nous évaluons aussi en croisé 2017/2018.

**NSL-KDD** sert de référence académique (DARPA 1998 sans doublons) pour se comparer à la littérature, sans représenter le trafic actuel. Ses 41 caractéristiques donnent 122 colonnes après encodage one-hot ajusté sur l'entraînement seul. Classes en entraînement : benign 57 242, dos 39 038, probe 9 907, r2l 845, u2r 44. KDDTrain+ est découpé 85/15 (stratifié) ; le test est le KDDTest+ officiel.

#### 4.3.3 Trafic réel du PC (`pc_real_flows`)

Enregistré passivement sur la carte Wi-Fi avec les 73 caractéristiques des jeux CIC, ce jeu est étiqueté **`unlabeled`, jamais `benign`** : personne n'a inspecté ces flux, et une machine réelle peut être compromise à l'insu de son utilisateur. Il sert uniquement à apprendre, sans étiquettes, le modèle de normalité du PC et à mesurer le taux de fausses alertes en conditions réelles (découpage temporel 70/15/15 %). Deux enregistrements (dont une session de 2 h 30) totalisent 5 612 flux : 3 928 pour l'apprentissage, 842 pour le seuil et 842, les plus récents, pour la mesure. **Confidentialité** : seules les métadonnées sont conservées (extrémités, horaires, volumes, programme, nom de serveur), jamais le contenu des paquets ; les données restent sur le PC, hors du dépôt Git.

#### 4.3.4 Ensembles de test spéciaux

Jamais utilisés pour l'apprentissage :

- **zero-day** : familles absentes de l'entraînement (traversée de répertoires 1 462 et injection de commandes 1 432 au laboratoire ; web_attack, infiltration, Heartbleed pour CIC ; 17 types d'attaques propres à KDDTest+), pour tester la détection de l'inconnu ;
- **évasion** : variantes obfusquées d'attaques connues (XSS 1 657, SQLi 1 450), pour mesurer la robustesse aux contournements ;
- **attempted** : attaques CIC sans effet visible (9 106 en 2017, 371 en 2018), pour mesurer la part que les modèles signalent encore.
