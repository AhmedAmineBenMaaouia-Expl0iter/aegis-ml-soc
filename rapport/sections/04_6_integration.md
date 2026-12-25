### 4.6 Intégration du modèle dans le framework IDPS

Un modèle n'a de valeur pour la sécurité que s'il décide en production, vite et avec peu de fausses alertes : cette section le vérifie dans l'IDPS déployé, en démonstration et sur le trafic réel du PC.

#### 4.6.1 Chaîne de décision en production

Au démarrage, l'IDPS charge trois plans de modèles, après vérification de leur empreinte SHA-256 (section 4.2.5) :

- `models/http` : MLP (PyTorch) et One-Class SVM, appris sur `aegis_lab_http` ;
- `models/network` : LightGBM et One-Class SVM, appris sur `cic_combined` ;
- `models/real` : One-Class SVM appris sans étiquettes sur le trafic de ce PC (section 4.6.3).

Une requête web suit la chaîne de la section 4.2.2 : 46 caractéristiques calculées par le code même qui a produit le jeu d'entraînement (aucun écart entre apprentissage et production), 12 signatures, le MLP (attaque si P(attaque) = 1 − P(bénin) ≥ 0,5, seuil par défaut qui respectait déjà la cible de faux positifs en validation), puis le One-Class SVM si rien n'a été détecté ; le verdict déclenche le playbook de sa classe (section 4.2.3).

**IDS et IPS.** La détection est identique dans les deux modes ; en IDS, les actions sont seulement recommandées. Le mode IDS sert de répétition à blanc : on mesure les faux positifs avant d'activer la prévention, comme pour la mise en service d'un IPS réel.

**Temps de détection.** Pendant la démonstration, la chaîne de détection (caractéristiques, signatures, MLP, One-Class SVM) a pris 0,95 ms au p50, 2,13 ms au p95 et 2,52 ms au p99 (5 000 dernières requêtes inspectées). Mesurés hors ligne (une requête à la fois, sur CPU), le MLP déployé prend seul 0,12 ms au p99 et les deux modèles au plus 0,83 ms : le reste tient vraisemblablement aux caractéristiques, aux signatures et à la charge du processus, qui héberge aussi les capteurs et le SOC. Le départage par la latence (section 4.5.2) se vérifie ici : avec le SVM linéaire calibré, d'abord déployé, la même démonstration donnait 3,9 ms au p50 et 6,6 ms au p99.

#### 4.6.2 Démonstration IDS puis IPS

`python -m aegis demo --flows --real --screenshots` démarre la boutique et l'IDPS en mode IDS ; 25 utilisateurs légitimes naviguent tout du long. Dix campagnes d'attaque sont jouées, puis l'IDPS bascule en IPS et les rejoue depuis de nouvelles adresses, pour que les infractions comptées par adresse sur 5 minutes (même en IDS) et les fenêtres comportementales de la première phase n'avantagent pas la seconde. La vérité terrain voyage dans des en-têtes `X-Lab-Truth-*`, jamais utilisés comme caractéristiques et retirés par la passerelle avant transmission à la boutique : ils servent uniquement à noter AEGIS.

Tableau : mêmes attaques en mode IDS puis IPS avec les modèles déployés (succès = objectif atteint selon le simulateur)

| Attaque | Succès IDS | IDS : détectées / inspectées | Succès IPS | IPS : refusées / envoyées |
|---|---|---|---|---|
| Injection SQL classique | 35 | 60 / 60 | 0 | 60 / 60 |
| Injection SQL, évasion | 15 | 40 / 40 | 0 | 40 / 40 |
| XSS | 45 | 41 / 41 | 1 | 40 / 40 |
| Force brute | 1 | 220 / 220 | 0 | 220 / 220 |
| Credential stuffing | 4 | 160 / 160 | 0 | 160 / 160 |
| Inondation (DoS) | 1 828 | 1 827 / 1 828 | 2 | 1 824 / 1 826 |
| Reconnaissance web | 0 | 200 / 200 | 0 | 200 / 200 |
| Traversée (zero-day) | 11 | 40 / 40 | 0 | 40 / 40 |
| Injection de commandes (zero-day) | 13 | 40 / 40 | 0 | 40 / 40 |
| Scan de ports | 12 ports ouverts | hors HTTP | 12 ports ouverts | 0 / 428 |

En IDS, la boutique étant vulnérable, les attaques aboutissent presque toutes (la reconnaissance ne trouve rien), mais chaque attaque web est détectée dès sa première requête (temps de détection 0,0 s), y compris les variantes d'évasion et les deux familles zero-day jamais apprises, signalées sous une classe apprise ou comme `anomaly`. Seule exception, la première requête de l'inondation passe inaperçue (0,002 s) : ses fenêtres comportementales doivent d'abord se remplir.

En IPS, les attaques web sont bloquées (403) dès leurs premières requêtes (temps de blocage 0,0 s), et les playbooks graduent la réponse. Pour l'injection SQL classique, envoyée en alternance depuis deux adresses, seules 2 requêtes sont analysées et rejetées ; les deux adresses sont alors bannies et les 58 suivantes refusées à l'entrée, sans analyse. Pour la force brute, la première détection bannit l'adresse et verrouille le compte visé. Trois écarts s'expliquent :

- **Inondation, 2 succès** : le playbook `dos` limite d'abord le débit et ne bannit qu'à la troisième infraction ; un faux positif sur un client très actif ne coûte ainsi qu'un ralentissement.
- **XSS, 1 succès malgré 40 refus sur 40** : artefact du simulateur. Il relit enfin `/comments` depuis son adresse déjà bannie (41e requête, refusée elle aussi) et y cherche toutes les charges « stockées » de son dictionnaire (3 967, et non les 20 envoyées) ; or le fragment `</body>` figure dans la page de refus 403. Le même biais gonfle le compte en IDS (45 succès pour 40 requêtes). Aucune injection n'a donc réussi contre l'IPS, mais les commentaires piégés en phase IDS restent en base : l'IPS bloque les nouvelles injections sans nettoyer les données déjà compromises. Ces deux défauts du simulateur, qui ne touchent que le décompte des succès et non la détection, ont été corrigés après la démonstration (tests de non-régression).
- **Scan de ports, 12 ports ouverts** : hors HTTP, le scan est détecté par les honeyports et le capteur de flux ; en IPS, l'adresse est bannie de la passerelle et des leurres, mais la règle de pare-feu reste simulée (section 4.2.3).

Tableau : trafic légitime pendant la démonstration (25 utilisateurs simulés)

| Phase | Requêtes légitimes inspectées | Signalées comme attaque | Taux de faux positifs | Refusées par l'IPS |
|---|---|---|---|---|
| IDS | 1 235 | 7 | 0,57 % | 0 |
| IPS | 1 120 | 3 | 0,27 % | 3 |

En IPS, 3 requêtes légitimes ont été refusées : la prévention a un coût, faible mais réel. Ces taux restent sous le FPR de 0,83 % du modèle hybride en test, dû surtout au One-Class SVM (0,79 % contre 0,05 % pour le MLP) : c'est le prix de la détection de l'inconnu. Grâce à la gradation des playbooks, aucun utilisateur légitime n'a été banni.

![Tableau des scores du laboratoire après la démonstration (phases IDS et IPS cumulées) : par type d'attaque, requêtes reçues, inspectées, détectées et refusées, taux de détection et taux de refus (environ 50 %, seule la phase IPS bloquant) ; trafic légitime : 10 requêtes signalées sur 2 355 (0,4 %), 3 refusées. Bandeau : mode IPS, 66 alertes, 23 adresses bloquées, détection p95 de 2,13 ms](reports/demo/20261219_044952/screenshots/soc_scoreboard.png "w=15")

#### 4.6.3 Le modèle face au trafic réel du PC

Les jeux CIC proviennent d'autres réseaux, enregistrés en 2017 et 2018. Pour mesurer le décalage, 5 612 flux réels du PC (métadonnées seulement, non étiquetés, donc jamais déclarés bénins) ont été découpés chronologiquement : 3 928 pour l'apprentissage, 842 pour fixer le seuil à 1 % d'alertes, les 842 plus récents pour la mesure. Six détecteurs d'anomalies sont jugés sur leur taux d'alerte sur ce trafic ultérieur, borne supérieure des fausses alertes, et sur leur détection moyenne de 110 774 flux d'attaque de 29 ensembles jamais vus (CIC et laboratoire).

Tableau : détecteurs de normalité appris sur le trafic réel du PC

| Détecteur | Taux d'alerte (trafic réel ultérieur) | Détection moyenne (29 ensembles d'attaques) |
|---|---|---|
| One-Class SVM (retenu) | 0,24 % | 13,20 % |
| Isolation Forest | 1,07 % | 7,69 % |
| Autoencodeur | 0,12 % | 4,92 % |
| DBSCAN | 0,12 % | 3,01 % |
| K-Means | 0,24 % | 2,00 % |
| LOF | 0,83 % | 0,07 % |

Le One-Class SVM, exporté dans `models/real`, offre la meilleure détection moyenne pour 0,24 % d'alertes. Mais 13,2 % reste faible : le trafic d'un PC personnel (navigation, antivirus, mises à jour, streaming) est si varié que beaucoup d'attaques lui ressemblent ; il signale 66,3 % des flux de force brute « tentée » (échouée) de CIC, mais 3,8 % de ceux du test CIC et aucun de ceux du laboratoire. Il sert donc de filet derrière le modèle supervisé, pas de détecteur principal.

Le LightGBM déployé montre l'autre face du problème : il signale 0,48 % des 842 flux récents (4 flux, tous `port_scan`), contre un FPR de 0,005 % sur le test CIC. Ce sont des connexions entrantes d'un autre appareil du réseau domestique vers le port TCP 7680 (partage pair à pair des mises à jour de Windows), refusées par le PC avec un paquet dans chaque sens : la signature exacte d'une sonde de scan, mais très probablement une activité bénigne. C'est un faux positif de décalage de domaine, qu'un SOC traiterait par une exception (réseau local, port 7680). Un score quasi parfait sur un jeu public ne garantit donc pas un bon comportement sur le réseau protégé.

![Vue « Trafic » du mini-SOC à la fin de la démonstration : flux réels de ce PC (métadonnées seulement ; programmes, serveurs et adresses masqués), comparés au profil appris par le One-Class SVM ; aucun des 54 flux affichés n'est signalé, et un flux non signalé est « conforme au profil du PC », jamais « bénin »](rapport/figures/soc_trafic_reel_anonymise.png "w=15")

#### 4.6.4 Limites de l'intégration

- **Blocage réseau simulé** (section 4.2.3) : seuls la passerelle et les leurres bloquent réellement ; d'où les 12 ports encore ouverts en IPS.
- **Débit** : un seul processus Python porte capteurs, détection et SOC ; adapté au laboratoire, mais aucun banc d'essai de débit n'a été mené.
- **Laboratoire en boucle locale** : ni latence réseau ni TLS, et le NAT n'est qu'imité (bureaux partageant une adresse) ; le modèle HTTP n'a jamais vu de vrais utilisateurs.
- **Trafic réel non étiqueté** : le taux d'alerte borne les fausses alertes sans mesurer un FPR exact ni la détection d'attaques réelles.
- **Un seul PC** : le profil de normalité vaut pour cette machine et cette période ; il faudra le réapprendre si les usages changent.
