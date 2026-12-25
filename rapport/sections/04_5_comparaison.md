### 4.5 Comparaison et sélection du meilleur modèle

Chaque plan reçoit un classifieur supervisé, qui nomme les attaques connues, et un détecteur d'anomalies, qui signale ce qui s'écarte du trafic normal. Cette section justifie leur choix parmi les algorithmes de la section 4.4.

#### 4.5.1 Critères : la sécurité avant l'exactitude

L'exactitude (*accuracy*) n'est pas un critère de choix. Elle dépend de la proportion des classes : le test HTTP compte 70,9 % d'attaques (5 250 requêtes sur 7 406), si bien qu'un modèle répondant toujours « attaque » atteindrait 70,9 % d'exactitude avec 100 % de faux positifs. Elle est aussi dominée par les classes nombreuses : sur ce test, l'arbre de décision garde 95,5 % d'exactitude multiclasse en classant bénignes 210 des 311 injections SQL.

La règle de sélection (`aegis/ml/selection.py`) est une optimisation sous contraintes :

- **Critère** : F1 macro sur les classes d'attaque ; une famille rare manquée pèse autant que le DoS majoritaire.
- **FPR ≤ 1 %** : chaque faux positif coûte du temps d'analyste (IDS) ou refuse la requête d'un client légitime, voire le bannit (IPS).
- **Latence p99 ≤ 5 ms** pour une requête isolée sur un thread CPU : le modèle HTTP est en ligne, chaque requête attend son verdict.
- **Départage** : taux de détection, puis latence.
- **Partition** : choix sur la validation ; le test ne sert qu'à rapporter le score du modèle retenu.

Une première version du code choisissait sur le test, ce qui revient à regarder le corrigé avant l'examen : le score publié devient optimiste, puisqu'il a servi à choisir. Après correction, la règle a été réappliquée aux métriques de validation enregistrées, sans réentraînement (`scripts/reselect.py`), puis les modèles désignés ont été réentraînés avec leurs hyperparamètres réglés (`--params-from`) et redéployés. Les deux choix ont changé : le perceptron multicouche (MLP) remplace le SVM linéaire (plan HTTP), LightGBM remplace XGBoost (plan réseau).

#### 4.5.2 Modèles supervisés

Tableau : plan HTTP (aegis_lab_http), modèles classés selon la F1 macro de validation ; détection, FPR et latence p99 mesurés sur le test ; en gras, le modèle retenu

| Modèle | F1 macro val. | F1 macro test | Détection | FPR | p99 |
|---|---|---|---|---|---|
| **Perceptron multicouche** | 0,99974 | 0,9974 | 99,89 % | 0,05 % | 0,09 ms |
| SVM à noyau RBF | 0,99974 | 0,9919 | 99,50 % | 0,05 % | 0,40 ms |
| SVM linéaire calibré | 0,99974 | 0,9978 | 99,90 % | 0,09 % | 1,67 ms |
| Régression logistique | 0,99954 | 0,9976 | 99,90 % | 0,19 % | 0,28 ms |
| LightGBM | 0,99943 | 0,9849 | 99,66 % | 0,00 % | 0,63 ms |
| XGBoost | 0,99943 | 0,9837 | 99,60 % | 0,00 % | 0,63 ms |
| Extra Trees | 0,99939 | 0,9968 | 99,92 % | 0,05 % | 0,46 ms |
| k plus proches voisins | 0,99929 | 0,9807 | 98,88 % | 0,05 % | 2,54 ms |
| Forêt aléatoire | 0,99893 | 0,9952 | 99,77 % | 0,00 % | 4,28 ms |
| Arbre de décision | 0,99833 | 0,8182 | 95,77 % | 0,14 % | 0,29 ms |

Tableau : plan réseau (cic_combined), mêmes conventions ; en gras, les latences qui violent la contrainte de 5 ms

| Modèle | F1 macro val. | F1 macro test | Détection | FPR | p99 |
|---|---|---|---|---|---|
| **LightGBM** | 0,99990 | 0,9990 | 99,79 % | 0,005 % | 0,50 ms |
| XGBoost | 0,99988 | 0,9991 | 99,81 % | 0,006 % | 0,69 ms |
| Arbre de décision | 0,99979 | 0,9987 | 99,75 % | 0,016 % | 0,12 ms |
| Extra Trees | 0,99968 | 0,9985 | 99,67 % | 0,003 % | 0,36 ms |
| Perceptron multicouche | 0,99933 | 0,9990 | 99,88 % | 0,018 % | 0,05 ms |
| Forêt aléatoire | 0,99925 | 0,9980 | 99,51 % | 0,015 % | 0,26 ms |
| SVM à noyau RBF | 0,99697 | 0,9941 | 98,96 % | 0,213 % | 1,60 ms |
| k plus proches voisins | 0,99217 | 0,9942 | 98,77 % | 0,042 % | **14,15 ms** |
| Régression logistique | 0,98592 | 0,9906 | 99,41 % | 0,472 % | 0,76 ms |
| SVM linéaire calibré | 0,94882 | 0,9538 | 89,01 % | 0,415 % | **5,69 ms** |

![Comparaison des dix modèles supervisés sur les deux plans : F1 macro sur les classes d'attaque, taux de faux positifs et latence p99 mesurés sur le test, modèles classés selon la validation (vert : modèle choisi ; rouge : contrainte de latence violée)](rapport/figures/comparaison_supervisee.png "w=16.4")

**Plan HTTP.** La validation est saturée : SVM à noyau RBF, SVM linéaire et perceptron y sont exactement à égalité (F1 macro 0,99974, détection 100 %, FPR nul) ; la latence départage en faveur du perceptron (0,09 ms contre 0,40 et 1,67 ms). L'effet se vérifie de bout en bout en démonstration (section 4.6.1).

Le test, formé de campagnes jamais vues, sépare bien plus les modèles : l'arbre de décision passe de 0,998 à 0,818, ce qu'un découpage aléatoire aurait masqué. Perceptron et SVM linéaire y restent équivalents (0,9974 et 0,05 % de FPR contre 0,9978 et 0,09 %) : préférer le second pour son score de test serait précisément le choix sur le test que la règle interdit. La copie déployée, réentraînée, obtient 0,9967 et 0,05 % de FPR (une requête bénigne sur 2 156), l'entraînement sur GPU n'étant pas reproductible au bit près.

**Plan réseau.** LightGBM et XGBoost sont presque à égalité en validation (0,99990 contre 0,99988) ; la règle, appliquée telle quelle, retient LightGBM, qui a aussi le FPR et la latence les plus bas des deux. KNN (14,15 ms), qui compare chaque flux aux exemples mémorisés, et le SVM linéaire calibré (5,69 ms) sont exclus pour leur latence. Le plus exact n'est pas non plus le meilleur : le perceptron a la meilleure exactitude du test réseau (99,94 % contre 99,91 % pour LightGBM), mais plus de trois fois plus de faux positifs (0,018 % contre 0,005 %).

LightGBM ne produit que 25 faux positifs sur 514 240 flux bénins de test ; sa principale faiblesse est le DoS (rappel 99,63 %). Comme tous les modèles de flux supervisés, il ne reconnaît presque pas les familles jamais apprises (0,28 % des flux zero-day) et ne signale que 15,8 % des attaques avortées (« attempted »). La règle 1 − P(bénin), efficace sur le plan HTTP, ne généralise pas ici.

#### 4.5.3 Détecteurs d'anomalies

Les détecteurs d'anomalies sont choisis sur le taux de détection de l'ensemble zero-day, au seuil calibré pour 1 % de FPR sur la validation bénigne. Pour vérifier que ce choix ne flatte pas le score, un contrôle « famille exclue » choisit sur une partie des familles et mesure sur la famille restante, sans réentraînement.

![Détecteurs d'anomalies au seuil de 1 % de faux positifs : taux de détection des familles jamais vues (zero-day) et des attaques connues du test, plan HTTP à gauche, plan réseau à droite](rapport/figures/comparaison_anomalies.png "w=16.4")

**Plan HTTP.** Le One-Class SVM détecte 99,79 % des familles jamais vues pour 0,79 % de FPR en test. Le contrôle confirme ce choix : désigné sur la seule injection de commandes, il détecte 99,86 % des traversées de répertoires ; désigné sur la traversée, 99,72 % des injections de commandes. Deux contre-exemples montrent qu'un bon score global ou un seuil calibré ne suffisent pas : LOF a le meilleur ROC-AUC du test (0,9953 contre 0,9930), calculé sur les attaques connues, mais ne détecte que 0,21 % des injections de commandes, absentes de ce calcul ; l'Isolation Forest dépasse la cible de FPR sur le test (1,44 %), son seuil de validation ne s'étant pas transféré.

**Plan réseau.** La détection de l'inconnu y est bien plus faible et instable. Le One-Class SVM détecte 61,27 % des flux zero-day (Heartbleed 100 %, infiltration 32,3 %, web_attack 84,5 %) pour 0,74 % de FPR, mais le contrôle désigne un vainqueur différent selon la famille exclue : k-Means, qui ne détecte que 14,5 % de l'infiltration, ou l'autoencodeur, qui ne détecte que 0,3 % des web_attack. Le One-Class SVM, jamais sous 32 % sur une famille, est le meilleur compromis ; il ne sert toutefois qu'à l'inconnu (ROC-AUC de 0,476 sur les attaques connues), ce qui reste une limite.

Pour la normalité du PC, la meilleure détection moyenne sur des attaques jamais vues désigne encore un One-Class SVM (`models/real`) : 0,24 % d'alertes sur le trafic réel ultérieur, mais 13,20 % de détection moyenne sur 29 ensembles d'attaques ; c'est un complément du modèle supervisé, non un substitut.

#### 4.5.4 Modèle hybride retenu

Sur chaque plan, une alerte est levée si le classifieur supervisé conclut à une attaque **ou** si le score d'anomalie atteint son seuil (section 4.2.2).

Tableau : apport du détecteur d'anomalies aux modèles déployés ; détection et FPR sur le test (plan réseau : échantillon de 300 000 flux), dernière colonne sur l'ensemble zero-day

| Plan | Détecteur | Détection | FPR | Zero-day |
|---|---|---|---|---|
| HTTP | Perceptron multicouche seul | 99,83 % | 0,05 % | 99,93 % |
| HTTP | One-Class SVM seul | 86,0 % | 0,79 % | 99,79 % |
| HTTP | **Hybride** | 99,87 % | 0,83 % | 99,93 % |
| Réseau | LightGBM seul | 99,78 % | 0,004 % | 0,28 % |
| Réseau | One-Class SVM seul | 7,66 % | 0,74 % | 61,27 % |
| Réseau | **Hybride** | 99,83 % | 0,74 % | 61,55 % |

Sur le plan HTTP, le perceptron seul détecte déjà 99,93 % des familles zero-day : sa règle P(attaque) = 1 − P(bénin) signale tout ce qui diffère du trafic normal de la boutique. Le One-Class SVM ajoute peu (détection 99,83 % → 99,87 %, évasion 99,90 % → 100 %) pour +0,8 point de FPR ; il reste un filet de sécurité face à des familles plus éloignées que celles du laboratoire. Sur le plan réseau, le compromis est net : le zero-day passe de 0,28 % à 61,55 % et les attaques « attempted » de 15,8 % à 21,2 %, mais les fausses alertes sont multipliées par plus de cent (0,004 % → 0,74 %). Ce coût est accepté car le playbook `anomaly` ne bannit qu'à la cinquième infraction (section 4.2.3) : une fausse alerte isolée ne coûte qu'une alerte à trier (sur le plan HTTP, au pire une requête refusée). La latence p99 cumulée reste bornée à 0,83 ms (HTTP) et 1,38 ms (réseau).

#### 4.5.5 Généralisation

Les scores précédents mesurent la généralisation à des campagnes nouvelles ou à du trafic postérieur, dans le même environnement. L'étude des flux du laboratoire (`aegis_lab_flows`) montre la limite d'un petit jeu : LightGBM, choisi sur la validation (F1 macro 0,80), tombe à 0,53 en test (détection 63,0 %, FPR 0,48 %), et tous les modèles finissent entre 0,42 et 0,64. Avec 480 flux de test, chaque campagne pèse trop : ce modèle n'est pas déployé. Les attaques web relèvent du plan HTTP, qui voit la charge utile ; les flux servent aux attaques volumétriques et aux scans.

Sur le trafic réel du PC, LightGBM signale 0,48 % des 842 flux les plus récents, très probablement à tort : ce décalage de domaine est analysé à la section 4.6.3.

Les essais croisés entre jeux de données complètent cette analyse : chaque modèle est entraîné sur un jeu, son seuil réglé sur la validation de ce même jeu, puis il est testé sur un autre jeu qui partage les 73 caractéristiques de flux.

Tableau : essais croisés (paramètres par défaut, sans optimisation) ; « détection » compte un flux d'attaque classé dans n'importe quelle classe d'attaque ; le modèle est celui que la validation désigne pour le jeu d'entraînement

| Entraînement → test | Modèle | Même jeu (détection / FPR) | Autre jeu (détection / FPR) | Meilleure détection à FPR ≤ 1 % |
|---|---|---|---|---|
| CIC-IDS2017 → CSE-CIC-IDS2018 | XGBoost | 99,55 % / 0,004 % | 2,33 % / 0,08 % | arbre de décision : 18,8 % (FPR 0,12 %) |
| CSE-CIC-IDS2018 → CIC-IDS2017 | LightGBM | 99,93 % / 0,003 % | 27,7 % / 0,84 % | LightGBM : 27,7 % |
| CIC combiné → flux du laboratoire | LightGBM | 99,81 % / 0,004 % | 8,1 % / 0 % | forêt aléatoire : 35,2 % (FPR 0 %) |

Un modèle presque parfait sur son propre jeu perd l'essentiel de sa détection sur un autre réseau, alors que les caractéristiques et les classes sont les mêmes. Le sens 2018 → 2017, appris sur un jeu deux fois plus volumineux, résiste mieux que l'inverse. Des détections plus élevées existent, mais au prix des fausses alertes : la régression logistique apprise sur 2018 retrouve 97,4 % des attaques de 2017 avec 4,41 % de FPR, et l'auto-encodeur appris sur CIC signale 94,5 % des flux d'attaque du laboratoire avec 19,3 % de FPR. Le jeu du laboratoire contient en outre des attaques web, classe absente de l'apprentissage CIC. Le meilleur détecteur d'anomalies change lui aussi d'un jeu à l'autre : k-Means sur 2017 (79,5 % du zero-day), auto-encodeur sur 2018 (80,1 %), Isolation Forest sur NSL-KDD (53,6 %). D'où le choix de ne pas régler le PC sur les seuls jeux publics : sa normalité est apprise sur son propre trafic (section 4.5.3).

Sur NSL-KDD, XGBoost, choisi sur la validation (F1 macro 0,969), tombe à 0,545 sur KDDTest+ (exactitude 78,1 %, détection 66,5 %, FPR 2,88 %). Ce test contient 17 types d'attaques absents de l'entraînement (3 750 lignes, dont 37,0 % détectées) et bien plus d'intrusions r2l (2 887 contre 845 en entraînement), dont seules 10,4 % sont signalées. L'hybride avec l'Isolation Forest porte la détection à 74,3 % pour un FPR de 3,14 %.

#### 4.5.6 Synthèse

Modèles retenus : perceptron multicouche et One-Class SVM (plan HTTP), LightGBM et One-Class SVM (plan réseau), One-Class SVM (normalité du PC). Enseignements :

- **La meilleure exactitude n'est pas le meilleur modèle** : l'arbre de décision HTTP garde 95,5 % d'exactitude en ne reconnaissant que 2 injections SQL sur 311 ; le perceptron réseau, le plus exact, produit plus de trois fois plus de faux positifs que LightGBM.
- **Un modèle lent n'est pas déployable** : KNN et SVM linéaire sont exclus du plan réseau ; à validation égale, la latence a désigné le modèle HTTP et ramené le temps de détection médian de 3,9 à 0,95 ms.
- **Le découpage compte autant que l'algorithme** : seul le test sur des campagnes inédites révèle l'effondrement de l'arbre de décision (0,998 → 0,818).
- **Un bon score global ne suffit pas** : LOF, meilleur ROC-AUC des détecteurs d'anomalies HTTP sur les attaques connues, ne détecte que 0,21 % des injections de commandes.
- **Détecter l'inconnu se paie en fausses alertes** : 61,55 % du zero-day réseau pour un FPR de 0,74 %, avec un meilleur détecteur qui dépend de la famille.
- **La rigueur de méthode change le résultat** : choisir sur le test avait retenu d'autres modèles sur les deux plans.
