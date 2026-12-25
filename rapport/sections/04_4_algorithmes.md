### 4.4 Application des algorithmes de Machine Learning

Les algorithmes demandés par le cahier des charges, et quatre de plus, sont implémentés dans un moteur commun (`aegis/ml/`) et appliqués à chaque jeu de données par une seule commande, par exemple `python -m aegis ml study --dataset aegis_lab_http --profile full --export-plane http`. Tout l'entraînement a lieu sur le PC du projet : GPU NVIDIA RTX 3050 (4 Go) pour XGBoost, le réseau de neurones et l'autoencodeur, 16 threads CPU (Ryzen 7 5800H) pour les autres modèles. Les cinq notebooks du dossier `notebooks/` reprennent pas à pas, en français, l'exploration des données, les deux familles d'algorithmes, la comparaison et l'intégration.

#### 4.4.1 Protocole commun

- **Partitions.** Les modèles apprennent sur `train` ; les hyperparamètres, l'arrêt anticipé, les seuils de décision et le **choix du modèle** utilisent `val` ; tous les chiffres publiés viennent de `test`, jamais vu avant la mesure finale, et des ensembles spéciaux `zeroday`, `evasion` et `attempted` (section 4.3.4).
- **Prétraitement.** Les modèles à base d'arbres reçoivent les caractéristiques brutes. Les modèles sensibles aux échelles (distances, modèles linéaires, réseaux de neurones) reçoivent `sign(x)·log(1+|x|)`, puis une standardisation et un écrêtage à [−10, 10], car les volumes et durées du trafic ont des queues très lourdes.
- **Déséquilibre des classes.** Pondération inverse de la fréquence de chaque classe (rapport plafonné à 100) pour tous les modèles qui l'acceptent ; sous-échantillonnage stratifié conservant toutes les classes pour les k plus proches voisins et le SVM à noyau.
- **Réglage des hyperparamètres.** Optuna (TPE), objectif mesuré sur validation : F1 macro sur les classes d'attaque − 10 × max(0, FPR − 1 %). Un modèle qui dépasse le budget de fausses alertes est donc pénalisé dès le réglage. Budget : 50 essais ou 30 min par modèle (profil `full`, plan HTTP), 15 essais ou 5 min (profil `standard`, 4 millions de flux).
- **Décision.** Un flux ou une requête est une attaque si P(attaque) = 1 − P(bénin) ≥ s, avec s ≥ 0,5. Cette règle signale aussi une attaque d'une famille jamais apprise, dès qu'elle ne ressemble pas au trafic normal. Le seuil s est relevé sur validation jusqu'à un FPR de 0,8 % (80 % de la cible de 1 %), à condition de conserver 90 % de la F1 ; sinon il reste à 0,5 et la contrainte de sélection écarte le modèle.
- **Mesures.** Exactitude, précision, rappel (taux de détection), F1 macro sur les classes d'attaque, FPR, ROC-AUC, et **temps de détection** : latence p50/p95/p99 de prédictions d'une seule requête sur un thread CPU (1 000 mesures pour le plan HTTP, 500 pour le plan réseau), ce que vit réellement la passerelle.

#### 4.4.2 A. Apprentissage supervisé

Tableau : algorithmes supervisés appliqués (les six premiers sont ceux du cahier des charges)

| Algorithme | Principe | Hyperparamètres réglés | Matériel |
|---|---|---|---|
| Decision Tree | arbre CART : suite de tests si/alors sur les caractéristiques ; rapide et lisible, mais instable | critère, profondeur (4–40), feuilles, caractéristiques | CPU |
| Random Forest | moyenne d'arbres décorrélés (tirage des lignes et des caractéristiques) | nombre d'arbres (50–500), profondeur, feuilles | CPU 16 threads |
| k plus proches voisins (KNN) | vote des k exemples les plus proches | k (1–31), pondération, distance L1/L2 | CPU |
| SVM à noyau RBF | marge maximale avec noyau gaussien ; coût quadratique, entraîné sur sous-échantillon | C, γ | CPU |
| Régression logistique | modèle linéaire à sortie softmax : référence interprétable | C | CPU |
| XGBoost | arbres boostés en gradient : chaque arbre corrige les erreurs des précédents | taux d'apprentissage, profondeur, sous-échantillonnage, régularisations | **GPU** |
| SVM linéaire calibré | marge maximale linéaire + calibration sigmoïde des probabilités | C | CPU |
| Extra Trees | forêt à seuils de coupure aléatoires | comme Random Forest | CPU |
| LightGBM | boosting à croissance par feuille, histogrammes | taux, feuilles, régularisations | CPU |
| Perceptron multicouche (PyTorch) | réseau profond (Linéaire–BatchNorm–ReLU–Dropout), perte pondérée, précision mixte | architecture, dropout, taux, lot | **GPU** |

Les quatre modèles ajoutés répondent à des questions précises : le SVM linéaire et la régression logistique passent à l'échelle de millions de lignes là où le SVM à noyau ne le peut pas ; Extra Trees et LightGBM sont des variantes plus rapides des forêts et du boosting ; le perceptron multicouche ouvre la piste de l'apprentissage profond (partie 6).

#### 4.4.3 B. Apprentissage non supervisé

Les détecteurs d'anomalies apprennent **uniquement sur le trafic bénin** d'entraînement : ils modélisent la normalité, sans étiquette d'attaque. Leur seuil est le score du 1 % de requêtes bénignes de validation les plus atypiques, ce qui vise un FPR de 1 %.

Tableau : détecteurs d'anomalies appliqués

| Algorithme | Score d'anomalie | Matériel |
|---|---|---|
| K-Means | distance au centroïde le plus proche, normalisée par la dispersion du groupe | CPU |
| DBSCAN | distance à l'échantillon cœur le plus proche des régions denses du trafic normal | CPU |
| Isolation Forest | longueur du chemin pour isoler le point dans des arbres aléatoires (court = anormal) | CPU |
| One-Class SVM | position par rapport à une frontière à noyau RBF qui englobe le trafic normal | CPU |
| Local Outlier Factor | densité locale du point comparée à celle de ses voisins | CPU |
| Autoencodeur (PyTorch) | erreur de reconstruction d'un réseau entraîné à reproduire le trafic normal | **GPU** |

K-Means et DBSCAN sont à l'origine des algorithmes de regroupement ; ils sont utilisés ici en mode « nouveauté » : un point loin de tout groupe de trafic normal est suspect. Ces détecteurs ne nomment pas l'attaque ; leur valeur est de signaler ce qu'aucun exemple n'a appris au modèle supervisé.

#### 4.4.4 Application aux deux plans de détection

| Étude | Données (section 4.3) | Caractéristiques | Rôle |
|---|---|---|---|
| Plan HTTP | `aegis_lab_http` : 36 954 requêtes d'entraînement, test sur des campagnes jamais vues | 46 | modèle déployé dans la passerelle |
| Plan réseau | `cic_combined` : 4 003 105 flux d'entraînement (CIC-IDS2017 + CSE-CIC-IDS2018) | 73 | modèle déployé sur les capteurs de flux |
| Flux du laboratoire | `aegis_lab_flows` : 5 290 flux d'entraînement captés pendant les attaques du laboratoire | 73 | étude complémentaire (non déployée) |
| Normalité du PC | `pc_real_flows` : 3 928 flux réels non étiquetés (section 4.3.3) | 73 | détecteurs d'anomalies propres à ce PC |
| Généralisation | entraînement sur un jeu CIC, test sur l'autre (2017 ↔ 2018) et sur les flux du laboratoire | 73 | mesure du décalage de domaine |
| Référence | NSL-KDD (KDDTest+ officiel) | 122 | comparaison avec la littérature |

Pour chaque étude, le moteur écrit un rapport (`reports/ml/<jeu>/report.md`), les métriques (`metrics_*.csv`, `results.json`), une quinzaine de figures et l'historique de réglage. Les modèles choisis sont exportés avec une fiche (`model_card.json`) qui contient leur empreinte SHA-256.
