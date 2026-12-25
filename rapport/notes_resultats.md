# Verified results for the report (staging notes, not a report section)

Report structure required by the brief (cahier des charges): 4.4 Application des algorithmes de
Machine Learning (A. supervisé: DT, RF, KNN, SVM, LR, XGBoost; B. non supervisé: K-Means, DBSCAN,
Isolation Forest, One-Class SVM, LOF) · 4.5 Comparaison et sélection du meilleur modèle (tableaux,
graphiques, justification; "la meilleure Accuracy n'est pas nécessairement le meilleur modèle") ·
4.6 Intégration du modèle dans le framework IDPS (IDS et IPS; démonstration: attaque détectée →
l'IPS applique une mesure) · 5 Conclusion (attaques, algorithmes, résultats de la comparaison,
modèle choisi, performances de l'IDPS, limites) · 6 Perspectives (deep learning, zero-day, autres IA,
temps réel, réduction des fausses alertes, réseau réel plus complexe). Total report ≤ 30 pages;
sections 1–4.3 currently take 15 pages.

Every number here was read from a result file on 2026-12-19; the source is given for each block.
Writers of sections 4.4–6 must take their numbers from here or from the cited files only.

## HTTP plane (web attacks) — `reports/ml/aegis_lab_http/results.json`, `models/http/model_card.json`

Study: profile `full`, 37.7 min (02:01:53 → 02:39:34, log `logs/train/http_plane.log`), dataset
`aegis_lab_http` (train 36,954 / val 6,988 / test 7,406 requests; zero-day 2,894; evasion 3,107),
46 features, split by campaign (test = campaigns never seen in training).

Supervised models, TEST split (threshold 0.5 unless stated):

| Model | macro-F1 attacks | Detection rate | FPR | p99 latency |
|---|---|---|---|---|
| Linear SVM (calibrated) — tied on validation | 0.9978 | 99.90 % | 0.09 % | 1.67 ms |
| Logistic Regression | 0.9976 | 99.90 % | 0.19 % | 0.28 ms |
| MLP (PyTorch, trained on GPU) — selected (validation tie, fastest) | 0.9974 | 99.89 % | 0.05 % | 0.09 ms |
| Extra Trees | 0.9968 | 99.92 % | 0.05 % | 0.46 ms |
| Random Forest | 0.9952 | 99.77 % | 0.00 % | 4.28 ms |
| SVM (RBF kernel) — tied on validation | 0.9919 | 99.50 % | 0.05 % | 0.40 ms |
| LightGBM | 0.9849 | 99.66 % | 0.00 % | 0.63 ms |
| XGBoost (trained on GPU) | 0.9837 | 99.60 % | 0.00 % | 0.63 ms |
| k-Nearest Neighbours | 0.9807 | 98.88 % | 0.05 % | 2.54 ms |
| Decision Tree | 0.8182 | 95.77 % | 0.14 % | 0.29 ms |

Validation vs test: on VALIDATION the lab is nearly saturated (Linear SVM, RBF SVM and MLP all at
macro-F1 0.9997, FPR 0 %); the TEST split (unseen campaigns) separates the models much more
(Decision Tree 0.9983 on val → 0.8182 on test). Lesson: a random split would have hidden this.

Model selection: the run selected Linear SVM using test metrics (old code). The code now selects on
VALIDATION (test only reports). CORRECTION (an earlier note here said "same model", which was
wrong): on validation, RBF SVM, Linear SVM and MLP are EXACTLY tied (val macro-F1
0.99973975 for all three, val detection 100 %, val FPR 0 %); the rule breaks ties by detection rate
then p99 latency → **MLP (0.09 ms)** ahead of RBF SVM (0.40 ms) and Linear SVM (1.67 ms)
(`scripts/reselect.py`, results.json `selection.supervised`, original kept in
`selection.supervised_before_reselect`). On test the two candidates are equivalent: MLP macro-F1
0.9974 / FPR 0.05 % vs Linear SVM 0.9978 / 0.09 % — choosing Linear SVM because of its test score
would be exactly the "peeking" the rule forbids.

Deployed web model: MLP re-fitted with the same tuned hyper-parameters (`--params-from`, run
`reports/ml/aegis_lab_http_export`, 42 epochs, 7.8 s on GPU) and exported to `models/http`
(Linear SVM export archived in `reports/ml/aegis_lab_http/previous_export_linear_svm/`). GPU
training is not bit-for-bit deterministic: the deployed copy scores test macro-F1 0.9967 (vs 0.9974
in the comparison), detection 99.83 %, FPR 0.046 % (1 benign of 2,156 → xss), p99 0.116 ms; same
validation macro-F1 0.99974. Per class (test): sqli 100 %, xss 99.8 %, dos 100 %, credential
stuffing 100 %, brute force 99.29 % (3 → stuffing), recon 97.65 % (8 → benign).

Anomaly detectors (trained on benign only, threshold calibrated at 1 % FPR on benign validation):

| Detector | Known-attack DR (test) | Test FPR | Zero-day DR | cmd_injection | path_traversal | p99 |
|---|---|---|---|---|---|---|
| One-Class SVM — selected | 86.0 % | 0.79 % | 99.79 % | 99.72 % | 99.86 % | 0.45 ms |
| Local Outlier Factor | 82.5 % | 1.02 % | 44.26 % | 0.21 % | 87.41 % | 1.91 ms |
| k-Means distance | 49.3 % | 1.02 % | 97.65 % | 99.23 % | 96.10 % | 0.05 ms |
| Isolation Forest | 34.5 % | 1.44 % | 94.78 % | 99.16 % | 90.49 % | 0.23 ms |
| DBSCAN novelty | 32.1 % | 0.56 % | 98.00 % | 99.23 % | 96.79 % | 1.45 ms |
| Autoencoder (PyTorch) | 27.6 % | 0.93 % | 98.34 % | 99.51 % | 97.20 % | 0.10 ms |

ROC-AUC on test: One-Class SVM 0.9930, LOF 0.9953, Autoencoder 0.9807, DBSCAN 0.9630,
k-Means 0.9468, Isolation Forest 0.8359. (High AUC but low DR at the 1 % threshold, as for LOF
vs the Autoencoder, means the ranking is good but the operating point is strict.)

Anomaly selection check (leave-one-family-out, no retraining): choosing the detector on
cmd_injection only → One-Class SVM, unbiased DR on path_traversal 99.86 %; choosing on
path_traversal only → One-Class SVM, unbiased DR on cmd_injection 99.72 %. The choice does not
depend on which zero-day family is used, so selecting on the zero-day set did not inflate it.
Isolation Forest exceeds the FPR budget on test (1.44 %): calibration on validation did not transfer.
LOF misses command injection almost entirely (0.21 %) while catching 87 % of traversal.

Deployed hybrid (alert if supervised says attack OR anomaly score ≥ threshold), from
`models/http/model_card.json` → hybrid (MLP + One-Class SVM, run `aegis_lab_http_export`):

| | Detection rate | FPR | Zero-day (2,894) | Evasion (3,107) |
|---|---|---|---|---|
| Supervised alone (MLP) | 99.83 % | 0.05 % | 99.93 % | 99.90 % |
| Anomaly alone (OCSVM) | 86.0 % | 0.79 % | 99.79 % | 100 % |
| Hybrid | 99.87 % | 0.83 % | 99.93 % | 100 % |

Per class (hybrid, test): brute_force 100 %, credential_stuffing 100 %, dos 100 %, recon 97.94 %,
sqli 100 %, xss 100 %; benign flagged 0.83 %. Zero-day: cmd_injection 99.93 %, path_traversal
99.93 %. The supervised model alone catches 99.9 % of the zero-day families because its rule is
P(attack) = 1 − P(benign): anything unlike normal shop traffic is flagged even if its class was
never taught. p99 latency upper bound of the hybrid (MLP + OCSVM): 0.83 ms.

(For the record, the previous deployment Linear SVM + OCSVM gave: DR 99.92 %, FPR 0.88 %, zero-day
99.97 %, evasion 100 %, p99 bound 2.12 ms; the first demo run of 04:37 used it.)

## Network plane (flows) — `reports/ml/cic_combined/results.json`, `reports/ml/cic_combined_export/`

Study: dataset `cic_combined` (CIC-IDS2017 + CSE-CIC-IDS2018, "improved" versions), profile
`standard` (15 Optuna trials / 5 min per model), 98.2 min (02:39 → 04:17). Rows used: train
4,003,105 / val 857,814 / test 857,830 flows; extra splits zero-day 723 flows (heartbleed 11,
infiltration 325, web_attack 387: families never trained) and "attempted" 9,477 flows (attacks that
failed, labelled "- Attempted" in the improved datasets). 73 CICFlowMeter features, 6 classes
(benign, dos, ddos, port_scan, brute_force, botnet).

Supervised models (test = later traffic, temporal split per file; val = validation split):

| Model | Test macro-F1 | Test DR | Test FPR | p99 | Val macro-F1 | Val FPR | Device |
|---|---|---|---|---|---|---|---|
| XGBoost | 0.9991 | 99.81 % | 0.006 % | 0.69 ms | 0.99988 | 0.006 % | GPU |
| LightGBM — selected (validation) | 0.9990 | 99.79 % | 0.005 % | 0.50 ms | 0.99990 | 0.004 % | CPU |
| MLP (PyTorch) | 0.9990 | 99.88 % | 0.018 % | 0.05 ms | 0.9993 | 0.035 % | GPU |
| Decision Tree | 0.9987 | 99.75 % | 0.016 % | 0.12 ms | 0.9998 | 0.011 % | CPU |
| Extra Trees | 0.9985 | 99.67 % | 0.003 % | 0.36 ms | 0.9997 | 0.005 % | CPU |
| Random Forest | 0.9980 | 99.51 % | 0.015 % | 0.26 ms | 0.9993 | 0.015 % | CPU |
| k-NN | 0.9942 | 98.77 % | 0.042 % | **14.15 ms** | 0.9922 | 0.43 % | CPU |
| SVM (RBF) | 0.9941 | 98.96 % | 0.213 % | 1.60 ms | 0.9970 | 0.13 % | CPU |
| Logistic Regression | 0.9906 | 99.41 % | 0.472 % | 0.76 ms | 0.9859 | 0.80 % | CPU |
| Linear SVM (calibrated) | 0.9538 | 89.01 % | 0.415 % | **5.69 ms** | 0.9488 | 0.80 % | CPU |

k-NN and Linear SVM violate the 5 ms p99 constraint (not eligible). Logistic Regression and
Linear SVM needed a raised threshold (0.856 / 0.858) to keep validation FPR ≤ 0.8 %.

Selection: the run (old code) picked XGBoost on TEST macro-F1. Re-applying the corrected rule to
the VALIDATION metrics picks LightGBM (val macro-F1 0.99990 vs 0.99988; it also has the lower val
FPR and p99) — a near tie, but the rule is applied as written. LightGBM was re-fitted with the SAME
tuned hyper-parameters (`--params-from reports/ml/cic_combined`, run `reports/ml/cic_combined_export`,
5 min 18 s) and exported to `models/network`; the re-fit reproduced the original exactly (154 trees,
test macro-F1 0.99904, DR 99.788 %, FPR 0.0049 %, val macro-F1 0.99990 identical). The XGBoost
export is archived in `reports/ml/cic_combined/previous_export_xgboost/`.

LightGBM per class (test): benign recall 100.0 % (24 benign flows → port_scan, 1 → dos out of
514,240); dos recall 99.63 % (540 dos flows missed as benign), ddos 99.94 %, port_scan 99.71 %,
brute_force 99.85 %, botnet 100 %. Precision ≥ 99.86 % for every class. Top features (gain): Dst
Port 0.152, Packet Length Mean 0.100, Bwd Header Length 0.085, FWD Init Win Bytes 0.077.

Known limit of supervised flow models: zero-day flows (families never trained) are almost never
flagged (0.14–3.9 % depending on the model; LightGBM 0.28 %), and only 15.8 % of "attempted"
attacks are flagged — unlike the HTTP plane, where P(attack)=1−P(benign) generalises.

Anomaly detectors (trained on benign flows only, threshold at 1 % FPR on benign validation):

| Detector | Test DR | Test FPR | ROC-AUC | Zero-day DR | heartbleed | infiltration | web_attack | p99 |
|---|---|---|---|---|---|---|---|---|
| One-Class SVM — selected | 7.66 % | 0.74 % | 0.476 | 61.27 % | 100 % | 32.3 % | 84.5 % | 0.59 ms |
| k-Means distance | 0.62 % | 1.05 % | 0.663 | 53.53 % | 100 % | 14.5 % | 85.0 % | 0.07 ms |
| Autoencoder (PyTorch, GPU, 2.4 M benign rows, 80 epochs, 6 min 49 s) | 8.75 % | 0.77 % | 0.802 | 35.13 % | 100 % | 74.5 % | 0.3 % | 0.09 ms |
| DBSCAN novelty | 0.88 % | 0.77 % | 0.905 | 31.54 % | 100 % | 66.8 % | 0.0 % | 3.58 ms |
| Isolation Forest | 0.27 % | 1.02 % | 0.584 | 24.76 % | 100 % | 11.1 % | 34.1 % | 0.13 ms |
| Local Outlier Factor | 36.18 % | 0.98 % | 0.866 | 10.51 % | 0 % | 1.2 % | 18.6 % | 9.48 ms |

Leave-one-family-out check (network, no retraining) — UNLIKE the HTTP plane the choice is NOT
stable: selecting on {infiltration, web_attack} → One-Class SVM (held-out heartbleed 100 %);
on {heartbleed, web_attack} → k-Means (held-out infiltration 14.5 %, OCSVM would give 32.3 %);
on {heartbleed, infiltration} → Autoencoder (held-out web_attack 0.3 %, OCSVM would give 84.5 %).
Each detector catches different families; flow-level zero-day detection is weak and depends on
the attack. One-Class SVM is the best compromise (never below 32 % on a family) but this is a limit.

Deployed network hybrid (LightGBM OR One-Class SVM), from `cic_combined_export` (test sample of
300,000 flows): supervised alone DR 99.78 % / FPR 0.004 %; anomaly alone 7.66 % / 0.74 %; hybrid
DR 99.83 % / FPR 0.74 %. Zero-day: 0.28 % → 61.55 % with the hybrid (heartbleed 100 %, infiltration
32.3 %, web_attack 85.0 %). Attempted: 15.8 % → 21.2 %. p99 upper bound 1.38 ms. Trade-off: the
anomaly detector multiplies the false-alarm rate by ~150 (0.004 % → 0.74 %) to catch 61 % of
unknown attacks.

## Lab flows (AEGIS lab traffic seen by the flow sensor) — `reports/ml/aegis_lab_flows/results.json`

Profile `full`, 8.1 min; tiny dataset: train 5,290 / val 998 / test 480 flows (group split).
Validation looks good (LightGBM val macro-F1 0.80) but the test split collapses (macro-F1 0.42–0.64
for every model; LightGBM 0.5254, DR 63.0 %, FPR 0.48 %). Not exported: too few flows per campaign
to generalise; it documents that the HTTP plane (per request, payload features) is the right place
to detect web attacks, while flows are for volumetric/scan attacks. Selection (new code, on
validation): LightGBM; anomaly: LOF (test DR 38.1 %, FPR 0.48 %).

## Real traffic of this PC — `reports/ml/pc_real_flows/`, `reports/datasets/pc_real_flows.md`

Recordings: `flows_20261211_013103.jsonl` + `flows_20261219_020152.jsonl` (2 h 30, 4,021 flows);
5,612 flows in total, metadata only, UNLABELED (never called benign). Temporal split: train 3,928 /
val 842 / test 842. Six detectors fitted on the first 70 %, threshold for a 1 % alert rate on the
next 15 %, measured on the last 15 % and on 110,774 attack flows of 29 attack sets they never saw
(CIC test/zero-day/attempted + AEGIS lab flows):

| Detector | Real alert rate (later traffic) | Mean attack detection |
|---|---|---|
| One-Class SVM — selected → `models/real` | 0.24 % | 13.20 % |
| Isolation Forest | 1.07 % | 7.69 % |
| Autoencoder | 0.12 % | 4.92 % |
| DBSCAN novelty | 0.12 % | 3.01 % |
| k-Means distance | 0.24 % | 2.00 % |
| LOF | 0.83 % | 0.07 % |

One-Class SVM per set (selected examples): CIC attempted brute_force 66.3 %, attempted dos 52.6 %,
lab dos 44.3 % (test) / 42.4 % (val), CIC port_scan 32.5 %, heartbleed 18.2 %, CIC dos 6.2 %,
lab brute_force 0 %, lab ddos 0 %. A home PC's normal traffic (browsers, antivirus, updates,
streaming) is so diverse that many attack flows look "normal" for it: the per-PC baseline gives few
false alarms but low detection on its own; it complements, not replaces, the supervised model.

Deployed supervised network model (LightGBM) on the 842 later real flows: flags 0.48 % (4 flows,
all "port_scan"). The 4 flows are inbound TCP connections from another device of the home LAN
to port 7680 of this PC (Windows Delivery Optimization, peer-to-peer update sharing), refused by
the PC (1 packet each way, < 0.1 ms): exactly the signature of a port-scan probe, very probably
benign → a typical domain-shift false positive that a SOC would whitelist (LAN + port 7680).

## Demonstration IDS → IPS — `reports/demo/20261219_044952/` (deployed MLP + One-Class SVM)

Every web attack detected from its first request (flood: 0.002 s). IPS: all web attacks refused except
2 flood requests (rate-limit first, ban at the 3rd offense); port scan: 12 open ports still found (the
firewall rule is generated in dry-run). Benign: IDS 1,235 inspected / 7 flagged (0.57 %) / 0 refused;
IPS 1,120 / 3 (0.27 %) / 3 refused, nobody banned. Detection time p50 0.95 ms, p95 2.13 ms, p99 2.52 ms
(earlier run 20261219_043733 with Linear SVM: p50 3.9 ms, p99 6.6 ms). XSS "successes" (45 IDS, 1 IPS)
are inflated by two simulator bugs fixed afterwards (see docs/00_JOURNAL.md step 13).

## Phase B (finished 2026-12-19 11:51) — `reports/ml/cross/`, `reports/ml/{nsl_kdd,cicids2017,csecicids2018}/`

All selections already on the validation split (new code); no reselect needed.

Cross-dataset (`aegis.ml.cross`, default params, no HPO, threshold tuned on the training set's val at
target FPR 1 %; detection = attack flow put in any attack class):

| train → test | model (val choice) | in-domain DR / FPR | cross DR / FPR | best cross DR at FPR ≤ 1 % |
|---|---|---|---|---|
| cicids2017 → csecicids2018 (583,722 flows) | XGBoost | 99.55 % / 0.004 % | 2.33 % / 0.076 % | Decision Tree 18.8 % (0.12 %) |
| csecicids2018 → cicids2017 (274,108) | LightGBM | 99.93 % / 0.003 % | 27.7 % / 0.84 % | LightGBM 27.7 % |
| cic_combined → aegis_lab_flows (480: 207 benign, 273 attacks) | LightGBM | 99.81 % / 0.004 % | 8.06 % / 0 % | Random Forest 35.2 % (0 %) |

High-FPR outliers: LR 2018→2017 DR 97.4 % / FPR 4.41 %; Autoencoder CIC→lab DR 94.5 % / FPR 19.3 %;
DT CIC→lab 37.7 % / 15.5 %. Lab test has `web_attack`, unknown to the CIC classes.
`cross_matrix.png` shows the best DR regardless of FPR (e.g. 0.974 = LR) — do not use it as is.

Per-dataset studies (selected on validation):
- NSL-KDD (171.5 min, exports `models/benchmark`): XGBoost, val macro-F1 0.9693 → KDDTest+ 0.5451,
  accuracy 78.13 % (5 classes), DR 66.49 %, FPR 2.88 %; r2l: 2,887 in test vs 845 in train,
  10.4 % flagged; 17 test-only attack types (3,750 rows) 36.99 % flagged. Anomaly: Isolation Forest
  (zero-day 53.60 %, test FPR 1.54 %). Hybrid: DR 74.29 %, FPR 3.14 %. KNN excluded (p99 23.1 ms).
- CIC-IDS2017 (53.2 min, not exported): XGBoost (val 0.99995; test F1 0.9970, DR 99.51 %, FPR 0.002 %).
  Anomaly: k-Means (zero-day 79.47 %, FPR 1.17 %).
- CSE-CIC-IDS2018 (73.2 min, not exported): LightGBM (val 0.99996; test F1 0.9997, DR 99.93 %,
  FPR 0.002 %). Anomaly: Autoencoder (zero-day 80.07 %, FPR 1.07 %).

## Dashboard / engineering facts

- Real-traffic flows of this PC are shown in the SOC Traffic view (panel "Ce PC : flux réseau réels");
  an unflagged real flow is labelled `unlabeled` in the API and shown "conforme au profil du PC",
  never "benign" (test `test_real_flows_endpoint_never_says_benign`).
- Test suite: 235 tests pass (2026-12-19, 05:45; rerun after phase B and the notebook fix: 235 pass), incl. regression tests for the validation-based
  selection, `--params-from`, the sensor stop timeout and the two XSS-simulator counting bugs.
