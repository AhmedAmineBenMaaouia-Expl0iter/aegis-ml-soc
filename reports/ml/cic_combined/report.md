# AEGIS ML study - `cic_combined` (network plane)

Generated 2026-12-19T04:17:45-08:00 - profile **standard** - duration 1 h 38 min - seed 42

## 1. Summary

- **Deployable supervised model: XGBoost** - macro-F1 over attack classes 0.9991, detection rate 99.81 %, false-positive rate 0.01 %, p99 detection time 0.690 ms (test split).
  - Why: XGBoost selected: it meets both hard constraints (test FPR 0.01 % <= 1.00 %, p99 single-sample CPU latency 0.690 ms <= 5 ms) and has the best macro-F1 over attack classes (0.9991) among 8 eligible model(s).
- **Zero-day / anomaly detector: One-Class SVM** - One-Class SVM selected: best zero-day detection rate (61.27 %) at the threshold calibrated on benign validation traffic (test FPR 0.74 %).
- **Hybrid detection** (supervised OR anomaly): test detection rate 99.84 %, test FPR 0.74 %; zero-day detection rate 61.41 % (supervised alone 0.14 %, anomaly alone 61.27 %); both models per request: p99 <= 1.277 ms.
- Hardware: AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD (8 cores / 16 threads), 15.41 GiB RAM, NVIDIA GeForce RTX 3050 Laptop GPU; devices used: torch=cuda, xgboost=cuda, sklearn=cpu (16 threads), lightgbm=cpu (8 threads).

## 2. Dataset

`cic_combined` - plane **network**, 73 features, classes: `benign`, `dos`, `ddos`, `port_scan`, `brute_force`, `botnet`.

| label | train | val | test | zeroday | attempted |
|---|---|---|---|---|---|
| `benign` | 2,399,742 | 514,233 | 514,240 |  |  |
| `botnet` | 100,559 | 21,548 | 21,550 |  | 1,215 |
| `brute_force` | 70,789 | 15,170 | 15,171 |  | 83 |
| `ddos` | 626,599 | 134,271 | 134,274 |  | 13 |
| `dos` | 680,140 | 145,746 | 145,748 |  | 6,160 |
| `port_scan` | 125,276 | 26,846 | 26,847 |  |  |
| `heartbleed` |  |  |  | 11 |  |
| `infiltration` |  |  |  | 325 | 46 |
| `web_attack` |  |  |  | 387 | 1,960 |
| **total** | 4,003,105 | 857,814 | 857,830 | 723 | 9,477 |

Rows actually used by this study (after profile caps): train 4,003,105, val 857,814, test 857,830, zeroday 723, attempted 9,477.

![Rows per class and split (log scale).](figures/class_distribution.png)

*Rows per class and split (log scale).*

## 3. Method - how to read this report

- **Splits**: models learn on `train`; hyper-parameters, early stopping and decision thresholds use `val`; every number in this report comes from `test` (never seen during training or tuning), plus the optional `zeroday` (attack families absent from training), `evasion` (obfuscated known attacks) and `cross_test` (another environment) splits. Rows of one group (campaign/session) never cross splits (no leakage).
- **Class imbalance**: balanced class weights (inverse class frequency, ratio capped at 100.0) for every model that supports weights; KNN uses a stratified subsample that keeps every class.
- **Pre-processing**: tree models use raw features; distance-based, linear and neural models use `sign(x)*log(1+|x|)` -> standardisation -> clipping to [-10, 10] (heavy-tailed traffic features).
- **Hyper-parameter search**: Optuna TPE, 15 trials / 5 min 00 s per model (defaults = first trial); objective on validation = macro-F1 over attack classes - 10 x max(0, FPR - 1.0 %); then refit on the full training set.
- **Decision threshold** (supervised): attack when P(attack) = 1 - P(benign) >= threshold (never below 0.5). On validation, the threshold is raised until FPR <= 80% of the 1.0 % target (then the target itself) *if* the model keeps >= 90% of its macro-F1; otherwise it stays at 0.5 and the FPR constraint below excludes the model (a model must not be reported at a meaningless operating point). **Anomaly detectors**: threshold = score of the top 1.0 % benign validation rows.
- **Metrics**: multi-class (accuracy, balanced accuracy, macro/weighted precision-recall-F1, MCC) and binary detection (attack = any non-benign class): detection rate = recall on attacks, FPR = benign rows flagged, precision, F1, ROC-AUC and PR-AUC.
- **Detection time**: p50/p95/p99 over 500 single-row predictions on the CPU with one thread (how the IDPS gateway scores each request), plus batch throughput on the training device and on the CPU.
- **Cyber-aware selection**: hard constraints on test - FPR <= 1.0 % and p99 latency <= 5 ms; then best macro-F1 over attack classes; ties -> detection rate, latency.

## 4. Supervised models (test split)

| model | macro-F1 attacks | detection rate | FPR | precision | ROC-AUC | PR-AUC | accuracy | MCC | threshold | train rows |
|---|---|---|---|---|---|---|---|---|---|---|
| XGBoost **(selected)** | 0.9991 | 99.81 % | 0.006 % | 99.99 % | 1.0000 | 1.0000 | 99.92 % | 0.9986 | 0.500 | 4,003,105 |
| LightGBM | 0.9990 | 99.79 % | 0.005 % | 99.99 % | 1.0000 | 1.0000 | 99.91 % | 0.9985 | 0.500 | 4,003,105 |
| MLP (PyTorch) | 0.9990 | 99.88 % | 0.018 % | 99.97 % | 1.0000 | 1.0000 | 99.94 % | 0.9990 | 0.500 | 4,003,105 |
| Decision Tree | 0.9987 | 99.75 % | 0.016 % | 99.98 % | 0.9987 | 0.9983 | 99.89 % | 0.9982 | 0.500 | 4,003,105 |
| Extra Trees | 0.9985 | 99.67 % | 0.003 % | 100.00 % | 1.0000 | 1.0000 | 99.87 % | 0.9977 | 0.500 | 4,003,105 |
| Random Forest | 0.9980 | 99.51 % | 0.015 % | 99.98 % | 1.0000 | 1.0000 | 99.79 % | 0.9965 | 0.500 | 4,003,105 |
| k-Nearest Neighbours | 0.9942 | 98.77 % | 0.042 % | 99.94 % | 0.9936 | 0.9925 | 99.33 % | 0.9893 | 0.500 | 100,000 (sub) |
| SVM (RBF kernel) | 0.9941 | 98.96 % | 0.213 % | 99.72 % | 0.9998 | 0.9998 | 99.42 % | 0.9906 | 0.500 | 40,000 (sub) |
| Logistic Regression | 0.9906 | 99.41 % | 0.472 % | 99.30 % | 0.9991 | 0.9985 | 99.47 % | 0.9910 | 0.856 | 1,000,000 (sub) |
| Linear SVM (calibrated) | 0.9538 | 89.01 % | 0.415 % | 99.31 % | 0.9979 | 0.9948 | 95.34 % | 0.9207 | 0.858 | 1,000,000 (sub) |

Evaluated on a stratified test subsample (slow predictors): k-Nearest Neighbours, SVM (RBF kernel).

![Detection quality and false positives of every supervised model.](figures/supervised_metrics.png)

*Detection quality and false positives of every supervised model.*

![Detection rate vs false-positive rate of every model (top-left is best).](figures/dr_vs_fpr.png)

*Detection rate vs false-positive rate of every model (top-left is best).*

![ROC curves (log FPR axis): behaviour at the low FPR an IDS needs.](figures/roc_supervised.png)

*ROC curves (log FPR axis): behaviour at the low FPR an IDS needs.*

![Precision-recall curves.](figures/pr_supervised.png)

*Precision-recall curves.*

![Row-normalised confusion matrices of every supervised model.](figures/confusion_all.png)

*Row-normalised confusion matrices of every supervised model.*

## 5. Cyber-aware model selection

Constraints: test FPR <= 1.0 % and p99 single-sample CPU latency <= 5 ms.

**Decision**: XGBoost selected: it meets both hard constraints (test FPR 0.01 % <= 1.00 %, p99 single-sample CPU latency 0.690 ms <= 5 ms) and has the best macro-F1 over attack classes (0.9991) among 8 eligible model(s).

| rank (macro-F1) | model | eligible | macro-F1 attacks | detection rate | FPR | p99 ms | violated constraints |
|---|---|---|---|---|---|---|---|
| 1 | XGBoost | yes | 0.9991 | 99.81 % | 0.006 % | 0.690 | - |
| 2 | LightGBM | yes | 0.9990 | 99.79 % | 0.005 % | 0.501 | - |
| 3 | MLP (PyTorch) | yes | 0.9990 | 99.88 % | 0.018 % | 0.054 | - |
| 4 | Decision Tree | yes | 0.9987 | 99.75 % | 0.016 % | 0.116 | - |
| 5 | Extra Trees | yes | 0.9985 | 99.67 % | 0.003 % | 0.359 | - |
| 6 | Random Forest | yes | 0.9980 | 99.51 % | 0.015 % | 0.263 | - |
| 7 | k-Nearest Neighbours | no | 0.9942 | 98.77 % | 0.042 % | 14.154 | p99 latency 14.154 ms > 5 ms |
| 8 | SVM (RBF kernel) | yes | 0.9941 | 98.96 % | 0.213 % | 1.597 | - |
| 9 | Logistic Regression | yes | 0.9906 | 99.41 % | 0.472 % | 0.758 | - |
| 10 | Linear SVM (calibrated) | no | 0.9538 | 89.01 % | 0.415 % | 5.688 | p99 latency 5.688 ms > 5 ms |

Weighted multi-criteria score (for discussion only - each criterion min-max normalised across models; weights: detection rate 0.35, 1-FPR 0.25, macro-F1 0.30, latency 0.10):

| rank | model | score | detection rate | FPR | macro-F1 | p99 ms |
|---|---|---|---|---|---|---|
| 1 | MLP (PyTorch) | 0.991 | 99.88 % | 0.018 % | 0.9990 | 0.054 |
| 2 | Decision Tree | 0.972 | 99.75 % | 0.016 % | 0.9987 | 0.116 |
| 3 | LightGBM | 0.956 | 99.79 % | 0.005 % | 0.9990 | 0.501 |
| 4 | Extra Trees | 0.956 | 99.67 % | 0.003 % | 0.9985 | 0.359 |
| 5 | XGBoost | 0.950 | 99.81 % | 0.006 % | 0.9991 | 0.690 |
| 6 | Random Forest | 0.946 | 99.51 % | 0.015 % | 0.9980 | 0.263 |
| 7 | k-Nearest Neighbours | 0.811 | 98.77 % | 0.042 % | 0.9942 | 14.154 |
| 8 | SVM (RBF kernel) | 0.764 | 98.96 % | 0.213 % | 0.9941 | 1.597 |
| 9 | Logistic Regression | 0.631 | 99.41 % | 0.472 % | 0.9906 | 0.758 |
| 10 | Linear SVM (calibrated) | 0.046 | 89.01 % | 0.415 % | 0.9538 | 5.688 |

Per-class report of XGBoost (test):

| class | precision | recall | F1 | support | predicted |
|---|---|---|---|---|---|
| `benign` | 0.9987 | 0.9999 | 0.9993 | 514,240 | 514,878 |
| `dos` | 1.0000 | 0.9964 | 0.9982 | 145,748 | 145,224 |
| `ddos` | 1.0000 | 0.9996 | 0.9998 | 134,274 | 134,222 |
| `port_scan` | 0.9990 | 0.9974 | 0.9982 | 26,847 | 26,804 |
| `brute_force` | 1.0000 | 0.9987 | 0.9994 | 15,171 | 15,152 |
| `botnet` | 1.0000 | 1.0000 | 1.0000 | 21,550 | 21,550 |

![Confusion matrix of the selected model (XGBoost).](figures/confusion_best.png)

*Confusion matrix of the selected model (XGBoost).*

## 6. Unsupervised / zero-day detection

Anomaly detectors learn **only benign traffic**; anything unusual is flagged. They are weaker on known attacks than supervised models but are the only defence against attack families never seen in training.

| detector | DR test attacks | FPR test | ROC-AUC | PR-AUC | DR zero-day | DR evasion | benign train rows | p99 ms |
|---|---|---|---|---|---|---|---|---|
| Isolation Forest | 0.27 % | 1.021 % | 0.5841 | 0.4401 | 24.76 % | - | 500,000 | 0.129 |
| One-Class SVM **(selected)** | 7.66 % | 0.738 % | 0.4764 | 0.5003 | 61.27 % | - | 20,000 | 0.587 |
| Local Outlier Factor | 36.18 % | 0.980 % | 0.8662 | 0.8452 | 10.51 % | - | 50,000 | 9.480 |
| k-Means distance | 0.62 % | 1.049 % | 0.6634 | 0.5438 | 53.53 % | - | 500,000 | 0.069 |
| DBSCAN novelty | 0.88 % | 0.766 % | 0.9053 | 0.7995 | 31.54 % | - | 20,000 | 3.579 |
| Autoencoder (PyTorch) | 8.75 % | 0.774 % | 0.8020 | 0.6863 | 35.13 % | - | 2,399,742 | 0.094 |

**Decision**: One-Class SVM selected: best zero-day detection rate (61.27 %) at the threshold calibrated on benign validation traffic (test FPR 0.74 %).

![Anomaly detectors: detection rates and false positives.](figures/unsupervised_metrics.png)

*Anomaly detectors: detection rates and false positives.*

![Anomaly-score distributions with the calibrated thresholds.](figures/anomaly_scores.png)

*Anomaly-score distributions with the calibrated thresholds.*

![ROC curves of the anomaly detectors.](figures/roc_anomaly.png)

*ROC curves of the anomaly detectors.*

## 7. Zero-day, evasion and hybrid detection

Rule: alert when the supervised model predicts an attack OR the anomaly score reaches its threshold.

| split | DR xgboost | DR ocsvm | DR hybrid | FPR hybrid |
|---|---|---|---|---|
| test | 99.80 % | 7.66 % | 99.84 % | 0.743 % |
| zeroday | 0.14 % | 61.27 % | 61.41 % | - |
| attempted | 19.32 % | 7.70 % | 21.30 % | - |

Zero-day detection per family (original attack names, `label_raw`):

| family | rows | supervised | anomaly | hybrid |
|---|---|---|---|---|
| `Infiltration - Communication Victim Attacker` | 204 | 0.00 % | 38.24 % | 38.24 % |
| `Web Attack - Brute Force` | 204 | 0.00 % | 97.55 % | 97.55 % |
| `Web Attack - XSS` | 131 | 0.00 % | 97.71 % | 97.71 % |
| `Infiltration - Dropbox Download` | 85 | 0.00 % | 4.71 % | 4.71 % |
| `Web Attack - SQL` | 39 | 0.00 % | 0.00 % | 0.00 % |
| `Infiltration` | 36 | 0.00 % | 63.89 % | 63.89 % |
| `Web Attack - SQL Injection` | 13 | 7.69 % | 0.00 % | 7.69 % |
| `Heartbleed` | 11 | 0.00 % | 100.00 % | 100.00 % |

Note: OR-ing two detectors adds their false positives (hybrid FPR is at most the sum of both).

Share of zero-day attacks flagged as *some* attack by each supervised model (they cannot know the new attack, but may still raise an alert). *Category accuracy* is only available when zero-day rows keep a known category label (e.g. NSL-KDD: a new DoS tool still labelled `dos`):

| model | zero-day flagged | category accuracy |
|---|---|---|
| Decision Tree | 3.87 % | - |
| Random Forest | 0.28 % | - |
| Extra Trees | 0.00 % | - |
| k-Nearest Neighbours | 0.97 % | - |
| SVM (RBF kernel) | 0.55 % | - |
| Linear SVM (calibrated) | 1.52 % | - |
| Logistic Regression | 2.07 % | - |
| XGBoost | 0.14 % | - |
| LightGBM | 0.28 % | - |
| MLP (PyTorch) | 0.14 % | - |

## 8. Detection time and resources

| model | trained on | training time | HPO time | batch us/sample (device) | batch us/sample (CPU) | p50 ms | p95 ms | p99 ms | size MB |
|---|---|---|---|---|---|---|---|---|---|
| Decision Tree | cpu | 3 min 40 s | 1 min 17 s | 0.094 (cpu) | 0.094 | 0.078 | 0.098 | 0.116 | 0.02 |
| Random Forest | cpu | 4 min 01 s | 5 min 35 s | 3.612 (cpu) | 3.612 | 0.168 | 0.206 | 0.263 | 2.07 |
| Extra Trees | cpu | 2 min 52 s | 5 min 07 s | 5.522 (cpu) | 5.522 | 0.270 | 0.325 | 0.359 | 7.23 |
| k-Nearest Neighbours | cpu | 0.3 s | 5 min 45 s | 1676.196 (cpu) | 1676.196 | 11.433 | 12.674 | 14.154 | 10.64 |
| SVM (RBF kernel) | cpu | 1 min 38 s | 4 min 25 s | 292.260 (cpu) | 292.260 | 0.807 | 1.351 | 1.597 | 0.40 |
| Linear SVM (calibrated) | cpu | 7 min 06 s | 5 min 18 s | 2.999 (cpu) | 2.999 | 3.086 | 4.686 | 5.688 | 0.01 |
| Logistic Regression | cpu | 1 min 30 s | 1 min 37 s | 1.700 (cpu) | 1.700 | 0.467 | 0.599 | 0.758 | 0.00 |
| XGBoost | cuda | 4 min 37 s | 5 min 10 s | 3.595 (cuda) | 4.097 | 0.460 | 0.598 | 0.690 | 2.28 |
| LightGBM | cpu | 3 min 07 s | 5 min 02 s | 9.639 (cpu) | 9.639 | 0.434 | 0.475 | 0.501 | 1.86 |
| MLP (PyTorch) | cuda | 2 min 16 s | 2 min 52 s | 2.662 (cuda) | 1.856 | 0.037 | 0.039 | 0.054 | 0.44 |
| Isolation Forest | cpu | 0.9 s | - | 5.159 (cpu) | 5.159 | 0.077 | 0.091 | 0.129 | 0.59 |
| One-Class SVM | cpu | 0.3 s | - | 24.042 (cpu) | 24.042 | 0.340 | 0.539 | 0.587 | 0.04 |
| Local Outlier Factor | cpu | 3.3 s | - | 61.924 (cpu) | 61.924 | 6.970 | 7.873 | 9.480 | 12.40 |
| k-Means distance | cpu | 1.7 s | - | 1.512 (cpu) | 1.512 | 0.030 | 0.052 | 0.069 | 0.01 |
| DBSCAN novelty | cpu | 1.5 s | - | 24.079 (cpu) | 24.079 | 2.735 | 3.035 | 3.579 | 4.47 |
| Autoencoder (PyTorch) | cuda | 6 min 49 s | - | 2.152 (cuda) | 1.404 | 0.040 | 0.050 | 0.094 | 0.11 |

![Single-request detection time (CPU, 1 thread) and batch throughput.](figures/latency.png)

*Single-request detection time (CPU, 1 thread) and batch throughput.*

![Learning curves of the neural networks (early stopping).](figures/training_curves.png)

*Learning curves of the neural networks (early stopping).*

## 9. Feature importance

**selected supervised model** (XGBoost) - method: built-in (impurity decrease / gain).

| rank | feature | importance |
|---|---|---|
| 1 | `Packet Length Mean` | 0.1836 |
| 2 | `Average Packet Size` | 0.1290 |
| 3 | `Bwd Header Length` | 0.0590 |
| 4 | `SYN Flag Count` | 0.0555 |
| 5 | `Dst Port` | 0.0513 |
| 6 | `Bwd IAT Total` | 0.0504 |
| 7 | `Packet Length Variance` | 0.0407 |
| 8 | `Packet Length Std` | 0.0383 |
| 9 | `Fwd Seg Size Min` | 0.0367 |
| 10 | `Fwd RST Flags` | 0.0346 |

**selected anomaly detector** (One-Class SVM) - method: permutation importance on 5,000 validation rows (drop of ROC-AUC attack vs benign, base 0.5036).

| rank | feature | importance |
|---|---|---|
| 1 | `Fwd Seg Size Min` | 0.0543 +- 0.0009 |
| 2 | `Dst Port` | 0.0387 +- 0.0018 |
| 3 | `CWR Flag Count` | 0.0377 +- 0.0004 |
| 4 | `Fwd Act Data Pkts` | 0.0331 +- 0.0017 |
| 5 | `FWD Init Win Bytes` | 0.0321 +- 0.0013 |
| 6 | `Bwd Packet Length Std` | 0.0284 +- 0.0004 |
| 7 | `RST Flag Count` | 0.0263 +- 0.0003 |
| 8 | `Bwd Packet Length Max` | 0.0247 +- 0.0013 |
| 9 | `Active Mean` | 0.0235 +- 0.0017 |
| 10 | `Fwd PSH Flags` | 0.0231 +- 0.0008 |

![Most important features of the selected supervised model.](figures/feature_importance.png)

*Most important features of the selected supervised model.*

![Features whose shuffling hurts the anomaly detector most.](figures/feature_importance_anomaly.png)

*Features whose shuffling hurts the anomaly detector most.*

## 10. Hyper-parameter optimisation

| model | trials | completed | best objective | time | tuning rows | best parameters | table |
|---|---|---|---|---|---|---|---|
| Decision Tree | 15 | 15 | 0.9991 | 1 min 17 s | 200,000 | criterion=entropy, max_depth=14, min_samples_leaf=2, max_features=none | [trials](hpo/decision_tree_trials.csv) |
| Random Forest | 14 | 14 | 0.9991 | 5 min 35 s | 150,000 | n_estimators=150, max_depth=17, min_samples_leaf=3, max_features=0.3 | [trials](hpo/random_forest_trials.csv) |
| Extra Trees | 14 | 14 | 0.9995 | 5 min 07 s | 150,000 | n_estimators=250, max_depth=24, min_samples_leaf=1, max_features=0.3 | [trials](hpo/extra_trees_trials.csv) |
| k-Nearest Neighbours | 11 | 11 | 0.9928 | 5 min 45 s | 30,000 | n_neighbors=1, weights=uniform, p=1 | [trials](hpo/knn_trials.csv) |
| SVM (RBF kernel) | 15 | 15 | 0.9945 | 4 min 25 s | 8,000 | C=57.01, gamma_scale=5.576 | [trials](hpo/svm_trials.csv) |
| Linear SVM (calibrated) | 12 | 12 | 0.7967 | 5 min 18 s | 100,000 | C=0.2886 | [trials](hpo/linear_svm_trials.csv) |
| Logistic Regression | 15 | 15 | 0.9259 | 1 min 37 s | 100,000 | C=4.571 | [trials](hpo/logistic_regression_trials.csv) |
| XGBoost | 12 | 12 | 0.9971 | 5 min 10 s | 300,000 | learning_rate=0.05, max_depth=8, min_child_weight=1, subsample=0.9, colsample_bytree=0.8, reg_lambda=1, reg_alpha=0.0001, gamma=0 | [trials](hpo/xgboost_trials.csv) |
| LightGBM | 15 | 15 | 0.9972 | 5 min 02 s | 300,000 | learning_rate=0.1281, num_leaves=98, min_child_samples=73, subsample=0.6201, colsample_bytree=0.522, reg_lambda=0.004905, reg_alpha=0.0004306 | [trials](hpo/lightgbm_trials.csv) |
| MLP (PyTorch) | 15 | 15 | 0.9944 | 2 min 52 s | 200,000 | arch=256-128-64, dropout=0.03907, lr=0.002057, weight_decay=5.762e-05, batch_size=4096 | [trials](hpo/mlp_trials.csv) |

## 11. Limitations and caveats

- k-Nearest Neighbours was trained on a subsample (100,000 rows) because its cost grows too fast with the number of rows.
- k-Nearest Neighbours was evaluated on a stratified test subsample (200,000 rows).
- SVM (RBF kernel) was trained on a subsample (40,000 rows) because its cost grows too fast with the number of rows.
- SVM (RBF kernel) was evaluated on a stratified test subsample (200,000 rows).
- Linear SVM (calibrated) was trained on a subsample (1,000,000 rows) because its cost grows too fast with the number of rows.
- Logistic Regression was trained on a subsample (1,000,000 rows) because its cost grows too fast with the number of rows.
- Isolation Forest was trained on a subsample (500,000 rows) because its cost grows too fast with the number of rows.
- One-Class SVM was trained on a subsample (20,000 rows) because its cost grows too fast with the number of rows.
- One-Class SVM was evaluated on a stratified test subsample (300,000 rows).
- Local Outlier Factor was trained on a subsample (50,000 rows) because its cost grows too fast with the number of rows.
- Local Outlier Factor was evaluated on a stratified test subsample (200,000 rows).
- k-Means distance was trained on a subsample (500,000 rows) because its cost grows too fast with the number of rows.
- DBSCAN novelty was trained on a subsample (20,000 rows) because its cost grows too fast with the number of rows.
- DBSCAN novelty was evaluated on a stratified test subsample (300,000 rows).
- Latency and throughput were measured on this machine, with other processes running; they are indicative, compare models relative to each other.
- Thresholds are calibrated on validation data: if live traffic drifts away from the training environment, false-positive rates change - re-calibrate on fresh benign traffic.

## 12. Reproducibility

```
python -m aegis.ml study --dataset cic_combined --profile standard --export-plane network
```

Library versions: python 3.12.10, numpy 2.5.5, pandas 2.2.3, scipy 1.18.1, scikit-learn 1.6.1, xgboost 2.1.4, lightgbm 4.7.0, optuna 5.1.0, torch 2.14.1+cu126, matplotlib 3.11.2, joblib 1.6.0, pyarrow 26.0.1.

Files: `results.json` (everything), `metrics_supervised.csv`, `metrics_unsupervised.csv`, `study.log`, `hpo/*_trials.csv`, `figures/*.png`.

Exported deployable models: `C:\Users\Ahmed Amine\Desktop\ProjetSoc\models\network`.

## Selection re-applied on the validation split

_Added 2026-12-19T04:49:36 by `scripts/reselect.py`._ This study first chose **xgboost** using test metrics. The rule now selects on the validation split and only reports test. New choice: **lightgbm**. LightGBM selected on the validation split: it meets both hard constraints (validation FPR 0.00 % <= 1.00 %, p99 single-sample CPU latency 0.501 ms <= 5 ms) and has the best validation macro-F1 over attack classes (0.9999) among 8 eligible model(s). Reported on the untouched test split: macro-F1 0.9990, FPR 0.00 %.

The choice changed: the deployed model must be re-fitted with its tuned hyper-parameters (`--params-from`) and exported again.

Done (2026-12-19): LightGBM re-fitted with `--params-from reports/ml/cic_combined` and exported to `models/network` (run `reports/ml/cic_combined_export`); the re-fit reproduced the original exactly (154 trees, identical scores). Previous export kept in `previous_export_xgboost/`.
