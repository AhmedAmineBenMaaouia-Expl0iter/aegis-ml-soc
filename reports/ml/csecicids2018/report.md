# AEGIS ML study - `csecicids2018` (network plane)

Generated 2026-12-19T11:51:11-08:00 - profile **standard** - duration 1 h 13 min - seed 42

## 1. Summary

- **Deployable supervised model: LightGBM** - macro-F1 over attack classes 0.9997, detection rate 99.93 %, false-positive rate 0.00 %, p99 detection time 0.646 ms (test split).
  - Why: LightGBM selected on the validation split: it meets both hard constraints (validation FPR 0.00 % <= 1.00 %, p99 single-sample CPU latency 0.646 ms <= 5 ms) and has the best validation macro-F1 over attack classes (1.0000) among 9 eligible model(s). Reported on the untouched test split: macro-F1 0.9997, FPR 0.00 %.
- **Zero-day / anomaly detector: Autoencoder (PyTorch)** - Autoencoder (PyTorch) selected: best zero-day detection rate (80.07 %) at the threshold calibrated on benign validation traffic (test FPR 1.07 %).
- **Hybrid detection** (supervised OR anomaly): test detection rate 100.00 %, test FPR 1.07 %; zero-day detection rate 81.99 % (supervised alone 1.92 %, anomaly alone 80.07 %); both models per request: p99 <= 0.721 ms.
- Hardware: AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD (8 cores / 16 threads), 15.41 GiB RAM, NVIDIA GeForce RTX 3050 Laptop GPU; devices used: torch=cuda, xgboost=cuda, sklearn=cpu (16 threads), lightgbm=cpu (8 threads).

## 2. Dataset

`csecicids2018` - plane **network**, 73 features, classes: `benign`, `dos`, `ddos`, `port_scan`, `brute_force`, `botnet`.

| label | train | val | test | zeroday | attempted |
|---|---|---|---|---|---|
| `benign` | 1,401,914 | 300,411 | 300,417 |  |  |
| `botnet` | 100,044 | 21,438 | 21,439 |  | 17 |
| `brute_force` | 65,937 | 14,130 | 14,130 |  | 44 |
| `ddos` | 559,999 | 119,999 | 120,002 |  | 13 |
| `dos` | 559,998 | 120,001 | 120,001 |  | 288 |
| `port_scan` | 36,080 | 7,732 | 7,733 |  |  |
| `infiltration` |  |  |  | 289 | 1 |
| `web_attack` |  |  |  | 283 | 8 |
| **total** | 2,723,972 | 583,711 | 583,722 | 572 | 371 |

Rows actually used by this study (after profile caps): train 2,723,972, val 583,711, test 583,722, zeroday 572, attempted 371.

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
- **Cyber-aware selection** (on the VALIDATION split; test only reports the chosen model): hard constraints FPR <= 1.0 % and p99 latency <= 5 ms; then best macro-F1 over attack classes; ties -> detection rate, latency.

## 4. Supervised models (test split)

| model | macro-F1 attacks | detection rate | FPR | precision | ROC-AUC | PR-AUC | accuracy | MCC | threshold | train rows |
|---|---|---|---|---|---|---|---|---|---|---|
| LightGBM **(selected)** | 0.9997 | 99.93 % | 0.002 % | 100.00 % | 1.0000 | 1.0000 | 99.97 % | 0.9995 | 0.500 | 2,723,972 |
| XGBoost | 0.9995 | 99.93 % | 0.012 % | 99.99 % | 1.0000 | 1.0000 | 99.96 % | 0.9994 | 0.500 | 2,723,972 |
| Extra Trees | 0.9992 | 99.91 % | 0.003 % | 100.00 % | 1.0000 | 1.0000 | 99.95 % | 0.9993 | 0.500 | 2,723,972 |
| Random Forest | 0.9987 | 99.65 % | 0.004 % | 100.00 % | 1.0000 | 1.0000 | 99.83 % | 0.9973 | 0.500 | 2,723,972 |
| MLP (PyTorch) | 0.9985 | 99.88 % | 0.030 % | 99.97 % | 0.9998 | 0.9998 | 99.93 % | 0.9989 | 0.500 | 2,723,972 |
| k-Nearest Neighbours | 0.9962 | 99.04 % | 0.046 % | 99.96 % | 0.9950 | 0.9948 | 99.47 % | 0.9922 | 0.500 | 100,000 (sub) |
| SVM (RBF kernel) | 0.9961 | 99.46 % | 0.042 % | 99.96 % | 0.9999 | 0.9999 | 99.70 % | 0.9956 | 0.500 | 40,000 (sub) |
| Decision Tree | 0.9911 | 96.62 % | 0.032 % | 99.97 % | 0.9830 | 0.9823 | 98.34 % | 0.9747 | 0.500 | 2,723,972 |
| Logistic Regression | 0.9737 | 99.65 % | 0.694 % | 99.27 % | 0.9994 | 0.9990 | 99.47 % | 0.9919 | 0.662 | 1,000,000 (sub) |
| Linear SVM (calibrated) | 0.9343 | 91.42 % | 0.689 % | 99.21 % | 0.9969 | 0.9915 | 95.21 % | 0.9274 | 0.891 | 1,000,000 (sub) |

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

**Decision**: LightGBM selected on the validation split: it meets both hard constraints (validation FPR 0.00 % <= 1.00 %, p99 single-sample CPU latency 0.646 ms <= 5 ms) and has the best validation macro-F1 over attack classes (1.0000) among 9 eligible model(s). Reported on the untouched test split: macro-F1 0.9997, FPR 0.00 %.

| rank (macro-F1) | model | eligible | macro-F1 attacks | detection rate | FPR | p99 ms | violated constraints |
|---|---|---|---|---|---|---|---|
| 1 | LightGBM | yes | 0.9997 | 99.93 % | 0.002 % | 0.646 | - |
| 2 | XGBoost | yes | 0.9995 | 99.93 % | 0.012 % | 0.695 | - |
| 3 | Extra Trees | yes | 0.9992 | 99.91 % | 0.003 % | 0.397 | - |
| 4 | Random Forest | yes | 0.9987 | 99.65 % | 0.004 % | 0.137 | - |
| 5 | MLP (PyTorch) | yes | 0.9985 | 99.88 % | 0.030 % | 0.051 | - |
| 6 | k-Nearest Neighbours | no | 0.9962 | 99.04 % | 0.046 % | 14.972 | p99 latency 14.972 ms > 5 ms |
| 7 | SVM (RBF kernel) | yes | 0.9961 | 99.46 % | 0.042 % | 0.375 | - |
| 8 | Decision Tree | yes | 0.9911 | 96.62 % | 0.032 % | 0.101 | - |
| 9 | Logistic Regression | yes | 0.9737 | 99.65 % | 0.694 % | 0.328 | - |
| 10 | Linear SVM (calibrated) | yes | 0.9343 | 91.42 % | 0.689 % | 1.523 | - |

Weighted multi-criteria score (for discussion only - each criterion min-max normalised across models; weights: detection rate 0.35, 1-FPR 0.25, macro-F1 0.30, latency 0.10):

| rank | model | score | detection rate | FPR | macro-F1 | p99 ms |
|---|---|---|---|---|---|---|
| 1 | MLP (PyTorch) | 0.983 | 99.88 % | 0.030 % | 0.9985 | 0.051 |
| 2 | Random Forest | 0.966 | 99.65 % | 0.004 % | 0.9987 | 0.137 |
| 3 | Extra Trees | 0.960 | 99.91 % | 0.003 % | 0.9992 | 0.397 |
| 4 | LightGBM | 0.955 | 99.93 % | 0.002 % | 0.9997 | 0.646 |
| 5 | XGBoost | 0.949 | 99.93 % | 0.012 % | 0.9995 | 0.695 |
| 6 | SVM (RBF kernel) | 0.915 | 99.46 % | 0.042 % | 0.9961 | 0.375 |
| 7 | k-Nearest Neighbours | 0.832 | 99.04 % | 0.046 % | 0.9962 | 14.972 |
| 8 | Decision Tree | 0.802 | 96.62 % | 0.032 % | 0.9911 | 0.101 |
| 9 | Logistic Regression | 0.586 | 99.65 % | 0.694 % | 0.9737 | 0.328 |
| 10 | Linear SVM (calibrated) | 0.042 | 91.42 % | 0.689 % | 0.9343 | 1.523 |

Per-class report of LightGBM (test):

| class | precision | recall | F1 | support | predicted |
|---|---|---|---|---|---|
| `benign` | 0.9993 | 1.0000 | 0.9997 | 300,417 | 300,606 |
| `dos` | 1.0000 | 0.9986 | 0.9993 | 120,001 | 119,833 |
| `ddos` | 1.0000 | 0.9998 | 0.9999 | 120,002 | 119,978 |
| `port_scan` | 0.9991 | 0.9995 | 0.9993 | 7,733 | 7,736 |
| `brute_force` | 1.0000 | 1.0000 | 1.0000 | 14,130 | 14,130 |
| `botnet` | 1.0000 | 1.0000 | 1.0000 | 21,439 | 21,439 |

![Confusion matrix of the selected model (LightGBM).](figures/confusion_best.png)

*Confusion matrix of the selected model (LightGBM).*

## 6. Unsupervised / zero-day detection

Anomaly detectors learn **only benign traffic**; anything unusual is flagged. They are weaker on known attacks than supervised models but are the only defence against attack families never seen in training.

| detector | DR test attacks | FPR test | ROC-AUC | PR-AUC | DR zero-day | DR evasion | benign train rows | p99 ms |
|---|---|---|---|---|---|---|---|---|
| Isolation Forest | 0.27 % | 0.980 % | 0.6453 | 0.5171 | 50.17 % | - | 500,000 | 0.100 |
| One-Class SVM | 1.14 % | 1.104 % | 0.4929 | 0.4919 | 62.41 % | - | 20,000 | 0.304 |
| Local Outlier Factor | 10.82 % | 1.092 % | 0.9681 | 0.9321 | 0.00 % | - | 50,000 | 7.512 |
| k-Means distance | 0.30 % | 1.153 % | 0.7354 | 0.6024 | 5.42 % | - | 500,000 | 0.042 |
| DBSCAN novelty | 1.01 % | 1.136 % | 0.9401 | 0.8711 | 72.90 % | - | 20,000 | 3.459 |
| Autoencoder (PyTorch) **(selected)** | 21.92 % | 1.073 % | 0.9182 | 0.8730 | 80.07 % | - | 1,401,914 | 0.075 |

**Decision**: Autoencoder (PyTorch) selected: best zero-day detection rate (80.07 %) at the threshold calibrated on benign validation traffic (test FPR 1.07 %).

![Anomaly detectors: detection rates and false positives.](figures/unsupervised_metrics.png)

*Anomaly detectors: detection rates and false positives.*

![Anomaly-score distributions with the calibrated thresholds.](figures/anomaly_scores.png)

*Anomaly-score distributions with the calibrated thresholds.*

![ROC curves of the anomaly detectors.](figures/roc_anomaly.png)

*ROC curves of the anomaly detectors.*

## 7. Zero-day, evasion and hybrid detection

Rule: alert when the supervised model predicts an attack OR the anomaly score reaches its threshold.

| split | DR lightgbm | DR autoencoder | DR hybrid | FPR hybrid |
|---|---|---|---|---|
| test | 99.93 % | 21.92 % | 100.00 % | 1.075 % |
| zeroday | 1.92 % | 80.07 % | 81.99 % | - |
| attempted | 50.40 % | 14.56 % | 56.33 % | - |

Zero-day detection per family (original attack names, `label_raw`):

| family | rows | supervised | anomaly | hybrid |
|---|---|---|---|---|
| `Infiltration - Communication Victim Attacker` | 204 | 0.00 % | 100.00 % | 100.00 % |
| `Web Attack - Brute Force` | 131 | 0.00 % | 99.24 % | 99.24 % |
| `Web Attack - XSS` | 113 | 0.00 % | 100.00 % | 100.00 % |
| `Infiltration - Dropbox Download` | 85 | 0.00 % | 12.94 % | 12.94 % |
| `Web Attack - SQL` | 39 | 28.21 % | 0.00 % | 28.21 % |

Note: OR-ing two detectors adds their false positives (hybrid FPR is at most the sum of both).

Share of zero-day attacks flagged as *some* attack by each supervised model (they cannot know the new attack, but may still raise an alert). *Category accuracy* is only available when zero-day rows keep a known category label (e.g. NSL-KDD: a new DoS tool still labelled `dos`):

| model | zero-day flagged | category accuracy |
|---|---|---|
| Decision Tree | 0.00 % | - |
| Random Forest | 0.00 % | - |
| Extra Trees | 0.00 % | - |
| k-Nearest Neighbours | 0.00 % | - |
| SVM (RBF kernel) | 0.00 % | - |
| Linear SVM (calibrated) | 1.22 % | - |
| Logistic Regression | 4.02 % | - |
| XGBoost | 0.70 % | - |
| LightGBM | 1.92 % | - |
| MLP (PyTorch) | 0.00 % | - |

## 8. Detection time and resources

| model | trained on | training time | HPO time | batch us/sample (device) | batch us/sample (CPU) | p50 ms | p95 ms | p99 ms | size MB |
|---|---|---|---|---|---|---|---|---|---|
| Decision Tree | cpu | 1 min 17 s | 53.1 s | 0.093 (cpu) | 0.093 | 0.074 | 0.086 | 0.101 | 0.01 |
| Random Forest | cpu | 54.0 s | 3 min 05 s | 1.317 (cpu) | 1.317 | 0.103 | 0.120 | 0.137 | 0.39 |
| Extra Trees | cpu | 2 min 46 s | 4 min 26 s | 5.522 (cpu) | 5.522 | 0.245 | 0.299 | 0.397 | 4.91 |
| k-Nearest Neighbours | cpu | 0.2 s | 2 min 59 s | 85.765 (cpu) | 85.765 | 14.038 | 14.732 | 14.972 | 10.57 |
| SVM (RBF kernel) | cpu | 6.7 s | 1 min 27 s | 36.923 (cpu) | 36.923 | 0.254 | 0.301 | 0.375 | 0.09 |
| Linear SVM (calibrated) | cpu | 9 min 24 s | 5 min 36 s | 1.805 (cpu) | 1.805 | 1.311 | 1.432 | 1.523 | 0.01 |
| Logistic Regression | cpu | 53.4 s | 1 min 06 s | 0.975 (cpu) | 0.975 | 0.204 | 0.250 | 0.328 | 0.00 |
| XGBoost | cuda | 2 min 24 s | 5 min 15 s | 2.813 (cuda) | 2.952 | 0.396 | 0.556 | 0.695 | 1.28 |
| LightGBM | cpu | 1 min 46 s | 5 min 08 s | 13.234 (cpu) | 13.234 | 0.464 | 0.551 | 0.646 | 2.20 |
| MLP (PyTorch) | cuda | 11 min 18 s | 5 min 12 s | 1.589 (cuda) | 1.913 | 0.037 | 0.039 | 0.051 | 0.44 |
| Isolation Forest | cpu | 0.8 s | - | 5.422 (cpu) | 5.422 | 0.076 | 0.089 | 0.100 | 0.64 |
| One-Class SVM | cpu | 0.3 s | - | 16.083 (cpu) | 16.083 | 0.233 | 0.263 | 0.304 | 0.04 |
| Local Outlier Factor | cpu | 2.4 s | - | 43.915 (cpu) | 43.915 | 6.977 | 7.311 | 7.512 | 12.51 |
| k-Means distance | cpu | 1.3 s | - | 1.152 (cpu) | 1.152 | 0.028 | 0.029 | 0.042 | 0.01 |
| DBSCAN novelty | cpu | 1.4 s | - | 16.530 (cpu) | 16.530 | 2.727 | 3.296 | 3.459 | 4.53 |
| Autoencoder (PyTorch) | cuda | 3 min 58 s | - | 1.024 (cuda) | 1.434 | 0.041 | 0.055 | 0.075 | 0.11 |

![Single-request detection time (CPU, 1 thread) and batch throughput.](figures/latency.png)

*Single-request detection time (CPU, 1 thread) and batch throughput.*

![Learning curves of the neural networks (early stopping).](figures/training_curves.png)

*Learning curves of the neural networks (early stopping).*

## 9. Feature importance

**selected supervised model** (LightGBM) - method: built-in (impurity decrease / gain).

| rank | feature | importance |
|---|---|---|
| 1 | `Fwd PSH Flags` | 0.1500 |
| 2 | `Packet Length Mean` | 0.1392 |
| 3 | `Dst Port` | 0.1342 |
| 4 | `FWD Init Win Bytes` | 0.1142 |
| 5 | `Fwd Seg Size Min` | 0.1095 |
| 6 | `Bwd Packet Length Std` | 0.0875 |
| 7 | `Bwd Packet Length Mean` | 0.0423 |
| 8 | `SYN Flag Count` | 0.0366 |
| 9 | `Packet Length Max` | 0.0235 |
| 10 | `PSH Flag Count` | 0.0168 |

**selected anomaly detector** (Autoencoder (PyTorch)) - method: permutation importance on 5,000 validation rows (drop of ROC-AUC attack vs benign, base 0.9226).

| rank | feature | importance |
|---|---|---|
| 1 | `FIN Flag Count` | 0.2796 +- 0.0025 |
| 2 | `Dst Port` | 0.2699 +- 0.0105 |
| 3 | `Fwd Seg Size Min` | 0.2618 +- 0.0063 |
| 4 | `Bwd Init Win Bytes` | 0.2236 +- 0.0052 |
| 5 | `SYN Flag Count` | 0.2159 +- 0.0040 |
| 6 | `FWD Init Win Bytes` | 0.2147 +- 0.0048 |
| 7 | `Fwd PSH Flags` | 0.2127 +- 0.0041 |
| 8 | `Bwd Header Length` | 0.2090 +- 0.0028 |
| 9 | `Fwd Header Length` | 0.2080 +- 0.0042 |
| 10 | `Bwd Packet Length Std` | 0.2063 +- 0.0051 |

![Most important features of the selected supervised model.](figures/feature_importance.png)

*Most important features of the selected supervised model.*

![Features whose shuffling hurts the anomaly detector most.](figures/feature_importance_anomaly.png)

*Features whose shuffling hurts the anomaly detector most.*

## 10. Hyper-parameter optimisation

| model | trials | completed | best objective | time | tuning rows | best parameters | table |
|---|---|---|---|---|---|---|---|
| Decision Tree | 15 | 15 | 0.9984 | 53.1 s | 200,000 | criterion=gini, max_depth=24, min_samples_leaf=2, max_features=0.5 | [trials](hpo/decision_tree_trials.csv) |
| Random Forest | 15 | 15 | 0.9994 | 3 min 05 s | 150,000 | n_estimators=50, max_depth=38, min_samples_leaf=4, max_features=0.3 | [trials](hpo/random_forest_trials.csv) |
| Extra Trees | 15 | 15 | 0.9996 | 4 min 26 s | 150,000 | n_estimators=300, max_depth=39, min_samples_leaf=1, max_features=0.3 | [trials](hpo/extra_trees_trials.csv) |
| k-Nearest Neighbours | 15 | 15 | 0.9974 | 2 min 59 s | 30,000 | n_neighbors=1, weights=uniform, p=2 | [trials](hpo/knn_trials.csv) |
| SVM (RBF kernel) | 15 | 15 | 0.9936 | 1 min 27 s | 8,000 | C=804.8, gamma_scale=1.534 | [trials](hpo/svm_trials.csv) |
| Linear SVM (calibrated) | 14 | 14 | 0.8943 | 5 min 36 s | 100,000 | C=8.904 | [trials](hpo/linear_svm_trials.csv) |
| Logistic Regression | 15 | 15 | 0.9821 | 1 min 06 s | 100,000 | C=14.23 | [trials](hpo/logistic_regression_trials.csv) |
| XGBoost | 15 | 15 | 0.9997 | 5 min 15 s | 300,000 | learning_rate=0.05, max_depth=8, min_child_weight=1, subsample=0.9, colsample_bytree=0.8, reg_lambda=1, reg_alpha=0.0001, gamma=0 | [trials](hpo/xgboost_trials.csv) |
| LightGBM | 14 | 14 | 0.9999 | 5 min 08 s | 300,000 | learning_rate=0.05529, num_leaves=85, min_child_samples=119, subsample=0.6063, colsample_bytree=0.8723, reg_lambda=0.003852, reg_alpha=0.0001361 | [trials](hpo/lightgbm_trials.csv) |
| MLP (PyTorch) | 13 | 13 | 0.9985 | 5 min 12 s | 200,000 | arch=256-128-64, dropout=0.1276, lr=0.0006617, weight_decay=8.6e-06, batch_size=512 | [trials](hpo/mlp_trials.csv) |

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
python -m aegis.ml study --dataset csecicids2018 --profile standard
```

Library versions: python 3.12.10, numpy 2.5.5, pandas 2.2.3, scipy 1.18.1, scikit-learn 1.6.1, xgboost 2.1.4, lightgbm 4.7.0, optuna 5.1.0, torch 2.14.1+cu126, matplotlib 3.11.2, joblib 1.6.0, pyarrow 26.0.1.

Files: `results.json` (everything), `metrics_supervised.csv`, `metrics_unsupervised.csv`, `study.log`, `hpo/*_trials.csv`, `figures/*.png`.
