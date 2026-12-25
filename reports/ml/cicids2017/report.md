# AEGIS ML study - `cicids2017` (network plane)

Generated 2026-12-19T10:37:57-08:00 - profile **standard** - duration 53 min 14 s - seed 42

## 1. Summary

- **Deployable supervised model: XGBoost** - macro-F1 over attack classes 0.9970, detection rate 99.51 %, false-positive rate 0.00 %, p99 detection time 0.486 ms (test split).
  - Why: XGBoost selected on the validation split: it meets both hard constraints (validation FPR 0.00 % <= 1.00 %, p99 single-sample CPU latency 0.486 ms <= 5 ms) and has the best validation macro-F1 over attack classes (1.0000) among 9 eligible model(s). Reported on the untouched test split: macro-F1 0.9970, FPR 0.00 %.
- **Zero-day / anomaly detector: k-Means distance** - k-Means distance selected: best zero-day detection rate (79.47 %) at the threshold calibrated on benign validation traffic (test FPR 1.17 %).
- **Hybrid detection** (supervised OR anomaly): test detection rate 99.55 %, test FPR 1.17 %; zero-day detection rate 80.13 % (supervised alone 0.66 %, anomaly alone 79.47 %); both models per request: p99 <= 0.525 ms.
- Hardware: AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD (8 cores / 16 threads), 15.41 GiB RAM, NVIDIA GeForce RTX 3050 Laptop GPU; devices used: torch=cuda, xgboost=cuda, sklearn=cpu (16 threads), lightgbm=cpu (8 threads).

## 2. Dataset

`cicids2017` - plane **network**, 73 features, classes: `benign`, `dos`, `ddos`, `port_scan`, `brute_force`, `botnet`.

| label | train | val | test | zeroday | attempted |
|---|---|---|---|---|---|
| `benign` | 997,828 | 213,822 | 213,823 |  |  |
| `botnet` | 515 | 110 | 111 |  | 1,198 |
| `brute_force` | 4,852 | 1,040 | 1,041 |  | 39 |
| `ddos` | 66,600 | 14,272 | 14,272 |  |  |
| `dos` | 120,142 | 25,745 | 25,747 |  | 5,872 |
| `port_scan` | 89,196 | 19,114 | 19,114 |  |  |
| `heartbleed` |  |  |  | 11 |  |
| `infiltration` |  |  |  | 36 | 45 |
| `web_attack` |  |  |  | 104 | 1,952 |
| **total** | 1,279,133 | 274,103 | 274,108 | 151 | 9,106 |

Rows actually used by this study (after profile caps): train 1,279,133, val 274,103, test 274,108, zeroday 151, attempted 9,106.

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
| MLP (PyTorch) | 0.9983 | 99.59 % | 0.013 % | 99.96 % | 0.9999 | 0.9999 | 99.90 % | 0.9973 | 0.500 | 1,279,133 |
| XGBoost **(selected)** | 0.9970 | 99.51 % | 0.002 % | 99.99 % | 1.0000 | 1.0000 | 99.89 % | 0.9971 | 0.500 | 1,279,133 |
| LightGBM | 0.9964 | 99.52 % | 0.002 % | 99.99 % | 1.0000 | 1.0000 | 99.89 % | 0.9971 | 0.500 | 1,279,133 |
| Random Forest | 0.9962 | 99.38 % | 0.004 % | 99.99 % | 1.0000 | 0.9999 | 99.86 % | 0.9963 | 0.500 | 1,279,133 |
| Decision Tree | 0.9958 | 99.38 % | 0.022 % | 99.92 % | 0.9968 | 0.9944 | 99.84 % | 0.9959 | 0.500 | 1,279,133 |
| k-Nearest Neighbours | 0.9950 | 99.48 % | 0.016 % | 99.95 % | 0.9973 | 0.9954 | 99.85 % | 0.9962 | 0.500 | 100,000 (sub) |
| Extra Trees | 0.9946 | 99.01 % | 0.000 % | 100.00 % | 0.9999 | 0.9999 | 99.78 % | 0.9942 | 0.500 | 1,279,133 |
| SVM (RBF kernel) | 0.9941 | 99.07 % | 0.007 % | 99.98 % | 0.9991 | 0.9986 | 99.76 % | 0.9939 | 0.500 | 40,000 (sub) |
| Linear SVM (calibrated) | 0.9830 | 99.71 % | 0.102 % | 99.64 % | 0.9998 | 0.9996 | 99.83 % | 0.9955 | 0.500 | 1,000,000 (sub) |
| Logistic Regression | 0.9670 | 99.74 % | 0.149 % | 99.47 % | 0.9995 | 0.9990 | 99.81 % | 0.9949 | 0.504 | 1,000,000 (sub) |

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

**Decision**: XGBoost selected on the validation split: it meets both hard constraints (validation FPR 0.00 % <= 1.00 %, p99 single-sample CPU latency 0.486 ms <= 5 ms) and has the best validation macro-F1 over attack classes (1.0000) among 9 eligible model(s). Reported on the untouched test split: macro-F1 0.9970, FPR 0.00 %.

| rank (macro-F1) | model | eligible | macro-F1 attacks | detection rate | FPR | p99 ms | violated constraints |
|---|---|---|---|---|---|---|---|
| 1 | XGBoost | yes | 0.9970 | 99.51 % | 0.002 % | 0.486 | - |
| 2 | LightGBM | yes | 0.9964 | 99.52 % | 0.002 % | 0.483 | - |
| 3 | Extra Trees | yes | 0.9946 | 99.01 % | 0.000 % | 0.360 | - |
| 4 | MLP (PyTorch) | yes | 0.9983 | 99.59 % | 0.013 % | 0.057 | - |
| 5 | Random Forest | yes | 0.9962 | 99.38 % | 0.004 % | 0.341 | - |
| 6 | Decision Tree | yes | 0.9958 | 99.38 % | 0.022 % | 0.117 | - |
| 7 | SVM (RBF kernel) | yes | 0.9941 | 99.07 % | 0.007 % | 0.363 | - |
| 8 | k-Nearest Neighbours | no | 0.9950 | 99.48 % | 0.016 % | 14.363 | p99 latency 14.363 ms > 5 ms |
| 9 | Linear SVM (calibrated) | yes | 0.9830 | 99.71 % | 0.102 % | 1.445 | - |
| 10 | Logistic Regression | yes | 0.9670 | 99.74 % | 0.149 % | 0.261 | - |

Weighted multi-criteria score (for discussion only - each criterion min-max normalised across models; weights: detection rate 0.35, 1-FPR 0.25, macro-F1 0.30, latency 0.10):

| rank | model | score | detection rate | FPR | macro-F1 | p99 ms |
|---|---|---|---|---|---|---|
| 1 | MLP (PyTorch) | 0.905 | 99.59 % | 0.013 % | 0.9983 | 0.057 |
| 2 | XGBoost | 0.837 | 99.51 % | 0.002 % | 0.9970 | 0.486 |
| 3 | LightGBM | 0.834 | 99.52 % | 0.002 % | 0.9964 | 0.483 |
| 4 | Random Forest | 0.770 | 99.38 % | 0.004 % | 0.9962 | 0.341 |
| 5 | Decision Tree | 0.755 | 99.38 % | 0.022 % | 0.9958 | 0.117 |
| 6 | k-Nearest Neighbours | 0.715 | 99.48 % | 0.016 % | 0.9950 | 14.363 |
| 7 | Linear SVM (calibrated) | 0.609 | 99.71 % | 0.102 % | 0.9830 | 1.445 |
| 8 | SVM (RBF kernel) | 0.594 | 99.07 % | 0.007 % | 0.9941 | 0.363 |
| 9 | Extra Trees | 0.581 | 99.01 % | 0.000 % | 0.9946 | 0.360 |
| 10 | Logistic Regression | 0.422 | 99.74 % | 0.149 % | 0.9670 | 0.261 |

Per-class report of XGBoost (test):

| class | precision | recall | F1 | support | predicted |
|---|---|---|---|---|---|
| `benign` | 0.9986 | 1.0000 | 0.9993 | 213,823 | 214,111 |
| `dos` | 1.0000 | 0.9935 | 0.9967 | 25,747 | 25,581 |
| `ddos` | 1.0000 | 0.9985 | 0.9993 | 14,272 | 14,251 |
| `port_scan` | 0.9998 | 0.9954 | 0.9976 | 19,114 | 19,029 |
| `brute_force` | 0.9990 | 0.9837 | 0.9913 | 1,041 | 1,025 |
| `botnet` | 1.0000 | 1.0000 | 1.0000 | 111 | 111 |

![Confusion matrix of the selected model (XGBoost).](figures/confusion_best.png)

*Confusion matrix of the selected model (XGBoost).*

## 6. Unsupervised / zero-day detection

Anomaly detectors learn **only benign traffic**; anything unusual is flagged. They are weaker on known attacks than supervised models but are the only defence against attack families never seen in training.

| detector | DR test attacks | FPR test | ROC-AUC | PR-AUC | DR zero-day | DR evasion | benign train rows | p99 ms |
|---|---|---|---|---|---|---|---|---|
| Isolation Forest | 0.15 % | 1.084 % | 0.9164 | 0.6026 | 31.13 % | - | 500,000 | 0.100 |
| One-Class SVM | 2.03 % | 0.253 % | 0.9556 | 0.8499 | 15.89 % | - | 20,000 | 0.313 |
| Local Outlier Factor | 55.70 % | 0.635 % | 0.9817 | 0.9301 | 52.98 % | - | 50,000 | 7.500 |
| k-Means distance **(selected)** | 17.01 % | 1.169 % | 0.9149 | 0.6625 | 79.47 % | - | 500,000 | 0.039 |
| DBSCAN novelty | 0.57 % | 0.439 % | 0.9758 | 0.8151 | 15.23 % | - | 20,000 | 2.921 |
| Autoencoder (PyTorch) | 14.51 % | 0.387 % | 0.9889 | 0.9181 | 19.21 % | - | 997,828 | 0.082 |

**Decision**: k-Means distance selected: best zero-day detection rate (79.47 %) at the threshold calibrated on benign validation traffic (test FPR 1.17 %).

![Anomaly detectors: detection rates and false positives.](figures/unsupervised_metrics.png)

*Anomaly detectors: detection rates and false positives.*

![Anomaly-score distributions with the calibrated thresholds.](figures/anomaly_scores.png)

*Anomaly-score distributions with the calibrated thresholds.*

![ROC curves of the anomaly detectors.](figures/roc_anomaly.png)

*ROC curves of the anomaly detectors.*

## 7. Zero-day, evasion and hybrid detection

Rule: alert when the supervised model predicts an attack OR the anomaly score reaches its threshold.

| split | DR xgboost | DR kmeans | DR hybrid | FPR hybrid |
|---|---|---|---|---|
| test | 99.51 % | 17.01 % | 99.55 % | 1.172 % |
| zeroday | 0.66 % | 79.47 % | 80.13 % | - |
| attempted | 17.59 % | 6.24 % | 17.72 % | - |

Zero-day detection per family (original attack names, `label_raw`):

| family | rows | supervised | anomaly | hybrid |
|---|---|---|---|---|
| `Web Attack - Brute Force` | 73 | 0.00 % | 97.26 % | 97.26 % |
| `Infiltration` | 36 | 0.00 % | 55.56 % | 55.56 % |
| `Web Attack - XSS` | 18 | 0.00 % | 100.00 % | 100.00 % |
| `Web Attack - SQL Injection` | 13 | 7.69 % | 0.00 % | 7.69 % |
| `Heartbleed` | 11 | 0.00 % | 100.00 % | 100.00 % |

Note: OR-ing two detectors adds their false positives (hybrid FPR is at most the sum of both).

Share of zero-day attacks flagged as *some* attack by each supervised model (they cannot know the new attack, but may still raise an alert). *Category accuracy* is only available when zero-day rows keep a known category label (e.g. NSL-KDD: a new DoS tool still labelled `dos`):

| model | zero-day flagged | category accuracy |
|---|---|---|
| Decision Tree | 0.66 % | - |
| Random Forest | 0.00 % | - |
| Extra Trees | 0.00 % | - |
| k-Nearest Neighbours | 3.97 % | - |
| SVM (RBF kernel) | 1.32 % | - |
| Linear SVM (calibrated) | 6.62 % | - |
| Logistic Regression | 5.30 % | - |
| XGBoost | 0.66 % | - |
| LightGBM | 0.66 % | - |
| MLP (PyTorch) | 1.32 % | - |

## 8. Detection time and resources

| model | trained on | training time | HPO time | batch us/sample (device) | batch us/sample (CPU) | p50 ms | p95 ms | p99 ms | size MB |
|---|---|---|---|---|---|---|---|---|---|
| Decision Tree | cpu | 1 min 37 s | 1 min 32 s | 0.101 (cpu) | 0.101 | 0.076 | 0.089 | 0.117 | 0.01 |
| Random Forest | cpu | 6 min 14 s | 5 min 05 s | 5.912 (cpu) | 5.912 | 0.213 | 0.253 | 0.341 | 2.82 |
| Extra Trees | cpu | 58.7 s | 2 min 52 s | 3.851 (cpu) | 3.851 | 0.242 | 0.332 | 0.360 | 7.35 |
| k-Nearest Neighbours | cpu | 0.2 s | 2 min 07 s | 85.591 (cpu) | 85.591 | 13.605 | 14.049 | 14.363 | 10.79 |
| SVM (RBF kernel) | cpu | 46.4 s | 1 min 31 s | 86.903 (cpu) | 86.903 | 0.305 | 0.339 | 0.363 | 0.28 |
| Linear SVM (calibrated) | cpu | 3 min 34 s | 3 min 25 s | 1.788 (cpu) | 1.788 | 1.292 | 1.392 | 1.445 | 0.01 |
| Logistic Regression | cpu | 17.4 s | 29.7 s | 0.997 (cpu) | 0.997 | 0.209 | 0.236 | 0.261 | 0.00 |
| XGBoost | cuda | 19.7 s | 2 min 50 s | 1.097 (cuda) | 0.688 | 0.318 | 0.390 | 0.486 | 0.29 |
| LightGBM | cpu | 43.3 s | 4 min 39 s | 7.740 (cpu) | 7.740 | 0.422 | 0.454 | 0.483 | 1.94 |
| MLP (PyTorch) | cuda | 3 min 11 s | 5 min 07 s | 0.968 (cuda) | 1.884 | 0.037 | 0.044 | 0.057 | 0.44 |
| Isolation Forest | cpu | 0.8 s | - | 5.499 (cpu) | 5.499 | 0.080 | 0.091 | 0.100 | 0.53 |
| One-Class SVM | cpu | 0.3 s | - | 16.455 (cpu) | 16.455 | 0.245 | 0.280 | 0.313 | 0.05 |
| Local Outlier Factor | cpu | 2.2 s | - | 44.383 (cpu) | 44.383 | 6.960 | 7.319 | 7.500 | 12.27 |
| k-Means distance | cpu | 1.3 s | - | 1.174 (cpu) | 1.174 | 0.027 | 0.030 | 0.039 | 0.01 |
| DBSCAN novelty | cpu | 2.5 s | - | 16.555 (cpu) | 16.555 | 2.687 | 2.831 | 2.921 | 4.35 |
| Autoencoder (PyTorch) | cuda | 2 min 48 s | - | 1.021 (cuda) | 1.443 | 0.040 | 0.054 | 0.082 | 0.11 |

![Single-request detection time (CPU, 1 thread) and batch throughput.](figures/latency.png)

*Single-request detection time (CPU, 1 thread) and batch throughput.*

![Learning curves of the neural networks (early stopping).](figures/training_curves.png)

*Learning curves of the neural networks (early stopping).*

## 9. Feature importance

**selected supervised model** (XGBoost) - method: built-in (impurity decrease / gain).

| rank | feature | importance |
|---|---|---|
| 1 | `Fwd Packet Length Std` | 0.1354 |
| 2 | `RST Flag Count` | 0.1223 |
| 3 | `Packet Length Mean` | 0.1115 |
| 4 | `Bwd Packet Length Max` | 0.0692 |
| 5 | `Packet Length Max` | 0.0638 |
| 6 | `SYN Flag Count` | 0.0613 |
| 7 | `Flow Duration` | 0.0525 |
| 8 | `PSH Flag Count` | 0.0384 |
| 9 | `Packet Length Std` | 0.0373 |
| 10 | `Total Length of Fwd Packet` | 0.0336 |

**selected anomaly detector** (k-Means distance) - method: permutation importance on 5,000 validation rows (drop of ROC-AUC attack vs benign, base 0.9042).

| rank | feature | importance |
|---|---|---|
| 1 | `Fwd Packet Length Min` | 0.1496 +- 0.0017 |
| 2 | `Packet Length Min` | 0.1462 +- 0.0007 |
| 3 | `Protocol` | 0.1459 +- 0.0030 |
| 4 | `Bwd Packet Length Min` | 0.1416 +- 0.0022 |
| 5 | `FWD Init Win Bytes` | 0.1376 +- 0.0019 |
| 6 | `Flow Packets/s` | 0.1360 +- 0.0016 |
| 7 | `Fwd Seg Size Min` | 0.1356 +- 0.0026 |
| 8 | `Bwd Packets/s` | 0.1347 +- 0.0018 |
| 9 | `SYN Flag Count` | 0.1347 +- 0.0018 |
| 10 | `Fwd Packets/s` | 0.1335 +- 0.0026 |

![Most important features of the selected supervised model.](figures/feature_importance.png)

*Most important features of the selected supervised model.*

![Features whose shuffling hurts the anomaly detector most.](figures/feature_importance_anomaly.png)

*Features whose shuffling hurts the anomaly detector most.*

## 10. Hyper-parameter optimisation

| model | trials | completed | best objective | time | tuning rows | best parameters | table |
|---|---|---|---|---|---|---|---|
| Decision Tree | 15 | 15 | 0.9993 | 1 min 32 s | 200,000 | criterion=gini, max_depth=30, min_samples_leaf=1, max_features=none | [trials](hpo/decision_tree_trials.csv) |
| Random Forest | 12 | 12 | 0.9996 | 5 min 05 s | 150,000 | n_estimators=300, max_depth=21, min_samples_leaf=1, max_features=0.3 | [trials](hpo/random_forest_trials.csv) |
| Extra Trees | 15 | 15 | 0.9993 | 2 min 52 s | 150,000 | n_estimators=200, max_depth=37, min_samples_leaf=1, max_features=sqrt | [trials](hpo/extra_trees_trials.csv) |
| k-Nearest Neighbours | 15 | 15 | 0.9911 | 2 min 07 s | 30,000 | n_neighbors=1, weights=distance, p=2 | [trials](hpo/knn_trials.csv) |
| SVM (RBF kernel) | 15 | 15 | 0.9986 | 1 min 31 s | 8,000 | C=8.066, gamma_scale=4.815 | [trials](hpo/svm_trials.csv) |
| Linear SVM (calibrated) | 15 | 15 | 0.9369 | 3 min 25 s | 100,000 | C=8.904 | [trials](hpo/linear_svm_trials.csv) |
| Logistic Regression | 15 | 15 | 0.9870 | 29.7 s | 100,000 | C=76.47 | [trials](hpo/logistic_regression_trials.csv) |
| XGBoost | 15 | 15 | 0.9961 | 2 min 50 s | 300,000 | learning_rate=0.2031, max_depth=12, min_child_weight=0.5141, subsample=0.8547, colsample_bytree=0.5348, reg_lambda=0.8775, reg_alpha=0.0005194, gamma=0.1883 | [trials](hpo/xgboost_trials.csv) |
| LightGBM | 15 | 15 | 0.9997 | 4 min 39 s | 300,000 | learning_rate=0.05515, num_leaves=222, min_child_samples=72, subsample=0.8395, colsample_bytree=0.578, reg_lambda=0.004687, reg_alpha=0.0001875 | [trials](hpo/lightgbm_trials.csv) |
| MLP (PyTorch) | 15 | 15 | 0.9992 | 5 min 07 s | 200,000 | arch=256-128-64, dropout=0.02263, lr=0.0004663, weight_decay=1.253e-05, batch_size=512 | [trials](hpo/mlp_trials.csv) |

## 11. Limitations and caveats

- k-Nearest Neighbours was trained on a subsample (100,000 rows) because its cost grows too fast with the number of rows.
- k-Nearest Neighbours was evaluated on a stratified test subsample (200,000 rows).
- SVM (RBF kernel) was trained on a subsample (40,000 rows) because its cost grows too fast with the number of rows.
- SVM (RBF kernel) was evaluated on a stratified test subsample (200,000 rows).
- Linear SVM (calibrated) was trained on a subsample (1,000,000 rows) because its cost grows too fast with the number of rows.
- Logistic Regression was trained on a subsample (1,000,000 rows) because its cost grows too fast with the number of rows.
- Isolation Forest was trained on a subsample (500,000 rows) because its cost grows too fast with the number of rows.
- One-Class SVM was trained on a subsample (20,000 rows) because its cost grows too fast with the number of rows.
- Local Outlier Factor was trained on a subsample (50,000 rows) because its cost grows too fast with the number of rows.
- Local Outlier Factor was evaluated on a stratified test subsample (200,000 rows).
- k-Means distance was trained on a subsample (500,000 rows) because its cost grows too fast with the number of rows.
- DBSCAN novelty was trained on a subsample (20,000 rows) because its cost grows too fast with the number of rows.
- Latency and throughput were measured on this machine, with other processes running; they are indicative, compare models relative to each other.
- Thresholds are calibrated on validation data: if live traffic drifts away from the training environment, false-positive rates change - re-calibrate on fresh benign traffic.

## 12. Reproducibility

```
python -m aegis.ml study --dataset cicids2017 --profile standard
```

Library versions: python 3.12.10, numpy 2.5.5, pandas 2.2.3, scipy 1.18.1, scikit-learn 1.6.1, xgboost 2.1.4, lightgbm 4.7.0, optuna 5.1.0, torch 2.14.1+cu126, matplotlib 3.11.2, joblib 1.6.0, pyarrow 26.0.1.

Files: `results.json` (everything), `metrics_supervised.csv`, `metrics_unsupervised.csv`, `study.log`, `hpo/*_trials.csv`, `figures/*.png`.
