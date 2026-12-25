# AEGIS ML study - `aegis_lab_http` (http plane)

Generated 2026-12-19T02:39:32-08:00 - profile **full** - duration 37 min 20 s - seed 42

## 1. Summary

- **Deployable supervised model: Linear SVM (calibrated)** - macro-F1 over attack classes 0.9978, detection rate 99.90 %, false-positive rate 0.09 %, p99 detection time 1.671 ms (test split).
  - Why: Linear SVM (calibrated) selected: it meets both hard constraints (test FPR 0.09 % <= 1.00 %, p99 single-sample CPU latency 1.671 ms <= 5 ms) and has the best macro-F1 over attack classes (0.9978) among 10 eligible model(s).
- **Zero-day / anomaly detector: One-Class SVM** - One-Class SVM selected: best zero-day detection rate (99.79 %) at the threshold calibrated on benign validation traffic (test FPR 0.79 %).
- **Hybrid detection** (supervised OR anomaly): test detection rate 99.92 %, test FPR 0.88 %; zero-day detection rate 99.97 % (supervised alone 99.90 %, anomaly alone 99.79 %); both models per request: p99 <= 2.120 ms.
- Hardware: AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD (8 cores / 16 threads), 15.41 GiB RAM, NVIDIA GeForce RTX 3050 Laptop GPU; devices used: torch=cuda, xgboost=cuda, sklearn=cpu (16 threads), lightgbm=cpu (8 threads).

## 2. Dataset

`aegis_lab_http` - plane **http**, 46 features, classes: `benign`, `sqli`, `xss`, `brute_force`, `credential_stuffing`, `dos`, `recon`.

| label | train | val | test | zeroday | evasion |
|---|---|---|---|---|---|
| `benign` | 10,131 | 2,169 | 2,156 |  |  |
| `brute_force` | 2,470 | 764 | 421 |  |  |
| `credential_stuffing` | 2,609 | 551 | 617 |  |  |
| `dos` | 13,457 | 1,972 | 3,065 |  |  |
| `recon` | 2,586 | 543 | 340 |  |  |
| `sqli` | 2,636 | 398 | 311 |  | 1,450 |
| `xss` | 3,065 | 591 | 496 |  | 1,657 |
| `cmd_injection` |  |  |  | 1,432 |  |
| `path_traversal` |  |  |  | 1,462 |  |
| **total** | 36,954 | 6,988 | 7,406 | 2,894 | 3,107 |

Rows actually used by this study (after profile caps): train 36,954, val 6,988, test 7,406, zeroday 2,894, evasion 3,107.

![Rows per class and split (log scale).](figures/class_distribution.png)

*Rows per class and split (log scale).*

## 3. Method - how to read this report

- **Splits**: models learn on `train`; hyper-parameters, early stopping and decision thresholds use `val`; every number in this report comes from `test` (never seen during training or tuning), plus the optional `zeroday` (attack families absent from training), `evasion` (obfuscated known attacks) and `cross_test` (another environment) splits. Rows of one group (campaign/session) never cross splits (no leakage).
- **Class imbalance**: balanced class weights (inverse class frequency, ratio capped at 100.0) for every model that supports weights; KNN uses a stratified subsample that keeps every class.
- **Pre-processing**: tree models use raw features; distance-based, linear and neural models use `sign(x)*log(1+|x|)` -> standardisation -> clipping to [-10, 10] (heavy-tailed traffic features).
- **Hyper-parameter search**: Optuna TPE, 50 trials / 30 min 00 s per model (defaults = first trial); objective on validation = macro-F1 over attack classes - 10 x max(0, FPR - 1.0 %); then refit on the full training set.
- **Decision threshold** (supervised): attack when P(attack) = 1 - P(benign) >= threshold (never below 0.5). On validation, the threshold is raised until FPR <= 80% of the 1.0 % target (then the target itself) *if* the model keeps >= 90% of its macro-F1; otherwise it stays at 0.5 and the FPR constraint below excludes the model (a model must not be reported at a meaningless operating point). **Anomaly detectors**: threshold = score of the top 1.0 % benign validation rows.
- **Metrics**: multi-class (accuracy, balanced accuracy, macro/weighted precision-recall-F1, MCC) and binary detection (attack = any non-benign class): detection rate = recall on attacks, FPR = benign rows flagged, precision, F1, ROC-AUC and PR-AUC.
- **Detection time**: p50/p95/p99 over 1000 single-row predictions on the CPU with one thread (how the IDPS gateway scores each request), plus batch throughput on the training device and on the CPU.
- **Cyber-aware selection**: hard constraints on test - FPR <= 1.0 % and p99 latency <= 5 ms; then best macro-F1 over attack classes; ties -> detection rate, latency.

## 4. Supervised models (test split)

| model | macro-F1 attacks | detection rate | FPR | precision | ROC-AUC | PR-AUC | accuracy | MCC | threshold | train rows |
|---|---|---|---|---|---|---|---|---|---|---|
| Linear SVM (calibrated) **(selected)** | 0.9978 | 99.90 % | 0.093 % | 99.96 % | 1.0000 | 1.0000 | 99.86 % | 0.9981 | 0.500 | 36,954 |
| Logistic Regression | 0.9976 | 99.90 % | 0.186 % | 99.92 % | 1.0000 | 1.0000 | 99.84 % | 0.9978 | 0.500 | 36,954 |
| MLP (PyTorch) | 0.9974 | 99.89 % | 0.046 % | 99.98 % | 1.0000 | 1.0000 | 99.86 % | 0.9981 | 0.500 | 36,954 |
| Extra Trees | 0.9968 | 99.92 % | 0.046 % | 99.98 % | 1.0000 | 1.0000 | 99.85 % | 0.9980 | 0.500 | 36,954 |
| Random Forest | 0.9952 | 99.77 % | 0.000 % | 100.00 % | 1.0000 | 1.0000 | 99.77 % | 0.9968 | 0.500 | 36,954 |
| SVM (RBF kernel) | 0.9919 | 99.50 % | 0.046 % | 99.98 % | 1.0000 | 1.0000 | 99.57 % | 0.9941 | 0.500 | 36,954 |
| LightGBM | 0.9849 | 99.66 % | 0.000 % | 100.00 % | 1.0000 | 1.0000 | 99.39 % | 0.9916 | 0.500 | 36,954 |
| XGBoost | 0.9837 | 99.60 % | 0.000 % | 100.00 % | 1.0000 | 1.0000 | 99.35 % | 0.9911 | 0.500 | 36,954 |
| k-Nearest Neighbours | 0.9807 | 98.88 % | 0.046 % | 99.98 % | 0.9975 | 0.9986 | 99.04 % | 0.9868 | 0.500 | 36,954 |
| Decision Tree | 0.8182 | 95.77 % | 0.139 % | 99.94 % | 0.9788 | 0.9878 | 95.50 % | 0.9393 | 0.500 | 36,954 |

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

**Decision**: Linear SVM (calibrated) selected: it meets both hard constraints (test FPR 0.09 % <= 1.00 %, p99 single-sample CPU latency 1.671 ms <= 5 ms) and has the best macro-F1 over attack classes (0.9978) among 10 eligible model(s).

| rank (macro-F1) | model | eligible | macro-F1 attacks | detection rate | FPR | p99 ms | violated constraints |
|---|---|---|---|---|---|---|---|
| 1 | Linear SVM (calibrated) | yes | 0.9978 | 99.90 % | 0.093 % | 1.671 | - |
| 2 | Logistic Regression | yes | 0.9976 | 99.90 % | 0.186 % | 0.278 | - |
| 3 | MLP (PyTorch) | yes | 0.9974 | 99.89 % | 0.046 % | 0.090 | - |
| 4 | Extra Trees | yes | 0.9968 | 99.92 % | 0.046 % | 0.456 | - |
| 5 | Random Forest | yes | 0.9952 | 99.77 % | 0.000 % | 4.283 | - |
| 6 | SVM (RBF kernel) | yes | 0.9919 | 99.50 % | 0.046 % | 0.396 | - |
| 7 | LightGBM | yes | 0.9849 | 99.66 % | 0.000 % | 0.627 | - |
| 8 | XGBoost | yes | 0.9837 | 99.60 % | 0.000 % | 0.632 | - |
| 9 | k-Nearest Neighbours | yes | 0.9807 | 98.88 % | 0.046 % | 2.541 | - |
| 10 | Decision Tree | yes | 0.8182 | 95.77 % | 0.139 % | 0.288 | - |

Weighted multi-criteria score (for discussion only - each criterion min-max normalised across models; weights: detection rate 0.35, 1-FPR 0.25, macro-F1 0.30, latency 0.10):

| rank | model | score | detection rate | FPR | macro-F1 | p99 ms |
|---|---|---|---|---|---|---|
| 1 | MLP (PyTorch) | 0.934 | 99.89 % | 0.046 % | 0.9974 | 0.090 |
| 2 | LightGBM | 0.906 | 99.66 % | 0.000 % | 0.9849 | 0.627 |
| 3 | XGBoost | 0.899 | 99.60 % | 0.000 % | 0.9837 | 0.632 |
| 4 | Extra Trees | 0.894 | 99.92 % | 0.046 % | 0.9968 | 0.456 |
| 5 | Random Forest | 0.883 | 99.77 % | 0.000 % | 0.9952 | 4.283 |
| 6 | SVM (RBF kernel) | 0.854 | 99.50 % | 0.046 % | 0.9919 | 0.396 |
| 7 | Linear SVM (calibrated) | 0.798 | 99.90 % | 0.093 % | 0.9978 | 1.671 |
| 8 | k-Nearest Neighbours | 0.734 | 98.88 % | 0.046 % | 0.9807 | 2.541 |
| 9 | Logistic Regression | 0.719 | 99.90 % | 0.186 % | 0.9976 | 0.278 |
| 10 | Decision Tree | 0.132 | 95.77 % | 0.139 % | 0.8182 | 0.288 |

Per-class report of Linear SVM (calibrated) (test):

| class | precision | recall | F1 | support | predicted |
|---|---|---|---|---|---|
| `benign` | 0.9977 | 0.9991 | 0.9984 | 2,156 | 2,159 |
| `sqli` | 1.0000 | 1.0000 | 1.0000 | 311 | 311 |
| `xss` | 1.0000 | 0.9980 | 0.9990 | 496 | 495 |
| `brute_force` | 1.0000 | 0.9929 | 0.9964 | 421 | 418 |
| `credential_stuffing` | 0.9952 | 1.0000 | 0.9976 | 617 | 620 |
| `dos` | 0.9993 | 1.0000 | 0.9997 | 3,065 | 3,067 |
| `recon` | 1.0000 | 0.9882 | 0.9941 | 340 | 336 |

![Confusion matrix of the selected model (Linear SVM (calibrated)).](figures/confusion_best.png)

*Confusion matrix of the selected model (Linear SVM (calibrated)).*

## 6. Unsupervised / zero-day detection

Anomaly detectors learn **only benign traffic**; anything unusual is flagged. They are weaker on known attacks than supervised models but are the only defence against attack families never seen in training.

| detector | DR test attacks | FPR test | ROC-AUC | PR-AUC | DR zero-day | DR evasion | benign train rows | p99 ms |
|---|---|---|---|---|---|---|---|---|
| Isolation Forest | 34.50 % | 1.438 % | 0.8359 | 0.9210 | 94.78 % | 94.53 % | 10,131 | 0.227 |
| One-Class SVM **(selected)** | 86.00 % | 0.788 % | 0.9930 | 0.9965 | 99.79 % | 100.00 % | 10,131 | 0.450 |
| Local Outlier Factor | 82.53 % | 1.020 % | 0.9953 | 0.9977 | 44.26 % | 62.70 % | 10,131 | 1.912 |
| k-Means distance | 49.30 % | 1.020 % | 0.9468 | 0.9740 | 97.65 % | 99.77 % | 10,131 | 0.046 |
| DBSCAN novelty | 32.10 % | 0.557 % | 0.9630 | 0.9777 | 98.00 % | 97.36 % | 10,131 | 1.454 |
| Autoencoder (PyTorch) | 27.62 % | 0.928 % | 0.9807 | 0.9873 | 98.34 % | 97.39 % | 10,131 | 0.098 |

**Decision**: One-Class SVM selected: best zero-day detection rate (99.79 %) at the threshold calibrated on benign validation traffic (test FPR 0.79 %).

![Anomaly detectors: detection rates and false positives.](figures/unsupervised_metrics.png)

*Anomaly detectors: detection rates and false positives.*

![Anomaly-score distributions with the calibrated thresholds.](figures/anomaly_scores.png)

*Anomaly-score distributions with the calibrated thresholds.*

![ROC curves of the anomaly detectors.](figures/roc_anomaly.png)

*ROC curves of the anomaly detectors.*

## 7. Zero-day, evasion and hybrid detection

Rule: alert when the supervised model predicts an attack OR the anomaly score reaches its threshold.

| split | DR linear_svm | DR ocsvm | DR hybrid | FPR hybrid |
|---|---|---|---|---|
| test | 99.90 % | 86.00 % | 99.92 % | 0.881 % |
| zeroday | 99.90 % | 99.79 % | 99.97 % | - |
| evasion | 100.00 % | 100.00 % | 100.00 % | - |

Zero-day detection per family (original attack names, `label_raw`):

| family | rows | supervised | anomaly | hybrid |
|---|---|---|---|---|
| `path_traversal/default` | 1,462 | 99.86 % | 99.86 % | 99.93 % |
| `cmd_injection/default` | 1,432 | 99.93 % | 99.72 % | 100.00 % |

Note: OR-ing two detectors adds their false positives (hybrid FPR is at most the sum of both).

Evasion split (obfuscated variants of known attacks):

| model | detection rate | macro-F1 attacks |
|---|---|---|
| Decision Tree | 91.50 % | 0.3730 |
| Random Forest | 100.00 % | 0.6661 |
| Extra Trees | 100.00 % | 0.6661 |
| k-Nearest Neighbours | 99.94 % | 0.4993 |
| SVM (RBF kernel) | 99.97 % | 0.9995 |
| Linear SVM (calibrated) | 100.00 % | 0.6662 |
| Logistic Regression | 100.00 % | 0.4998 |
| XGBoost | 100.00 % | 0.4933 |
| LightGBM | 100.00 % | 0.6664 |
| MLP (PyTorch) | 99.97 % | 0.6662 |

Share of zero-day attacks flagged as *some* attack by each supervised model (they cannot know the new attack, but may still raise an alert). *Category accuracy* is only available when zero-day rows keep a known category label (e.g. NSL-KDD: a new DoS tool still labelled `dos`):

| model | zero-day flagged | category accuracy |
|---|---|---|
| Decision Tree | 99.45 % | - |
| Random Forest | 99.41 % | - |
| Extra Trees | 99.79 % | - |
| k-Nearest Neighbours | 44.82 % | - |
| SVM (RBF kernel) | 99.65 % | - |
| Linear SVM (calibrated) | 99.90 % | - |
| Logistic Regression | 99.97 % | - |
| XGBoost | 98.41 % | - |
| LightGBM | 99.21 % | - |
| MLP (PyTorch) | 99.62 % | - |

## 8. Detection time and resources

| model | trained on | training time | HPO time | batch us/sample (device) | batch us/sample (CPU) | p50 ms | p95 ms | p99 ms | size MB |
|---|---|---|---|---|---|---|---|---|---|
| Decision Tree | cpu | 0.3 s | 18.9 s | 0.053 (cpu) | 0.053 | 0.093 | 0.180 | 0.288 | 0.00 |
| Random Forest | cpu | 6 min 16 s | 1 min 16 s | 34.225 (cpu) | 34.225 | 0.451 | 1.067 | 4.283 | 1.60 |
| Extra Trees | cpu | 1.4 s | 1 min 13 s | 9.953 (cpu) | 9.953 | 0.258 | 0.394 | 0.456 | 1.81 |
| k-Nearest Neighbours | cpu | 0.0 s | 1 min 10 s | 228.967 (cpu) | 228.967 | 1.704 | 2.141 | 2.541 | 1.15 |
| SVM (RBF kernel) | cpu | 3.3 s | 1 min 01 s | 21.551 (cpu) | 21.551 | 0.249 | 0.291 | 0.396 | 0.02 |
| Linear SVM (calibrated) | cpu | 3.0 s | 2 min 36 s | 1.406 (cpu) | 1.406 | 1.410 | 1.554 | 1.671 | 0.01 |
| Logistic Regression | cpu | 0.4 s | 22.8 s | 0.666 (cpu) | 0.666 | 0.206 | 0.237 | 0.278 | 0.00 |
| XGBoost | cuda | 8.5 s | 10 min 44 s | 11.681 (cuda) | 2.741 | 0.373 | 0.535 | 0.632 | 0.34 |
| LightGBM | cpu | 1.6 s | 2 min 29 s | 6.455 (cpu) | 6.455 | 0.417 | 0.564 | 0.627 | 0.46 |
| MLP (PyTorch) | cuda | 6.0 s | 6 min 46 s | 1.257 (cuda) | 3.014 | 0.047 | 0.063 | 0.090 | 1.36 |
| Isolation Forest | cpu | 0.5 s | - | 9.597 (cpu) | 9.597 | 0.110 | 0.145 | 0.227 | 1.57 |
| One-Class SVM | cpu | 0.1 s | - | 15.596 (cpu) | 15.596 | 0.253 | 0.327 | 0.450 | 0.02 |
| Local Outlier Factor | cpu | 0.1 s | - | 19.236 (cpu) | 19.236 | 1.426 | 1.573 | 1.912 | 1.59 |
| k-Means distance | cpu | 0.1 s | - | 0.931 (cpu) | 0.931 | 0.029 | 0.032 | 0.046 | 0.01 |
| DBSCAN novelty | cpu | 0.4 s | - | 12.532 (cpu) | 12.532 | 1.190 | 1.370 | 1.454 | 0.59 |
| Autoencoder (PyTorch) | cuda | 5.0 s | - | 1.004 (cuda) | 1.534 | 0.051 | 0.066 | 0.098 | 0.24 |

![Single-request detection time (CPU, 1 thread) and batch throughput.](figures/latency.png)

*Single-request detection time (CPU, 1 thread) and batch throughput.*

![Learning curves of the neural networks (early stopping).](figures/training_curves.png)

*Learning curves of the neural networks (early stopping).*

## 9. Feature importance

**selected supervised model** (Linear SVM (calibrated)) - method: mean |coefficient| on standardised features.

| rank | feature | importance |
|---|---|---|
| 1 | `w60_std_iat` | 0.0847 |
| 2 | `max_token_len` | 0.0505 |
| 3 | `w10_mean_iat` | 0.0450 |
| 4 | `w60_error_ratio` | 0.0437 |
| 5 | `w60_login_attempts` | 0.0410 |
| 6 | `w60_distinct_usernames` | 0.0392 |
| 7 | `w60_distinct_paths` | 0.0374 |
| 8 | `w10_req_count` | 0.0370 |
| 9 | `w60_req_count` | 0.0335 |
| 10 | `is_login` | 0.0319 |

**selected anomaly detector** (One-Class SVM) - method: permutation importance on 6,988 validation rows (drop of ROC-AUC attack vs benign, base 0.9947).

| rank | feature | importance |
|---|---|---|
| 1 | `w10_req_count` | 0.1013 +- 0.0022 |
| 2 | `n_equals` | 0.0409 +- 0.0028 |
| 3 | `w60_login_failures` | 0.0366 +- 0.0012 |
| 4 | `w60_4xx_count` | 0.0286 +- 0.0019 |
| 5 | `n_html_tags` | 0.0271 +- 0.0005 |
| 6 | `w60_login_attempts` | 0.0191 +- 0.0008 |
| 7 | `w60_404_count` | 0.0178 +- 0.0011 |
| 8 | `w10_distinct_paths` | 0.0144 +- 0.0014 |
| 9 | `n_xss_keywords` | 0.0126 +- 0.0015 |
| 10 | `w60_error_ratio` | 0.0122 +- 0.0011 |

![Most important features of the selected supervised model.](figures/feature_importance.png)

*Most important features of the selected supervised model.*

![Features whose shuffling hurts the anomaly detector most.](figures/feature_importance_anomaly.png)

*Features whose shuffling hurts the anomaly detector most.*

## 10. Hyper-parameter optimisation

| model | trials | completed | best objective | time | tuning rows | best parameters | table |
|---|---|---|---|---|---|---|---|
| Decision Tree | 50 | 50 | 0.9983 | 18.9 s | 36,954 | criterion=entropy, max_depth=7, min_samples_leaf=2, max_features=none | [trials](hpo/decision_tree_trials.csv) |
| Random Forest | 50 | 50 | 0.9989 | 1 min 16 s | 36,954 | n_estimators=350, max_depth=13, min_samples_leaf=1, max_features=log2 | [trials](hpo/random_forest_trials.csv) |
| Extra Trees | 50 | 50 | 0.9994 | 1 min 13 s | 36,954 | n_estimators=250, max_depth=17, min_samples_leaf=3, max_features=0.3 | [trials](hpo/extra_trees_trials.csv) |
| k-Nearest Neighbours | 50 | 50 | 0.9993 | 1 min 10 s | 36,954 | n_neighbors=6, weights=distance, p=1 | [trials](hpo/knn_trials.csv) |
| SVM (RBF kernel) | 50 | 50 | 0.9995 | 1 min 01 s | 20,000 | C=213.7, gamma_scale=0.1784 | [trials](hpo/svm_trials.csv) |
| Linear SVM (calibrated) | 50 | 50 | 0.9997 | 2 min 36 s | 36,954 | C=1.421 | [trials](hpo/linear_svm_trials.csv) |
| Logistic Regression | 50 | 50 | 0.9995 | 22.8 s | 36,954 | C=1 | [trials](hpo/logistic_regression_trials.csv) |
| XGBoost | 50 | 50 | 0.9995 | 10 min 44 s | 36,954 | learning_rate=0.04559, max_depth=8, min_child_weight=2.46, subsample=0.7165, colsample_bytree=0.8059, reg_lambda=0.003981, reg_alpha=0.002359, gamma=0.7327 | [trials](hpo/xgboost_trials.csv) |
| LightGBM | 50 | 50 | 0.9995 | 2 min 29 s | 36,954 | learning_rate=0.05515, num_leaves=222, min_child_samples=72, subsample=0.8395, colsample_bytree=0.578, reg_lambda=0.004687, reg_alpha=0.0001875 | [trials](hpo/lightgbm_trials.csv) |
| MLP (PyTorch) | 50 | 50 | 0.9995 | 6 min 46 s | 36,954 | arch=512-256-128, dropout=0.15, lr=0.001, weight_decay=0.0001, batch_size=2048 | [trials](hpo/mlp_trials.csv) |

## 11. Limitations and caveats

- Latency and throughput were measured on this machine, with other processes running; they are indicative, compare models relative to each other.
- Thresholds are calibrated on validation data: if live traffic drifts away from the training environment, false-positive rates change - re-calibrate on fresh benign traffic.
- The HTTP dataset is generated in the lab: real users and real attackers are more diverse.

## 12. Reproducibility

```
python -m aegis.ml study --dataset aegis_lab_http --profile full --export-plane http
```

Library versions: python 3.12.10, numpy 2.5.5, pandas 2.2.3, scipy 1.18.1, scikit-learn 1.6.1, xgboost 2.1.4, lightgbm 4.7.0, optuna 5.1.0, torch 2.14.1+cu126, matplotlib 3.11.2, joblib 1.6.0, pyarrow 26.0.1.

Files: `results.json` (everything), `metrics_supervised.csv`, `metrics_unsupervised.csv`, `study.log`, `hpo/*_trials.csv`, `figures/*.png`.

Exported deployable models: `C:\Users\Ahmed Amine\Desktop\ProjetSoc\models\http`.

## Selection re-applied on the validation split

_Added 2026-12-19T04:49:33 by `scripts/reselect.py`._ This study first chose **linear_svm** using test metrics. The rule now selects on the validation split and only reports test. New choice: **mlp**. MLP (PyTorch) selected on the validation split: it meets both hard constraints (validation FPR 0.00 % <= 1.00 %, p99 single-sample CPU latency 0.090 ms <= 5 ms) and has the best validation macro-F1 over attack classes (0.9997) among 10 eligible model(s); tie with SVM (RBF kernel) and Linear SVM (calibrated) broken by detection rate then latency. Reported on the untouched test split: macro-F1 0.9974, FPR 0.05 %.

The choice changed: the deployed model must be re-fitted with its tuned hyper-parameters (`--params-from`) and exported again.

Done (2026-12-19): MLP re-fitted with `--params-from reports/ml/aegis_lab_http` and exported to `models/http` (run `reports/ml/aegis_lab_http_export`; GPU training is not bit-for-bit deterministic, the deployed copy scores test macro-F1 0.9967, FPR 0.05 %). Previous export kept in `previous_export_linear_svm/`.
