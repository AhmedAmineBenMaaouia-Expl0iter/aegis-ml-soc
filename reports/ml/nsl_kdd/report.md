# AEGIS ML study - `nsl_kdd` (benchmark plane)

Generated 2026-12-19T09:44:39-08:00 - profile **full** - duration 2 h 51 min - seed 42

## 1. Summary

- **Deployable supervised model: XGBoost** - macro-F1 over attack classes 0.5451, detection rate 66.49 %, false-positive rate 2.88 %, p99 detection time 0.625 ms (test split).
  - Why: XGBoost selected on the validation split: it meets both hard constraints (validation FPR 0.06 % <= 1.00 %, p99 single-sample CPU latency 0.625 ms <= 5 ms) and has the best validation macro-F1 over attack classes (0.9693) among 9 eligible model(s). Reported on the untouched test split: macro-F1 0.5451, FPR 2.88 %.
- **Zero-day / anomaly detector: Isolation Forest** - Isolation Forest selected: best zero-day detection rate (53.60 %) at the threshold calibrated on benign validation traffic (test FPR 1.54 %).
- **Hybrid detection** (supervised OR anomaly): test detection rate 74.29 %, test FPR 3.14 %; zero-day detection rate 62.43 % (supervised alone 36.99 %, anomaly alone 53.60 %); both models per request: p99 <= 0.751 ms.
- Hardware: AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD (8 cores / 16 threads), 15.41 GiB RAM, NVIDIA GeForce RTX 3050 Laptop GPU; devices used: torch=cuda, xgboost=cuda, sklearn=cpu (16 threads), lightgbm=cpu (8 threads).

## 2. Dataset

`nsl_kdd` - plane **benchmark**, 122 features, classes: `benign`, `dos`, `probe`, `r2l`, `u2r`.

| label | train | val | test | zeroday |
|---|---|---|---|---|
| `benign` | 57,242 | 10,101 | 9,711 |  |
| `dos` | 39,038 | 6,889 | 7,458 | 1,717 |
| `probe` | 9,907 | 1,749 | 2,421 | 1,315 |
| `r2l` | 845 | 150 | 2,887 | 688 |
| `u2r` | 44 | 8 | 67 | 30 |
| **total** | 107,076 | 18,897 | 22,544 | 3,750 |

Rows actually used by this study (after profile caps): train 107,076, val 18,897, test 22,544, zeroday 3,750.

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
- **Cyber-aware selection** (on the VALIDATION split; test only reports the chosen model): hard constraints FPR <= 1.0 % and p99 latency <= 5 ms; then best macro-F1 over attack classes; ties -> detection rate, latency.

## 4. Supervised models (test split)

| model | macro-F1 attacks | detection rate | FPR | precision | ROC-AUC | PR-AUC | accuracy | MCC | threshold | train rows |
|---|---|---|---|---|---|---|---|---|---|---|
| Extra Trees | 0.5793 | 70.79 % | 3.625 % | 96.27 % | 0.9654 | 0.9695 | 79.40 % | 0.7013 | 0.500 | 107,076 |
| XGBoost **(selected)** | 0.5451 | 66.49 % | 2.883 % | 96.82 % | 0.9633 | 0.9648 | 78.13 % | 0.6837 | 0.500 | 107,076 |
| MLP (PyTorch) | 0.5308 | 76.46 % | 5.530 % | 94.81 % | 0.8869 | 0.9124 | 78.29 % | 0.6788 | 0.523 | 107,076 |
| k-Nearest Neighbours | 0.5243 | 67.48 % | 7.455 % | 92.28 % | 0.8001 | 0.8079 | 75.73 % | 0.6415 | 0.500 | 107,076 |
| LightGBM | 0.5195 | 65.44 % | 2.852 % | 96.81 % | 0.9687 | 0.9723 | 77.48 % | 0.6744 | 0.500 | 107,076 |
| Logistic Regression | 0.4789 | 61.72 % | 7.806 % | 91.27 % | 0.8826 | 0.8961 | 73.29 % | 0.6070 | 0.973 | 107,076 |
| Random Forest | 0.4651 | 66.87 % | 2.863 % | 96.86 % | 0.9693 | 0.9720 | 77.79 % | 0.6799 | 0.500 | 107,076 |
| Decision Tree | 0.4636 | 61.24 % | 3.007 % | 96.42 % | 0.7912 | 0.8112 | 74.46 % | 0.6277 | 0.500 | 107,076 |
| Linear SVM (calibrated) | 0.4000 | 47.64 % | 5.674 % | 91.73 % | 0.9013 | 0.9175 | 66.94 % | 0.5145 | 0.979 | 107,076 |
| SVM (RBF kernel) | 0.3993 | 70.13 % | 7.785 % | 92.25 % | 0.9462 | 0.9521 | 74.80 % | 0.6383 | 0.500 | 100,000 (sub) |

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

**Decision**: XGBoost selected on the validation split: it meets both hard constraints (validation FPR 0.06 % <= 1.00 %, p99 single-sample CPU latency 0.625 ms <= 5 ms) and has the best validation macro-F1 over attack classes (0.9693) among 9 eligible model(s). Reported on the untouched test split: macro-F1 0.5451, FPR 2.88 %.

| rank (macro-F1) | model | eligible | macro-F1 attacks | detection rate | FPR | p99 ms | violated constraints |
|---|---|---|---|---|---|---|---|
| 1 | XGBoost | yes | 0.5451 | 66.49 % | 2.883 % | 0.625 | - |
| 2 | Decision Tree | yes | 0.4636 | 61.24 % | 3.007 % | 0.103 | - |
| 3 | LightGBM | yes | 0.5195 | 65.44 % | 2.852 % | 0.504 | - |
| 4 | Random Forest | yes | 0.4651 | 66.87 % | 2.863 % | 0.421 | - |
| 5 | Extra Trees | yes | 0.5793 | 70.79 % | 3.625 % | 1.457 | - |
| 6 | k-Nearest Neighbours | no | 0.5243 | 67.48 % | 7.455 % | 23.108 | p99 latency 23.108 ms > 5 ms |
| 7 | SVM (RBF kernel) | yes | 0.3993 | 70.13 % | 7.785 % | 0.668 | - |
| 8 | MLP (PyTorch) | yes | 0.5308 | 76.46 % | 5.530 % | 0.062 | - |
| 9 | Logistic Regression | yes | 0.4789 | 61.72 % | 7.806 % | 0.312 | - |
| 10 | Linear SVM (calibrated) | yes | 0.4000 | 47.64 % | 5.674 % | 1.429 | - |

Weighted multi-criteria score (for discussion only - each criterion min-max normalised across models; weights: detection rate 0.35, 1-FPR 0.25, macro-F1 0.30, latency 0.10):

| rank | model | score | detection rate | FPR | macro-F1 | p99 ms |
|---|---|---|---|---|---|---|
| 1 | Extra Trees | 0.839 | 70.79 % | 3.625 % | 0.5793 | 1.457 |
| 2 | MLP (PyTorch) | 0.784 | 76.46 % | 5.530 % | 0.5308 | 0.062 |
| 3 | XGBoost | 0.781 | 66.49 % | 2.883 % | 0.5451 | 0.625 |
| 4 | LightGBM | 0.731 | 65.44 % | 2.852 % | 0.5195 | 0.504 |
| 5 | Random Forest | 0.660 | 66.87 % | 2.863 % | 0.4651 | 0.421 |
| 6 | Decision Tree | 0.606 | 61.24 % | 3.007 % | 0.4636 | 0.103 |
| 7 | k-Nearest Neighbours | 0.467 | 67.48 % | 7.455 % | 0.5243 | 23.108 |
| 8 | Logistic Regression | 0.376 | 61.72 % | 7.806 % | 0.4789 | 0.312 |
| 9 | SVM (RBF kernel) | 0.334 | 70.13 % | 7.785 % | 0.3993 | 0.668 |
| 10 | Linear SVM (calibrated) | 0.156 | 47.64 % | 5.674 % | 0.4000 | 1.429 |

Per-class report of XGBoost (test):

| class | precision | recall | F1 | support | predicted |
|---|---|---|---|---|---|
| `benign` | 0.6868 | 0.9712 | 0.8046 | 9,711 | 13,731 |
| `dos` | 0.9637 | 0.8304 | 0.8921 | 7,458 | 6,426 |
| `probe` | 0.8134 | 0.6952 | 0.7497 | 2,421 | 2,069 |
| `r2l` | 0.9864 | 0.1008 | 0.1829 | 2,887 | 295 |
| `u2r` | 0.6957 | 0.2388 | 0.3556 | 67 | 23 |

![Confusion matrix of the selected model (XGBoost).](figures/confusion_best.png)

*Confusion matrix of the selected model (XGBoost).*

## 6. Unsupervised / zero-day detection

Anomaly detectors learn **only benign traffic**; anything unusual is flagged. They are weaker on known attacks than supervised models but are the only defence against attack families never seen in training.

| detector | DR test attacks | FPR test | ROC-AUC | PR-AUC | DR zero-day | DR evasion | benign train rows | p99 ms |
|---|---|---|---|---|---|---|---|---|
| Isolation Forest **(selected)** | 61.39 % | 1.545 % | 0.9524 | 0.9594 | 53.60 % | - | 57,242 | 0.126 |
| One-Class SVM | 62.86 % | 5.880 % | 0.9468 | 0.9553 | 50.83 % | - | 20,000 | 0.296 |
| Local Outlier Factor | 47.56 % | 9.299 % | 0.8835 | 0.8417 | 31.68 % | - | 57,242 | 13.239 |
| k-Means distance | 55.54 % | 6.251 % | 0.9098 | 0.9280 | 36.11 % | - | 57,242 | 0.037 |
| DBSCAN novelty | 49.85 % | 0.680 % | 0.9559 | 0.9632 | 46.59 % | - | 30,000 | 4.980 |
| Autoencoder (PyTorch) | 75.43 % | 7.589 % | 0.9581 | 0.9609 | 75.12 % | - | 57,242 | 0.088 |

**Decision**: Isolation Forest selected: best zero-day detection rate (53.60 %) at the threshold calibrated on benign validation traffic (test FPR 1.54 %).

![Anomaly detectors: detection rates and false positives.](figures/unsupervised_metrics.png)

*Anomaly detectors: detection rates and false positives.*

![Anomaly-score distributions with the calibrated thresholds.](figures/anomaly_scores.png)

*Anomaly-score distributions with the calibrated thresholds.*

![ROC curves of the anomaly detectors.](figures/roc_anomaly.png)

*ROC curves of the anomaly detectors.*

## 7. Zero-day, evasion and hybrid detection

Rule: alert when the supervised model predicts an attack OR the anomaly score reaches its threshold.

| split | DR xgboost | DR isolation_forest | DR hybrid | FPR hybrid |
|---|---|---|---|---|
| test | 66.49 % | 61.39 % | 74.29 % | 3.141 % |
| zeroday | 36.99 % | 53.60 % | 62.43 % | - |

Zero-day detection per family (original attack names, `label_raw`):

| family | rows | supervised | anomaly | hybrid |
|---|---|---|---|---|
| `mscan` | 996 | 42.77 % | 92.77 % | 94.28 % |
| `apache2` | 737 | 67.44 % | 75.44 % | 97.29 % |
| `processtable` | 685 | 18.83 % | 35.33 % | 38.83 % |
| `snmpguess` | 331 | 0.00 % | 0.00 % | 0.00 % |
| `saint` | 319 | 99.37 % | 62.38 % | 99.37 % |
| `mailbomb` | 293 | 0.00 % | 0.00 % | 0.00 % |
| `snmpgetattack` | 178 | 0.00 % | 0.00 % | 0.00 % |
| `httptunnel` | 133 | 1.50 % | 61.65 % | 61.65 % |
| `named` | 17 | 23.53 % | 11.76 % | 29.41 % |
| `ps` | 15 | 20.00 % | 6.67 % | 26.67 % |
| `sendmail` | 14 | 0.00 % | 0.00 % | 0.00 % |
| `xterm` | 13 | 38.46 % | 23.08 % | 46.15 % |
| `xlock` | 9 | 0.00 % | 0.00 % | 0.00 % |
| `xsnoop` | 4 | 50.00 % | 25.00 % | 75.00 % |
| `sqlattack` | 2 | 0.00 % | 0.00 % | 0.00 % |
| `udpstorm` | 2 | 100.00 % | 0.00 % | 100.00 % |
| `worm` | 2 | 0.00 % | 0.00 % | 0.00 % |

Note: OR-ing two detectors adds their false positives (hybrid FPR is at most the sum of both).

Share of zero-day attacks flagged as *some* attack by each supervised model (they cannot know the new attack, but may still raise an alert). *Category accuracy* is only available when zero-day rows keep a known category label (e.g. NSL-KDD: a new DoS tool still labelled `dos`):

| model | zero-day flagged | category accuracy |
|---|---|---|
| Decision Tree | 29.25 % | 21.39 % |
| Random Forest | 44.72 % | 35.63 % |
| Extra Trees | 49.25 % | 38.83 % |
| k-Nearest Neighbours | 46.77 % | 31.76 % |
| SVM (RBF kernel) | 55.92 % | 33.84 % |
| Linear SVM (calibrated) | 8.43 % | 3.89 % |
| Logistic Regression | 28.80 % | 20.00 % |
| XGBoost | 36.99 % | 28.85 % |
| LightGBM | 34.40 % | 26.08 % |
| MLP (PyTorch) | 54.85 % | 25.01 % |

## 8. Detection time and resources

| model | trained on | training time | HPO time | batch us/sample (device) | batch us/sample (CPU) | p50 ms | p95 ms | p99 ms | size MB |
|---|---|---|---|---|---|---|---|---|---|
| Decision Tree | cpu | 0.6 s | 28.9 s | 0.080 (cpu) | 0.080 | 0.074 | 0.086 | 0.103 | 0.02 |
| Random Forest | cpu | 27.7 s | 20 min 27 s | 7.216 (cpu) | 7.216 | 0.264 | 0.376 | 0.421 | 6.52 |
| Extra Trees | cpu | 56.6 s | 28 min 06 s | 15.898 (cpu) | 15.898 | 0.775 | 1.002 | 1.457 | 16.89 |
| k-Nearest Neighbours | cpu | 0.5 s | 19 min 31 s | 3057.180 (cpu) | 3057.180 | 21.026 | 22.015 | 23.108 | 3.88 |
| SVM (RBF kernel) | cpu | 10 min 34 s | 10 min 50 s | 347.513 (cpu) | 347.513 | 0.574 | 0.627 | 0.668 | 0.46 |
| Linear SVM (calibrated) | cpu | 44.0 s | 30 min 24 s | 2.454 (cpu) | 2.454 | 1.248 | 1.350 | 1.429 | 0.02 |
| Logistic Regression | cpu | 9.9 s | 7 min 24 s | 1.323 (cpu) | 1.323 | 0.199 | 0.241 | 0.312 | 0.01 |
| XGBoost | cuda | 17.3 s | 15 min 22 s | 6.849 (cuda) | 3.763 | 0.395 | 0.525 | 0.625 | 1.42 |
| LightGBM | cpu | 3.1 s | 2 min 56 s | 8.863 (cpu) | 8.863 | 0.410 | 0.453 | 0.504 | 1.75 |
| MLP (PyTorch) | cuda | 24.4 s | 15 min 23 s | 1.895 (cuda) | 2.157 | 0.037 | 0.044 | 0.062 | 0.53 |
| Isolation Forest | cpu | 0.8 s | - | 10.352 (cpu) | 10.352 | 0.096 | 0.110 | 0.126 | 1.16 |
| One-Class SVM | cpu | 0.5 s | - | 20.977 (cpu) | 20.977 | 0.248 | 0.274 | 0.296 | 0.02 |
| Local Outlier Factor | cpu | 3.9 s | - | 69.879 (cpu) | 69.879 | 12.481 | 12.948 | 13.239 | 9.29 |
| k-Means distance | cpu | 0.8 s | - | 1.776 (cpu) | 1.776 | 0.028 | 0.030 | 0.037 | 0.01 |
| DBSCAN novelty | cpu | 12.9 s | - | 23.967 (cpu) | 23.967 | 4.438 | 4.776 | 4.980 | 1.32 |
| Autoencoder (PyTorch) | cuda | 24.2 s | - | 1.760 (cuda) | 2.523 | 0.050 | 0.058 | 0.088 | 0.38 |

![Single-request detection time (CPU, 1 thread) and batch throughput.](figures/latency.png)

*Single-request detection time (CPU, 1 thread) and batch throughput.*

![Learning curves of the neural networks (early stopping).](figures/training_curves.png)

*Learning curves of the neural networks (early stopping).*

## 9. Feature importance

**selected supervised model** (XGBoost) - method: built-in (impurity decrease / gain).

| rank | feature | importance |
|---|---|---|
| 1 | `service=eco_i` | 0.1404 |
| 2 | `flag=S0` | 0.1304 |
| 3 | `dst_host_serror_rate` | 0.0730 |
| 4 | `service=smtp` | 0.0663 |
| 5 | `root_shell` | 0.0551 |
| 6 | `count` | 0.0347 |
| 7 | `num_failed_logins` | 0.0292 |
| 8 | `dst_host_srv_count` | 0.0291 |
| 9 | `src_bytes` | 0.0268 |
| 10 | `protocol_type=icmp` | 0.0260 |

**selected anomaly detector** (Isolation Forest) - method: permutation importance on 10,000 validation rows (drop of ROC-AUC attack vs benign, base 0.9836).

| rank | feature | importance |
|---|---|---|
| 1 | `service=private` | 0.0050 +- 0.0002 |
| 2 | `dst_host_same_src_port_rate` | 0.0045 +- 0.0001 |
| 3 | `service=eco_i` | 0.0041 +- 0.0001 |
| 4 | `dst_host_srv_serror_rate` | 0.0040 +- 0.0003 |
| 5 | `dst_host_serror_rate` | 0.0033 +- 0.0002 |
| 6 | `protocol_type=icmp` | 0.0033 +- 0.0001 |
| 7 | `serror_rate` | 0.0031 +- 0.0002 |
| 8 | `flag=S0` | 0.0028 +- 0.0002 |
| 9 | `same_srv_rate` | 0.0026 +- 0.0001 |
| 10 | `count` | 0.0025 +- 0.0003 |

![Most important features of the selected supervised model.](figures/feature_importance.png)

*Most important features of the selected supervised model.*

![Features whose shuffling hurts the anomaly detector most.](figures/feature_importance_anomaly.png)

*Features whose shuffling hurts the anomaly detector most.*

## 10. Hyper-parameter optimisation

| model | trials | completed | best objective | time | tuning rows | best parameters | table |
|---|---|---|---|---|---|---|---|
| Decision Tree | 50 | 50 | 0.9598 | 28.9 s | 107,076 | criterion=entropy, max_depth=19, min_samples_leaf=1, max_features=none | [trials](hpo/decision_tree_trials.csv) |
| Random Forest | 50 | 50 | 0.9426 | 20 min 27 s | 107,076 | n_estimators=400, max_depth=35, min_samples_leaf=5, max_features=0.3 | [trials](hpo/random_forest_trials.csv) |
| Extra Trees | 50 | 50 | 0.9334 | 28 min 06 s | 107,076 | n_estimators=500, max_depth=31, min_samples_leaf=3, max_features=0.3 | [trials](hpo/extra_trees_trials.csv) |
| k-Nearest Neighbours | 50 | 50 | 0.9158 | 19 min 31 s | 60,000 | n_neighbors=1, weights=uniform, p=1 | [trials](hpo/knn_trials.csv) |
| SVM (RBF kernel) | 50 | 50 | 0.8767 | 10 min 50 s | 20,000 | C=520.3, gamma_scale=19.49 | [trials](hpo/svm_trials.csv) |
| Linear SVM (calibrated) | 33 | 33 | 0.1877 | 30 min 24 s | 107,076 | C=0.172 | [trials](hpo/linear_svm_trials.csv) |
| Logistic Regression | 50 | 50 | 0.3011 | 7 min 24 s | 107,076 | C=53.59 | [trials](hpo/logistic_regression_trials.csv) |
| XGBoost | 50 | 50 | 0.9717 | 15 min 22 s | 107,076 | learning_rate=0.04331, max_depth=11, min_child_weight=5.613, subsample=0.9135, colsample_bytree=0.9057, reg_lambda=0.02761, reg_alpha=0.01456, gamma=0.06938 | [trials](hpo/xgboost_trials.csv) |
| LightGBM | 50 | 50 | 0.9719 | 2 min 56 s | 107,076 | learning_rate=0.03969, num_leaves=165, min_child_samples=29, subsample=0.8533, colsample_bytree=0.7085, reg_lambda=0.209, reg_alpha=0.001858 | [trials](hpo/lightgbm_trials.csv) |
| MLP (PyTorch) | 50 | 50 | 0.8748 | 15 min 23 s | 107,076 | arch=256-128-64, dropout=0.003996, lr=0.000326, weight_decay=1.846e-06, batch_size=512 | [trials](hpo/mlp_trials.csv) |

## 11. Limitations and caveats

- SVM (RBF kernel) was trained on a subsample (100,000 rows) because its cost grows too fast with the number of rows.
- One-Class SVM was trained on a subsample (20,000 rows) because its cost grows too fast with the number of rows.
- DBSCAN novelty was trained on a subsample (30,000 rows) because its cost grows too fast with the number of rows.
- Latency and throughput were measured on this machine, with other processes running; they are indicative, compare models relative to each other.
- Thresholds are calibrated on validation data: if live traffic drifts away from the training environment, false-positive rates change - re-calibrate on fresh benign traffic.

## 12. Reproducibility

```
python -m aegis.ml study --dataset nsl_kdd --profile full --export-plane benchmark
```

Library versions: python 3.12.10, numpy 2.5.5, pandas 2.2.3, scipy 1.18.1, scikit-learn 1.6.1, xgboost 2.1.4, lightgbm 4.7.0, optuna 5.1.0, torch 2.14.1+cu126, matplotlib 3.11.2, joblib 1.6.0, pyarrow 26.0.1.

Files: `results.json` (everything), `metrics_supervised.csv`, `metrics_unsupervised.csv`, `study.log`, `hpo/*_trials.csv`, `figures/*.png`.

Exported deployable models: `C:\Users\Ahmed Amine\Desktop\ProjetSoc\models\benchmark`.
