# AEGIS ML study - `aegis_lab_flows` (network plane)

Generated 2026-12-19T04:25:57-08:00 - profile **full** - duration 8 min 07 s - seed 42

## 1. Summary

- **Deployable supervised model: LightGBM** - macro-F1 over attack classes 0.5254, detection rate 63.00 %, false-positive rate 0.48 %, p99 detection time 0.690 ms (test split).
  - Why: LightGBM selected on the validation split: it meets both hard constraints (validation FPR 0.50 % <= 1.00 %, p99 single-sample CPU latency 0.690 ms <= 5 ms) and has the best validation macro-F1 over attack classes (0.8017) among 10 eligible model(s). Reported on the untouched test split: macro-F1 0.5254, FPR 0.48 %.
- **Zero-day / anomaly detector: Local Outlier Factor** - Local Outlier Factor selected: best detection rate on test attacks (no zero-day split) (38.10 %) at the threshold calibrated on benign validation traffic (test FPR 0.48 %).
- **Hybrid detection** (supervised OR anomaly): test detection rate 63.00 %, test FPR 0.97 %; both models per request: p99 <= 1.725 ms.
- Hardware: AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD (8 cores / 16 threads), 15.41 GiB RAM, NVIDIA GeForce RTX 3050 Laptop GPU; devices used: torch=cuda, xgboost=cuda, sklearn=cpu (16 threads), lightgbm=cpu (8 threads).

## 2. Dataset

`aegis_lab_flows` - plane **network**, 73 features, classes: `benign`, `dos`, `ddos`, `port_scan`, `brute_force`, `web_attack`.

| label | train | val | test |
|---|---|---|---|
| `benign` | 958 | 200 | 207 |
| `brute_force` | 76 | 17 | 16 |
| `ddos` | 42 | 9 | 9 |
| `dos` | 3,065 | 238 | 228 |
| `port_scan` | 1,067 | 516 | 2 |
| `web_attack` | 82 | 18 | 18 |
| **total** | 5,290 | 998 | 480 |

Rows actually used by this study (after profile caps): train 5,290, val 998, test 480.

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
| SVM (RBF kernel) | 0.6365 | 26.01 % | 0.000 % | 100.00 % | 0.9913 | 0.9920 | 51.25 % | 0.3557 | 0.500 | 5,290 |
| k-Nearest Neighbours | 0.5333 | 100.00 % | 1.449 % | 98.91 % | 0.9965 | 0.9970 | 71.67 % | 0.6560 | 0.500 | 5,290 |
| LightGBM **(selected)** | 0.5254 | 63.00 % | 0.483 % | 99.42 % | 0.9982 | 0.9984 | 53.54 % | 0.4370 | 0.500 | 5,290 |
| Extra Trees | 0.5227 | 100.00 % | 1.449 % | 98.91 % | 0.9968 | 0.9964 | 68.12 % | 0.6274 | 0.500 | 5,290 |
| Logistic Regression | 0.5073 | 63.00 % | 0.483 % | 99.42 % | 0.7892 | 0.8394 | 52.08 % | 0.4273 | 0.500 | 5,290 |
| Decision Tree | 0.4732 | 63.00 % | 0.966 % | 98.85 % | 0.8129 | 0.8400 | 51.88 % | 0.4234 | 0.500 | 5,290 |
| Linear SVM (calibrated) | 0.4527 | 68.13 % | 2.415 % | 97.38 % | 0.9832 | 0.9839 | 53.12 % | 0.4309 | 0.500 | 5,290 |
| Random Forest | 0.4507 | 63.00 % | 0.483 % | 99.42 % | 0.9964 | 0.9956 | 51.67 % | 0.4191 | 0.500 | 5,290 |
| MLP (PyTorch) | 0.4198 | 63.00 % | 1.932 % | 97.73 % | 0.8788 | 0.9153 | 50.42 % | 0.3957 | 0.500 | 5,290 |
| XGBoost | 0.4175 | 100.00 % | 0.483 % | 99.64 % | 0.9991 | 0.9992 | 52.29 % | 0.5016 | 0.500 | 5,290 |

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

**Decision**: LightGBM selected on the validation split: it meets both hard constraints (validation FPR 0.50 % <= 1.00 %, p99 single-sample CPU latency 0.690 ms <= 5 ms) and has the best validation macro-F1 over attack classes (0.8017) among 10 eligible model(s). Reported on the untouched test split: macro-F1 0.5254, FPR 0.48 %.

| rank (macro-F1) | model | eligible | macro-F1 attacks | detection rate | FPR | p99 ms | violated constraints |
|---|---|---|---|---|---|---|---|
| 1 | LightGBM | yes | 0.5254 | 63.00 % | 0.483 % | 0.690 | - |
| 2 | Decision Tree | yes | 0.4732 | 63.00 % | 0.966 % | 0.148 | - |
| 3 | XGBoost | yes | 0.4175 | 100.00 % | 0.483 % | 0.430 | - |
| 4 | Random Forest | yes | 0.4507 | 63.00 % | 0.483 % | 0.177 | - |
| 5 | Extra Trees | yes | 0.5227 | 100.00 % | 1.449 % | 0.163 | - |
| 6 | k-Nearest Neighbours | yes | 0.5333 | 100.00 % | 1.449 % | 1.249 | - |
| 7 | SVM (RBF kernel) | yes | 0.6365 | 26.01 % | 0.000 % | 0.325 | - |
| 8 | Logistic Regression | yes | 0.5073 | 63.00 % | 0.483 % | 0.294 | - |
| 9 | Linear SVM (calibrated) | yes | 0.4527 | 68.13 % | 2.415 % | 1.878 | - |
| 10 | MLP (PyTorch) | yes | 0.4198 | 63.00 % | 1.932 % | 0.099 | - |

Weighted multi-criteria score (for discussion only - each criterion min-max normalised across models; weights: detection rate 0.35, 1-FPR 0.25, macro-F1 0.30, latency 0.10):

| rank | model | score | detection rate | FPR | macro-F1 | p99 ms |
|---|---|---|---|---|---|---|
| 1 | Extra Trees | 0.677 | 100.00 % | 1.449 % | 0.5227 | 0.163 |
| 2 | k-Nearest Neighbours | 0.623 | 100.00 % | 1.449 % | 0.5333 | 1.249 |
| 3 | SVM (RBF kernel) | 0.610 | 26.01 % | 0.000 % | 0.6365 | 0.325 |
| 4 | XGBoost | 0.600 | 100.00 % | 0.483 % | 0.4175 | 0.430 |
| 5 | Logistic Regression | 0.561 | 63.00 % | 0.483 % | 0.5073 | 0.294 |
| 6 | LightGBM | 0.557 | 63.00 % | 0.483 % | 0.5254 | 0.690 |
| 7 | Random Forest | 0.501 | 63.00 % | 0.483 % | 0.4507 | 0.177 |
| 8 | Decision Tree | 0.488 | 63.00 % | 0.966 % | 0.4732 | 0.148 |
| 9 | MLP (PyTorch) | 0.328 | 63.00 % | 1.932 % | 0.4198 | 0.099 |
| 10 | Linear SVM (calibrated) | 0.247 | 68.13 % | 2.415 % | 0.4527 | 1.878 |

Per-class report of LightGBM (test):

| class | precision | recall | F1 | support | predicted |
|---|---|---|---|---|---|
| `benign` | 0.6710 | 0.9952 | 0.8016 | 207 | 307 |
| `dos` | 0.8750 | 0.0307 | 0.0593 | 228 | 8 |
| `ddos` | 1.0000 | 1.0000 | 1.0000 | 9 | 9 |
| `port_scan` | 0.0208 | 1.0000 | 0.0408 | 2 | 96 |
| `brute_force` | 0.9412 | 1.0000 | 0.9697 | 16 | 17 |
| `web_attack` | 0.3953 | 0.9444 | 0.5574 | 18 | 43 |

![Confusion matrix of the selected model (LightGBM).](figures/confusion_best.png)

*Confusion matrix of the selected model (LightGBM).*

## 6. Unsupervised / zero-day detection

Anomaly detectors learn **only benign traffic**; anything unusual is flagged. They are weaker on known attacks than supervised models but are the only defence against attack families never seen in training.

| detector | DR test attacks | FPR test | ROC-AUC | PR-AUC | DR zero-day | DR evasion | benign train rows | p99 ms |
|---|---|---|---|---|---|---|---|---|
| Isolation Forest | 6.59 % | 1.449 % | 0.9229 | 0.8888 | - | - | 958 | 0.272 |
| One-Class SVM | 95.97 % | 14.976 % | 0.9827 | 0.9879 | - | - | 958 | 0.408 |
| Local Outlier Factor **(selected)** | 38.10 % | 0.483 % | 0.9642 | 0.9689 | - | - | 958 | 1.035 |
| k-Means distance | 83.88 % | 8.213 % | 0.9792 | 0.9833 | - | - | 958 | 0.088 |
| DBSCAN novelty | 37.00 % | 0.483 % | 0.9957 | 0.9954 | - | - | 958 | 0.573 |
| Autoencoder (PyTorch) | 94.14 % | 10.628 % | 0.9887 | 0.9913 | - | - | 958 | 0.127 |

**Decision**: Local Outlier Factor selected: best detection rate on test attacks (no zero-day split) (38.10 %) at the threshold calibrated on benign validation traffic (test FPR 0.48 %).

![Anomaly detectors: detection rates and false positives.](figures/unsupervised_metrics.png)

*Anomaly detectors: detection rates and false positives.*

![Anomaly-score distributions with the calibrated thresholds.](figures/anomaly_scores.png)

*Anomaly-score distributions with the calibrated thresholds.*

![ROC curves of the anomaly detectors.](figures/roc_anomaly.png)

*ROC curves of the anomaly detectors.*

## 7. Zero-day, evasion and hybrid detection

Rule: alert when the supervised model predicts an attack OR the anomaly score reaches its threshold.

| split | DR lightgbm | DR lof | DR hybrid | FPR hybrid |
|---|---|---|---|---|
| test | 63.00 % | 38.10 % | 63.00 % | 0.966 % |

Note: OR-ing two detectors adds their false positives (hybrid FPR is at most the sum of both).

## 8. Detection time and resources

| model | trained on | training time | HPO time | batch us/sample (device) | batch us/sample (CPU) | p50 ms | p95 ms | p99 ms | size MB |
|---|---|---|---|---|---|---|---|---|---|
| Decision Tree | cpu | 0.0 s | 6.3 s | 0.264 (cpu) | 0.264 | 0.079 | 0.104 | 0.148 | 0.00 |
| Random Forest | cpu | 0.7 s | 38.7 s | 195.562 (cpu) | 195.562 | 0.109 | 0.154 | 0.177 | 0.53 |
| Extra Trees | cpu | 0.2 s | 13.9 s | 61.881 (cpu) | 61.881 | 0.079 | 0.102 | 0.163 | 0.22 |
| k-Nearest Neighbours | cpu | 0.0 s | 7.9 s | 59.543 (cpu) | 59.543 | 0.697 | 0.922 | 1.249 | 0.43 |
| SVM (RBF kernel) | cpu | 0.5 s | 9.1 s | 35.899 (cpu) | 35.899 | 0.235 | 0.259 | 0.325 | 0.05 |
| Linear SVM (calibrated) | cpu | 1.2 s | 38.2 s | 3.887 (cpu) | 3.887 | 1.281 | 1.481 | 1.878 | 0.01 |
| Logistic Regression | cpu | 0.6 s | 33.4 s | 1.098 (cpu) | 1.098 | 0.200 | 0.245 | 0.294 | 0.00 |
| XGBoost | cuda | 1.8 s | 3 min 27 s | 23.993 (cuda) | 1.807 | 0.296 | 0.370 | 0.430 | 0.09 |
| LightGBM | cpu | 0.4 s | 27.5 s | 4.003 (cpu) | 4.003 | 0.413 | 0.475 | 0.690 | 0.11 |
| MLP (PyTorch) | cuda | 1.2 s | 1 min 06 s | 6.082 (cuda) | 3.925 | 0.052 | 0.062 | 0.099 | 0.91 |
| Isolation Forest | cpu | 0.4 s | - | 51.194 (cpu) | 51.194 | 0.116 | 0.137 | 0.272 | 1.94 |
| One-Class SVM | cpu | 0.0 s | - | 4.395 (cpu) | 4.395 | 0.277 | 0.335 | 0.408 | 0.01 |
| Local Outlier Factor | cpu | 0.0 s | - | 34.061 (cpu) | 34.061 | 0.644 | 0.742 | 1.035 | 0.27 |
| k-Means distance | cpu | 0.1 s | - | 1.736 (cpu) | 1.736 | 0.064 | 0.079 | 0.088 | 0.01 |
| DBSCAN novelty | cpu | 0.0 s | - | 31.446 (cpu) | 31.446 | 0.415 | 0.468 | 0.573 | 0.30 |
| Autoencoder (PyTorch) | cuda | 1.5 s | - | 4.126 (cuda) | 3.181 | 0.059 | 0.077 | 0.127 | 0.29 |

![Single-request detection time (CPU, 1 thread) and batch throughput.](figures/latency.png)

*Single-request detection time (CPU, 1 thread) and batch throughput.*

![Learning curves of the neural networks (early stopping).](figures/training_curves.png)

*Learning curves of the neural networks (early stopping).*

## 9. Feature importance

**selected supervised model** (LightGBM) - method: built-in (impurity decrease / gain).

| rank | feature | importance |
|---|---|---|
| 1 | `Fwd Packet Length Max` | 0.1855 |
| 2 | `Fwd IAT Max` | 0.1559 |
| 3 | `Dst Port` | 0.1516 |
| 4 | `Bwd Init Win Bytes` | 0.1412 |
| 5 | `Total Length of Fwd Packet` | 0.0707 |
| 6 | `Bwd IAT Total` | 0.0470 |
| 7 | `Flow Duration` | 0.0448 |
| 8 | `Bwd Packet Length Max` | 0.0391 |
| 9 | `Total Length of Bwd Packet` | 0.0297 |
| 10 | `Fwd Packet Length Mean` | 0.0241 |

**selected anomaly detector** (Local Outlier Factor) - method: permutation importance on 998 validation rows (drop of ROC-AUC attack vs benign, base 0.9918).

| rank | feature | importance |
|---|---|---|
| 1 | `Flow Packets/s` | 0.1148 +- 0.0057 |
| 2 | `Bwd IAT Max` | 0.1135 +- 0.0035 |
| 3 | `Bwd Packets/s` | 0.1135 +- 0.0076 |
| 4 | `Fwd Packets/s` | 0.1128 +- 0.0038 |
| 5 | `Flow IAT Mean` | 0.1116 +- 0.0054 |
| 6 | `Fwd IAT Mean` | 0.1116 +- 0.0044 |
| 7 | `Bwd IAT Total` | 0.1111 +- 0.0054 |
| 8 | `Fwd IAT Total` | 0.1108 +- 0.0061 |
| 9 | `Flow Duration` | 0.1103 +- 0.0054 |
| 10 | `Flow IAT Std` | 0.1093 +- 0.0037 |

![Most important features of the selected supervised model.](figures/feature_importance.png)

*Most important features of the selected supervised model.*

![Features whose shuffling hurts the anomaly detector most.](figures/feature_importance_anomaly.png)

*Features whose shuffling hurts the anomaly detector most.*

## 10. Hyper-parameter optimisation

| model | trials | completed | best objective | time | tuning rows | best parameters | table |
|---|---|---|---|---|---|---|---|
| Decision Tree | 50 | 50 | 0.7566 | 6.3 s | 5,290 | criterion=entropy, max_depth=12, min_samples_leaf=7, max_features=0.5 | [trials](hpo/decision_tree_trials.csv) |
| Random Forest | 50 | 50 | 0.7306 | 38.7 s | 5,290 | n_estimators=500, max_depth=35, min_samples_leaf=1, max_features=sqrt | [trials](hpo/random_forest_trials.csv) |
| Extra Trees | 50 | 50 | 0.7228 | 13.8 s | 5,290 | n_estimators=100, max_depth=11, min_samples_leaf=3, max_features=sqrt | [trials](hpo/extra_trees_trials.csv) |
| k-Nearest Neighbours | 50 | 50 | 0.7188 | 7.9 s | 5,290 | n_neighbors=31, weights=distance, p=1 | [trials](hpo/knn_trials.csv) |
| SVM (RBF kernel) | 50 | 50 | 0.6460 | 9.1 s | 5,290 | C=3.931, gamma_scale=14.75 | [trials](hpo/svm_trials.csv) |
| Linear SVM (calibrated) | 50 | 50 | 0.6103 | 38.2 s | 5,290 | C=7.609 | [trials](hpo/linear_svm_trials.csv) |
| Logistic Regression | 50 | 50 | 0.6435 | 33.4 s | 5,290 | C=71.06 | [trials](hpo/logistic_regression_trials.csv) |
| XGBoost | 50 | 50 | 0.7345 | 3 min 27 s | 5,290 | learning_rate=0.05515, max_depth=12, min_child_weight=7.442, subsample=0.8395, colsample_bytree=0.578, reg_lambda=0.004687, reg_alpha=0.0001875, gamma=1.732 | [trials](hpo/xgboost_trials.csv) |
| LightGBM | 50 | 50 | 0.8073 | 27.5 s | 5,290 | learning_rate=0.03299, num_leaves=234, min_child_samples=85, subsample=0.9758, colsample_bytree=0.9474, reg_lambda=0.3729, reg_alpha=2.147 | [trials](hpo/lightgbm_trials.csv) |
| MLP (PyTorch) | 50 | 50 | 0.6233 | 1 min 06 s | 5,290 | arch=256-256-128-64, dropout=0.0961, lr=0.0004349, weight_decay=1.285e-05, batch_size=1024 | [trials](hpo/mlp_trials.csv) |

## 11. Limitations and caveats

- Latency and throughput were measured on this machine, with other processes running; they are indicative, compare models relative to each other.
- Thresholds are calibrated on validation data: if live traffic drifts away from the training environment, false-positive rates change - re-calibrate on fresh benign traffic.
- No zero-day split: the anomaly detector was selected on known test attacks.

## 12. Reproducibility

```
python -m aegis.ml study --dataset aegis_lab_flows --profile full
```

Library versions: python 3.12.10, numpy 2.5.5, pandas 2.2.3, scipy 1.18.1, scikit-learn 1.6.1, xgboost 2.1.4, lightgbm 4.7.0, optuna 5.1.0, torch 2.14.1+cu126, matplotlib 3.11.2, joblib 1.6.0, pyarrow 26.0.1.

Files: `results.json` (everything), `metrics_supervised.csv`, `metrics_unsupervised.csv`, `study.log`, `hpo/*_trials.csv`, `figures/*.png`.
