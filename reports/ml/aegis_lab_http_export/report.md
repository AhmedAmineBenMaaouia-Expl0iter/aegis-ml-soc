# AEGIS ML study - `aegis_lab_http` (http plane)

Generated 2026-12-19T04:48:35-08:00 - profile **full** - duration 55.5 s - seed 42

## 1. Summary

- **Deployable supervised model: MLP (PyTorch)** - macro-F1 over attack classes 0.9967, detection rate 99.83 %, false-positive rate 0.05 %, p99 detection time 0.116 ms (test split).
  - Why: MLP (PyTorch) selected on the validation split: it meets both hard constraints (validation FPR 0.00 % <= 1.00 %, p99 single-sample CPU latency 0.116 ms <= 5 ms) and has the best validation macro-F1 over attack classes (0.9997) among 1 eligible model(s). Reported on the untouched test split: macro-F1 0.9967, FPR 0.05 %.
- **Zero-day / anomaly detector: One-Class SVM** - One-Class SVM selected: best zero-day detection rate (99.79 %) at the threshold calibrated on benign validation traffic (test FPR 0.79 %).
- **Hybrid detection** (supervised OR anomaly): test detection rate 99.87 %, test FPR 0.83 %; zero-day detection rate 99.93 % (supervised alone 99.93 %, anomaly alone 99.79 %); both models per request: p99 <= 0.831 ms.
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
- **Cyber-aware selection** (on the VALIDATION split; test only reports the chosen model): hard constraints FPR <= 1.0 % and p99 latency <= 5 ms; then best macro-F1 over attack classes; ties -> detection rate, latency.

## 4. Supervised models (test split)

| model | macro-F1 attacks | detection rate | FPR | precision | ROC-AUC | PR-AUC | accuracy | MCC | threshold | train rows |
|---|---|---|---|---|---|---|---|---|---|---|
| MLP (PyTorch) **(selected)** | 0.9967 | 99.83 % | 0.046 % | 99.98 % | 1.0000 | 1.0000 | 99.82 % | 0.9976 | 0.500 | 36,954 |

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

**Decision**: MLP (PyTorch) selected on the validation split: it meets both hard constraints (validation FPR 0.00 % <= 1.00 %, p99 single-sample CPU latency 0.116 ms <= 5 ms) and has the best validation macro-F1 over attack classes (0.9997) among 1 eligible model(s). Reported on the untouched test split: macro-F1 0.9967, FPR 0.05 %.

| rank (macro-F1) | model | eligible | macro-F1 attacks | detection rate | FPR | p99 ms | violated constraints |
|---|---|---|---|---|---|---|---|
| 1 | MLP (PyTorch) | yes | 0.9967 | 99.83 % | 0.046 % | 0.116 | - |

Weighted multi-criteria score (for discussion only - each criterion min-max normalised across models; weights: detection rate 0.35, 1-FPR 0.25, macro-F1 0.30, latency 0.10):

| rank | model | score | detection rate | FPR | macro-F1 | p99 ms |
|---|---|---|---|---|---|---|
| 1 | MLP (PyTorch) | 1.000 | 99.83 % | 0.046 % | 0.9967 | 0.116 |

Per-class report of MLP (PyTorch) (test):

| class | precision | recall | F1 | support | predicted |
|---|---|---|---|---|---|
| `benign` | 0.9958 | 0.9995 | 0.9977 | 2,156 | 2,164 |
| `sqli` | 1.0000 | 1.0000 | 1.0000 | 311 | 311 |
| `xss` | 0.9980 | 0.9980 | 0.9980 | 496 | 496 |
| `brute_force` | 1.0000 | 0.9929 | 0.9964 | 421 | 418 |
| `credential_stuffing` | 0.9952 | 1.0000 | 0.9976 | 617 | 620 |
| `dos` | 1.0000 | 1.0000 | 1.0000 | 3,065 | 3,065 |
| `recon` | 1.0000 | 0.9765 | 0.9881 | 340 | 332 |

![Confusion matrix of the selected model (MLP (PyTorch)).](figures/confusion_best.png)

*Confusion matrix of the selected model (MLP (PyTorch)).*

## 6. Unsupervised / zero-day detection

Anomaly detectors learn **only benign traffic**; anything unusual is flagged. They are weaker on known attacks than supervised models but are the only defence against attack families never seen in training.

| detector | DR test attacks | FPR test | ROC-AUC | PR-AUC | DR zero-day | DR evasion | benign train rows | p99 ms |
|---|---|---|---|---|---|---|---|---|
| One-Class SVM **(selected)** | 86.00 % | 0.788 % | 0.9930 | 0.9965 | 99.79 % | 100.00 % | 10,131 | 0.715 |

**Decision**: One-Class SVM selected: best zero-day detection rate (99.79 %) at the threshold calibrated on benign validation traffic (test FPR 0.79 %).

![Anomaly detectors: detection rates and false positives.](figures/unsupervised_metrics.png)

*Anomaly detectors: detection rates and false positives.*

![Anomaly-score distributions with the calibrated thresholds.](figures/anomaly_scores.png)

*Anomaly-score distributions with the calibrated thresholds.*

![ROC curves of the anomaly detectors.](figures/roc_anomaly.png)

*ROC curves of the anomaly detectors.*

## 7. Zero-day, evasion and hybrid detection

Rule: alert when the supervised model predicts an attack OR the anomaly score reaches its threshold.

| split | DR mlp | DR ocsvm | DR hybrid | FPR hybrid |
|---|---|---|---|---|
| test | 99.83 % | 86.00 % | 99.87 % | 0.835 % |
| zeroday | 99.93 % | 99.79 % | 99.93 % | - |
| evasion | 99.90 % | 100.00 % | 100.00 % | - |

Zero-day detection per family (original attack names, `label_raw`):

| family | rows | supervised | anomaly | hybrid |
|---|---|---|---|---|
| `path_traversal/default` | 1,462 | 99.93 % | 99.86 % | 99.93 % |
| `cmd_injection/default` | 1,432 | 99.93 % | 99.72 % | 99.93 % |

Note: OR-ing two detectors adds their false positives (hybrid FPR is at most the sum of both).

Evasion split (obfuscated variants of known attacks):

| model | detection rate | macro-F1 attacks |
|---|---|---|
| MLP (PyTorch) | 99.90 % | 0.6662 |

Share of zero-day attacks flagged as *some* attack by each supervised model (they cannot know the new attack, but may still raise an alert). *Category accuracy* is only available when zero-day rows keep a known category label (e.g. NSL-KDD: a new DoS tool still labelled `dos`):

| model | zero-day flagged | category accuracy |
|---|---|---|
| MLP (PyTorch) | 99.93 % | - |

## 8. Detection time and resources

| model | trained on | training time | HPO time | batch us/sample (device) | batch us/sample (CPU) | p50 ms | p95 ms | p99 ms | size MB |
|---|---|---|---|---|---|---|---|---|---|
| MLP (PyTorch) | cuda | 7.8 s | - | 1.399 (cuda) | 3.159 | 0.053 | 0.074 | 0.116 | 1.36 |
| One-Class SVM | cpu | 0.2 s | - | 18.240 (cpu) | 18.240 | 0.308 | 0.598 | 0.715 | 0.02 |

![Single-request detection time (CPU, 1 thread) and batch throughput.](figures/latency.png)

*Single-request detection time (CPU, 1 thread) and batch throughput.*

![Learning curves of the neural networks (early stopping).](figures/training_curves.png)

*Learning curves of the neural networks (early stopping).*

## 9. Feature importance

**selected supervised model** (MLP (PyTorch)) - method: permutation importance on 6,988 validation rows (drop of macro-F1, 5 repeats).

| rank | feature | importance |
|---|---|---|
| 1 | `w60_distinct_usernames` | 0.1104 +- 0.0024 |
| 2 | `w60_std_iat` | 0.0321 +- 0.0011 |
| 3 | `w60_mean_payload_len` | 0.0272 +- 0.0011 |
| 4 | `w10_mean_iat` | 0.0130 +- 0.0008 |
| 5 | `w60_distinct_paths` | 0.0094 +- 0.0006 |
| 6 | `is_static` | 0.0081 +- 0.0002 |
| 7 | `n_comment_tokens` | 0.0040 +- 0.0005 |
| 8 | `w10_distinct_paths` | 0.0034 +- 0.0003 |
| 9 | `n_dots` | 0.0029 +- 0.0006 |
| 10 | `max_token_len` | 0.0015 +- 0.0002 |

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

Hyper-parameter search disabled (defaults used).

## 11. Limitations and caveats

- Latency and throughput were measured on this machine, with other processes running; they are indicative, compare models relative to each other.
- Thresholds are calibrated on validation data: if live traffic drifts away from the training environment, false-positive rates change - re-calibrate on fresh benign traffic.
- The HTTP dataset is generated in the lab: real users and real attackers are more diverse.

## 12. Reproducibility

```
python -m aegis.ml study --dataset aegis_lab_http --profile full --models mlp --unsupervised ocsvm --params-from reports/ml/aegis_lab_http --export-plane http
```

Library versions: python 3.12.10, numpy 2.5.5, pandas 2.2.3, scipy 1.18.1, scikit-learn 1.6.1, xgboost 2.1.4, lightgbm 4.7.0, optuna 5.1.0, torch 2.14.1+cu126, matplotlib 3.11.2, joblib 1.6.0, pyarrow 26.0.1.

Files: `results.json` (everything), `metrics_supervised.csv`, `metrics_unsupervised.csv`, `study.log`, `hpo/*_trials.csv`, `figures/*.png`.

Exported deployable models: `C:\Users\Ahmed Amine\Desktop\ProjetSoc\models\http`.
