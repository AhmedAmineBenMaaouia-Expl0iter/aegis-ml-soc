# AEGIS ML study - `cic_combined` (network plane)

Generated 2026-12-19T04:34:33-08:00 - profile **standard** - duration 5 min 18 s - seed 42

## 1. Summary

- **Deployable supervised model: LightGBM** - macro-F1 over attack classes 0.9990, detection rate 99.79 %, false-positive rate 0.00 %, p99 detection time 0.797 ms (test split).
  - Why: LightGBM selected on the validation split: it meets both hard constraints (validation FPR 0.00 % <= 1.00 %, p99 single-sample CPU latency 0.797 ms <= 5 ms) and has the best validation macro-F1 over attack classes (0.9999) among 1 eligible model(s). Reported on the untouched test split: macro-F1 0.9990, FPR 0.00 %.
- **Zero-day / anomaly detector: One-Class SVM** - One-Class SVM selected: best zero-day detection rate (61.27 %) at the threshold calibrated on benign validation traffic (test FPR 0.74 %).
- **Hybrid detection** (supervised OR anomaly): test detection rate 99.83 %, test FPR 0.74 %; zero-day detection rate 61.55 % (supervised alone 0.28 %, anomaly alone 61.27 %); both models per request: p99 <= 1.381 ms.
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
- **Cyber-aware selection** (on the VALIDATION split; test only reports the chosen model): hard constraints FPR <= 1.0 % and p99 latency <= 5 ms; then best macro-F1 over attack classes; ties -> detection rate, latency.

## 4. Supervised models (test split)

| model | macro-F1 attacks | detection rate | FPR | precision | ROC-AUC | PR-AUC | accuracy | MCC | threshold | train rows |
|---|---|---|---|---|---|---|---|---|---|---|
| LightGBM **(selected)** | 0.9990 | 99.79 % | 0.005 % | 99.99 % | 1.0000 | 1.0000 | 99.91 % | 0.9985 | 0.500 | 4,003,105 |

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

**Decision**: LightGBM selected on the validation split: it meets both hard constraints (validation FPR 0.00 % <= 1.00 %, p99 single-sample CPU latency 0.797 ms <= 5 ms) and has the best validation macro-F1 over attack classes (0.9999) among 1 eligible model(s). Reported on the untouched test split: macro-F1 0.9990, FPR 0.00 %.

| rank (macro-F1) | model | eligible | macro-F1 attacks | detection rate | FPR | p99 ms | violated constraints |
|---|---|---|---|---|---|---|---|
| 1 | LightGBM | yes | 0.9990 | 99.79 % | 0.005 % | 0.797 | - |

Weighted multi-criteria score (for discussion only - each criterion min-max normalised across models; weights: detection rate 0.35, 1-FPR 0.25, macro-F1 0.30, latency 0.10):

| rank | model | score | detection rate | FPR | macro-F1 | p99 ms |
|---|---|---|---|---|---|---|
| 1 | LightGBM | 1.000 | 99.79 % | 0.005 % | 0.9990 | 0.797 |

Per-class report of LightGBM (test):

| class | precision | recall | F1 | support | predicted |
|---|---|---|---|---|---|
| `benign` | 0.9986 | 1.0000 | 0.9993 | 514,240 | 514,942 |
| `dos` | 1.0000 | 0.9963 | 0.9981 | 145,748 | 145,209 |
| `ddos` | 1.0000 | 0.9994 | 0.9997 | 134,274 | 134,187 |
| `port_scan` | 0.9991 | 0.9971 | 0.9981 | 26,847 | 26,793 |
| `brute_force` | 1.0000 | 0.9985 | 0.9993 | 15,171 | 15,149 |
| `botnet` | 1.0000 | 1.0000 | 1.0000 | 21,550 | 21,550 |

![Confusion matrix of the selected model (LightGBM).](figures/confusion_best.png)

*Confusion matrix of the selected model (LightGBM).*

## 6. Unsupervised / zero-day detection

Anomaly detectors learn **only benign traffic**; anything unusual is flagged. They are weaker on known attacks than supervised models but are the only defence against attack families never seen in training.

| detector | DR test attacks | FPR test | ROC-AUC | PR-AUC | DR zero-day | DR evasion | benign train rows | p99 ms |
|---|---|---|---|---|---|---|---|---|
| One-Class SVM **(selected)** | 7.66 % | 0.738 % | 0.4764 | 0.5003 | 61.27 % | - | 20,000 | 0.584 |

**Decision**: One-Class SVM selected: best zero-day detection rate (61.27 %) at the threshold calibrated on benign validation traffic (test FPR 0.74 %).

![Anomaly detectors: detection rates and false positives.](figures/unsupervised_metrics.png)

*Anomaly detectors: detection rates and false positives.*

![Anomaly-score distributions with the calibrated thresholds.](figures/anomaly_scores.png)

*Anomaly-score distributions with the calibrated thresholds.*

![ROC curves of the anomaly detectors.](figures/roc_anomaly.png)

*ROC curves of the anomaly detectors.*

## 7. Zero-day, evasion and hybrid detection

Rule: alert when the supervised model predicts an attack OR the anomaly score reaches its threshold.

| split | DR lightgbm | DR ocsvm | DR hybrid | FPR hybrid |
|---|---|---|---|---|
| test | 99.78 % | 7.66 % | 99.83 % | 0.742 % |
| zeroday | 0.28 % | 61.27 % | 61.55 % | - |
| attempted | 15.81 % | 7.70 % | 21.19 % | - |

Zero-day detection per family (original attack names, `label_raw`):

| family | rows | supervised | anomaly | hybrid |
|---|---|---|---|---|
| `Infiltration - Communication Victim Attacker` | 204 | 0.00 % | 38.24 % | 38.24 % |
| `Web Attack - Brute Force` | 204 | 0.00 % | 97.55 % | 97.55 % |
| `Web Attack - XSS` | 131 | 0.00 % | 97.71 % | 97.71 % |
| `Infiltration - Dropbox Download` | 85 | 0.00 % | 4.71 % | 4.71 % |
| `Web Attack - SQL` | 39 | 0.00 % | 0.00 % | 0.00 % |
| `Infiltration` | 36 | 0.00 % | 63.89 % | 63.89 % |
| `Web Attack - SQL Injection` | 13 | 15.38 % | 0.00 % | 15.38 % |
| `Heartbleed` | 11 | 0.00 % | 100.00 % | 100.00 % |

Note: OR-ing two detectors adds their false positives (hybrid FPR is at most the sum of both).

Share of zero-day attacks flagged as *some* attack by each supervised model (they cannot know the new attack, but may still raise an alert). *Category accuracy* is only available when zero-day rows keep a known category label (e.g. NSL-KDD: a new DoS tool still labelled `dos`):

| model | zero-day flagged | category accuracy |
|---|---|---|
| LightGBM | 0.28 % | - |

## 8. Detection time and resources

| model | trained on | training time | HPO time | batch us/sample (device) | batch us/sample (CPU) | p50 ms | p95 ms | p99 ms | size MB |
|---|---|---|---|---|---|---|---|---|---|
| LightGBM | cpu | 3 min 54 s | - | 11.390 (cpu) | 11.390 | 0.504 | 0.689 | 0.797 | 1.86 |
| One-Class SVM | cpu | 0.5 s | - | 21.615 (cpu) | 21.615 | 0.294 | 0.460 | 0.584 | 0.04 |

![Single-request detection time (CPU, 1 thread) and batch throughput.](figures/latency.png)

*Single-request detection time (CPU, 1 thread) and batch throughput.*


## 9. Feature importance

**selected supervised model** (LightGBM) - method: built-in (impurity decrease / gain).

| rank | feature | importance |
|---|---|---|
| 1 | `Dst Port` | 0.1525 |
| 2 | `Packet Length Mean` | 0.0999 |
| 3 | `Bwd Header Length` | 0.0850 |
| 4 | `FWD Init Win Bytes` | 0.0767 |
| 5 | `Bwd Packet Length Max` | 0.0694 |
| 6 | `Fwd PSH Flags` | 0.0519 |
| 7 | `Flow Bytes/s` | 0.0504 |
| 8 | `Packet Length Std` | 0.0397 |
| 9 | `Fwd Packet Length Std` | 0.0374 |
| 10 | `SYN Flag Count` | 0.0365 |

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

Hyper-parameter search disabled (defaults used).

## 11. Limitations and caveats

- One-Class SVM was trained on a subsample (20,000 rows) because its cost grows too fast with the number of rows.
- One-Class SVM was evaluated on a stratified test subsample (300,000 rows).
- Latency and throughput were measured on this machine, with other processes running; they are indicative, compare models relative to each other.
- Thresholds are calibrated on validation data: if live traffic drifts away from the training environment, false-positive rates change - re-calibrate on fresh benign traffic.

## 12. Reproducibility

```
python -m aegis.ml study --dataset cic_combined --profile standard --models lightgbm --unsupervised ocsvm --params-from reports/ml/cic_combined --export-plane network
```

Library versions: python 3.12.10, numpy 2.5.5, pandas 2.2.3, scipy 1.18.1, scikit-learn 1.6.1, xgboost 2.1.4, lightgbm 4.7.0, optuna 5.1.0, torch 2.14.1+cu126, matplotlib 3.11.2, joblib 1.6.0, pyarrow 26.0.1.

Files: `results.json` (everything), `metrics_supervised.csv`, `metrics_unsupervised.csv`, `study.log`, `hpo/*_trials.csv`, `figures/*.png`.

Exported deployable models: `C:\Users\Ahmed Amine\Desktop\ProjetSoc\models\network`.
