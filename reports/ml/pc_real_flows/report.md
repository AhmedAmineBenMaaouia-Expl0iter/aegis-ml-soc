# Real-traffic baseline of this PC (pc_real_flows)

Detectors fitted on the first 70 % of the recording (3,928 flows), threshold calibrated on the next 15 % for a 1% alert rate, measured on the last 15 % (842 flows).

| Detector | Real-traffic alert rate | Mean attack detection | Fit (s) | Device |
|---|---|---|---|---|
| One-Class SVM **(selected)** | 0.24% | 13.20% | 1.15 | cpu |
| Isolation Forest | 1.07% | 7.69% | 1.32 | cpu |
| Autoencoder (PyTorch) | 0.12% | 4.92% | 3.68 | cuda |
| DBSCAN novelty | 0.12% | 3.01% | 1.12 | cpu |
| k-Means distance | 0.24% | 2.00% | 0.29 | cpu |
| Local Outlier Factor | 0.83% | 0.07% | 1.43 | cpu |

### Detection by attack set — One-Class SVM

| Attack set | Detected |
|---|---|
| aegis_lab_flows/test/brute_force | 0.0% |
| aegis_lab_flows/test/ddos | 0.0% |
| aegis_lab_flows/test/dos | 44.3% |
| aegis_lab_flows/test/port_scan | 0.0% |
| aegis_lab_flows/test/web_attack | 5.6% |
| aegis_lab_flows/train/brute_force | 0.0% |
| aegis_lab_flows/train/ddos | 0.0% |
| aegis_lab_flows/train/dos | 23.1% |
| aegis_lab_flows/train/port_scan | 54.2% |
| aegis_lab_flows/train/web_attack | 8.5% |
| aegis_lab_flows/val/brute_force | 0.0% |
| aegis_lab_flows/val/ddos | 0.0% |
| aegis_lab_flows/val/dos | 42.4% |
| aegis_lab_flows/val/port_scan | 3.3% |
| aegis_lab_flows/val/web_attack | 0.0% |
| cic_combined/attempted/botnet | 0.0% |
| cic_combined/attempted/brute_force | 66.3% |
| cic_combined/attempted/ddos | 7.7% |
| cic_combined/attempted/dos | 52.6% |
| cic_combined/attempted/infiltration | 2.2% |
| cic_combined/attempted/web_attack | 0.3% |
| cic_combined/test/botnet | 1.5% |
| cic_combined/test/brute_force | 3.8% |
| cic_combined/test/ddos | 2.3% |
| cic_combined/test/dos | 6.2% |
| cic_combined/test/port_scan | 32.5% |
| cic_combined/zeroday/heartbleed | 18.2% |
| cic_combined/zeroday/infiltration | 8.0% |
| cic_combined/zeroday/web_attack | 0.0% |

### Deployed supervised network model on this PC's real traffic

LightGBM flags **0.48%** of 842 real flows as attacks: {'dos': 0, 'ddos': 0, 'port_scan': 4, 'brute_force': 0, 'botnet': 0}.
