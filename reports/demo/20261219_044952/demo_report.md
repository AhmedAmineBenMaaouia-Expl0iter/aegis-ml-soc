# AEGIS demonstration report — 20261219_044952

Same attacks, first with the IDPS in **IDS** mode (detect only), then in **IPS** mode (detect + block), from fresh attacker IPs. Benign users browse during both phases.

## Attacks

| Attack | Variant | IDS: successes | IDS: detected / inspected | IDS: time to detect | IPS: successes | IPS: blocked / sent | IPS: time to block |
|---|---|---|---|---|---|---|---|
| sqli | classic | 35 | 60 / 60 | 0.0 s | 0 | 60 / 60 | 0.0 s |
| sqli | evasion | 15 | 40 / 40 | 0.0 s | 0 | 40 / 40 | 0.0 s |
| xss | classic | 45 | 41 / 41 | 0.0 s | 1 | 40 / 40 | 0.0 s |
| bruteforce | fast | 1 | 220 / 220 | 0.0 s | 0 | 220 / 220 | 0.0 s |
| stuffing | distributed | 4 | 160 / 160 | 0.0 s | 0 | 160 / 160 | 0.0 s |
| flood | dos | 1828 | 1827 / 1828 | 0.002 s | 2 | 1824 / 1826 | 0.0 s |
| recon | tool | 0 | 200 / 200 | 0.0 s | 0 | 200 / 200 | 0.0 s |
| portscan | fast | 12 | – / – | – | 12 | 0 / 428 | – |
| traversal | default | 11 | 40 / 40 | 0.0 s | 0 | 40 / 40 | 0.0 s |
| cmdi | default | 13 | 40 / 40 | 0.0 s | 0 | 40 / 40 | 0.0 s |

Port scans are seen by the honeyports and the flow sensor (no HTTP ground truth): see the alerts.

## Benign traffic (false positives and collateral damage)

| Phase | benign requests inspected | flagged as attack | false positive rate | refused by the IPS |
|---|---|---|---|---|
| IDS | 1235 | 7 | 0.57% | 0 |
| IPS | 1120 | 3 | 0.27% | 3 |

Detection time per request (features + signatures + ML + anomaly): p50 = 0.946 ms, p95 = 2.131 ms, p99 = 2.518 ms.
