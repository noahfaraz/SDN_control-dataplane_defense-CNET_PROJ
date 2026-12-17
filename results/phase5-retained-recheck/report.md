# Phase 5 evaluation

Both threshold sets are provisional. A3 live reuses A2 observations. Synthetic rows test detector logic.

| Run | Scenario | Evidence | Set | Role | Plane | Alarms / usable | Missing | Latches / clears |
|---|---|---|---|---|---|---:|---:|---:|
| a0-fit | A0 | live | original | fitting_benign | dp | 0/36 | 0 | 0/0 |
| a0-fit | A0 | live | original | fitting_benign | cp | 0/36 | 0 | 0/0 |
| a0-fit | A0 | live | original | fitting_benign | joint | 0/9 | 0 | 0/0 |
| a0-fit | A0 | live | wide | fitting_benign | dp | 0/36 | 0 | 0/0 |
| a0-fit | A0 | live | wide | fitting_benign | cp | 0/36 | 0 | 0/0 |
| a0-fit | A0 | live | wide | fitting_benign | joint | 0/9 | 0 | 0/0 |
| a0-check | A0 | live | original | held_out_benign | dp | 0/32 | 0 | 0/0 |
| a0-check | A0 | live | original | held_out_benign | cp | 0/32 | 0 | 0/0 |
| a0-check | A0 | live | original | held_out_benign | joint | 0/8 | 0 | 0/0 |
| a0-check | A0 | live | wide | held_out_benign | dp | 0/32 | 0 | 0/0 |
| a0-check | A0 | live | wide | held_out_benign | cp | 0/32 | 0 | 0/0 |
| a0-check | A0 | live | wide | held_out_benign | joint | 0/8 | 0 | 0/0 |
| a1-check | A1 | live | original | held_out_benign | dp | 12/32 | 4 | 2/0 |
| a1-check | A1 | live | original | held_out_benign | cp | 0/36 | 0 | 0/0 |
| a1-check | A1 | live | original | held_out_benign | joint | 0/9 | 0 | 0/0 |
| a1-check | A1 | live | wide | in_sample_benign | dp | 0/32 | 4 | 0/0 |
| a1-check | A1 | live | wide | in_sample_benign | cp | 0/36 | 0 | 0/0 |
| a1-check | A1 | live | wide | in_sample_benign | joint | 0/9 | 0 | 0/0 |
| a2-retry | A2 | live | original | benign_observation | dp | 0/32 | 0 | 0/0 |
| a2-retry | A2 | live | original | benign_observation | cp | 0/32 | 0 | 0/0 |
| a2-retry | A2 | live | original | benign_observation | joint | 0/8 | 0 | 0/0 |
| a2-retry | A2 | live | wide | benign_observation | dp | 0/32 | 0 | 0/0 |
| a2-retry | A2 | live | wide | benign_observation | cp | 0/32 | 0 | 0/0 |
| a2-retry | A2 | live | wide | benign_observation | joint | 0/8 | 0 | 0/0 |
| a2-retry | A3 | live | original | benign_observation | dp | 0/32 | 0 | 0/0 |
| a2-retry | A3 | live | original | benign_observation | cp | 0/32 | 0 | 0/0 |
| a2-retry | A3 | live | original | benign_observation | joint | 0/8 | 0 | 0/0 |
| a2-retry | A3 | live | wide | benign_observation | dp | 0/32 | 0 | 0/0 |
| a2-retry | A3 | live | wide | benign_observation | cp | 0/32 | 0 | 0/0 |
| a2-retry | A3 | live | wide | benign_observation | joint | 0/8 | 0 | 0/0 |
| A2-fixture | A2 | synthetic | original | synthetic_regression | dp | 0/32 | 0 | 0/0 |
| A2-fixture | A2 | synthetic | original | synthetic_regression | cp | 3/31 | 1 | 1/1 |
| A2-fixture | A2 | synthetic | original | synthetic_regression | joint | 0/8 | 0 | 0/0 |
| A2-fixture | A2 | synthetic | wide | synthetic_regression | dp | 0/32 | 0 | 0/0 |
| A2-fixture | A2 | synthetic | wide | synthetic_regression | cp | 3/31 | 1 | 1/1 |
| A2-fixture | A2 | synthetic | wide | synthetic_regression | joint | 0/8 | 0 | 0/0 |
| A3-fixture | A3 | synthetic | original | synthetic_regression | dp | 3/32 | 0 | 1/1 |
| A3-fixture | A3 | synthetic | original | synthetic_regression | cp | 3/31 | 1 | 1/1 |
| A3-fixture | A3 | synthetic | original | synthetic_regression | joint | 1/6 | 2 | 1/0 |
| A3-fixture | A3 | synthetic | wide | synthetic_regression | dp | 3/32 | 0 | 1/1 |
| A3-fixture | A3 | synthetic | wide | synthetic_regression | cp | 3/31 | 1 | 1/1 |
| A3-fixture | A3 | synthetic | wide | synthetic_regression | joint | 1/6 | 2 | 1/0 |

Episode times and censoring are in the summary and threshold CSV.

## Benign mitigation diagnostic

| Run | Action | Source | Stage | Received / sent | Time to first received probe after removal (s) |
|---|---|---|---|---:|---:|
| benign-disabled |  | h1 | whole_probe_session | 85/85 |  |
| benign-disabled |  | h3 | whole_probe_session | 17/17 |  |
| benign-enabled | d100000000000015 | h1 | before_request | 16/16 |  |
| benign-enabled | d100000000000015 | h1 | request_to_verification | 0/0 |  |
| benign-enabled | d100000000000015 | h1 | verified_active | 0/25 |  |
| benign-enabled | d100000000000015 | h1 | after_removal_before_next_request | 15/15 | 0.140 |
| benign-enabled | d100000000000015 | h3 | before_request | 4/4 |  |
| benign-enabled | d100000000000015 | h3 | request_to_verification | 0/0 |  |
| benign-enabled | d100000000000015 | h3 | verified_active | 5/5 |  |
| benign-enabled | d100000000000015 | h3 | after_removal_before_next_request | 3/3 | 0.915 |
| benign-enabled | d100000000000016 | h1 | before_request | 15/15 |  |
| benign-enabled | d100000000000016 | h1 | request_to_verification | 0/0 |  |
| benign-enabled | d100000000000016 | h1 | verified_active | 0/25 |  |
| benign-enabled | d100000000000016 | h1 | after_removal_before_next_request | 4/4 | 0.141 |
| benign-enabled | d100000000000016 | h3 | before_request | 3/3 |  |
| benign-enabled | d100000000000016 | h3 | request_to_verification | 0/0 |  |
| benign-enabled | d100000000000016 | h3 | verified_active | 5/5 |  |
| benign-enabled | d100000000000016 | h3 | after_removal_before_next_request | 0/0 |  |

Diagnostic thresholds intentionally exercise the existing mitigation on ordinary probes.
The verification and removal timestamps bound an observed rule lifecycle.
Recovery is the first received probe sent after removal and before any further request. The per-action intervals between removals and subsequent requests can appear next to both actions.
Live attack detection, attack mitigation and attack classification metrics were not measured.

## Response costs from finalized benign evidence

| Run | Controller events | h1 received / sent | h3 received / sent |
|---|---:|---:|---:|
| benign-disabled | 580 | 85/85 | 17/17 |
| benign-enabled | 583 | 35/85 | 17/17 |

| Run | Rule | Request to barrier (ms) | Request to verified (ms) | Verified to removal (s) |
|---|---|---:|---:|---:|
| benign-enabled | d100000000000015 | 2.360 | 4.069 | 5.024 |
| benign-enabled | d100000000000016 | 2.745 | 4.373 | 5.029 |

| Run or rule | Switch / epoch | Active table-0 entries (n) | Mitigation entries (n) |
|---|---|---:|---:|
| benign-disabled | s1 / 1 | 2–11 (17) | 0–0 (17) |
| benign-disabled | s2 / 1 | 3–11 (17) | 0–0 (17) |
| benign-disabled | s2 / 2 | Unavailable (0) | Unavailable (0) |
| benign-enabled | s1 / 1 | 5–12 (17) | 0–1 (17) |
| benign-enabled | s2 / 1 | 5–11 (17) | 0–0 (17) |
| benign-enabled | s2 / 2 | Unavailable (0) | Unavailable (0) |
| d100000000000015 | s1 / 1 | 12–12 (5) | 1–1 (5) |
| d100000000000015 | s2 / 1 | 11–11 (5) | 0–0 (5) |
| d100000000000015 | s2 / 2 | Unavailable (0) | Unavailable (0) |
| d100000000000016 | s1 / 1 | 6–10 (5) | 1–1 (5) |
| d100000000000016 | s2 / 1 | 5–10 (5) | 0–0 (5) |
| d100000000000016 | s2 / 2 | Unavailable (0) | Unavailable (0) |

The session uses the first through last probe send. Rule intervals run from verification up to removal. Table and flow statistics use their separate estimated sample times. Counts are sampled ranges. Table occupancy percentage needs a verified capacity denominator. The retained diagnostic pair has no process samples for a CPU or RSS comparison.
