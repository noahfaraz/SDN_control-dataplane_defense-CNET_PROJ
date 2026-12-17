# Synthetic A2/A3 detector replay

13 constructed runs, 26 run/configuration comparisons, and 466 decisions. Both threshold sets remain provisional.

Latencies use the fixture clock and begin at the corresponding scripted workload onset. A detected episode requires a qualified decision before that interval ends. Indeterminate outcomes include unavailable and missing evidence.

| Fixture | Scripted defense | Thresholds | DP detection | CP detection | Joint detection | Joint alarm cycles |
|---|---|---|---|---|---|---|
| synthetic-a2-off | Off | original | not applicable | 2.010 s (cycle 4) | not applicable | None |
| synthetic-a2-off | Off | wide | not applicable | 2.010 s (cycle 4) | not applicable | None |
| synthetic-a2-on | On | original | not applicable | 2.010 s (cycle 4) | not applicable | None |
| synthetic-a2-on | On | wide | not applicable | 2.010 s (cycle 4) | not applicable | None |
| synthetic-a3-off | Off | original | 2.010 s (cycle 4) | 1.760 s (cycle 4) | 1.760 s (cycle 4) | 4, 5, 6, 7, 8, 9 |
| synthetic-a3-off | Off | wide | 2.010 s (cycle 4) | 1.760 s (cycle 4) | 1.760 s (cycle 4) | 4, 5, 6, 7, 8, 9 |
| synthetic-a3-on | On | original | 2.010 s (cycle 4) | 1.760 s (cycle 4) | 1.760 s (cycle 4) | 4 |
| synthetic-a3-on | On | wide | 2.010 s (cycle 4) | 1.760 s (cycle 4) | 1.760 s (cycle 4) | 4 |
| synthetic-a2-thresholds | Off | original | not applicable | 4.010 s (cycle 6) | not applicable | None |
| synthetic-a2-thresholds | Off | wide | not applicable | 7.010 s (cycle 9) | not applicable | None |
| synthetic-a2-gap-reconnect | Off | original | not applicable | indeterminate | not applicable | None |
| synthetic-a2-gap-reconnect | Off | wide | not applicable | indeterminate | not applicable | None |
| synthetic-a3-disjoint | Off | original | 2.010 s (cycle 4) | 2.010 s (cycle 7) | not applicable | None |
| synthetic-a3-disjoint | Off | wide | 2.010 s (cycle 4) | 2.010 s (cycle 7) | not applicable | None |
| synthetic-a3-overlap-500ms | Off | original | 2.010 s (cycle 4) | 1.760 s (cycle 4) | 1.760 s (cycle 4) | 4, 5, 6, 7, 8, 9 |
| synthetic-a3-overlap-500ms | Off | wide | 3.010 s (cycle 5) | 1.760 s (cycle 4) | 2.760 s (cycle 5) | 5, 6, 7, 8, 9 |
| synthetic-a3-overlap-499ms | Off | original | 2.010 s (cycle 4) | 1.760 s (cycle 4) | indeterminate | None |
| synthetic-a3-overlap-499ms | Off | wide | 3.010 s (cycle 5) | 1.760 s (cycle 4) | indeterminate | None |
| synthetic-a3-bytes-only | Off | original | 3.010 s (cycle 5) | 1.760 s (cycle 4) | 2.760 s (cycle 5) | 5, 6, 7, 8, 9 |
| synthetic-a3-bytes-only | Off | wide | missed | 1.760 s (cycle 4) | missed | None |
| synthetic-a3-partial-response | On | original | 2.010 s (cycle 4) | 1.760 s (cycle 4) | 1.760 s (cycle 4) | 4, 5, 6, 7, 8, 9 |
| synthetic-a3-partial-response | On | wide | 2.010 s (cycle 4) | 1.760 s (cycle 4) | 1.760 s (cycle 4) | 4, 5, 6, 7, 8, 9 |
| synthetic-a3-offer-underrun | Off | original | 2.010 s (cycle 4) | 1.760 s (cycle 4) | 1.760 s (cycle 4) | 4, 5 |
| synthetic-a3-offer-underrun | Off | wide | 2.010 s (cycle 4) | 1.760 s (cycle 4) | 1.760 s (cycle 4) | 4, 5 |
| synthetic-a3-liveness-gap | On | original | 2.010 s (cycle 4) | 1.760 s (cycle 4) | 1.760 s (cycle 4) | 4 |
| synthetic-a3-liveness-gap | On | wide | 2.010 s (cycle 4) | 1.760 s (cycle 4) | 1.760 s (cycle 4) | 4 |

## Fixture episode coverage

| Scenario | Scripted defense | Thresholds | Plane | Detected | Missed | Indeterminate | Total |
|---|---|---|---|---:|---:|---:|---:|
| A2 | Off | original | cp | 2 | 0 | 1 | 3 |
| A2 | Off | wide | cp | 2 | 0 | 1 | 3 |
| A2 | On | original | cp | 1 | 0 | 0 | 1 |
| A2 | On | wide | cp | 1 | 0 | 0 | 1 |
| A3 | Off | original | cp | 6 | 0 | 0 | 6 |
| A3 | Off | original | dp | 6 | 0 | 0 | 6 |
| A3 | Off | original | joint | 4 | 0 | 1 | 5 |
| A3 | Off | wide | cp | 6 | 0 | 0 | 6 |
| A3 | Off | wide | dp | 5 | 1 | 0 | 6 |
| A3 | Off | wide | joint | 3 | 1 | 1 | 5 |
| A3 | On | original | cp | 3 | 0 | 0 | 3 |
| A3 | On | original | dp | 3 | 0 | 0 | 3 |
| A3 | On | original | joint | 3 | 0 | 0 | 3 |
| A3 | On | wide | cp | 3 | 0 | 0 | 3 |
| A3 | On | wide | dp | 3 | 0 | 0 | 3 |
| A3 | On | wide | joint | 3 | 0 | 0 | 3 |

## Scoring

Per-plane window scores count port windows. Joint and network-any scores count each cycle once. The JSON summary gives true/false positives and negatives, precision, recall, F1, false-positive rate, and coverage by run. Unknown labels, unavailable predictions, unsupported joint windows and omitted batches are reported separately. Positive joint windows require both support intervals to fit inside the labeled overlap and a positive decision to name the labeled ports. A zero denominator yields null. Undetected latencies are right-censored, with any last usable decision recorded separately from the episode deadline.

The paired check uses the first scripted rule request as a cutoff. Beyond that cutoff, the fixture inputs can differ by design. The episode groups also include deliberately different edge cases. Use the matched cases to inspect the common pre-intervention decision path.

| Pair | Thresholds | Decisions before request | Identical |
|---|---|---:|---|
| a2-matched | original | 5 | Yes |
| a2-matched | wide | 5 | Yes |
| a3-matched | original | 5 | Yes |
| a3-matched | wide | 5 | Yes |

The replay feeds each telemetry batch and its decision timestamp to the detector. The decisions JSONL preserves the raw tri-state outputs and exact joint evidence for audit.

These results describe the supplied fixtures. They do not estimate live attack detection, mitigation effectiveness, resource cost, or generalization to naturally occurring traffic.
