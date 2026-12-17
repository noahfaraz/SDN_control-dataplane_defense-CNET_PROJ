# Offline detector ablation

Each policy replays the same saved windows in the same order from fresh state. Data-plane-only and control-plane-only remove the other signal before calling the detector. The relaxed-overlap policy keeps both signals and changes only the minimum evidence intersection from 500 ms to 1 ns. The other thresholds and the hysteresis settings are shared.

The synthetic comparison uses defense-off input, which excludes scripted response effects. Retained ordinary traffic was captured earlier and is replayed offline. Labels are used for scoring.

## Synthetic pressure episodes

| Scenario | Thresholds | Policy | Scope | Detected | Missed | Indeterminate | Total |
|---|---|---|---|---:|---:|---:|---:|
| A2 | original | Unified (500 ms) | cp | 2 | 0 | 1 | 3 |
| A3 | original | Unified (500 ms) | dp | 6 | 0 | 0 | 6 |
| A3 | original | Unified (500 ms) | cp | 6 | 0 | 0 | 6 |
| A3 | original | Unified (500 ms) | joint | 4 | 0 | 1 | 5 |
| A3 | original | Data plane only | dp | 6 | 0 | 0 | 6 |
| A2 | original | Control plane only | cp | 2 | 0 | 1 | 3 |
| A3 | original | Control plane only | cp | 6 | 0 | 0 | 6 |
| A2 | original | Unified (1 ns) | cp | 2 | 0 | 1 | 3 |
| A3 | original | Unified (1 ns) | dp | 6 | 0 | 0 | 6 |
| A3 | original | Unified (1 ns) | cp | 6 | 0 | 0 | 6 |
| A3 | original | Unified (1 ns) | joint | 5 | 0 | 0 | 5 |
| A2 | wide | Unified (500 ms) | cp | 2 | 0 | 1 | 3 |
| A3 | wide | Unified (500 ms) | dp | 5 | 1 | 0 | 6 |
| A3 | wide | Unified (500 ms) | cp | 6 | 0 | 0 | 6 |
| A3 | wide | Unified (500 ms) | joint | 3 | 1 | 1 | 5 |
| A3 | wide | Data plane only | dp | 5 | 1 | 0 | 6 |
| A2 | wide | Control plane only | cp | 2 | 0 | 1 | 3 |
| A3 | wide | Control plane only | cp | 6 | 0 | 0 | 6 |
| A2 | wide | Unified (1 ns) | cp | 2 | 0 | 1 | 3 |
| A3 | wide | Unified (1 ns) | dp | 5 | 1 | 0 | 6 |
| A3 | wide | Unified (1 ns) | cp | 6 | 0 | 0 | 6 |
| A3 | wide | Unified (1 ns) | joint | 4 | 1 | 0 | 5 |

A disabled signal or unsupported joint output has no episode score for that policy. The disjoint A3 case has no joint episode. An unavailable prediction contributes to an indeterminate outcome when there is no qualified detection.

## False alarms on retained benign traffic

| Run | Thresholds | Policy | Alarmed / scored network cycles | Unavailable / expected cycles |
|---|---|---|---:|---:|
| a0-check | original | Unified (500 ms) | 0/8 | 0/8 |
| a1-check | original | Unified (500 ms) | 6/8 | 1/9 |
| a2-retry | original | Unified (500 ms) | 0/8 | 0/8 |
| a0-check | original | Data plane only | 0/8 | 0/8 |
| a1-check | original | Data plane only | 6/8 | 1/9 |
| a2-retry | original | Data plane only | 0/8 | 0/8 |
| a0-check | original | Control plane only | 0/8 | 0/8 |
| a1-check | original | Control plane only | 0/9 | 0/9 |
| a2-retry | original | Control plane only | 0/8 | 0/8 |
| a0-check | original | Unified (1 ns) | 0/8 | 0/8 |
| a1-check | original | Unified (1 ns) | 6/8 | 1/9 |
| a2-retry | original | Unified (1 ns) | 0/8 | 0/8 |
| a0-check | wide | Unified (500 ms) | 0/8 | 0/8 |
| a1-check | wide | Unified (500 ms) | 0/8 | 1/9 |
| a2-retry | wide | Unified (500 ms) | 0/8 | 0/8 |
| a0-check | wide | Data plane only | 0/8 | 0/8 |
| a1-check | wide | Data plane only | 0/8 | 1/9 |
| a2-retry | wide | Data plane only | 0/8 | 0/8 |
| a0-check | wide | Control plane only | 0/8 | 0/8 |
| a1-check | wide | Control plane only | 0/9 | 0/9 |
| a2-retry | wide | Control plane only | 0/8 | 0/8 |
| a0-check | wide | Unified (1 ns) | 0/8 | 0/8 |
| a1-check | wide | Unified (1 ns) | 0/8 | 1/9 |
| a2-retry | wide | Unified (1 ns) | 0/8 | 0/8 |

A network alarm is any alarm from the enabled signals. The denominator is the number of ordinary cycles with a known network decision. The wider threshold set used `a1-check` during fitting. That run is an in-sample check for that set.

Candidate port windows count the detector's requested targets. This replay measures no rule installation, traffic delivery change, or mitigation cost for a modified policy.
