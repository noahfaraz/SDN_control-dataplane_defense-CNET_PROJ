# Synthetic A2/A3 response and cost analysis

All 13 runs in this report are synthetic fixtures. Timings and resource values are calculated from scripted observations. No application or switch response was executed.

## Matched fixtures

| Fixture | Physical containment | Rule-attributed containment | Recovery after last modeled send | Benign streams surviving pressure |
|---|---:|---:|---:|---:|
| synthetic-a2-off | right censored | not applicable | 3.650 s | 3/3 |
| synthetic-a2-on | 5.015 s | 6.015 s | 4.650 s | 2/3 |
| synthetic-a3-off | right censored | not applicable | 3.650 s | 3/3 |
| synthetic-a3-on | 5.775 s | 5.775 s | 5.650 s | 1/3 |

| Fixture | Verified actions / requests | Affected streams, timely / scheduled | Switch peak table entries |
|---|---:|---|---|
| synthetic-a2-off | 0/0 | h1 14/14, h2 14/14, h3 14/14 | s1 7, s2 7 |
| synthetic-a2-on | 1/1 | h1 14/14, h2 14/14, h3 4/14 | s1 7, s2 8 |
| synthetic-a3-off | 0/0 | h1 14/14, h2 14/14, h3 14/14 | s1 7, s2 7 |
| synthetic-a3-on | 2/2 | h1 14/14, h2 4/14, h3 4/14 | s1 8, s2 8 |

## Failure and missing evidence cases

| Fixture | Data-plane attribution | Joint physical containment | Joint attribution | Recovery |
|---|---:|---:|---:|---:|
| synthetic-a3-partial-response | 6.025 s | right censored | right censored | right censored |
| synthetic-a3-offer-underrun | not applicable | right censored | not applicable | 3.650 s |
| synthetic-a3-liveness-gap | right censored | right censored | right censored | 4.650 s |

A barrier acknowledgement supplies ordering evidence. Exact-rule verification requires a complete matching reply. Physical containment uses three consecutive whole pressure bins with adequate offered load, liveness and low receiver or Packet-In rates. Crediting a response also requires verified rules and increasing matching drop counters. Recovery uses three post-pressure bins with all three probe streams meeting the deadline-based delivery criterion, no active or unresolved holds, and complete current-epoch absence evidence. The confirmation time includes the latest required observation or probe deadline.

## Paired synthetic resource differences during pressure

| Pair | CPU difference (percentage points) | RSS difference (KiB) |
|---|---:|---:|
| a2-matched | +2.143 | +109.714 |
| a3-matched | +4.286 | +219.429 |

CPU means use interval weights. RSS and table means carry the preceding sample only across adjacent valid observations within 1.5 sampling intervals. A paired difference requires full coverage in both runs. Table counts use absolute entries because fixture capacity is unknown.

The JSON summary preserves per-bin outcomes, exclusions, censoring bounds, action timing, probe denominators and resource coverage. Live attack outcomes and real paired controller overhead require separate evidence.
