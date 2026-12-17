# Experiment log

## Live dashboard diagnostic verification — 2026-11-25, Asia/Karachi

These are new finite benign Mininet recordings from the localhost supervisor, not attack evaluations. Environment: existing Ubuntu WSL lab, Python 3.8.10 and pinned Ryu/Mininet/OVS. The supervisor recorded UTC in run IDs and launch metadata. Raw directories are `/tmp/sdn-dashboard-runs/RUN_ID`; runner stdout is the sibling `RUN_ID.console.log`.

| Run ID (UTC launch) | Defense | Outcome | Validated controller events | h1 received/sent | h3 received/sent |
|---|---|---|---:|---:|---:|
| demo-20261125-132020-17fd5a | On | Complete | 679 | 41/85 | 17/17 |
| demo-20261125-132139-0268e6 | Off | Complete | 634 | 85/85 | 17/17 |
| demo-20261125-132316-02f3f9 | On | Browser Stop during startup/connectivity; interrupted | Not accepted | Not scored | Not scored |
| demo-20261125-132533-fad208 | On | Complete after interrupted-run cleanup | 663 | 36/85 | 17/17 |

All complete rows require exit zero, complete manifest, strict controller finalization validation and the original cost evaluator. Each contains `dashboard-summary.json`. The stopped run has no accepted summary. After stopping and after final completed verification, OVS bridges and the 6653 listener were absent. A private audit receipt also records these results at workspace `tmp/dashboard-verification.json`.

The first enabled recording had late removal/absence confirmation: its verification-to-confirmation intervals lasted approximately 8.24 s despite five-second switch hard timeouts. Its first interval included 15/40 received h1 probes and the second 0/19, with reference delivery 8/8 and 3/3. These counts are not identical to the historical diagnostic and should not be described as all probes dropped throughout the entire confirmation interval. The dashboard explicitly names that endpoint and distinguishes uncertain holds from verified rules. No detector or mitigation behavior was altered.

## Offline submission evaluation — 2026-11-15, Asia/Karachi

The ablation used nine synthetic defense-off runs and three saved benign runs, with both provisional threshold sets and four policies. It compared 96 configurations. The original setting raised 6/8 benign A1 network-cycle alarms in unified and DP-only replay. The wider setting raised 0/8 on the same fitting run. Both unified settings gained one joint detection when the overlap minimum was relaxed from 500 ms to 1 ns. The disjoint fixture retained zero joint alarms. [Ablation results](../results/offline-ablation/report.md).

Reanalysis of `p2-off-final` and `p2-on-final` used nine interval CPU estimates and ten RSS samples per controller. Mean CPU was 4.213% off and 6.201% on. Mean RSS was 56.179 MiB and 56.227 MiB. These archived smoke runs exercise legacy instrumentation under ordinary ping traffic. The later mitigation pair has no process samples. [Resource data and source hashes](../results/final-evaluation/legacy-resources.json).

This evaluation used saved input files. The [final report](../results/final-evaluation/report.md) records the matched synthetic response timings, earlier benign diagnostic costs, four figures and the literature comparison.

## Synthetic A2/A3 response and cost analysis

The offline evaluator used the frozen synthetic observations and both provisional detector replays. It reported 5.015 s until the first physical A2 containment confirmation and 6.015 s until rule attribution. Matched A3 joint containment took 5.775 s from modeled joint onset. The A2 and A3 enabled fixtures retained 2/3 and 1/3 benign streams during modeled pressure, respectively. Each verified ingress rule added one entry to its switch's fixture table. The partial A3 case had one failed rule verification and an unresolved hold at the observation deadline. Scripted resource differences are useful for checking cost calculations. No new network activity or runtime performance measurement occurred. [Response and cost report](../results/synthetic-a2-a3-response/report.md).

## Phase 5 retained-evidence recheck

The offline replay validated 580/580 and 583/583 controller events for `benign-disabled` and `benign-enabled`, with zero losses or omissions. Unique session totals were h1 85/85 and h3 17/17 with defense off, and h1 35/85 and h3 17/17 with defense on. OpenFlow rule request-to-verification took 4.069 ms and 4.373 ms. Five flow samples per verified action observed one mitigation entry on s1 and zero on s2. Peak observed s1 table-0 use during probe sends was 11 entries off and 12 on. The two runs have no process samples for paired CPU/RSS, and no verified table capacity. Saved A1 and A2 workload records contain ordinary traffic. The A3 view shares A2 data. The recheck used saved experiments. [Recheck report](../results/phase5-retained-recheck/report.md).

## Phase 5 benign mitigation and detector evaluation

Raw paired diagnostics are in the sibling directory `phase5-live-e92OrZ`. Both runs used the identical five-probes/s h1 stream and one-probe/s h3 reference stream to h4. Runs delivered 12/12 connectivity pings before and after reconnect, finalized evidence cleanly, and removed both bridges and the controller listener. The disabled run delivered all 102 probes. The enabled run installed two cookie-verified h1 rules after barrier acknowledgements. OpenFlow reported hard-timeout removal after 5.024 s and 5.029 s from verification. In both cases a local removal verification timeout was logged shortly before the removal notification. At the application receiver, h1 delivered 0/25 during each active interval and h3 delivered 5/5. The first h1 successes after removal arrived 0.140 s and 0.141 s later. Reconnect inventory returned confirmed empty in the enabled run. Reconnect was tested after removal. Incomplete and failed actions with forwarding holds were exercised in fixtures.

The retained A1 replay under the original thresholds yielded 12/32 alarm windows and two observed latches. Both episodes were right-censored in the scored interval. The wider thresholds yielded 0/32 on in-sample A1. Both sets yielded zero alarms on held-out A0. The synthetic A2 case latched after two high windows and cleared after three low windows. The synthetic A3 joint alarm cleared when simultaneous high evidence ended. Live observation, synthetic fixture and diagnostic evidence retain separate provenance. The reports are in [results/phase5_evaluation](../results/phase5_evaluation/report.md).

## Phase 4 operational comparison

Retained outputs are under the sibling workspace directory `phase4-comparison-fd817965`. The successful live A2 run used ordinary ICMP and HTTP in Mininet and recorded nine Packet-Ins within 32 eligible ingress windows. Both DP and CP had 32 usable windows. A3 replays the same 44 rows as a separate view of A2. Two cycles had positive measured DP/CP interval overlap and none reached 0.5 s. There was no live joint alarm.

The comparison CSV has 592 rows. Per configuration, A0 contains 104 live rows, A1 contains 40 live rows, A2 contains 44 live and 32 synthetic rows, and A3 contains 44 live and 32 synthetic rows. Historical A1 reproduces 12/32 DP alarmed windows and two port alarm episodes under the original thresholds. The wider configuration produced 0/32 for this in-sample run. Live CP alarms were zero under both configurations. The A2 fixture produced three alarmed CP windows, one latch and one clear. The A3 fixture produced three DP, three CP and one joint alarm window per configuration. These fixture outcomes measure software behavior.

No suitable independent pressure trace was present in the workspace. No live attack sensitivity, precision, recall, mitigation outcome, service recovery or collateral loss was measured. Both threshold sets remain provisional. The first A2 attempt failed controller finalization on the Windows-mounted path. The accepted repeat used WSL storage before copying the result. No historical run was overwritten.

## Phase 4 retained benign calibration runs

Artifacts are under the sibling workspace directory `phase4-evidence-2InpD9`. Each run used the existing two-switch/four-host Ubuntu lab and passed the 12-ping connectivity check. iPerf3 was unavailable. A0 used ICMP and HTTP. A1 used paced HTTP and received 983,040 response payload bytes across 120 verified requests.

| Run | Native rows | Five-cycle rows | Benign native rows | DP valid among benign | CP valid among benign |
|---|---:|---:|---:|---:|---:|
| a0-fit (seed 4) | 60 | 12 | 36 | 36 | 36 |
| a0-check (seed 9) | 44 | 12 | 32 | 32 | 32 |
| a1-check (seed 11) | 40 | 8 | 36 | 32 | 36 |

The other 40 native rows are outside the observation period. The recorded fitting maxima were 81.9033 DP packets/s, 812143.1699 DP bits/s and 0.9989 Packet-Ins/s. A 5% low margin and 25% high margin over these maxima, with integer rounding and strict separation, produced provisional low/high values of 86/103 packets/s, 852751/1015179 bits/s and 2/3 Packet-Ins/s. Replay counted 0/32 DP and 0/32 CP alarm windows on held-out A0, then 12/32 DP and 0/36 CP alarm windows on held-out A1. The values were not frozen. This is evidence of sensitivity to benign load, with no labeled live attack data or live mitigation measurements.

A pilot A0 and an earlier three-run benign calibration series also completed. WSL temporary files from that series were unavailable when copying artifacts in a later invocation. The table reports the replacement series copied to persistent workspace storage before exiting WSL.

### A1 benign alarm investigation

Replayed the retained, finalized `a1-check` controller evidence through the unchanged detector. The paced HTTP workload ran for 7.156 s from h1 to h4, receiving 983,040 response payload bytes at about 1.099 Mbit/s. The switch rates below include traffic counted at ingress and represent observed windows rather than application payload rates.

| Ingress | DP rates during cycles 3–8 | High rule crossed | Alarm cycles |
|---|---|---|---|
| h1 (s1/1), client | 123.82–130.11 packets/s and 76.0–79.7 kbit/s | Packet rate only | 4–9 |
| h4 (s2/2), server | 124.68–130.15 packets/s and 1.250–1.305 Mbit/s | Packet and bit rate | 4–9 |

The client/server asymmetry matches the recorded HTTP workload. There is no packet capture for a per-packet breakdown. Each port crossed the high rule in six consecutive cycles. The first high cycle (3) did not latch the alarm. On cycle 4 the second consecutive high latched it. Both rates fell below their low thresholds on cycle 9, but each port had only one of the three consecutive low windows needed to clear the alarm. This accounts for 10 alarmed high windows and two alarmed low windows. The total is 12 alarmed port windows over six cycles, with two alarm onsets. Four additional benign DP rows lacked valid measurements. In CP, one h4 window (cycle 1) reached 3.962 Packet-Ins/s, above the provisional 3/s high threshold. The following window was below it, and no CP alarm latched.

A benign-only sensitivity check fitted on `a0-fit` plus `a1-check` and kept `a0-check` separate. The same margin rule proposed low/high pairs of 137/163 packets/s, 1370632/1631705 bits/s and 5/6 Packet-Ins/s. The replay had zero DP and CP alarms on all three runs; the A1 result is in-sample for this check. This only shows that the larger benign envelope can be accommodated on the measured runs. It does not establish attack sensitivity. No controller settings were changed or frozen. These run IDs remain calibration data and are excluded from future Phase 5 evaluation.

Last updated 2026-11-13, Asia/Karachi. The evaluation ledger is empty. Phase 2 ran two benign smoke checks, `p2-off-final` and `p2-on-final`, with optional instrumentation off and on. These are software verification runs. The instrumentation-off sample contains 44 exported windows. [TEST_PLAN.md](TEST_PLAN.md) contains the executed checks.

## Run ledger

| Retained run | Scenario or purpose | Defense | Seed | Status | Workspace evidence |
|---|---|---|---:|---|---|
| a0-fit | A0 fitting, live benign | Off | 4 | Complete | `phase4-evidence-2InpD9/a0-fit` |
| a0-check | A0 held-out benign check | Off | 9 | Complete | `phase4-evidence-2InpD9/a0-check` |
| a1-check | A1 benign throughput, in-sample for wider set | Off | 11 | Complete | `phase4-evidence-2InpD9/a1-check` |
| a2-live | A2 initial ordinary traffic attempt | Off | 19 | Incomplete: controller shutdown | `phase4-comparison-fd817965/a2-live` |
| a2-retry | A2 ordinary Packet-In observation | Off | 19 | Complete | `phase4-comparison-fd817965/a2-retry` |
| a2-interrupted | A2 interruption/locking check | Off | 21 | Incomplete by design: interrupted | `phase4-comparison-fd817965/a2-interrupted` |
| benign-disabled | Benign probe reference | Off | — | Complete | `phase5-live-e92OrZ/benign-disabled` |
| benign-enabled | Benign probe mitigation diagnostic | On | — | Complete | `phase5-live-e92OrZ/benign-enabled` |
| first-run-2 | Manual benign reconnect | Off | — | Incomplete: controller shutdown | `sdn-security/results/manual-learning/first-run-2` |
| reconnect | Post-fix benign shutdown/reconnect | Off | — | Complete | `sdn-security/results/manual-learning/shutdown-fixed.NUJser/reconnect` |

Paths are relative to the workspace parent of `sdn-security`. These are retained attempts, not a reconstruction of all earlier temporary runs. Manifests and raw logs remain the source for timestamps, settings and exact provenance. A3's live view references `a2-retry` and does not add a run. A2/A3 fixtures are synthetic inputs.

## Required run record

- Unique ID, for example a generated UTC timestamp plus scenario, defense treatment and repetition. The example naming convention is not an executed run.
- Exact OS, kernel, Python, Mininet, OVS, Ryu and dependency versions; CPU count and assigned VM resources.
- Git commit, dirty-state/diff if applicable, schema/config hashes, seed and calibration/evaluation designation.
- Topology/ports, link settings, learning-rule timeouts, thresholds and mitigation lifetimes.
- Scheduled and actual start/stop times for warmup, each workload and recovery; generator rate limits and exits.
- Probe stream definitions, deadlines and sent/received records; telemetry/resource sampling intervals and gaps.
- Prediction and action event timelines including errors, verification and expiry; per-switch outcomes.
- Results directory, run status, validity checks, invalidity reason, cleanup outcome and metric/plot references.

## Historical full evaluation matrix (not implemented or run)

The early design proposed A0–A3 under both defense treatments with three repetitions per cell. This matrix was never implemented or run and is outside the current live workload scope. The implemented Phase 5 work compares retained evidence and includes a pair of benign mitigation diagnostics. Independent later evaluation would need distinct run IDs, justified frozen thresholds and valid ground truth.

## Component study and literature evidence

The offline DP-only, CP-only and relaxed-overlap ablations use the same saved telemetry inputs as the unified policy. The paper comparison documents each study's reported baseline metrics, evaluation settings and differences from the project metrics. [Ablation](../results/offline-ablation/report.md) · [Literature comparison](../results/final-evaluation/related-work.md).

## Phase 3 benign verification

Python 3.8.10 fixture suite passed 18 tests. Final Phase 2 benign runs used /tmp/sdn-p3-final.1QZwx8/p2-off and p2-on and exported 136 and 104 feature rows. Final Phase 3 benign runs used /tmp/sdn-p3-verified.GPGb6g/off and on and exported 52 feature rows each. Each run passed 12/12 pings before and after reconnect and checked shutdown evidence. Phase 3 used explicit temporary smoke settings retained in each run's controller-config.json. All live traffic was benign and no action events occurred. These are smoke runs with separate outputs, not evaluation trials.
