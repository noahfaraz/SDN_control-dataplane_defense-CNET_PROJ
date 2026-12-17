# Unified data-plane and control-plane defense in software-defined networks

**Computer Networks research project · Implementation and experimental evaluation**

## Abstract

This project implements a rule-based SDN defense in Ryu and OpenFlow 1.3. The detector combines switch ingress rates with controller Packet-In rates and looks for concurrent evidence. The evaluation uses retained benign Mininet observations, 13 deterministic pressure fixtures, and an offline ablation. The matched A2 and A3 fixtures produced qualified alarms 2.010 s and 1.760 s after their scripted onsets, respectively. In a retained benign diagnostic, the two verified rules blocked all 50 probes sent from the selected ingress, while the reference ingress delivered all 10 probes sent during those intervals. The fixtures verify detection and accounting behavior. The retained diagnostics quantify the cost of a coarse ingress rule. Live attack containment and controller cost under attack remain unmeasured.

## 1. Research questions and methodology

**GAP 6 asks whether one defense can identify and respond to simultaneous pressure on both planes.** The data-plane (DP) inputs are received packets and bits per second by ingress. The control-plane (CP) input is controller-handled Packet-Ins per second by ingress. Both feed one deterministic decision per cycle. Two consecutive high windows activate a plane alarm and three low windows clear it. A joint alarm additionally requires current high evidence on both planes with at least 500 ms of valid temporal overlap. Reconnects reset the affected port state and missing data can produce an unavailable decision. Thresholds are supplied by configuration. Prediction receives telemetry and the decision time.

**GAP 4 asks what the response costs.** Ryu can request a finite table-0 ingress drop with a five-second hard timeout. A barrier establishes ordering. The controller checks the exact cookie, table, port match and rule settings to verify installation. Rule removal or complete absence evidence resolves a hold. The analysis distinguishes request, verification, containment, and service recovery. Absolute entries, timely probe survival, process CPU/RSS, and collateral loss have separate denominators. See the [controller architecture](../../docs/ARCHITECTURE.md) and [measurement definitions](../../docs/DATASET_SCHEMA.md).

The fixed topology has two OVS switches and four hosts. The revised methodology uses configurable rules and a fixed topology. This evaluation replays existing data and incorporates earlier benign measurements. The original Phase 2 submission and instructor feedback were unavailable, so the record documents the approved methodological change only. The retained implementation environment was Ubuntu 20.04.6 WSL2, Python 3.8.10, Mininet 2.3.0, OVS 2.13.8, and Ryu 4.34. See the [test plan](../../docs/TEST_PLAN.md).

## 2. Data, preprocessing and calibration

| Evidence | Sources and purpose | Evaluation unit |
|---|---|---|
| Retained ordinary traffic | `a0-fit` for fitting, `a0-check` for a separate benign check, `a1-check` for benign HTTP throughput, and `a2-retry` for ordinary Packet-In observation | Native port windows, with each network decision counted once per cycle |
| Synthetic pressure and response | 4 A2 and 9 A3 constructed runs, 233 batches, 932 port windows, and 6,914 scripted records | Per-port DP/CP windows, network joint windows and pressure episodes |
| Retained benign mitigation | One defense-off and one defense-on diagnostic with the same designated probe streams. Two verified rules occurred in the enabled run. | Unique probes, rule lifecycle observations, table samples |
| Retained Phase 2 smoke samples | One run per legacy instrumentation setting during benign ping traffic | Nine measured CPU intervals and ten RSS samples per run |

The collector calculates rates from counter deltas and elapsed time. The pipeline validates run identifiers, clocks, switch epochs, record counts, sequence numbers and missing fields. It preserves native samples for detection and exports five-cycle aggregates for descriptive analysis. Labels come from separate retained benign schedules or scripted fixture intervals and enter only the scoring step. A joint label requires overlap in one run. Transition windows, missing batches and unavailable decisions retain separate counts. The earlier A3 observation view reuses `a2-retry`. For DP-only pressure, the available fixture includes a DP episode before CP begins in the disjoint A3 case. Both settings detected that DP episode after 2.010 s. This reused interval provides a single-plane check. A1 has no dedicated labeled attack pair. [Dataset schema](../../docs/DATASET_SCHEMA.md) · [Synthetic input manifest](../synthetic-a2-a3/manifest.json) · [Episode results](../synthetic-a2-a3-replay/report.md).

The original thresholds were fitted on `a0-fit`. The wider set also used `a1-check`. For each signal, calibration sets the low threshold to the ceiling of 1.05 times the valid benign maximum and the high threshold to the ceiling of 1.25 times that maximum, with a minimum of one unit between them. Both sets were held fixed across the synthetic comparisons and remain provisional. The benign `a0-check` run was held out from fitting. The wider result for `a1-check` is in-sample. The constructed fixtures cover boundary and failure cases. Their designed case mix limits any estimate of generalization. [Calibration and evaluation log](../../docs/EXPERIMENT_LOG.md).

| Plane input | Original low / high | Wider low / high |
|---|---:|---:|
| Ingress packets/s | 86 / 103 | 137 / 163 |
| Ingress bits/s | 852,751 / 1,015,179 | 1,370,632 / 1,631,705 |
| Packet-Ins/s | 2 / 3 | 5 / 6 |

## 3. Baselines and component ablation

The operational baseline uses defense off with the same benign probe workload. The offline detection baseline uses the same batches and thresholds with only DP or only CP available. The full detector is also compared with a variant that lowers the minimum evidence overlap to 1 ns. Each variant starts from fresh state and modifies only its specified input or setting. The ablation used nine synthetic defense-off runs and three retained benign runs, yielding 96 run, policy and threshold combinations. Defense-on fixtures were excluded from the ablation because their scripted rule outcomes already affect the inputs.

| Comparison | Result on the saved inputs |
|---|---|
| CP contribution | With either threshold set, CP-only and full policies detected two of three defense-off A2 episodes. The reconnect fixture was indeterminate. The DP-only policy has no CP output. |
| DP contribution | Across six defense-off A3 fixtures with a DP episode, DP-only and full policies detected 6/6 with original thresholds and 5/6 with wider thresholds. The wider bit-rate threshold missed the byte-rate-only case. |
| Joint qualification | Across five defense-off A3 fixtures with truth overlap, the full policy detected 4/5 with original and 3/5 with wider thresholds. Relaxing the overlap setting changed those counts to 5/5 and 4/5. The original 499 ms case was indeterminate under the 500 ms minimum. The disjoint case produced no joint alarm under either overlap setting. |
| Benign A1 false alarms | With original thresholds, the full and DP-only policies each alarmed on 6 of 8 usable network cycles. A ninth cycle was unavailable. CP-only produced 0 alarms in 9 cycles. The wider set eliminated the A1 alarms on this fitting run. |
| Held-out benign A0 | The full detector produced zero alarms in eight scored network cycles under each threshold set. The benign `a2-retry` trace also had zero alarms in eight cycles under both sets. |

![Ablation outcomes on retained benign HTTP and the synthetic overlap boundary](figures/ablation.png)

*Figure 1. Alarm counts on saved benign traffic and qualification at the synthetic 499 ms boundary.*

The 12 original-threshold A1 false alarms were port windows, spread across six network cycles. The workload logged 120 ordinary HTTP requests from h1 to h4. In cycles 3 and 4, both host ingresses exceeded 103 packets/s and the h4 ingress also exceeded 1,015,179 bits/s. The two-window streak delayed both latches until cycle 4. Rates stayed above the trigger through cycle 8, then fell below both low thresholds in cycle 9. The three-low-window rule kept both latches active in that last scored window. The h4 ingress recorded one CP burst at 3.962 Packet-Ins/s in cycle 1. Its rate dropped below 3/s on the next window, so no CP alarm latched. [Retained detector review](../phase5-retained-recheck/report.md).

Lowering the overlap minimum allowed one additional joint detection in each threshold configuration, with no change to candidate port requests. The overlap check qualifies the joint label, while a plane alarm can independently request a rule. The replay tests this behavior on the available input set. [Ablation report](../offline-ablation/report.md) · [Per-run scores](../offline-ablation/summary.json).

## 4. Response and cost results

### 4.1 Synthetic A2 and A3

The full detector processed all 13 cases under both provisional threshold sets and emitted 466 decisions. Both matched pairs had five identical decisions before the first scripted rule request. A2 Packet-In pressure was detected 2.010 s after its scripted onset. The matched A3 joint alarm appeared 1.760 s after scripted overlap began. A separate threshold-boundary A2 case gave 4.010 s with the original set and 7.010 s with the wider set. The 500 ms case qualified under both sets. Missingness in the reconnect case prevented a confirmed CP episode, and an earlier benign alarm received no detection credit. [Detector replay](../synthetic-a2-a3-replay/report.md).

The following original-threshold window scores illustrate the effect of the scripted treatment. A2 uses CP port windows. A3 uses one joint decision per network cycle. Precision is TP/(TP+FP), recall is TP/(TP+FN), and false-positive rate is FP/(FP+TN), each calculated on known cases. F1 combines precision and recall. Accuracy is the fraction of correct decisions among scored windows. Coverage shows the scored fraction with all expected windows in its denominator.

| Matched fixture | Scored / expected | TP / FP / FN / TN | Accuracy | Precision | Recall | False-positive rate | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| A2 off, CP | 72/72 | 6 / 2 / 1 / 63 | 95.8% | 75.0% | 85.7% | 3.1% | 80.0% |
| A2 on, CP | 72/72 | 3 / 0 / 4 / 65 | 94.4% | 100.0% | 42.9% | 0.0% | 60.0% |
| A3 off, joint | 15/18 | 6 / 0 / 0 / 9 | 100.0% | 100.0% | 100.0% | 0.0% | 100.0% |
| A3 on, joint | 15/18 | 1 / 0 / 3 / 11 | 80.0% | 100.0% | 25.0% | 0.0% | 40.0% |

The schedule still labels offered pressure after the scripted drops suppress the detector inputs. Both enabled episodes were detected before the rule requests. The lower enabled-mode window recall reflects the different observations after those requests. [Confusion counts and coverage](../synthetic-a2-a3-replay/summary.json).

| Enabled fixture | Physical containment from onset | Rule-attributed containment from onset | Recovery after last pressure send | Benign streams surviving pressure |
|---|---:|---:|---:|---:|
| A2, matched CP | 5.015 s | 6.015 s | 4.650 s | 2/3 |
| A3, matched joint | 5.775 s | 5.775 s | 5.650 s | 1/3 |

Containment requires three complete, consecutive bins with continued offered load and observed pressure below the fixture limit. Attributing it to the defense also needs exact verified rules and increasing matching drop counters. Recovery requires three qualifying post-pressure bins, proof of rule absence, and timely probes across all three streams. The earliest physical containment could precede the evidence required for attribution. Both defense-off fixtures had unconfirmed containment. Joint containment was also unconfirmed in the partial-response, offered-load underrun, and liveness-gap fixtures. The synthetic CPU differences of +2.143 and +4.286 percentage points and the synthetic RSS differences of +109.714 and +219.429 KiB exercise weighting and paired subtraction on scripted records. [Response and cost analysis](../synthetic-a2-a3-response/report.md).

![Synthetic matched A3 episode from joint alarm through recovery](figures/synthetic-timing.png)

*Figure 2. A3 events are shown relative to scripted joint onset. Joint containment and service recovery each use their own confirmation rule.*

### 4.2 Retained benign Mininet measurements

Both existing benign diagnostic runs finalized their controller evidence and passed recorded connectivity and cleanup checks. The diagnostic thresholds deliberately triggered a rule on low-rate benign probes to measure forwarding effects. Defense off delivered 85/85 h1 probes and 17/17 h3 probes. With defense on, h1 delivered 35/85 over the whole session. During the two verified rule intervals it delivered 0/25 each time, while h3 delivered 5/5 each time. The two rule requests were verified after 4.069 and 4.373 ms. The first h1 probes after removal arrived after 140 and 141 ms. Sampled peak use on s1 was 11 entries off and 12 on, and each installed rule accounted for one mitigation entry. Switch capacity was unverified, so the comparison uses absolute entries. [Retained Phase 5 evidence](../phase5-retained-recheck/report.md).

![Selected and reference ingress probe delivery for the retained live diagnostic](figures/benign-delivery.png)

*Figure 3. Both rules affected the same ingress in one enabled run. The off row spans its full session.*

### 4.3 Retained controller CPU and memory

The earlier Phase 2 smoke pair used the same 21-ping exercise and telemetry settings. The enabled mode added a legacy instrumentation event per cycle. CPU is weighted by elapsed interval and RSS by the preceding sample in each valid interval. Each run covers about 4.51 s.

| Legacy instrumentation | Mean CPU | Sampled CPU peak | Mean RSS | Sampled RSS peak |
|---|---:|---:|---:|---:|
| Off | 4.213% | 7.980% | 56.179 MiB | 56.203 MiB |
| On | 6.201% | 11.953% | 56.227 MiB | 56.270 MiB |

The descriptive difference was +1.988 percentage points CPU and about +0.048 MiB RSS. It comes from one smoke run per setting. The later active-rule diagnostic pair lacks process samples, leaving the CPU and memory cost of that response unmeasured. [Legacy resource calculation and samples](legacy-resources.json).

![CPU and resident memory from the retained Phase 2 smoke pair](figures/retained-resources.png)

*Figure 4. Each trace uses elapsed time from its own first process sample. The resident-memory axis is zoomed.*

## 5. Comparison with published approaches

| Study | Reported evaluation | Comparison with this prototype |
|---|---|---|
| Zhao et al. (2026), DMSTG-AD | CIC-IDS2017 and InSDN binary accuracy of 99.12% and 99.92%. Multiclass weighted F1 of 99.32% and 99.87%. The paper reports 0.11 ms mean sample processing time. [Tables 6–9](https://pmc.ncbi.nlm.nih.gov/articles/PMC13149864/) | Evaluates labeled traffic classification. Our fixture episode coverage and switch-rule verification are different measurements. No common attack capture supports an accuracy or latency ranking. |
| Mehra et al. (2026), SAE-CNN-LSTM | In their Ryu/Mininet topology groups, accuracy was 99.2% and 98.9%, false positives were 0.9% and 1.0%, and mitigation times were 1.2 and 1.4 s. Graph, signature and statistical comparators took 3.7–5.3 s across those groups. [Table 22](https://link.springer.com/content/pdf/10.1186/s13677-026-00865-x.pdf#page=23) | Closest setup for automated mitigation. Their attack mitigation timings and our benign rule verification intervals have different endpoints. Their mixed-protocol labels also differ from the A3 requirement of simultaneous DP and CP pressure. Our comparable operational question is what the selected ingress rule costs legitimate traffic. |
| Gowroju et al. (2026), RADIUS | Table 2 reports 99.8% accuracy, 99.5% precision, 99.8% recall and 99.7% F1. Table 4 reports 97.3–98.2% accuracy across different training and testing datasets. [Tables 2 and 4](https://pmc.ncbi.nlm.nih.gov/articles/PMC13482336/) | Measures detection and transfer across labeled datasets. Our rules expose the thresholds and supporting intervals. There is no matched cross-dataset evaluation or probability calibration for this prototype. |

The comparison is descriptive. A shared workload, matching telemetry and labels, and equal timing endpoints would be needed for a numerical performance ranking. The papers can contextualize the choices in this design. [Named baseline results and full references](related-work.md).

## 6. Discussion and conclusion

**GAP 6 has functional support.** One detector consumed both planes and emitted a qualified joint alarm on aligned synthetic data. Masking a plane removed that plane's detection without changing the other plane's retained outputs. The byte-rate-only result and benign HTTP false alarms expose a threshold trade-off. The live benign diagnostic established the rule lifecycle and forwarding effects. Evidence of simultaneous live attack detection and containment remains unavailable.

**GAP 4 is partially measured.** Earlier benign runs quantify rule verification, observed table footprint, probe collateral and immediate forwarding after removal. The smoke pair separately characterizes process usage for two legacy instrumentation modes. The fixture analysis verifies the formulas for attack-onset latency, attributed containment and deadline-based service recovery. A single diagnostic pair, fixed topology, and constructed pressure records support descriptive results. They leave independent attack detection, sustained post-attack recovery and full-defense resource costs open.

The [reproduction guide](REPRODUCE.md) maps each original assignment requirement to its evidence and lists the remaining measurement gaps.
