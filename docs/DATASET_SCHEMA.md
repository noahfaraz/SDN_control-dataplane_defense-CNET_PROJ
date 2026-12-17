# Dataset and measurement schema - sdn-v1

## Dashboard-derived view — 2026-11-25

The dashboard does not change `sdn-v1` evidence or detector features. `dashboard-summary.json` is a derived convenience export with `provenance="live_benign_diagnostic"`, `evidence_validated=true`, `costs` from the existing `diagnostic_costs` function and `stages` from `mitigation_rows`. It is produced only after a clean runner exit and strict validation. Stopped/failed runs have no accepted summary. The original evidence files and manifest remain authoritative.

Live UI `pps`, `bps` and `packet_ins` sum the four valid host ingress records of one shared cycle; incomplete/mixed cycles return null. They are descriptive totals, not per-port trigger rates. Unique live probe counts join source and sequence, requiring a known send, and remain provisional until final validation. Diagram highlights illustrate status, holds and rates, not captured packet paths. The existing `verified_active` stage extends from verification to confirmed removal/absence and may contain a tail after hard-timeout expiry when confirmation is delayed. The UI labels that endpoint explicitly. These live benign data do not become A2/A3 attack evidence.

## Synthetic A2/A3 evidence bundle

`results/synthetic-a2-a3/` uses the separate `sdn-synthetic-v1` envelope. Each file contains deterministic fixture inputs. The bundle has no detector output, computed effectiveness metrics, live telemetry, or experimental labels. Read the run's `provenance`, `run_id`, and `clock_id` before interpreting any value. Use `lab.replay_synthetic` for these inputs. Passing them to `lab.compare --independent` would assign the wrong provenance.

To regenerate the inputs, run `python -B -m lab.synthetic_telemetry results/synthetic-a2-a3-copy` from the repository root with Python 3.8 or later. Use a new output directory. This command writes the fixture files and checks their structure without invoking the detector or network.

| File | Content and join keys |
|---|---|
| `manifest.json` | Generator hash, file SHA-256 hashes and row counts, fixed topology, both unchanged provisional threshold sets, fixture measurement settings, and per-run scope, treatment, pair ID, workload truth, planned and omitted cycles. `table_capacity_entries` is null. |
| `telemetry.jsonl` | One row per run and emitted cycle. The nested `batch` holds an exact `TelemetryBatch` projection with four `FeatureWindow` records and two `TableSample` records. `decision_input_ns` is the scripted timestamp for calling `evaluate` later. `truth` is a separate record with per-port and network labels. Pass only the batch and its decision time to the detector. |
| `observations.jsonl` | Ordered scripted evidence with contiguous `event_seq` per run and `event_ns` in the same synthetic clock domain as the batches. Join cycles by `run_id` and `cycle_id`, per-port records by the additional switch, epoch and ingress identifiers, actions by run and `action_id`, and probe records by run and `probe_id`. |

The bundle has one-second windows and 18 planned cycles numbered 0–17 per run. The constructed clock starts the first window at 1,000,000,000 ns and has no UTC anchor. Each run has its own clock ID. Use the half-open interval `[first_send_ns, last_send_ns + 1)` from each `workload_truth` entry. A label of `true` means the corresponding support interval is wholly inside the workload interval, `false` means disjoint, and `null` means a transition. Per-port DP truth uses the intended DP sample interval even when the sample is missing. Network joint truth uses the common one-second bin. Scoring a joint prediction also requires both supporting measurement intervals to lie within the run's verified fixture overlap. The disjoint scenario has two scheduled phases and no joint episode. Rates describe the observed synthetic input, never the labels. Zero is a valid count, while null or a missing record indicates unavailable evidence.

| Scripted observation | How to use it in a later evaluation |
|---|---|
| `workload_boundary`, `offered_window` | Modeled first/last sends and configured/actually offered counts per plane and bin. Check the offered-load fraction before interpreting low pressure as containment. |
| `port_counter`, `dp_receiver_window`, `cp_handler_window` | Cumulative ingress counters have estimated sample and request times. Receiver payload bytes and controller-handled Packet-In totals have their own complete bins. Compute the DP receiver rate from payload bytes. Ingress counters can remain high while forwarded traffic falls. `cycle_id=-1` is the pre-window DP baseline, not a detector input. |
| `mitigation`, `rule_verification`, `forwarding_hold`, `rule_inventory` | Scripted dispatch, barrier, exact-rule checks, holds, timeouts, removal, and periodic inventory with per-cookie drop counters. `complete=false` and `rules=null` mean unverified inventory. Only complete inventory or a verified matching removal can establish absence. No `mitigation` record is an assertion that the application executed a rule. |
| `liveness`, `datapath_state` | Timely-statistics flag, last heartbeat, process availability, and a marked switch reconnect. Missing liveness makes low CP evidence inconclusive. |
| `probe_scheduled`, `probe_sent`, `probe_received` | Identified probes from h1/h2/h3 to h4 with deadlines. Use the schedule as the denominator and count unique on-time receipts. One scenario has a missed send, a duplicate receipt, and a late receipt. |
| `resource_sample`, `batch.tables` | Per-process cumulative CPU time, interval CPU and RSS, and one switch table-0 count per switch/cycle. Validity and gaps govern stage-level coverage. Report absolute table entries, paired CPU percentage-point differences, and paired RSS differences as fixture arithmetic. |

Fixture thresholds for containment, probe survival, and confirmation are in the manifest. They support tests of the measurement calculations and make no claims about calibrated live settings. The `a2-matched` and `a3-matched` pairs share offered loads, probe schedules, and pre-intervention telemetry. Later observations in those pairs differ by construction. Use them to check the analysis, not to estimate an effect size.

### Synthetic detector replay

From the repository root, run `python -B -m lab.replay_synthetic results/synthetic-a2-a3 results/synthetic-a2-a3-replay-copy` with a fresh output directory and Python 3.8 or later. The command validates both input file digests and run identities and uses the retained provisional threshold settings. [Replay report](../results/synthetic-a2-a3-replay/report.md).

`decisions.jsonl` contains one row per `(run_id, threshold_configuration, decision.cycle_id)`. It stores the raw `UnifiedDecision`, separate fixture truth, and joint scoring fields. `joint_truth_support` is present as a boolean for positive joint truth and checks that both source intervals are valid and wholly within the verified fixture overlap. `joint_scored_prediction` is nullable. A qualifying positive must include the two labeled source ports. `network_any_truth` combines the per-port truth on the supporting measurement intervals and is scored against the tri-state OR of DP and CP alarms.

`summary.json` records confusion counts and coverage per run and threshold set. The three states are alarm, negative, and unavailable. Each omitted cycle adds four missing observations per plane and one missing network observation. Transition truth, unsupported positive joint windows, and unavailable predictions each have separate counts. An episode is detected only from a current qualified decision emitted before the scripted stop. Episode summaries distinguish misses on available evidence from indeterminate outcomes and preserve the last usable decision and a null latency for right censoring. Pair checks compare pure decisions before the first scripted rule request. No new action is evaluated by this command.

### Synthetic response and cost analysis

From the repository root, run the offline command below with Python 3.8 or later and a fresh output directory. It validates the saved fixture bundle and matches the existing detector report to its manifest. It calculates response metrics once per fixture run, then uses each threshold set's recorded first detection only for detection-relative delays. The detector, Ryu application, and Mininet are not started by this command.

```bash
python -B -m lab.evaluate_synthetic_response \
  results/synthetic-a2-a3 results/synthetic-a2-a3-replay/summary.json \
  results/synthetic-a2-a3-response-copy
```

The [response report](../results/synthetic-a2-a3-response/report.md) summarizes pressure, containment, recovery, and cost. The accompanying `summary.json` records outcomes and per-bin evidence keyed by `run_id`, `clock_id`, and `cycle_id`. Actions record the first exact verification reply, barrier, removal or inventory absence, errors, and forwarding holds. Per-plane coverage includes the receiver and Packet-In rates, offered load fraction, and reason when a bin cannot count. Rule attribution additionally requires that consecutive same-epoch samples show an increasing exact-cookie drop counter and that both samples are after verification. The A2 fixture first reaches the physical criterion before it reaches this attribution criterion. A3 joint confirmation uses the same bins for both plane outcomes. Unconfirmed times are right-censored with a null latency.

Pressure stage summaries cover the earliest modeled first send through the latest send. Recovery begins with complete post-pressure bins. The fixture evaluator requires complete empty inventory on each switch from before the bin start and again in the bin, plus confirmation of any action absence and release of its hold by the bin start. The final recovery time includes the latest deadline of the required probes. This sampling policy is conservative when removal and inventory arrive at different times. Probe survival uses the published schedule and 95% timely-delivery criterion. Stage CPU means weight each valid interval. RSS and absolute table entry means weight adjacent valid snapshots within 1.5 sampling intervals in the same epoch. Paired resource differences are unavailable if either stage lacks full coverage. All results in this directory have synthetic provenance.

## Phase 4 comparison export

`comparison.csv` identifies each row by run, scenario, evidence type, threshold configuration, cycle, DPID and ingress port. Rows carry original window bounds, DP sample bounds, decision time, plane rates and validity, independent truth, alarms, transitions, overlap intervals and provenance. Blank rates indicate unavailable measurements. Structured cells contain JSON. Joint decisions repeat across port rows for context and are counted once per cycle.

Evidence types are `live` for replay of ordinary Mininet observations, `independent_trace` for externally supplied measurements, and `synthetic` for software fixtures. An A3 live row retains its original run ID when it is a second view of an A2 run. Same-run overlap describes measurement intervals. Individual Packet-In timestamps are unavailable, and the joint rule still requires its minimum overlap and contemporaneous alarms.

Independent inputs to `lab.compare --independent` are JSON objects with `run_id`, `source`, `clock_id`, `label_source`, `scenario_id` (A2/A3), `purpose` (calibration), `telemetry` (TelemetryConfig fields), and `windows`. Each window contains `features` with the full FeatureWindow schema and separate nullable booleans `dp_ground_truth` and `cp_ground_truth`. Normalize measurements into complete native batches on the fixed four ingress ports. Use a single time domain per run. External provenance requires independent verification before research claims.

## Phase 4 benign calibration export

The runner writes `windows-1s.csv` with one row per native cycle and ingress, including epoch, window bounds, manifest identity, the original FeatureWindow values and quality flags, and the matching table and heartbeat context. Rows whose native window is inside the live observation period are labeled benign. Other rows are labeled outside_observation with unknown activity indicators. Workload endpoints and start/stop observations appear in runner.jsonl and process logs. Ordinary live Packet-In observations are per window.

`windows-5s.csv` groups five consecutive native cycles on each port and records actual elapsed time. A gap, partial group or changed epoch makes the aggregate incomplete. DP rate requires contiguous valid counter intervals. CP rate requires valid input windows and at least 99% counted time. The export carries independent valid cycle counts and CP coverage. Blank fields indicate unavailable values. The five-cycle export is an analysis view. Calibration uses native windows.

## Current field mapping and measurement coverage

| Quantity | Native and five-cycle exports | Comparison and detector evaluation |
|---|---|---|
| Ingress packets/s | `dp_rx_pps` | `dp_packet_rate` |
| Ingress bits/s | `dp_rx_bps` | `dp_bit_rate` |
| Controller-handled Packet-Ins/s | `cp_packet_in_pps` | `cp_packet_in_rate` |
| Port identity | `dpid`, `port_no` | `dpid`, `in_port` |

Native row identity is run/cycle/epoch/switch/port. The five-cycle view records first cycle and measured span. Comparison exports add scenario view, evidence type and threshold set to their identity. The Phase 5 threshold table counts joint results once per cycle. The mitigation table is keyed by run/action/source/stage and counts actual sent and received probes. Adjacent actions may show the same recovery interval in both stage views. Avoid summing those overlapping rows.

| Measurement | Status |
|---|---|
| Benign probe delivery, verified rule duration, first successful probe after removal | Measured in the paired live diagnostic. Recovery is observed from removal to the first successful post-removal probe, not a sustained service or attack recovery metric. |
| Flow-table footprint and action timing | Raw snapshots and action timestamps are available. Stage-level occupancy and dispatch/verification summaries are not yet reported. |
| Controller CPU/RSS | Periodic smoke samples and Phase 4 endpoint samples exist. Paired mitigation CPU/RSS overhead is unmeasured. |
| Research benign-flow survival, live attack detection latency, time-to-containment and post-attack service recovery | Unmeasured. The original metric definitions below specify the evidence required. |

## Reporting limitations to address before new evaluation

- Keep measured alarm durations distinct from replay timings. Replay uses the window end as decision time. Missing windows and epoch changes need consistent censoring across reports, including the network joint stream.
- Independent attack activity and its overlap need source-backed onset and stop evidence. Overlapping observation windows alone cannot establish combined ground truth.
- Flag enabled diagnostic runs with no verified action and any overlapping actions that the sequential stage evaluator cannot attribute. Preserve original reports and reproduce corrections into new outputs.

2026-11-13. Phase 2 adds a benign telemetry sample. Current exports are described above. The unified research dataset and metrics contract below remains a design. Names and types follow [INTERFACES.md](INTERFACES.md).

## Phase 2 benign export

`results/benign_telemetry.csv` is a smoke-test sample. Each row joins a controller FeatureWindow, the same switch and cycle's table sample, and the latest independent process sample at or before the end of the window. Process samples occur roughly every 0.5 s. The export keeps rows with a process sample within 0.75 s and repeats per-switch and per-process measurements across relevant port rows. Blank cells indicate unavailable values. No scenario labels appear in this CSV. The runner stores controller JSONL, process JSONL, configuration, and the Ryu log alongside each generated export.

Packet, byte, and flow deltas use switch-reported counters. DP and flow sample times are estimates from request and final-reply midpoints, with both bounds retained in the raw evidence. Packet-In timing uses controller handler observations. CPU is an interval estimate from process CPU time and monotonic elapsed time. RSS is measured in bytes, and CPU can exceed 100% when a process uses more than one logical core. The first resource sample has no CPU interval. The example uses absolute table entry counts because its switches had no verified table limit.

## Evidence, timing and serialization

Raw evidence is immutable under `results/runs/<run_id>/`: `manifest.json`, `controller.jsonl`, `runner.jsonl` and process stdout/stderr logs. The manifest holds the full RunConfig, source commit/dirty diff hash, config SHA-256, exact OS/kernel/package versions, CPU/VM allocations, topology/port map, thresholds, seed, process identities, UTC anchor and Linux boot/clock ID. Controller records contain requests/replies, features, decisions, actions and heartbeats. Runner records contain truth, probes, process samples and run status. Use the exact event envelope and typed records in INTERFACES.md. Generate dataset.csv and metrics.csv offline from these artifacts; retain invalid attempts in EXPERIMENT_LOG.md.

All durations use the same Linux monotonic clock. First/last actual successful generator sends establish onset/stop; record scheduled times separately. Request send/final-receive bounds reveal timing uncertainty. Do not subtract Windows clock values from Linux times or substitute scheduled onset for an unobserved send.

CSV is UTF-8, with a header, decimal floating values, lowercase true/false and empty cells for missing data. Structured fields use compact JSON with correct CSV quoting. No NaN/infinity or fabricated zero is allowed. The older smoke CSV encodes DPIDs as hexadecimal strings. Phase 4 and Phase 5 measurement CSVs use numeric DPIDs. Mitigation action IDs use hexadecimal cookie strings. A record whose required identity/timestamps are malformed is rejected with an audit reason. Data rows are ordered by run_id, cycle_id, dpid, port_no. Separate calibration and evaluation by whole run and fixed configuration.

## Proposed research dataset.csv (not exported by current tools)

One row per `(run_id, connection_epoch, cycle_id, dpid, port_no)` for eligible host-facing ports, including rows with unavailable measurements. Column order is the table order below; expand grouped field names left to right. All non-Optional types are required. `float?`, `int?` and `bool?` mean nullable.

| Column(s) | Type / unit | Definition |
|---|---|---|
| schema_version | string | `sdn-v1` |
| run_id, config_sha256, source_commit | string each | Manifest/provenance keys |
| purpose | enum | calibration/smoke/evaluation |
| scenario | enum | A0/A1/A2/A3 scheduled configuration; offline only |
| defense_enabled | bool | Actual treatment from ControllerConfig |
| seed, repetition | int each | Reproduction metadata |
| stage | enum | warmup/pressure/recovery/transition; nominal stage joined offline |
| timestamp_utc | UTC ISO 8601 | Human audit time for window end |
| connection_epoch, cycle_id | int each | Connection and measurement cycle identifiers |
| dpid | hex string | Switch ID |
| port_no | int | Eligible ingress |
| window_start_ns, window_end_ns | int ns each | Actual CP counting window [start,end) |
| dp_start_ns, dp_end_ns | int? ns each | Consecutive complete port-request midpoint times |
| rx_packets_delta, rx_bytes_delta | int? each | Supported monotonic ingress deltas |
| dp_rx_pps | float? packets/s | rx_packets_delta / DP elapsed seconds |
| dp_rx_bytes_per_s | float? bytes/s | rx_bytes_delta / DP elapsed seconds |
| dp_rx_bps | float? bits/s | 8 * dp_rx_bytes_per_s |
| packet_in_count | int? | Handler-observed Packet-Ins on the ingress |
| cp_packet_in_pps | float? events/s | packet_in_count / CP elapsed seconds |
| flow_start_ns, flow_end_ns | int? ns each | Comparable flow snapshot midpoints |
| active_flow_count | int? rules | Number of learned ingress rules with positive packet-count deltas. Unavailable if the rule set changed. |
| average_packets_per_flow, average_bytes_per_flow | float? packets/rule and bytes/rule | Sum of interval packet/byte deltas over active learned rules divided by the active rule count. Empty when no rule was active or the interval is invalid. |
| source_sample_count | int | Number of parseable Packet-In source MAC observations; zero remains a valid count |
| source_mac_counts | JSON array | Sorted [MAC,count] pairs; partial map flagged if capped |
| source_entropy_bits | float? bits | Shannon entropy of observed sources; missing when no observations, parse loss or cap overflow |
| dp_valid, cp_valid, flow_valid, source_valid, alignment_valid | bool each | Independent quality flags, not predictions |
| quality_flags | JSON string array | Combined measurement quality reasons |
| decision_ns | int? ns | Actual decision emission; empty if no decision record |
| dp_alarm, cp_alarm | bool? each | Post-streak/hysteresis plane predictions |
| prediction | enum | none/data/control/both/unavailable |
| should_contain | bool? | Pure decision request; not an action outcome |
| mitigation_state | enum | inactive/pending/active/observing/error/unknown, observed by window end |
| action_id | string? | Pending/current action identity if one exists |
| table_sample_ns | int? ns | TableCounters snapshot midpoint |
| table_active_count | int? entries | Switch table 0 active entries, including miss, learned and drop rules |
| table_capacity_entries, table_capacity_evidence, table_occupancy_pct | int?, string?, float? percent | Optional externally verified table-0 limit and provenance. Percentage is 100 × active entries / verified limit when both fields are available and the count is within that limit. |
| flow_sample_ns | int? ns | Timestamp of current flow inventory |
| learned_flow_count, mitigation_flow_count | int? entries each | Current switch table-0 cookie subsets; installed, not necessarily active |
| table_valid, table_flow_valid | bool each | TableSample validity; table_flow_valid maps its flow_valid |
| resource_sample_ns | int? ns | Selected independent process sample timestamp |
| resource_interval_s | float? seconds | CPU sample interval |
| controller_cpu_pct | float? percent | 100 * delta(process user+system CPU seconds) / elapsed seconds |
| controller_rss_bytes | int? bytes | Process resident set size |
| cpu_valid, rss_valid | bool each | Independent resource validity |
| gt_data_active, gt_control_active | bool? each | Verified workload activity mapped to this ingress; offline truth only |
| gt_network_data_active, gt_network_control_active | bool? each | Verified activity anywhere in topology; offline only |
| label | enum | benign/data/control/both/transition/unknown per port, independent of predictions |

Map FeatureWindow fields directly; add Decision and offline context by identity. Use TableSample from the same switch/cycle, never silently carry old counts forward. For resources choose the latest sample at or before window end, at most 1.5 * resource_interval_s old; otherwise leave fields missing. Preserve raw sample IDs/times for deduplication. Decisions emitted after window end can still label that cycle, but action state is the actual state at window end, not a backdated result. Missing decision records produce prediction=unavailable, nullable alarm/request fields and a log-loss audit entry.

Switch occupancy and process costs repeat on port rows; deduplicate by switch/sample and process/sample before aggregating. They are not additive across host rows. Store all raw request/reply bounds, including incomplete multipart replies. A snapshot timestamp is an approximation, not proof of an atomic switch view. Packet-In and port intervals can differ; max interval/alignment constraints come from TelemetryConfig.

Flow activity requires the same learned-cookie rule set, monotonic duration/counters and two complete snapshots. It measures L2 rule activity rather than five-tuple flows. Source entropy uses p_i=count_i/source_sample_count, H=-sum(p_i*log2(p_i)); no observations -> missing, one source -> zero. With source cap/parse errors the available map is partial and entropy is unavailable. Absence of these diagnostic fields does not invalidate a valid rate prediction, but their coverage is reported.

## Ground truth and preprocessing

TruthEvent is emitted by the generator/runner, not Ryu. Associate its source host with the fixed port map offline. Pressure remains labeled active while verified generation continues even when defense blocks every packet. A0 contains no attack activity; A3's warmup is benign. A3 truth requires actual DP/CP overlap, not just the scenario name.

Compare each plane prediction against truth over its supporting interval. If a transition intersects either the DP interval or CP window, set the combined row label to transition and leave affected gt booleans unknown. The per-plane score may still use an unaffected plane's valid interval. If generator state is unknown, label unknown; never infer it from prediction or receiver loss. Joint A3 scoring requires valid alignment and both supporting intervals fully within the verified overlap. Diagnostic flow intervals do not redefine the rate label.

Validate identity, times, monotonically increasing event sequences, duplicate probe IDs and supported counters. A reset starts a new baseline. Do not interpolate across gaps, convert missing rate to zero, or tune on evaluation data. Preserve per-plane usable/total windows, diagnostic availability and dropped-event counts. Missingness under overload must be discussed, not hidden by deleting difficult runs.

## Event timeline

Times below are scalar ns values stored in the raw evidence or derived with their contributing record IDs. They are not interchangeable.

| Symbol | Definition |
|---|---|
| t_on_dp, t_on_cp | First actual successful pressure send for each plane |
| t_joint_on | max(t_on_dp,t_on_cp), only if both workloads actually overlap |
| t_detect_dp, t_detect_cp | First current qualified plane alarm whose valid supporting interval is wholly after that plane's onset and before its stop |
| t_detect_joint | First evaluated cycle with both plane alarms present across any eligible ports, valid/aligned supporting intervals inside the actual overlap; emission time is the later qualifying Decision in that cycle |
| t_mitigate_sent[p] | Time the first relevant defense FlowMod is sent for target port p |
| t_barrier[p] | Matching barrier reply arrival; ordering evidence only |
| t_mitigate_verified[p] | First complete flow reply confirming the intended rule after the send; an upper-bound observation of installation |
| t_contain_start | Start of the first qualifying streak of containment measurement windows |
| t_contain | First time all evidence for confirm_windows qualifying bins is available: max(streak end, latest required evidence receipt); this conservative confirmation time is the headline containment time |
| t_off_dp, t_off_cp | Last actual pressure send; unexpected exit also recorded as failure |
| t_attack_end | Last actual stop among scheduled planes (max for A3) |
| t_recovery_start | Start of the first qualifying post-stop recovery streak |
| t_recovery | First time the post-stop streak is confirmed: max(streak end, last included probe deadline, latest required absence/liveness evidence receipt) |

Do not set t_detect_joint=max(first historical DP alert,first historical CP alert): those alerts may never coexist. Pre-onset false positives do not count as successful detection. A plane's invalid/unknown current output cannot satisfy joint detection. Mitigation dispatch and verified installation may differ on the two switches; report per-target times, not a fictional atomic network timestamp. For joint action verification, use the later required target verification only when all relevant targets are verified.

## Proposed metrics.csv and research metric definitions

Exact ordered fields are the `MetricRow` record in INTERFACES.md: schema_version, run_id, scenario, defense_enabled, seed, repetition, scope, stage, metric, value, unit, numerator, denominator, status, reason, observation_end_ns. Scope examples: `network`, `plane:data`, `plane:control`, `plane:joint`, `host:h2`, `switch:s1`. Stage is `warmup|pressure|recovery|whole_run`. Status is `ok|not_applicable|not_observed|invalid|censored`. Missing numeric values require a non-ok status/reason. Signed differences are permitted for overhead metrics even though raw resource values are nonnegative.

| Metric | Definition and denominator |
|---|---|
| episode_detection_rate | Verified detected episodes / all verified-started episodes with a known observation deadline; one DP/CP episode per scheduled plane/run and one joint episode for A3. Success requires t_detect before that episode's actual stop. No detection is a miss. Unknown detection outcomes remain in the denominator for this conservative lower-bound rate and are separately counted. Each run supplies numerator 0 or 1 and denominator 1; aggregate counts by scenario/treatment/plane. Unknown onset/deadline is invalid and reported separately. |
| window_detection_rate | TP/(TP+FN), equivalent to recall, on valid nontransition attack windows for each plane; report eligible and excluded window counts. Joint recall uses aligned concurrent plane truth/predictions. This conditional rate is secondary to episode detection and cannot conceal low coverage. |
| false_positive_rate | FP/(FP+TN) on valid benign windows, separately by plane and network-any-alarm. Network windows use each cycle once; do not multiply the global result by port count. For a plane, a positive prediction while that plane is absent is a false positive even if the other plane is active. Report A0 steady-state as primary, other stages separately. |
| benign_flow_survival_rate | Benign streams meeting delivery criterion / all predeclared benign streams in a stage. Each of h1/h2/h3 has one fixed stream. Survival requires >= survival_ratio (default 0.95) of scheduled probes uniquely received within probe_deadline_s (default 1 s) of scheduled send time. Report per host and aggregate. |
| benign_probe_delivery_ratio | Unique timely received probes / scheduled probes; late/duplicate probes do not count twice. Report scheduled, actually sent and received counts, including missed sends. Planned streams are never removed because they failed. |
| detection_latency_s | (t_detect_plane-t_on_plane)/1e9; joint uses t_detect_joint-t_joint_on. Never detected is censored at the actual observation deadline, not zero. |
| action_dispatch_delay_s | (t_mitigate_sent-t_detect_relevant)/1e9, per target; no action in disabled mode is not applicable. |
| action_verification_latency_s | (t_mitigate_verified-t_mitigate_sent)/1e9; report barrier delay separately as action_barrier_latency_s. Missing verification is failure/censoring, not successful installation. |
| time_to_containment_s | (t_contain-t_on)/1e9 for each plane; joint uses t_joint_on and requires both outcomes in the same confirmation streak. Uses actual confirmation time, not backdated streak start. |
| detection_to_containment_s | (t_contain-t_detect)/1e9 only if both times are observed and ordered; otherwise explain non-applicability rather than invent a negative response time. |
| recovery_time_s | (t_recovery-t_attack_end)/1e9. All required benign streams must meet the criterion and all mitigation rules must be verified absent for the recovery streak. |
| controller_cpu_mean_pct, controller_cpu_peak_pct | Valid process CPU samples in the stage, with interval-weighted mean and sampled peak; 100% is one logical core and multi-core use may exceed 100%. First CPU sample is unavailable. |
| controller_rss_mean_bytes, controller_rss_peak_bytes | Valid process RSS time-weighted mean and sampled peak. Do not substitute virtual memory or whole-VM memory. |
| controller_cpu_overhead_pp | Paired enabled mean CPU minus disabled mean CPU in percentage points, same scenario/seed/stage/config except defense toggle. |
| controller_rss_overhead_bytes | Paired enabled mean RSS minus disabled mean RSS. Optional relative percentage only if baseline > 0; report baseline alongside it. |
| flow_table_occupancy_mean, flow_table_occupancy_peak | Time-weighted mean and sampled peak of table_active_count per switch. Include table-miss, learned and defense entries; report learned/mitigation subsets separately. Absolute entries only, no assumed maximum or occupancy percentage. |
| telemetry_coverage, decision_coverage, source_entropy_coverage, active_flow_coverage, resource_coverage | Usable units / expected units for the named scope/stage; expected counts derive from the frozen schedule and observed run duration. Record gaps rather than counting repeated stale samples. |

For mean occupancy/RSS, integrate only consecutive valid observations separated by <= 1.5 times their nominal sampling interval, clipped to the stage; otherwise that time is uncovered. CPU averages weight each valid CPU interval by its overlap with the stage. Peaks are sampled peaks, not guaranteed instantaneous maxima. Report covered seconds and full stage seconds. Paired overhead rows use the enabled run_id and `scope=pair:<disabled_run_id>`; the reason records both config hashes. Do not pair changed workload settings or different resource allocations. These costs measure incremental defense over an equally instrumented baseline, not instrumentation-free overhead.

## Containment evidence

Use measurement_window_s bins in the common clock domain. DP success means pressure payload received by h4:9001, converted to bits/s, <= containment_dp_bps. This is distinct from port RX bit rate and includes only tagged DP payload. CP success means handler-observed Packet-In rate at the generating ingress <= containment_cp_pps. A3 requires both for the same confirm_windows consecutive bins. At every bin, each scheduled generator must have actually offered at least offered_load_min_ratio of its configured load, with progress evidence through the end of the streak. A generator stopping or under-running does not prove containment.

Require controller process identity/aliveness, fresh Ryu heartbeats, valid timely statistics and no critical evidence loss throughout the streak; otherwise CP quietness is indeterminate. For defense-enabled attribution also require verified relevant drop rules and increasing rule packet counters while pressure remains offered. Keep physical pressure-reduction time and attribution evidence distinguishable: if observed reduction has no verified mitigation cause, do not report it as successful defense containment. In disabled runs report observed physical containment by the same rate/liveness criteria, explicitly without defense attribution; if none occurs, censor at pressure end. Keep benign survival as a separate cost, even if containment succeeds by dropping legitimate traffic.

Counter samples and bins are approximate: allocate rate measurements only to bins with valid overlapping support and record the alignment uncertainty; require complete-bin coverage for confirmation. Never treat a missing bin as low traffic. Table/flow verification uses complete replies and action cookies; FlowMod/barrier timestamps alone are insufficient.

## Recovery, failure and censoring

Only complete bins after t_attack_end qualify for recovery. Every benign stream must meet its survival_ratio using scheduled probes whose deadlines have elapsed, the controller must be responsive, and complete flow replies/removal events must establish that all project mitigation rules are absent. Use confirm_windows consecutive qualifying bins and record both start and actual confirmation time. Confirmation cannot be timestamped before the last evaluated probe deadline or required evidence receipt; retain this additional observation delay. Disabled runs may recover on service criteria with verified empty mitigation set. In A0 attack detection/containment/recovery latencies are not applicable; separately record any false-positive action lifecycle.

A predeclared probe sender that misses sends contributes loss, not a smaller denominator. If tooling cannot establish its schedule or logs, mark the metric invalid and retain the failed run. Controller overload/exit or failure to detect/contain is an experimental outcome, never a reason to silently discard a treatment. Infrastructure/setup failure and absent ground truth are distinguished from defense failure. Report all attempts, completed/failed counts, missingness and conservative detection bounds.

Unobserved latency gets an empty value, status=censored and the last valid observation bound. Unknown onset makes latency invalid. Never substitute zero, the timeout itself or infinity. Summaries must show successful and censored counts; a mean over successes alone is labeled conditional. No confidence claim, numerical improvement or plot is reported until actual runs supply evidence.

## Decision evidence contract - 2026-11-14

The legacy Phase 2 CSV remains historical. Current raw controller evidence includes `kind=decision` with data=UnifiedDecision as defined in INTERFACES.md, one event per cycle. Its nested port decisions carry connection_epoch, dp_high and cp_high in addition to the existing alarm/prediction fields. The common event envelope supplies run_id and clock_id. JointEvidence retains the exact DP/CP target identities and intersection bounds; supporting intervals remain in the keyed FeatureWindow records. MitigationEvent gains connection_epoch so acknowledgments cannot be matched across reconnects.

The proposed network decision's joint_alarm, rather than an arbitrary conjunction of retained historical alarms, defines online joint prediction. For offline t_detect_joint use UnifiedDecision.decision_ns from the first qualifying cycle whose complete supporting intervals lie within verified workload overlap. joint_alarm=None is unknown and contributes to missingness, not a negative observation. A per-port prediction=both alone does not prove a joint episode. Add decision-only quality reasons joint_unconfirmed and joint_misaligned (for failed temporal alignment) without changing telemetry quality flag meanings.

The proposed research dataset would append nullable dp_high and cp_high to port records, joins by run/cycle/epoch/port, and retains every telemetry row even when no resource sample can be joined. Network decisions remain one raw record per cycle and are scored once, not repeated for each port. Freeze the final exported column order and version in the implementation phase before producing new evaluation CSVs; do not silently reinterpret the existing smoke CSV. All metric formulas and censoring rules above remain applicable.

## Phase 3 evidence implementation

The controller emits the batch decision and action records described above. Exact-cookie verification request and reply records retain epoch, cookie, XID and reply fragment counts. Raw statistics fragments report row_count and omitted_rows. A fragment cap limits stored rows while the original Phase 2 collector still processes measurements under its own cap.

controller-evidence-status.json records next_event_seq, written_events, lost_events, omitted_reply_rows, writer_failed and complete. Require a present, consistent final status for a claim of complete controller evidence. The benign verifier retains all feature rows and leaves missing resource joins empty. Its legacy_instrumentation column distinguishes the old diagnostic mode from the Phase 3 defense_enabled configuration. The committed Phase 2 smoke artifact keeps its historical format. Full experiment exports and metrics remain planned.

## Evidence acceptance after Phase 3 hardening

The benign harness accepts controller evidence only after a clean controller exit, a status with exact field types and zero losses or omitted reply rows, and a complete JSONL stream for the expected run. Event sequences must start at zero and be contiguous. Actual record counts must match both status counters. Raw statistics fragments and heartbeat loss fields must agree with the final status. Validation finishes before resource or CSV export. Keep failed artifacts for diagnosis and exclude them from accepted measurements. Recovery events use kind=mitigation_recovery and carry the switch, current epoch, attempt, XID and outcome.
