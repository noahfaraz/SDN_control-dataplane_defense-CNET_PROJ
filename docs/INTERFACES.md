# Exact interface contract - design v1

## Dashboard adapter — 2026-11-25

`python -B -m lab.dashboard [--autostart] [--port 8088] [--output-root /tmp/sdn-dashboard-runs]` serves only loopback. `--view-only` previews the UI without lab controls. `RunManager.start(enabled: bool) -> str` starts the fixed benign worker and returns its run ID; `stop() -> None` requests one SIGTERM; `snapshot(run_id=None) -> dict` projects live/current-session evidence; `close() -> None` keeps supervision until runner cleanup finishes. Invalid string flags and concurrent starts are rejected.

`Tail.read() -> list` emits only newly appended complete UTF-8 lines. `LiveView.poll() -> None` updates a bounded visualization; `snapshot(enabled, running) -> dict` exposes port measurements, holds, aligned-cycle aggregate rates, recent events, plots and probe counters. Missing/invalid rates are nullable. Reconnect epochs invalidate earlier features. No labels or predictions are constructed from probe origins.

HTTP: `GET /api/state[?run=RUN_ID]`; `POST /api/start` with exactly `{"defense_enabled": bool}`; `POST /api/stop` with `{}`. POST requires a valid loopback Host, same-local-origin Origin and per-server `X-SDN-Token`. Static paths are fixed. State lifecycle: starting, running, stopping, finalizing, complete, stopped, failed. Accepted result requires clean process exit, complete manifest and strict existing evidence/cost validation. Full usage is in [DASHBOARD.md](DASHBOARD.md). The approved `UnifiedDefense.evaluate(batch, now_ns)` interface is unchanged.

Phase 4 adds a benign CLI at `python -m lab.experiment DIRECTORY --scenario {A0,A1} --seed SEED`. The directory must be fresh. The runner uses mitigation disabled and accepts an optional JSON object of exactly six thresholds for shadow decisions. Offline calibration accepts distinct complete fit/check directories through `python -m lab.calibrate --fit DIR ... --check DIR ... --output FILE`. The existing Phase 3 detector API and Ryu evidence format apply.

Current implemented interfaces are listed below. Earlier design-only records are explicitly marked. The lab uses Python 3.8 and nullable measurements.

## Ownership and conventions

Records/configs are frozen dataclasses unless described as stateful classes. Field lists below are in constructor order; all fields are required unless a default is stated. `Optional[T]` permits `None` but does not imply a default. All integers used for counters, identifiers and nanoseconds are nonnegative. Floating rates must be finite and nonnegative. Reject unknown config keys, duplicate ports, invalid enums and incompatible versions.

Aliases: `PortKey = Tuple[int, int]` for DPID/port; `SourceCount = Tuple[str, int]` for normalized lowercase MAC/count; `QualityFlags = Tuple[str, ...]`. Enum-valued strings are validated against the sets here. Datapath IDs are integers in controller evidence and Phase 4/5 CSVs. The Phase 2 smoke CSV renders them in hexadecimal. Cookies are unsigned 64-bit integers in memory, 16-digit hex in evidence. `*_ns` is Linux `time.monotonic_ns()`; all participants must share the same Linux boot/clock domain. The manifest stores `clock_id` (Linux boot ID), UTC/monotonic anchor and process identities. UTC is for display, not elapsed subtraction.

The import direction is `ryu_app -> telemetry, defense`, `defense -> telemetry.FeatureWindow`, `experiment -> config/record types, topology`. Telemetry and defense import no Ryu or lab modules. Config loading must not instantiate Ryu or Mininet. `ryu_app.py` converts Ryu events to telemetry and delegates mitigation actions to `mitigation.py`.

## Configuration classes

### telemetry.py: TelemetryConfig

| Field | Type | Default / constraint |
|---|---|---|
| poll_interval_s | float | 1.0; positive |
| reply_timeout_s | float | 0.8; positive and less than poll interval |
| max_interval_s | float | 1.5; interval above this is invalid |
| max_alignment_skew_s | float | 0.8; bound differences between DP and CP start/end times |
| source_mac_cap | int | 4096 distinct sources per port/cycle; above cap entropy invalid |
| max_flow_rows | int | 100000 per switch/cycle; above cap invalidate flow sample |

### defense.py: ThresholdConfig

| Field | Type | Default / constraint |
|---|---|---|
| dp_high_pps, dp_low_pps | float each | Required calibrated packet/s values; 0 <= low < high |
| dp_high_bps, dp_low_bps | float each | Required calibrated bit/s values; 0 <= low < high |
| cp_high_pps, cp_low_pps | float each | Required calibrated Packet-In/s values; 0 <= low < high |
| trigger_windows | int | 2; positive |
| clear_windows | int | 3; positive |
| joint_min_overlap_s | float | 0.5; positive and at most the polling interval |

Thresholds have no inferred defaults. The two candidate threshold sets remain provisional. Descriptive entropy, flow, CPU and memory features do not enter the v1 threshold expression.

### ryu_app.py: MitigationConfig and ControllerConfig

| Class | Fields in constructor order |
|---|---|
| MitigationConfig | `hard_timeout_s: int = 5`; `observation_s: float = 3.0`; `verify_timeout_s: float = 2.0` |
| ControllerConfig | `schema_version`, `defense_enabled`, `eligible_ports`, `telemetry`, `thresholds=None`, `mitigation=None`, `learning_idle_timeout_s=10`, `learning_hard_timeout_s=30`, `log_queue_capacity=10000`, `table_capacities=()`, `mac_capacity_per_switch=4096`, `raw_reply_rows_per_part=256`, `log_queue_bytes=8388608`, `legacy_instrumentation=False` |
| TableCapacity | `dpid: int`, `max_entries: int`, `evidence: str` |

Phase 2 requires `reply_timeout_s < poll_interval_s <= max_interval_s`. TableCapacity describes an independently verified effective limit for table 0 in the named switch. The operator supplies the evidence. No denominator is inferred from OpenFlow. `legacy_instrumentation` selects the old diagnostic event. `defense_enabled` controls live mitigation writes. Supplying thresholds and mitigation settings without enabling defense gives shadow decisions.

`schema_version` must be `sdn-v1`. Eligibility is exactly `(1,1),(1,2),(2,1),(2,2)` for this topology. Hard timeout is 1..60 s; `0 < verify_timeout_s < hard_timeout_s`; observation duration >= `trigger_windows * poll_interval_s`; learning hard timeout >= learning idle timeout > 0. No label, scenario, host role or scheduled stage is allowed anywhere in ControllerConfig.

Protocol constants, not tuning parameters: OpenFlow version 0x04, table 0, table-miss priority 0, learned priority 10, mitigation priority 100. Cookie prefixes: miss `0xA000000000000000`, learned `0xA100000000000000`, mitigation `0xD100000000000000`, prefix mask `0xFFFF000000000000`. Increment the low 48 bits for each newly installed learned/mitigation rule, never reusing within a controller lifetime; abort on overflow. Use exact cookie match for single-rule verification/deletion, not a broad prefix deletion during a run.

### Topology and runner

`lab.topology.build_topology()` returns the fixed unshaped `SmokeTopology`. `lab.experiment.run(directory, scenario, seed, thresholds=None)` accepts live benign A0, A1 and A2. Its manifest records calibration purpose and complete/incomplete status. A3 is a same-run overlap view in the offline comparison. There is no configurable live attack matrix.


## telemetry.py records

| Record | Exact typed fields in constructor order |
|---|---|
| RequestToken | `connection_epoch: int`, `dpid: int`, `xid: int`, `kind: str`, `cycle_id: int`, `sent_ns: int` |
| PortCounters | `port_no: int`, `rx_packets: Optional[int]`, `rx_bytes: Optional[int]`, `tx_packets: Optional[int]`, `tx_bytes: Optional[int]`, `duration_ns: Optional[int]` |
| FlowCounters | `table_id: int`, `cookie: int`, `priority: int`, `in_port: Optional[int]`, `eth_src: Optional[str]`, `eth_dst: Optional[str]`, `packet_count: Optional[int]`, `byte_count: Optional[int]`, `duration_ns: Optional[int]` |
| TableCounters | `table_id: int`, `active_count: Optional[int]` |
| FeatureWindow | `cycle_id: int`, `connection_epoch: int`, `dpid: int`, `port_no: int`, `window_start_ns: int`, `window_end_ns: int`, `dp_start_ns: Optional[int]`, `dp_end_ns: Optional[int]`, `rx_packets_delta: Optional[int]`, `rx_bytes_delta: Optional[int]`, `dp_rx_pps: Optional[float]`, `dp_rx_bytes_per_s: Optional[float]`, `dp_rx_bps: Optional[float]`, `packet_in_count: Optional[int]`, `cp_packet_in_pps: Optional[float]`, `flow_start_ns: Optional[int]`, `flow_end_ns: Optional[int]`, `active_flow_count: Optional[int]`, `source_sample_count: int`, `source_mac_counts: Tuple[SourceCount, ...]`, `source_entropy_bits: Optional[float]`, `dp_valid: bool`, `cp_valid: bool`, `flow_valid: bool`, `source_valid: bool`, `alignment_valid: bool`, `quality_flags: QualityFlags` |
| TableSample | `cycle_id: int`, `connection_epoch: int`, `dpid: int`, `table_id: int`, `sample_ns: Optional[int]`, `table_active_count: Optional[int]`, `flow_sample_ns: Optional[int]`, `learned_flow_count: Optional[int]`, `mitigation_flow_count: Optional[int]`, `table_valid: bool`, `flow_valid: bool`, `quality_flags: QualityFlags` |
| TelemetryBatch | `cycle_id: int`, `window_start_ns: int`, `window_end_ns: int`, `ports: Tuple[FeatureWindow, ...]`, `tables: Tuple[TableSample, ...]` |

Phase 2 appends `average_packets_per_flow: Optional[float]` and `average_bytes_per_flow: Optional[float]` to FeatureWindow. Each numerator is the sum of counter deltas for active learned ingress rules, divided by their count. Zero active rules leave both averages unknown. TableSample.sample_ns is Optional[int] and is empty when no complete table reply exists. The emitted table sample also includes `table_capacity_entries`, `table_capacity_evidence` and `table_occupancy_pct`.

Request kind is `port|flow|table`. Reject requests from an old connection even if DPID/XID repeat. Flow/port duration regression detects resets. Comparable deltas require a supported counter and duration in successive complete samples. Only table 0 is summarized. Table statistics reply rows are retained as raw evidence. Port TX counters are supporting evidence. A complete empty flow inventory can yield active_flow_count=0.

Quality flag vocabulary: `first_sample`, `counter_reset`, `unsupported_counter`, `missing_reply`, `reply_timeout`, `multipart_incomplete`, `stale_reply`, `interval_invalid`, `misaligned`, `disconnected`, `flow_set_changed`, `source_empty`, `source_cap`, `flow_cap`, `parse_error`, `log_loss`. Multiple flags are permitted; an empty tuple means no known issue. A valid plane remains usable when a different plane/diagnostic is invalid. `alignment_valid=false` prevents joint-plane claims, not an otherwise valid individual-plane decision.

## telemetry.py methods

| Class/function | Exact signature | Semantics |
|---|---|---|
| TelemetryCollector | `__init__(self, config: TelemetryConfig, eligible_ports: Tuple[PortKey, ...]) -> None` | Stateful counter/request collector; no side effects outside memory |
| | `begin_cycle(self, cycle_id: int, start_ns: int) -> None` | Open one counting cycle; strictly increasing IDs |
| | `register_request(self, token: RequestToken) -> None` | Before send; at most one request per kind/switch/cycle |
| | `record_packet_in(self, dpid: int, in_port: int, observed_ns: int, src_mac: Optional[str]) -> None` | Count once before forwarding; malformed source counts toward Packet-In rate but not source distribution |
| | `record_port_stats(self, token: RequestToken, received_ns: int, rows: Sequence[PortCounters], more: bool) -> None` | Assemble complete correlated reply |
| | `record_flow_stats(self, token: RequestToken, received_ns: int, rows: Sequence[FlowCounters], more: bool) -> None` | Bounded flow assembly; same completion rules |
| | `record_table_stats(self, token: RequestToken, received_ns: int, rows: Sequence[TableCounters], more: bool) -> None` | Table reply assembly |
| | `finish_cycle(self, cycle_id: int, end_ns: int) -> TelemetryBatch` | Close once; expire requests and emit quality-aware records; late replies cannot revise the batch |
| | `reset_datapath(self, dpid: int, connection_epoch: int) -> None` | Clear baseline/pending state on disconnect/reconnect |

Ryu sends all three requests after a delay of min(poll_interval_s / 2, poll_interval_s - reply_timeout_s) within each cycle. The delay brings counter sampling closer to the end of the Packet-In window while allowing time for replies. It closes the cycle at the next nominal tick using actual time. The CP interval is [window_start_ns, window_end_ns). DP and flow endpoints are consecutive complete request midpoints. Counter intervals over max_interval_s are invalid. Alignment requires DP start/end each within max_alignment_skew_s of the corresponding CP boundary. Missing baselines remain missing. The finished batch is immutable and cannot consume counters twice.

## defense.py records and methods

Design reviewed 2026-11-14, Asia/Karachi, and approved by the user for Phase 3. The batch API below is implemented. Operational verification is recorded in TEST_PLAN.md.

### One unified decision boundary

The controller passes one complete immutable TelemetryBatch to the detector per cycle. The detector consumes both planes for all four eligible ports, computes per-port alarms, then produces one network decision and a deduplicated target list. Table samples travel in the same batch but are diagnostic only. CPU/RSS remain independently measured costs, not detector inputs. No scenario, labels, scheduled onset, host role, defense toggle or action outcome is accepted by evaluate.

Exact frozen records (required fields, in constructor order):

| Record | Fields |
|---|---|
| Decision | `cycle_id: int`, `connection_epoch: int`, `dpid: int`, `port_no: int`, `decision_ns: int`, `dp_high: Optional[bool]`, `cp_high: Optional[bool]`, `dp_alarm: Optional[bool]`, `cp_alarm: Optional[bool]`, `prediction: str`, `should_contain: bool`, `quality_flags: QualityFlags` |
| JointEvidence | `dp_port: PortKey`, `cp_port: PortKey`, `overlap_start_ns: int`, `overlap_end_ns: int` |
| UnifiedDecision | `cycle_id: int`, `decision_ns: int`, `ports: Tuple[Decision, ...]`, `dp_alarm: Optional[bool]`, `cp_alarm: Optional[bool]`, `joint_alarm: Optional[bool]`, `prediction: str`, `joint_evidence: Tuple[JointEvidence, ...]`, `containment_ports: Tuple[PortKey, ...]`, `quality_flags: QualityFlags` |

| Class | Exact signature | Contract |
|---|---|---|
| UnifiedDefense | `__init__(self, config: ThresholdConfig, telemetry_config: TelemetryConfig, eligible_ports: Tuple[PortKey, ...]) -> None` | Stateful, deterministic, no I/O; validate fixed port set and timing configuration |
| | `evaluate(self, batch: TelemetryBatch, now_ns: int) -> UnifiedDecision` | Exactly once per complete cycle; now >= batch.window_end_ns |
| | `reset_port(self, dpid: int, port_no: int) -> None` | Reset only this port's streaks/latches after verified action absence or connection reset; do not reset global cycle ordering |

Reject malformed batch identity, duplicate/missing configured port records, mismatched cycle/window bounds, nonfinite/negative valid rates, and duplicate/out-of-order evaluation before mutating any detector state. Disconnected ports must appear as invalid records, not disappear. A skipped cycle resets consecutive streaks. New connection epochs clear that port's latches and streaks; reject epoch regression. Replaying the same input stream and configuration from a fresh instance yields identical outputs.

Per-port prediction retains `none|data|control|both|unavailable`: true/true -> both, one true -> that plane even if the other is unknown, false/false -> none, otherwise unavailable. Per-port both describes local alarm state, not an independently established joint episode. `should_contain` is true when at least one current valid plane alarm is true. Action eligibility is checked separately by Ryu.

For each network plane, aggregate true if any port is true, false only if every eligible port is false, otherwise unknown. Network prediction is both only when joint_alarm is true; when both aggregated plane alarms are true but no qualifying joint evidence exists, prediction is unavailable with `joint_unconfirmed`. With exactly one true plane use data/control; all false gives none; remaining cases unavailable. Emit plane alarms separately so unavailable does not hide confirmed individual pressure.

### Thresholds and false-positive control

Keep the six required ThresholdConfig rate values and trigger_windows=2, clear_windows=3 already specified. No numerical traffic threshold is validated yet. For each port:

- DP high: dp_rx_pps >= dp_high_pps OR dp_rx_bps >= dp_high_bps. DP low: both rates <= their corresponding low values.
- CP high: cp_packet_in_pps >= cp_high_pps. CP low: cp_packet_in_pps <= cp_low_pps.
- Two consecutive valid high windows set the corresponding latch. Three consecutive valid low windows clear it. At startup each latch is false. An intermediate window preserves the latch but resets both streaks. A high window resets the low streak and a low window resets the high streak.
- Invalid plane data resets both streaks, retains its internal latch and emits None for that plane's high/alarm. It never counts as low. A valid other plane can still trigger. Reconnect requires new baselines. No startup exemption based on experiment stage.

Calibrate using separate representative benign runs, including ARP/learning, bursts, rule expiry and reconnects. Select and record high thresholds above the sustained benign envelope with an explicit margin, then check sensitivity on separate bounded calibration conditions. Choose low thresholds below high but above normal baseline. Record exact values, units, run IDs, sample coverage and rationale; freeze before evaluation. If benign and pressure distributions overlap, report that limitation rather than tuning on evaluation runs. The 44-row smoke CSV is insufficient calibration. No default 1000 pps or arbitrary CPU percentage is justified by current evidence.

Active flow count, average packets/bytes per active rule, sampled entropy, absolute occupancy, CPU and RSS remain explanatory features. They cannot independently nominate a port to drop. DP/CP are physically coupled: an A2 condition may legitimately exceed the DP threshold; quantify this rather than force scenario-specific classifications.

### Timing and simultaneous evidence

Proposed evaluation settings retain nominal 1.0 s polling, 0.8 s reply timeout, 1.5 s maximum valid interval and 0.8 s endpoint alignment tolerance. The actual Phase 2 smoke harness uses 0.5/0.25/0.9/0.4 s respectively; its success does not validate the proposed evaluation settings. These are nonoverlapping CP counting windows, not a rolling average. Use actual DP counter intervals and CP elapsed time. Two qualifying windows represent roughly two seconds of evidence at nominal timing, not a guaranteed detection latency.

ThresholdConfig defines `joint_min_overlap_s: float = 0.5` after clear_windows. Require a finite positive value <= poll_interval_s. A port pair (possibly the same port) qualifies only when its current DP high and latched DP alarm are true, the other port's current CP high and latched CP alarm are true, both records have alignment_valid=true, and the intersection of the DP supporting interval and CP counting interval is at least joint_min_overlap_s. Both records must belong to this cycle. Save every qualifying pair in sorted JointEvidence order. Midpoint-based overlap is approximate evidence, not proof of packet-level simultaneity; raw request/reply timing bounds must remain available.

joint_alarm=true iff at least one such pair exists. It is false if either aggregate plane alarm is definitely false. Otherwise it is unknown when no qualifying pair exists (including hysteresis-only latches, alignment failures or invalid inputs). This deliberately conservative definition prevents historical latches alone from establishing A3. Offline joint scoring additionally requires both complete supporting intervals inside independently verified workload overlap. Never derive ground truth from this output.

containment_ports is the sorted union of ports with should_contain=true, regardless of whether joint detection was established. Act on confirmed single-plane pressure promptly; do not wait for both planes. All targets use the same bounded action. Stable (dpid, port_no) order avoids arbitrary scheduling; there is no CPU-driven global block or per-packet response.

### Coordinated response and recovery

ControllerConfig accepts `thresholds: Optional[ThresholdConfig] = None` and `mitigation: Optional[MitigationConfig] = None` after telemetry. Supply both to run Phase 3, including shadow mode. The pair may be omitted for telemetry-only mode with defense_enabled=false. The Phase 2 harness uses legacy_instrumentation=true for its old diagnostic flag. Phase 3 defense_enabled gates OpenFlow response writes. Shadow decisions use the same detector and receive no action-triggered resets.

Ryu action entry: `_apply_mitigation(self, decision: Decision, now_ns: int) -> Optional[str]`. It validates the current datapath object/connection epoch, configured host port, current decision, enabled flag and action lifecycle. Return an action ID only on dispatch. Use a dedicated FlowMod path: the existing add_flow hook rewrites all nonzero priorities to learned priority 10 and MUST NOT install mitigation.

Priority is 100 for containment, 10 for learned forwarding, 0 for table miss. Install exactly one rule per selected ingress: table 0, in_port match only, empty instructions (drop), idle_timeout=0, hard_timeout=5 s, OFP_NO_BUFFER and OFPFF_SEND_FLOW_REM; allocate the existing reserved mitigation cookie prefix plus a unique low-48-bit sequence. Never delete ordinary learned rules, block inter-switch ports, or suppress table miss globally. Do not refresh a pending/active drop in response to each alarm. Maximum concurrent rules is four, one per eligible port. Cross-switch actions are coordinated but not atomic.

Log action ID, connection epoch, cookie, request XIDs and event timestamps. Extend the planned MitigationEvent by adding `connection_epoch: int` after dpid. Correlate FlowMod errors and barrier replies in that epoch. Send a barrier after dispatch; verification requires a subsequent fresh complete flow reply with exact cookie, table, match, priority, instructions and configured timeouts. Barrier acknowledgment is ordering evidence only. verify_timeout_s=2.0 expiration records failure, not success or proof of absence. No automatic retry flood; uncertain installation blocks another action until fresh absence is verified. Protocol field meanings follow the [Ryu OpenFlow 1.3 reference](https://ryu.readthedocs.io/en/latest/ofproto_v1_3_ref.html).

Action lifecycle remains inactive -> pending -> active -> observing -> inactive, with error/unknown states. A separate forwarding hold suppresses controller forwarding and learning on a selected ingress from dispatch through confirmed removal or absence. Packet-Ins remain counted. A verified, same-epoch action can be cleared by a matching FlowRemoved outside reconciliation. During reconciliation, a current-epoch FlowRemoved for an inventoried survivor is recorded as a hint. Release requires a fresh confirmed inventory. Quiet Packet-Ins and expiration of a local timer cannot establish removal. The forwarding hold is used only in enabled mode.

After confirmed absence, reset only that port and observe >= observation_s=3.0 s without another drop. Only feature intervals wholly after absence may contribute to renewed action streaks. Any invalid window breaks the streak; elapsed wall time alone cannot establish recovery. A fresh confirmed alarm may cause another bounded action after the observation gate. This allows periodic exposure during persistent pressure and must be measured. Clearing a detector alarm, removing a rule, source cessation and service recovery are distinct events.

### Benign preservation and operational evidence

Unflagged host ports retain ordinary forwarding, although shared congestion can still harm them. Port-wide containment blocks all traffic on a flagged port, including benign streams and ARP. It cannot claim selective benign preservation on that host. Measure all three predeclared benign streams, including those sharing the affected ingress, and report per-host loss and aggregate survival. Do not whitelist known attack/benign host identities or packet tags in the detector. Finer-grained actions require later evidence/design approval.

Use DATASET_SCHEMA.md definitions for episode recall, window recall, false-positive rate, benign survival, latency, containment and recovery. Detection is the emitted decision timestamp; rule verification is not containment. Record onset, joint onset, detection, action send, barrier, verification, removal, actual source stop and confirmed service recovery separately. Confirm containment only with continuing offered-load evidence, valid controller liveness/statistics, verified action and observed pressure reduction for three complete measurement windows. Ingress RX may stay high despite successful drops. Confirm service recovery after actual source stop using benign probe deadlines, fresh rule-absence/liveness evidence and three qualifying windows.

Deduplicate occupancy per switch/sample and resource costs per process/sample. Report absolute entries unless independently verified capacity exists; measure controller CPU as percent of one core and RSS bytes externally. Report matched enabled-minus-disabled overhead, missingness, logging loss, action failures, censoring and observation coverage. Keep raw snapshots, thresholds/config hashes, source revision, event order and connection epochs. Test coverage and operational measurements are tracked in TEST_PLAN.md.

### Existing implementation weaknesses found in source review

| Finding | Evidence / implication | Required treatment before evaluation |
|---|---|---|
| No detector or action machinery | _process_batch emits features; defense_enabled adds only a diagnostic | Implement only after approval; current on/off tests establish instrumentation, not defense efficacy |
| Unbounded learning map | Inherited mac_to_port retains learned source MACs until reconnect, independent of source_mac_cap | Bound/age learning state consistently in both modes, record evictions and test forwarding implications; telemetry's cap does not cap controller memory |
| Handler-time CP observation | Packet-Ins are counted on handler execution, not switch creation; inter-switch/missing-port events only appear in global totals | Report processed-event rate and blind spots; use external liveness and gaps; do not treat low rate during overload as benign or contained |
| Flow statistics cost and missingness | Full table polled; active deltas require identical learned-cookie sets | Keep flow-derived values diagnostic; quantify churn gaps and polling overhead |
| Raw reply logging defeats a simple row cap | _reply normalizes/emits full reply bodies even when collector rejects flow_cap; queue is bounded by record count, not bytes | Bound raw evidence payloads, preserve loss/cap metadata, test peak memory; 100000 flow rows is not a proven safe bound |
| Evidence is not fully durable | close kills writer without draining; writer failure returns; log_loss_count is heartbeat-level, not propagated into FeatureWindow | Flush/drain with a bounded shutdown, surface persistent logger failure and offline integrity status; do not fabricate complete evidence |
| Potential CP boundary omissions | finish_cycle clears counting before the next begin_cycle; any events outside an open cycle are excluded from per-port counts; occurrence under scheduling has not been measured | Track excluded events and coverage; preserve global totals; do not imply exact equality to summed port counts |
| Alignment is approximate | Counter times use send/reply midpoints; local alignment alone cannot establish cross-port overlap | Apply the explicit pairwise interval test above and retain timing uncertainty |
| Smoke export selects rows | verify_and_export skips feature rows lacking a resource sample in the preceding 750 ms | Future research export must retain all feature rows with nullable resources and explicit missingness |
| Malformed input handling is partial | Packet-In path checks length/source/in_port, then delegates parsing to upstream | Test truncated/non-Ethernet payloads and record failures before claiming robust operation |
| Response would bypass existing learning assumptions | add_flow rewrites priority; queued Packet-Out can forward during a switch drop | Dedicated response method and active-port forwarding gate; fixture/live benign regression tests |
| Source identity and collateral are unresolved by rates | Packet-In entropy is sampled/spoofable; in_port drops are coarse | No attribution or selective-preservation claims; measure collateral directly |

This table records the pre-implementation review. See the Phase 3 implementation notes below for changes and remaining limits.

## ryu_app.py records, entry points and events

`MitigationEvent(action_id: str, cycle_id: int, dpid: int, connection_epoch: int, port_no: int, event_ns: int, cookie: int, flowmod_xid: Optional[int], barrier_xid: Optional[int], status: str, detail: str)`.

Status is `sent|barrier_ack|verified|removed|absent|error|timeout|disconnected`. `removed` requires a matching FlowRemoved event and includes its reason; `absent` requires a complete fresh flow reply. Scheduled expiry alone produces neither. `Heartbeat(event_ns: int, last_cycle_id: int, connected_dpids: Tuple[int, ...], log_loss_count: int)` supports external liveness checks. Action state is `inactive|pending|active|observing|error|unknown`, separate from event status and detector prediction.

`UnifiedSecuritySwitch13` subclasses `ryu.app.simple_switch_13.SimpleSwitch13`; `OFP_VERSIONS` contains only `ofproto_v1_3.OFP_VERSION`. `load_controller_config(path: str) -> ControllerConfig` loads a JSON projection identified by `SDN_CONTROLLER_CONFIG`; reject forbidden metadata/unknown keys. Logging metadata comes separately from `SDN_RUN_ID` and `SDN_OUTPUT_DIR`, never through detector config. Require both and refuse an existing controller log to avoid accidental overwrite.

| Method | Exact signature |
|---|---|
| Constructor | `__init__(self, *args: Any, **kwargs: Any) -> None` |
| Learning hook | `add_flow(self, datapath: Datapath, priority: int, match: OFPMatch, actions: Sequence[Any], buffer_id: Optional[int] = None) -> None` |
| Cycle requests | `_request_stats(self, datapath: Datapath, cycle_id: int, now_ns: int) -> None` |
| Batch processing | `_process_batch(self, batch: TelemetryBatch, now_ns: int) -> None` |

Ryu delegates the action lifecycle to controller/mitigation.py. Barrier, FlowRemoved and action-error handlers correlate events against the current datapath and connection epoch.

`Datapath` is `ryu.controller.controller.Datapath`; `OFPMatch` is the v1.3 parser class. The inherited learning path passes priority 1; add_flow maps non-miss learned inserts to configured priority 10/cookies/timeouts and preserves the base signature. Mitigation uses its dedicated method, not this learning hook. `_apply_mitigation` returns action_id only when sent; disabled, duplicate or ineligible requests return None. Verify role/port safety before sending. Pending/active states and the post-removal observation gate prevent repeated writes.

Each event handler has exact signature `(self, ev: ofp_event.<EventClass>) -> None` using the class in the table. Preserve inherited handler names when overriding so event delivery is not duplicated.

| Handler name | EventClass | Dispatcher |
|---|---|---|
| switch_features_handler | EventOFPSwitchFeatures | CONFIG |
| _packet_in_handler | EventOFPPacketIn | MAIN |
| _state_change_handler | EventOFPStateChange | MAIN, DEAD |
| _port_stats_reply_handler | EventOFPPortStatsReply | MAIN |
| _flow_stats_reply_handler | EventOFPFlowStatsReply | MAIN |
| _table_stats_reply_handler | EventOFPTableStatsReply | MAIN |
| _barrier_reply_handler | EventOFPBarrierReply | MAIN |
| _flow_removed_handler | EventOFPFlowRemoved | MAIN |
| _error_handler | EventOFPErrorMsg | CONFIG, MAIN |

Phase 2 counts each Packet-In from a registered datapath once, invokes inherited forwarding at most once and limits per-port features to the configured host ingress ports. Each new datapath connection gets an epoch. Replies from replaced objects are ignored. Heartbeats include cumulative connection, disconnection, Packet-In, malformed Packet-In, stats request, reply, ignored reply and OpenFlow error counts in `event_totals`. Heartbeats use the polling interval. The evidence queue is bounded. Its overflow increments `log_loss_count`, and write failure is logged.

## Implemented lab interfaces

| Entry point | Behavior |
|---|---|
| `lab.topology.build_topology()` | Construct the fixed topology. The supervisor starts it. |
| `lab.experiment.run(directory, scenario, seed, thresholds=None)` | Live benign A0/A1/A2 with defense disabled. Return the manifest. Optional thresholds enable shadow decisions. |
| `lab.dataset.load_windows(directory, manifest)` | Validate finalized controller evidence and join native ingress windows with same-cycle table context and benign observation bounds. |
| `lab.calibrate.replay(windows, rates, telemetry=None)` | Replay the unchanged detector. Use window end as the replay decision time. |
| `lab.compare.live_run(directory, scenario=None)` | Load retained ordinary traffic. A3 selects a same-run overlap view. |
| `lab.compare.load_independent(path)` | Import normalized, separately labeled native-window traces. Source provenance requires external verification. |
| `lab.verify_mitigation.run(directory, enabled)` | Run the benign h1/h3 diagnostic with a separate threshold configuration and save probe/mitigation evidence. |
| `lab.evaluate.run(output, retained, observed, mitigation)` | Evaluate retained sources and diagnostic runs, then write reports. |

The earlier `RunConfig`, `TopologyConfig`, custom runner/sampler classes and typed research truth/probe/metric records were design proposals. Current experiment resource events use `observed_ns`, cumulative `cpu_time_s` and `rss_bytes` at observation endpoints. The telemetry smoke runner separately samples process identity and CPU/RSS periodically. The diagnostic uses timestamped sender/receiver JSONL and actual sent probes. It does not implement the planned scheduled-probe survival denominator.


## Serialized event envelope and contract changes

Controller JSONL records use `schema_version: str`, `run_id: str`, `clock_id: str`, `emitter: str`, `event_seq: int`, `event_ns: int`, `kind: str`, `data: object`. Unique key is run_id/emitter/event_seq. Kinds include `request`, `port_reply`, `flow_reply`, `table_reply`, `features`, `table_sample`, `heartbeat`, `datapath_state`, `openflow_error`, `decision`, `mitigation`, `mitigation_check_request`, `mitigation_check_reply`, `mitigation_recovery` and optional `defense_instrumentation`. Reply data includes the request token, receipt time, multipart flag, total row count, omitted row count and retained rows. Arrays serialize tuples and JSON null preserves missing values. The separate `runner.jsonl` records workload, observation and resource events.

v1 supersedes unimplemented v0: adds packet rate, flow activity and bounded source entropy; separates telemetry/threshold/action configs; replaces ambiguous Decision.reason/request with prediction/should_contain; defines exact adapters, lifecycle events and workload parameters. `evaluate` accepts a batch and decision timestamp. The fixed topology builder takes no arguments. No existing code or stored dataset requires migration. Any later contract change must update all four design documents and PROJECT_CONTEXT.md before implementation.

## Phase 3 implementation notes

- ControllerConfig adds mac_capacity_per_switch=4096, raw_reply_rows_per_part=256 (maximum 4096), log_queue_bytes=8388608 and legacy_instrumentation=false after the Phase 2 defaults. MAC entries are evicted least recently learned first, with a cumulative mac_evictions count. Already installed learned flows retain their original idle and hard timeouts.
- Containment installation uses an exact-cookie stats request after a barrier. Reconnect and error recovery use a separate current-epoch barrier and table-0 inventory filtered by the mitigation cookie prefix. A new or reconnected switch initially holds both eligible ports. An unambiguous surviving inventory narrows the inventory hold to identified ports, while individual action holds persist. Ambiguous or oversized inventories keep both eligible ports held. The two-row cap reflects the two eligible ports on each switch. A complete empty response releases holds and rearms the switch. Recovery makes up to four attempts per episode, with spacing based on the poll, verification and hard-timeout settings. Exhaustion emits unresolved and retains holds until another connection starts a new check. Recovery sends no FlowMod deletes. Post-removal action eligibility still requires fresh consecutive high windows wholly after confirmed removal.
- Controller reply evidence includes row_count and omitted_rows per multipart fragment. The collector keeps its existing normalized measurements and caps. The serialized evidence queue has record and byte limits. Heartbeats report cumulative omitted rows, writer failures and evidence loss. Graceful shutdown drains the queue with a deadline and writes an fsynced integrity status. The benign harness requires both successful controller exit and a valid status and JSONL pair before export. Failed status publication raises a controller shutdown error and attempts to remove any published marker. Blocking filesystem I/O can outlast the cooperative drain deadline, so the supervisor enforces its existing process shutdown deadline.
- Heartbeats also count suppressed_packet_ins and unscoped_packet_ins. Host-port windows retain handler-time measurement semantics. Phase 3 emits decision, mitigation, mitigation_check_request and mitigation_check_reply events. Raw evidence describes controller observations.
