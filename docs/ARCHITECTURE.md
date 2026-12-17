# Minimum viable architecture - design v1

## Local dashboard adapter — 2026-11-25

The browser on Windows communicates with a loopback-only standard-library HTTP service in WSL (`lab.dashboard`). Its fixed command supervisor starts `lab.dashboard_worker`, which calls the existing `lab.verify_mitigation.run` with the chosen defense flag. The existing runner owns Mininet/Ryu, the lab lock, watchdog, cleanup and evidence. A read-only incremental projection consumes fresh controller/probe/console logs for the visual topology, charts and timeline. Post-run return code zero and existing strict validation are mandatory before producing a derived dashboard summary. Browser controls never issue FlowMods or detector decisions. SIGTERM targets only the owned runner and allows its finally blocks to finalize evidence. Unknown/uncertain action states retain visible holds. The dashboard adds no dependencies or changes to the controller pipeline. [Details](DASHBOARD.md).

Phase 4 comparison reuses the benign runner and strict controller evidence validator. `lab.compare` replays the original and wider candidate thresholds through the native detector API, preserving origins and the original clock domain. Joint overlap is evaluated on the measured intervals within a single run.

Current architecture and evidence limits as of 2026-11-14. See [INTERFACES.md](INTERFACES.md), [DATASET_SCHEMA.md](DATASET_SCHEMA.md) and [TEST_PLAN.md](TEST_PLAN.md).

## Objective and scope

Investigate unified defense under concurrent data-plane and control-plane pressure (GAP 6), including operational cost (GAP 4). Use one Ryu application extending `SimpleSwitch13`, one two-switch/four-host topology, OpenFlow 1.3 and deterministic thresholds. The current lab uses a single fixed topology and benign live workloads.

Phase 1 verified the target on the dedicated `SDN-Ubuntu-20.04` WSL 2 lab with Ubuntu 20.04.6, Python 3.8.10, Mininet 2.3.0, OVS 2.13.8 and stock Ryu 4.34 using OpenFlow 1.3. [TEST_PLAN.md](TEST_PLAN.md) records the smoke test. The table below records the live topology.

## Complete flow

```mermaid
flowchart LR
    H[Mininet host traffic] --> O[OVS s1 and s2]
    O -->|ordinary forwarding| R[Mininet receiver]
    O -->|table misses and statistics replies| C[Ryu application]
    C --> T[Telemetry collection]
    T --> D[Unified detection]
    D --> M[Coordinated mitigation in Ryu]
    M -->|bounded OpenFlow drop rules| O
    T --> E[Experimental measurement]
    D --> E
    M --> E
    R --> E
    L[Independent workload and probe logs] --> E
    P[Independent process sampler] --> E
```

Established data traffic stays in OVS; only table misses and control messages reach Ryu. Ryu polls port, flow and table statistics. The online detector consumes unlabeled features. The runner joins truth, telemetry, decisions, actions, receiver outcomes and resource samples offline. Attack onset/stop, labels and source roles never enter detection.

## Fixed topology

| Node | Identifier/address | Attachment and role |
|---|---|---|
| s1 | DPID 1 | Port 1 h1; port 2 h2; port 3 s2 |
| s2 | DPID 2 | Port 1 h3; port 2 h4; port 3 s1 |
| h1 | 10.0.0.1/24; 02:00:00:00:00:01 | Benign probe source |
| h2 | 10.0.0.2/24; 02:00:00:00:00:02 | Eligible host ingress |
| h3 | 10.0.0.3/24; 02:00:00:00:00:03 | Benign probe source and eligible ingress |
| h4 | 10.0.0.4/24; 02:00:00:00:00:04 | Probe/workload receiver |

All four host-facing ports are equally eligible; roles are runner metadata. The current links are unshaped. The original bandwidth and delay settings remain unimplemented. Management is loopback TCP 6653 in the lab Linux namespace, with out-of-band control, secure fail mode and OpenFlow13 only. No management path crosses a host data link.

## Responsibilities

| Module | Classes and responsibilities | Exclusions |
|---|---|---|
| `controller/ryu_app.py` | `UnifiedSecuritySwitch13`: learning forwarding, datapath registry, polling, Ryu adapters, decision calls, action state and verification, bounded logging | Truth labels, workload schedules, threshold retuning |
| `controller/telemetry.py` | `TelemetryCollector`: counter normalization, multipart correlation, timing, source counts, quality flags and immutable batches | OpenFlow writes, decisions, scenarios |
| `controller/defense.py` | `UnifiedDefense`: deterministic per-port threshold/hysteresis state and decisions | Ryu objects, process sampling, acknowledgements, labels |
| `lab/topology.py` | Fixed port map and `build_topology()` using the existing `SmokeTopology` | Traffic generation or defense |
| `lab/experiment.py` | Bounded benign runs, workload events, resource endpoints and evidence finalization | Feeding truth into detection |

Phase 2 implements the Ryu app and collector with append-only JSONL evidence. The benign smoke runner uses the fixed port map and samples process resources outside Ryu's event loop. Phase 4 reuses this topology and controller launcher. Phase 5 adds benign mitigation verification and offline evaluation.

## Features and scope

| Plane | Exact feature | Measurement | Online use |
|---|---|---|---|
| Data | `dp_rx_pps` | Ingress packet-counter delta / actual interval | DP threshold |
| Data | `dp_rx_bytes_per_s`, `dp_rx_bps` | Ingress byte delta / interval; bits/s = 8 times bytes/s | DP threshold in bits/s |
| Data | `active_flow_count` | Learned L2 rules for this ingress with positive packet-counter deltas over comparable snapshots | Descriptive |
| Data | `source_mac_counts`, `source_entropy_bits` | Source MAC distribution and Shannon entropy in observed Packet-Ins | Descriptive, explicitly sampled |
| Control | `cp_packet_in_pps` | Packet-In handlers per ingress / actual interval | CP threshold |
| Control | `table_active_count` | OpenFlow table 0 active entries per switch, including miss/learned/defense rules | Cost/context |
| Control | `controller_cpu_pct` | Independent Ryu process CPU; 100% = one logical core | Cost/context |
| Control | `controller_rss_bytes` | Independent Ryu process RSS in bytes | Cost/context |

Assign each learned rule a unique cookie. An active-flow interval is valid only when both complete snapshots have the same learned-rule set for the port, nondecreasing durations and supported monotonic counters. Count rules whose packet counts increased. New/deleted/replaced rules make this count unavailable for that interval; installed `learned_flow_count` remains a separate measure. This conservative L2 measure may be unavailable during churn; it is not a TCP/UDP connection count.

Source entropy H = -sum(p_i * log2(p_i)), using parseable Packet-In source counts. No observations means unavailable; one observed source means zero. MACs can be spoofed and established traffic is underrepresented. Bound the source map; exceeding the cap invalidates entropy. Do not present this as full-data-plane entropy. No mirroring service is added.

## Sampling and unified policy

Use nominal 1 s cycles. Correlate requests by connection epoch, DPID, XID, kind and cycle; retain send/final-receive times. Assemble multipart replies, reject stale/unregistered/duplicate replies and time out after 0.8 s. Use request midpoint as the approximate counter snapshot time and retain uncertainty bounds. DP intervals and CP windows are distinct; align and quality-check them before joint evaluation. Never reuse a statistics interval as a fresh sample. Resets, new connections, unsupported counters, incomplete replies, excessive jitter and logging loss are missing data, never zero.

For each eligible port, DP high = packet rate >= `dp_high_pps` OR bit rate >= `dp_high_bps`; CP high = Packet-In rate >= `cp_high_pps`. Two consecutive valid high windows latch that plane's alarm. Three consecutive valid low windows clear it; DP low requires both rates <= their low thresholds, CP low requires its rate <= its low threshold. Values between thresholds retain the latch and reset streaks. Invalid input resets streaks, emits unknown and cannot clear the latch. Either current valid plane alarm uses the same containment policy. Required thresholds come from separate calibration, then are frozen.

Evaluate the complete batch and apply decisions in `(dpid, port_no)` order. DP on h2/s1 and CP on h3/s2 can therefore cause coordinated actions in one cycle. Joint A3 detection requires contemporaneous qualified DP and CP decisions during actual overlap, not unrelated historical alerts. CPU/table counts do not identify a guilty port and cannot independently trigger its block.

## Mitigation and recovery

Ryu owns action states: `inactive -> pending -> active -> observing -> inactive` or a new bounded action; errors/disconnections produce `error/unknown`. Permit at most one pending/active defense rule per ingress port.

Install a table-0, priority-100, ingress-port drop rule with a unique mitigation cookie, no output actions, idle timeout 0, hard timeout 5 s and removal notification. Learned rules use priority 10, idle timeout 10 s and hard timeout 30 s; table-miss priority is zero. Learning behavior/timeouts are identical in both treatments. Never block inter-switch/management ports or globally suppress table misses. Delete only exact project-owned cookies/matches.

Log FlowMod send, barrier reply, rule verification and absence independently. A barrier is not proof of installation or containment: inspect errors and verify the exact cookie/match in a fresh flow reply. Failed verification is an action failure, not a reason for unlimited retries. Wait for the bounded lifetime and confirmed absence before another attempt. Cross-switch changes are coordinated, not atomic; retain partial failures.

After confirmed removal/absence, reset that port's detector and observe at least 3 s with fresh windows before another action. During containment, Packet-In suppression cannot prove source recovery and ingress RX may remain high. Unknown removal remains unknown. Offline service recovery is separate from this state machine. Probe h2/h3 as well as h1 to expose collateral loss from port-wide drops.

Defense disabled retains telemetry and shadow decisions, with no mitigation writes or mitigation-driven resets. Inputs naturally diverge after enabled actions; only configuration and offered load are paired, not the subsequent predictions.

## Scenarios and reproducibility

| Scenario | Current execution | Evidence and limits |
|---|---|---|
| A0 | Live benign ICMP and HTTP, with optional iPerf3 | Separate fitting and held-out runs |
| A1 | Live bounded benign throughput, with paced HTTP fallback | Both threshold sets were replayed. A1 is in-sample for the wider set. |
| A2 | Live ordinary Packet-In observations and separate synthetic replay | The live run provides handler counts. Fixtures exercise CP latch and clear logic. |
| A3 | Same-run view of A2 measurement intervals and separate synthetic joint replay | Two live cycles overlap, both below the joint minimum. Synthetic joint detection does not establish live attack detection. |

The live diagnostic separately pairs mitigation disabled and enabled on the same benign h1 and h3 probes to h4. It uses diagnostic thresholds. The retained comparison uses the two provisional threshold sets. Repeated live attack evaluation, attack containment and independently labeled traces remain open. The historical eight-cell matrix in the experiment log is an unrealized design, not an implemented workload.

## Isolation and bounds

The current runners require the dedicated WSL lab, fresh output directories and an available OVS instance and loopback controller port. They share a lab lock, verify expected bridge ports and host routes/interfaces, and use bounded workload and cleanup deadlines. Incomplete attempts retain their evidence. The live runner uses a 90-second watchdog. The detector sees only measured features. Labels and source provenance are joined offline.


## Instrumentation limitations

- Port RX includes traffic subsequently dropped; it is not receiver goodput. Summing both link endpoints double-counts traffic.
- Handler counts measure controller-observed Packet-Ins; overload, queueing and disconnection can delay or hide offered events. A quiet/dead controller is not containment.
- The primary occupancy measure is table-0 entry count. A percentage is optional and requires a verified effective limit per switch, with provenance in the configuration. Kernel datapath cache size and physical memory are separate quantities. [OVS database reference](https://www.openvswitch.org/support/dist-docs/ovs-vswitchd.conf.db.5.html).
- Out-of-band control avoids relying on in-band management flows; validate behavior on the installed version. [OVS OpenFlow FAQ](https://docs.openvswitch.org/en/latest/faq/openflow/).
- Asynchronous/multipart snapshots are not perfectly atomic. Latency resolution depends on sampling and scheduling. Counters and barriers do not establish application-level containment. [Ryu OpenFlow 1.3 reference](https://ryu.readthedocs.io/en/latest/ofproto_v1_3_ref.html).
- CPU/RSS cover the controller process only. Emulation/generators/instrumentation contend on the same host. Full flow-statistics polling itself can become expensive as tables grow; keep its schedule/bounds identical across treatments and report gaps and log volume. Source entropy and active flows can be unavailable precisely during heavy pressure.
- Coarse ingress drops can harm legitimate traffic; small static topology results cannot establish production scalability, source identity or resistance to all attacks.

## Historical detection/response review - 2026-11-14

The detailed proposed revision in INTERFACES.md replaces the unimplemented per-port evaluate entry with one batch-level `UnifiedDefense.evaluate(batch, now_ns) -> UnifiedDecision`. Existing Phase 2 code remains unchanged. The detector returns per-port alarms, explicit contemporaneous joint evidence and a sorted union of containment targets. Hysteresis alone cannot establish joint detection: both current high conditions and qualified latches must hold, with aligned supporting intervals overlapping by at least 0.5 s at the proposed 1 s polling interval. Ground truth is joined offline only.

The response remains a bounded five-second ingress drop, with exact verification, finite observation and measured collateral loss. Before integration, add a dedicated action path (the learning hook rewrites priorities), protect against forwarding queued Packet-Ins on verified-active targets, reconcile epochs/rules on reconnect, and address evidence-loss and learning-map bounds. Full flow polling and source entropy remain diagnostic. Source-review findings and exact contracts are recorded in INTERFACES.md; none are claimed as newly executed runtime tests.

Numeric rate thresholds require separate calibration. Actual Phase 2 verification used a 0.5 s poll; the proposed evaluation timing is not yet verified. No architecture revision is approved merely by its presence in these documents. Await explicit user approval before changing code.

## Phase 3 implementation

The user approved the batch interface. controller/defense.py computes decisions in memory. Ryu invokes it once per complete telemetry cycle and delegates switch actions to controller/mitigation.py. controller/evidence.py bounds serialized evidence and records shutdown integrity. Both configured modes produce the same pure decisions for identical inputs. Thresholds are explicit run inputs.

The collector's counter arithmetic is unchanged. A read-only snapshot accessor supports rule reconciliation. OpenFlow response, recovery and collateral cases are verified with fixtures. Actual Phase 3 benign smoke exercises startup, decision emission, forwarding and reconnect. Workload generation and calibration remain separate tasks.
