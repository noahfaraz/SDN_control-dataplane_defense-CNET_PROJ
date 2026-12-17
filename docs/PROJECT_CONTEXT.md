# Project context

Updated 2026-11-25, Asia/Karachi. The project has an offline submission report, with repeatable detector ablations and response-cost analysis alongside archived benign Mininet diagnostics. [Progress and evidence gaps](PROGRESS.md).

## Local live dashboard addition

The user approved a localhost visual interface around the fixed four-host lab. `lab.dashboard` supervises the unchanged finite benign mitigation diagnostic through `lab.dashboard_worker`, exposes limited local Start/Stop/defense controls and projects current logs into a browser view. Final results reuse the strict existing validator and cost evaluator. The Windows launcher can start the server and enabled diagnostic together. No controller, threshold, mitigation, topology or requirements changes were necessary. Three new live diagnostic recordings completed during dashboard verification; one interrupted recording remained unaccepted. This is a presentation/control addition, not completion of missing attack experiments. [Launch and scope](DASHBOARD.md).

## Authority and objective

The user's master instruction defines scope and workflow. The course's two-page `Phase 03 - Implementation (1).pdf` defines the submission rubric. Its seven requirements and evidence coverage are mapped in the [assignment checklist](../results/final-evaluation/REPRODUCE.md#assignment-checklist).

Build an experimental, deterministic and reproducible proof-of-concept within a three-day working budget. Investigate whether one defense can detect and contain concurrent data-plane and control-plane pressure (GAP 6), while measuring operational cost (GAP 4). These gap names come from the user; novelty against the literature is not yet verified. Do not describe an untested mechanism as effective or production ready.

Mandatory costs: benign-flow survival, flow-table occupancy, controller CPU and memory, detection latency, time-to-containment and recovery time. Use the existing rule-based detector and fixed isolated Mininet lab. Live experiments use benign workloads. Joint pressure behavior can be examined through explicitly synthetic replay or independently labeled retained evidence.

## Inspection findings

The repository initially contained only `.git`, with no commits or project files. No applicable AGENTS.md was found in the workspace or checked ancestor directories. There was no implementation to preserve. The existing branch was `master`; a Git author identity was configured (personal details need not be copied into documentation).

Host: Windows NT 10.0.26200.0. The Windows Store Python/py aliases failed to execute during the sandboxed check. The separate bundled document-processing interpreter is Python 3.12.14; it is not the research runtime.

WSL inventory, read outside the sandbox after its access-denied response, listed `docker-desktop` and `Ubuntu-24.04`, initially stopped. The inspection started Ubuntu-24.04. `/etc/os-release` reported Ubuntu 24.04.5 LTS; kernel `6.18.58.1-microsoft-standard-WSL2`; Python 3.12.3. Mininet, OVS and Ryu executable/package checks were negative. Python 3.8/3.9 executables, eventlet, dnspython and pip were not found in the inspected environment. setuptools and psutil were present; their versions were not queried. No packages, routes, services or network devices were configured by this task.

Phase 1 confirmed the original Ubuntu 24.04/Python 3.12 mismatch and provisioned `SDN-Ubuntu-20.04` from a checksum-verified Ubuntu 20.04.6 WSL image. The dedicated lab verified Python 3.8.10, Mininet 2.3.0, OVS 2.13.8 and Ryu 4.34 in `/opt/sdn-lab/venv`, with OpenFlow 1.3 negotiation on both switches and 12/12 benign pings. [TEST_PLAN.md](TEST_PLAN.md) records the observed versions and checks.

## Proposed decisions

1. One Ryu application extends `simple_switch_13.SimpleSwitch13`, OpenFlow 1.3 only. Telemetry, pure threshold decisions and OpenFlow actions have separate responsibilities.
2. One fixed topology: two switches, four hosts, one inter-switch link. All host-facing ingress ports are eligible for the same detector; host roles and ground truth are never detector inputs.
3. Use per-ingress-port packet and byte rates for DP pressure, and Packet-In rate for CP pressure. One OR policy uses two high windows to latch a plane and three low windows to clear it. Collect active learned-rule counts and Packet-In-sampled source entropy as descriptive features; collect table occupancy and independent controller CPU/RSS as context/cost. These global/sample-biased features do not identify a port to block. A3 evidence must combine contemporaneous decisions across eligible ports, not historical first alerts.
4. Use table-0, priority-100 ingress-port drops with a 5 s hard timeout and distinct cookies. Learning rules use priority 10, idle timeout 10 s and hard timeout 30 s in both treatments. Verify barriers, errors, exact rule presence and observed traffic effects separately; changes across switches are coordinated, not atomic. This coarse containment has measurable collateral cost. No optional meters or global table-miss suppression.
5. Preserve telemetry and shadow predictions in defense-disabled runs; only mitigation changes. Learning rules and polling configuration remain comparable across treatments.
6. Ground truth originates in the experiment scheduler and generator/receiver logs, and is joined offline. Missing telemetry is invalid, never zero or benign. Never feed labels, experiment stages, scenario IDs or host attack roles into detection.
7. Freeze thresholds on separate calibration runs before evaluation. Persist configuration, seeds, source commit and package versions. Do not tune thresholds on reported evaluation runs.
8. Confirm rule absence after finite expiry, reset that port's detector and observe at least 3 s before possible recontainment. Suppressed Packet-In counts alone do not prove source recovery; ingress RX may remain high while drops work. Offline service recovery requires all benign streams and verified rule absence, with explicit probe deadlines and confirmation delay.
9. The README and requirements file record the Python 3.8.10 lab installation and verified dependency pins. The stock-controller smoke test establishes compatibility for that lab stack.
10. Design v1 (`sdn-v1` evidence schema) defines exact Python class/method/record/config contracts in INTERFACES.md. Changes from unimplemented v0 are documented there; no code or dataset migration is needed. Default rates/thresholds requiring calibration are not fabricated values. Pilot link/duration/timeout settings must be verified and frozen before evaluation.
11. Measure absolute OpenFlow table-0 entry counts. Report percentage only with a verified effective limit and provenance for the switch. Distinguish active learned rules, installed learned entries and total occupancy. Average packets and bytes per flow are interval deltas per active learned rule. Source entropy covers observed Packet-Ins and may be missing under normal forwarding or overload.
12. Distinguish actual attack onset, qualified detection, FlowMod send, barrier acknowledgement, verified installation, confirmed containment, actual attack stop and confirmed service recovery. Include episode detection, window recall, false positives, survival, latency and resource costs, with missingness/censoring. Defense failure is an outcome to report, not grounds to silently remove a run.

## Phase plan and exit gates

The day allocations reflect the initial schedule. The user authorized sequential completion of the remaining work from saved inputs.

| Phase | Suggested day | Scope | Required exit evidence |
|---|---|---|---|
| P0 | Before implementation | Inspect repository/environment; finalize minimum architecture and research design | Complete v1 interfaces/features/metrics/test plan, limitations, Git checkpoint; await user approval |
| P1 | Day 1 | Establish/locate isolated Ubuntu 20.04 lab, Python 3.8 preferred; verify Mininet 2.3, OVS, Ryu 4.34 | Exact versions and dependency lock, imports/startup, namespace/OVS capabilities, two-switch stock-controller OF1.3 smoke test, isolation verification |
| P2 | Day 1 | Minimal project app and fixed topology; telemetry only | Learning forwarding, clean startup/teardown, counter/Packet-In rate checks, resource sampling, timestamp and multipart handling |
| P3 | Day 2 | Pure threshold engine and coordinated mitigation | Synthetic boundary/missing-data tests, A0 false-positive check, bounded action lifecycle, barriers/errors, disabled-mode parity, recovery behavior |
| P4 | Day 2 | Fixed Mininet lab, benign workload measurements, offline pressure scenarios, independent truth, validated 1 s and 5 s exports, and rule threshold calibration | Follow [PHASE_4_PLAN.md](PHASE_4_PLAN.md). Report live runs and offline cases separately, preserve raw evidence, and record supported calibration values and unresolved thresholds. |
| P5 | Day 3 | Implemented retained-evidence comparison and paired benign mitigation verification | See [Phase 5 report](../results/phase5_evaluation/report.md). Both configurations stay provisional. Independent attack evidence and repeated live evaluation remain open. |
| P6 | Day 3 | Analyze offline costs and effectiveness, run ablations, make figures and compare with research | Filtered replay, plots, episode censoring and the named three-paper comparison |
| P7 | Day 3 | Assemble the evaluation, reproduce the results and check the course rubric | [Final report](../results/final-evaluation/report.md) and [reproduction guide](../results/final-evaluation/REPRODUCE.md) |

For P5, seed and randomize paired treatment order, restart/clear only project-owned state between runs, retain failed runs with reasons, and compare conditions using the same offered traffic and measurement overhead. Three repetitions are a feasibility minimum, not strong statistical evidence. Pilot durations, rates, threshold values and repetition count remain to be frozen before evaluation.

## Assignment requirements and scope reconciliation

| Attachment requirement | Evidence | Current limitation |
|---|---|---|
| Methodology implementation and class feedback | Implemented rule-based controller and documented research decisions | Original course Phase 2 submission and instructor feedback were unavailable |
| Dataset and validation | Retained benign windows, deterministic A2/A3 fixtures with separate labels, and split by whole calibration run | Independently labeled attack recordings are unavailable |
| Baselines | Defense-off benign and fixture pairs, plus DP-only and CP-only replay | Baselines are internal to this project |
| Figures | Plots show ablation outcomes, previously observed probe delivery, synthetic timing, and legacy process usage | Full-defense process cost remains unmeasured |
| Comparison with research | Three primary papers, their baseline results, and the timing and dataset differences | No data and evaluation settings shared across the papers and prototype |
| Ablations | DP-only, CP-only, and relaxed overlap compared with the unified detector on identical inputs | Alternative policy forwarding and response costs are unmeasured |
| Discussion | Joint detection logic and its limits, false alarms, rule timing, collateral, and resources | No independently measured concurrent-attack outcomes or verified table capacity |

## Compatibility references checked during inspection

- [Ryu 4.34 release metadata](https://pypi.org/project/ryu/4.34/): release date May 27, 2020; package metadata alone does not prove Python 3.8/3.9 compatibility.
- [Ryu traffic monitor reference](https://book.ryu-sdn.org/en/Ryubook.pdf): the monitor example extends the learning switch and uses OpenFlow statistics. Our shorter, measured sampling interval will need validation under load.
- [Ryu issue 185](https://github.com/faucetsdn/ryu/issues/185) and [Ryu pull request 204](https://github.com/faucetsdn/ryu/pull/204): upstream reports show eventlet import and setuptools installation compatibility problems. These motivate a compatibility gate; they are not test results for this lab or a verified dependency recipe.

## Known limits

An OR policy over two plane signals is a simple unified mechanism, not a novel algorithm by itself. Packet-In pressure and data-plane traffic are physically coupled; characterize both in all scenarios rather than claiming perfectly pure attacks. CPU shares a machine with emulation and generators; host contention can confound results. Port-wide drops can suppress legitimate traffic on a flagged host. Small static topology results do not establish production scalability or adaptive-adversary resistance. Polling and event-loop delays bound timestamp resolution and may bias detection measurements under overload.

## Exact next task

Review the final report and assignment checklist for submission. New conclusions on live attack effectiveness require independently labeled A1–A3 evidence. [Progress](PROGRESS.md) lists the remaining measurement gaps.

## Historical Phase 3 design review - 2026-11-14, Asia/Karachi

Phase 2 remains the implemented baseline at e0126b8. A documentation-only review proposes one batch-level decision API, current-high/interval-overlap evidence for joint detection, and explicit action verification/recovery constraints. INTERFACES.md is the detailed proposed contract, pending user approval; it supersedes the older planned per-port evaluate signature only for future implementation. No thresholds are calibrated and no defense efficacy has been demonstrated.

Review identified unbounded inherited MAC learning state, expensive full-reply logging despite collector caps, incomplete shutdown evidence handling, handler-time CP undercount/lag, biased smoke CSV resource joins, approximate alignment and coarse-drop collateral. These require targeted checks/fixes in the approved implementation phase. Ordinary forwarding, dependency pins and existing telemetry outputs were not changed. Exact next task: obtain approval for this design, then implement the pure batch detector and deterministic fixture tests before integrating the bounded response.

## Approved Phase 3 implementation

The Phase 3 detector consumes one immutable TelemetryBatch per cycle. Ryu owns the finite host-port action lifecycle and verifies exact installations after a barrier. The Phase 2 harness can run telemetry only. Phase 4 supplies provisional threshold settings and Phase 5 compares them offline. The live benign mitigation diagnostic uses a separate configuration.
