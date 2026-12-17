# Test plan and evidence - design v1

## Local dashboard verification — 2026-11-25, Asia/Karachi

- Baseline before dashboard work: 62 tests passed, zero failures, WSL Python 3.8.10, 2.628 s.
- Combined suite after implementation: **76 tests passed, zero failures**, 4.119 s initially and 4.608 s in the final run. Fourteen new tests cover partial/missing/truncated live logs; nullable/mixed-cycle rates; stale epochs; unknown/error holds; surviving-rule port scope; deduplicated probe joins; visible parse/heartbeat errors; fixed argv and duplicate prevention; clean-exit validation; interrupted/nonzero rejection; missing evidence; HTTP static/state paths; Host/Origin/token protection; and allowlisted/read-only controls. Existing injected writer-failure logs are expected fixture output.
- JavaScript syntax and PowerShell launcher parsing passed. The launcher itself was not executed end-to-end as the user; the equivalent WSL server command and Windows-browser-to-WSL localhost path were exercised directly.
- **Live network verification:** three fresh benign diagnostics completed and strictly validated 679, 634 and 663 controller events. All completed runs passed the existing OpenFlow, connectivity, reconnect, clean-exit and cleanup checks. The first enabled run delivered h1 41/85 and h3 17/17; the disabled baseline delivered 85/85 and 17/17; the enabled restart delivered 36/85 and 17/17. Counts differ from archived measurements and are recorded as new runs.
- Browser Start, defense choice, Stop, restart after interruption, history selection, results display and summary download were exercised. One run stopped at approximately nine seconds and remained without an accepted result. After the interrupted run and after final completed verification, OVS had no bridges and port 6653 had no listener. Exact IDs are in [EXPERIMENT_LOG.md](EXPERIMENT_LOG.md).
- Unverified: Ctrl+C of the server while a network run is active, forced OS/WSL shutdown, a real stuck filesystem, multi-browser simultaneous controls, and the user-facing PowerShell launcher's complete sudo/browser flow. These are not counted as passing live checks. No live attack workload ran. No new attack accuracy, active-defense CPU/RSS or capacity percentage is claimed.

## Offline evaluation closeout — 2026-11-15, Asia/Karachi

- The complete WSL Python 3.8.10 suite passed 62 tests in 3.078 s, zero failures. The three new ablation checks verify policy isolation, exact overlap and the exclusion of altered post-response synthetic inputs. The controller shutdown test used a loopback process fixture. No Mininet workload ran.
- A clean archive of Git checkpoint `72c2dde` passed its 61 checked-in tests in 1.375 s. The working-tree count includes a previously local shutdown regression. The archive independently reproduced all seven tracked replay, response and ablation outputs from checked-in inputs.
- The documented commands rebuilt the 466 decisions, 13 response fixture results and 96 ablation comparisons. The stored replay, response, benign recheck and ablation outputs matched byte-for-byte. Raw benign archives reproduced the normalized ablation snapshot, and both provisional calibration settings matched the original values.
- The original smoke artifacts reproduced the process summary byte-for-byte on Windows and WSL. The first cross-version comparison exposed last-digit differences from Python's floating-point summation. Compensated sums made both interpreters agree. Both traces contain nine valid CPU intervals.
- Four saved PNGs matched independent regenerations using the same plotting interpreter and were visually inspected. The [reproduction guide](../results/final-evaluation/REPRODUCE.md) lists the inputs and commands.
- Independent attack effectiveness, paired active-mitigation CPU/RSS, and table use as a percentage remain unverified.

## Synthetic A2/A3 response and cost analysis — executed

The delayed response, containment, recovery, probe, CPU/RSS and table-entry calculation checks ran offline on the saved 13-case bundle and detector report. Both output files reproduced byte-for-byte across two invocations in WSL. The full suite passed 59 tests with zero failures, including ten new checks for exact verification and counter evidence, joint windows, liveness, offered-load underruns, absence and holds, probe deadlines and duplicates, cost weighting, and stale epochs. [Response and cost report](../results/synthetic-a2-a3-response/report.md).

The matched A2/CP fixture reported physical containment at 5.015 s and rule attribution at 6.015 s from modeled onset. The matched A3 joint case reached both at 5.775 s. No joint containment was confirmed when the CP action failed, offered load fell below its minimum, or liveness evidence disappeared. The failed action's hold and recovery remained unresolved in its fixture. The diagnostic numbers come from scripted evidence. Live attack detection, containment and recovery remain unmeasured. No Mininet workload ran during this analysis.

The retained mitigation pair lacks Ryu process samples. The legacy instrumented/uninstrumented pair provides only a benign Phase 2 process comparison.

## Synthetic A2/A3 detector replay — executed

Generated 13 fixture runs with 233 batches, 932 port windows and 6,914 scripted observation records. Structural checks passed for both file hashes and record counts, all run identities, native batch fields, matched pair inputs, scheduled probe IDs and event sequencing, and the exact 499/500 ms measurement-overlap boundary.

Ran `python -B -m lab.replay_synthetic results/synthetic-a2-a3 results/synthetic-a2-a3-replay` on WSL Python 3.8. Both provisional configurations completed all 13 runs, for 466 batch decisions. All four pair/configuration comparisons had five identical decisions before the scripted request. Both settings raised a joint alarm at 500 ms of supported overlap and produced no joint alarm at 499 ms or in the disjoint case. The wider setting missed the byte-rate-only fixture, and the reconnect fixture's CP episode was indeterminate. [Replay report](../results/synthetic-a2-a3-replay/report.md).

The WSL unittest suite passed 49 tests with zero failures, including six new replay checks for overlap, omissions, pre-onset alarms, labeling independence, threshold differences and episode timing. Two independent replay invocations reproduced all three result files byte-for-byte. An initial Windows test attempt could not write to its sandbox temp directory and ended during test setup. The WSL rerun completed the suite. The suite included the existing mocked response-adapter tests. No live Mininet verification ran.

## Phase 5 retained-evidence recheck

Ran `/opt/sdn-lab/venv/bin/python -B -m unittest discover -s tests -v` in the dedicated WSL lab. 43 passed and zero failed, including the new check for independent sample timestamps, missing counts and the removal boundary. The offline evaluator replayed four physical live observation runs, two synthetic cases and the two saved benign mitigation runs. Strict validation accepted 580 and 583 controller records for the mitigation runs. The experiment observations in this recheck came from saved files. Live attack outcomes and paired process overhead remain unmeasured.

## Current verification coverage

- Live verified: benign connectivity and reconnect, strict evidence finalization, interruption cleanup and lab locking, finite rule installation/removal and observed benign probe recovery.
- Fixture verified: joint pressure decisions, counter gaps and resets, stale epochs, surviving rules on reconnect, failed action recovery, and evidence publication failures.
- Unmeasured: live simultaneous attack handling, live reconnect during an active rule, live action failure, overload behavior, verified occupancy percentage, external trace comparability and repeated independent evaluation.
- Latest recorded shutdown verification: 42 tests passed and the live benign reconnect run finalized 641/641 records with zero losses or omissions. See `results/manual-learning/shutdown-fixed.NUJser/reconnect/`. This context reconciliation ran documentation checks only.

## Phase 5 executed verification

41 tests passed, zero failed. New coverage verifies alarm duration censoring, epoch changes, network cycle denominators, and the wider A1 evidence role. Existing fixtures cover threshold hysteresis, overlap, invalid telemetry, failed action handling, reconnect inventories, and strict evidence publication. Both new live benign diagnostics completed with passing connectivity and reconnect checks and verified cleanup. Live reconnect with an in-flight rule and live action failure were not exercised.

## Phase 4 operational comparison

37 fixtures passed, zero failed, including six new replay, alignment, missingness and provenance tests. The benign reconnect regression passed 12/12 pings before and after reconnect. A separate live interruption check rejected a competing runner, retained the incomplete manifest without CSV export, and verified cleanup. The ordinary A2 retry passed strict finalization on WSL storage. The initial Windows-mounted output attempt failed clean controller shutdown and was retained as incomplete. An attempted A3 join against the historical A1 run was rejected by the overlap gate.

## Phase 4 execution results

- Final fixture run: 31 passed, 0 failed, including the 28 prior tests. The first attempt had five existing reconnect fixture errors caused by real monotonic time mixed with synthetic deadlines. The fixture state changes now use the same simulated clock.
- Live benign reconnect regression: 12/12 pings before and after reconnect, complete artifacts, and cleanup verified.
- Live interruption check: a competing runner was rejected while an A0 run owned the lab lock. SIGTERM during a workload produced an incomplete manifest, no dataset export, and no leftover OVS bridge or controller listener.
- Final retained workloads: A0 fitting, A0 held-out, and A1 held-out all completed with validated datasets. iPerf3 was unavailable and the benign A1 HTTP fallback ran. See EXPERIMENT_LOG.md for rows, coverage and replay counts.
- Synthetic fixtures checked CP and joint DP/CP replay, label independence, missing and duplicate evidence, and aggregation through a counter reset. Live attack pressure, attack calibration, automatic mitigation effectiveness, and the full evaluation matrix were not exercised.

2026-11-13, Asia/Karachi. Phase 2 records collector unit tests and live benign Mininet results. Sections marked NOT RUN are planned checks.

## Prior inspection evidence (retained, not rerun this task)

| ID | Executed check | Actual result |
|---|---|---|
| I01 | Initial repository/Git/ancestor AGENTS.md inventory | Only .git; no commits on master; no applicable AGENTS.md. Initial git log failed because no commit existed. Initial checkpoint later created as 697dfab. |
| I02 | Two-page assignment PDF extraction, rendering and visual inspection | PASS; source unchanged, ignored renderings under root tmp/pdfs. |
| I03 | Windows OS and PATH inventory | Windows NT 10.0.26200.0; no native Mininet/OVS/Ryu executables found. |
| I04 | Windows Python aliases | FAILED to execute Store aliases in sandbox. Separate bundled document interpreter executed: Python 3.12.14; not the target research runtime. |
| I05 | WSL distribution inventory | Sandbox FAILED with access denied; escalated read-only retry succeeded. docker-desktop and Ubuntu-24.04 were listed, initially stopped. |
| I06 | Ubuntu OS/kernel/Python inventory | Ubuntu 24.04.5, kernel 6.18.58.1-microsoft-standard-WSL2, Python 3.12.3. Inspection started that distribution. |
| I07 | Explicit Linux executable/module/dpkg checks | Readiness FAILED: Mininet, OVS, Ryu and iperf3 executables absent; Python 3.8/3.9 absent; mininet/ryu/eventlet/dns/pip modules absent. dpkg status queries returned missing packages. setuptools/psutil modules present, versions not queried. |
| I08 | Initial documentation checks | PASS: eight Markdown files, seven local links, code fences, no implementation/results files, staged whitespace. Initial ad hoc validation command had shell quoting failure; native PowerShell retry succeeded. Initial Git staging was sandbox-denied; escalated retry succeeded. |

Prior commands included git status/log, wsl --list --verbose, /etc/os-release, uname -r, python3 --version, Python module/executable inventory and dpkg-query -s. No SDN workload or application test ran. No assumption is made about uninspected VMs/remote hosts.

## Current Phase 0 documentation checks

Repository status and all design/context files were read before edits. The starting tree was clean at 697dfab; there were no application files to preserve. Repository/ancestor instruction discovery found no applicable AGENTS.md. Official Ryu v4.34 learning-switch source, Ryu OpenFlow structures and OVS documentation were consulted for match fields, statistics/barriers and occupancy semantics. Some initial web URLs were unavailable; accessible primary-source alternatives supplied the required facts.

PASS: native PowerShell static checks covered all eight Markdown deliverables, 12 local links, balanced code fences, 296 table rows with consistent column counts, 38 FeatureWindow/TableSample-to-schema field mappings and 10 required metric names. PASS: no Python/CSV/requirements files exist under the project, and git diff --check found no whitespace errors. Manual contract review checked module ownership, configuration/feature names, stage timing, current-cycle joint detection and independent truth. These checks validate documentation consistency, not executable signatures or research performance.

A first documentation replacement patch was rejected because it attempted delete/add on the same path; no file changed from that failed call, and the subsequent update patch succeeded. This was a tooling error, not an application test failure. No current static documentation check failed; historical environment failures remain as recorded above. Final checkpoint and clean-tree status are verified at task completion.

## P1 environment observations

The pre-install WSL inventory contained `docker-desktop` and `Ubuntu-24.04`; the live catalog omitted `Ubuntu-20.04`. The existing Ubuntu reported 24.04.5, Python 3.12.3, setuptools 68.1.2 and psutil 5.9.8. No Python 3.8/3.9, pip, Mininet, OVS or Ryu executable was found there. `openvswitch-switch.service` reported `LoadState=not-found`, `ActiveState=inactive`. Ryu was absent, so no Ryu startup test could run on that interpreter. These results establish the target mismatch, rather than a measured Ryu/Python 3.12 import error.

The sandboxed Ubuntu image download failed DNS resolution. The escalated retry downloaded 347,069,407 bytes and matched SHA-256 `a9073f3726aab9661076506603706eadf284b80a791dec3adfde8e1989906fa4`. The initial checksum attempt while the file was still downloading hit a Windows file lock. After the download, WSL registered `SDN-Ubuntu-20.04` from the verified image. Fresh lab inspection returned Ubuntu 20.04.6, Python 3.8.10 and systemd. The kernel `6.18.58.1-microsoft-standard-WSL2` provides network namespaces, veth and the OVS module.

Focal APT installed `python3.8-venv=3.8.10-0ubuntu1~20.04.18` and `openvswitch-switch=2.13.8-0ubuntu1.4` with its matching `openvswitch-common`. APT reported 31 new packages, zero upgrades and zero removals. The `ovsdb-server` and `ovs-vswitchd` services reported active and `ovs-vsctl show` succeeded. The OpenFlow CLI reports protocol versions `0x1:0x6`; the actual selected version is checked separately on both switches.

Focal APT's Mininet candidate was `2.2.2-5ubuntu1`. The upstream Mininet 2.3.0 archive had SHA-256 `1b16ee53ddb9a34a3751a77517643bda2286fc31be123209e84884d0697107b0`. `make mnexec PYTHON=/opt/sdn-lab/venv/bin/python` and `mnexec -v` passed. From the unpacked 2.3.0 tree, `PYTHONPATH=. /opt/sdn-lab/venv/bin/python -B bin/mn --switch ovsbr --controller none --topo linear,2,2 --test pingall` delivered 12/12 pings, with an empty bridge list before and after. This independently checks Mininet, namespace creation and the OVS kernel datapath. An unrelated ad hoc `compile()` invocation passed a Path instead of source text and failed. The subsequent `python -m py_compile lab/verify_environment.py` check passed on Python 3.8.

See [README.md](../README.md) for the installation and reproduction commands.

The Python package download reset connections during the first install. Pip retried and completed without version changes. Pinned build tools were pip 24.3.1, setuptools 65.5.0, wheel 0.45.1 and pbr 5.11.1. The resolved runtime dependency versions are recorded in [requirements.txt](../requirements.txt). `pip check` returned `No broken requirements found`. `mn --version` returned `2.3.0` and `ryu-manager --version` returned `4.34`. Imports of Eventlet WSGI, psutil and `SimpleSwitch13` succeeded. The expected Eventlet symbol and Ryu's OpenFlow version constant `0x04` were present. The verified target is Python 3.8.10. Python 3.9 and 3.12 runtime combinations were outside this smoke test.

The supporting APT package versions were `gcc=4:9.3.0-1ubuntu2`, `libc6-dev=2.31-0ubuntu9.18`, `make=4.2.1-1.2`, `curl=7.68.0-1ubuntu2.25`, `ca-certificates=20240203~20.04.1`, `iproute2=5.5.0-1ubuntu1`, `iputils-ping=3:20190709-3ubuntu1`, `net-tools=1.60+git20180626.aebd88e-1ubuntu1.3` and `ethtool=1:5.4-1`.

The stock-controller check ran as `/opt/sdn-lab/venv/bin/python sdn-security/lab/verify_environment.py --ryu-log /tmp/sdn-p1.VGjpH6/ryu.log` from the workspace in `SDN-Ubuntu-20.04`. The script exited 0. It observed `OFPT_FEATURES_REPLY (OF1.3)` for `0000000000000001` and `0000000000000002`. The Ryu debug log independently recorded `switch features ev version=0x4` for `datapath_id=1` and `datapath_id=2` on the controller connections. Both switches were connected in secure, out-of-band mode and had both the table-miss rule and exercised forwarding rules. Mininet reported `0% dropped (12/12 received)`. All four hosts had only loopback and their test interface, with no IPv4 or IPv6 default route. Both bridges had only expected ports. The harness created no NAT. After teardown both bridges and the controller listener were gone.

## P1 environment and isolation gate

| ID | Test | Expected outcome |
|---|---|---|
| E01 | Record exact OS, Python, Mininet, OVS, Ryu and dependency versions; imports and pip consistency | Requested Ubuntu 20.04/Python 3.8 or 3.9/Mininet 2.3/Ryu 4.34, known OVS build; reproducible compatible dependency lock. Record deviations rather than assume readiness. |
| E02 | Stock Ryu startup, namespace/OVS capabilities, two-switch OpenFlow13 connection and benign connectivity | Both DPIDs connected with OF version 0x04; actual forwarding verified. No project code required at this gate. |
| E03 | Inspect bridges/ports/routes, IPv6 paths, NAT and controller binding | Exactly lab topology, no data-plane escape, loopback-only management and out-of-band control. Failure prevents generator startup. |
| E04 | Try non-lab destination, unsafe rate/duration and wrong namespace in validation | Configuration rejected before any packet generation; explicit owner-scoped cleanup verified. |

E01, E02 and E03 passed for the stock lab topology. E04 remains NOT RUN and applies when the experiment configuration validator exists. The smoke test does not exercise the project topology's link shaping, custom controller, telemetry or mitigation.

## P2 telemetry and forwarding

The Ubuntu lab inventory was rechecked before execution. Python 3.8.10, Mininet 2.3.0, OVS 2.13.8, Ryu 4.34 and `pip check` passed. Both OVS services were active and the lab started with no bridges or controller listener.

Executed `/opt/sdn-lab/venv/bin/python -m unittest discover -s tests -v` from the project directory. Four tests passed for rate arithmetic, active-flow averages, source entropy and caps, counter resets, changed rule sets, missing/late/incomplete replies, duplicate final replies, reused XIDs across epochs and single-use cycles.

Executed `/opt/sdn-lab/venv/bin/python lab/verify_telemetry.py ../tmp/p2-off-final` and the same command with `../tmp/p2-on-final --defense-instrumentation`. Both runs passed. For each mode, datapaths 1 and 2 negotiated OpenFlow 1.3, installed exercised learning rules and delivered 12/12 all-host pings before and after an s2 reconnect. The sustained benign h1-to-h4 ping and connectivity cleanup passed. The runner verified complete port, flow and table replies, positive Packet-In counts, positive ingress rates and active learned-flow deltas, resource samples and post-reconnect port rates. The live test observed zero OpenFlow errors and zero evidence queue losses.

| Instrumentation | Port windows | Switch table samples | Controller Packet-Ins | Independent resource samples | CSV rows |
|---|---:|---:|---:|---:|---:|
| Off | 104 | 52 | 98 | 10 | 44 |
| On | 108 | 54 | 108 | 10 | 40 |

The off-mode CSV is [the committed smoke sample](../results/benign_telemetry.csv). Forty-two of its 44 rows had aligned port and Packet-In windows. The first CPU interval is empty by design. Both modes reported absolute occupancy and left capacity percentages blank. Count differences reflect short separate runs and asynchronous sampling.

Early attempts exposed a collision with Ryu's internal event-queue attribute, a TCP bind probe that rejected a recently closed port, and a stale Mininet controller UUID after reconnect. All were corrected before the final two runs. An earlier successful pair captured more skewed windows, so the final pair used the adjusted request timing.

The checklist below records broader coverage. T01, T03 and T05 received targeted fixture coverage. T02, T06, T07 and T09 were exercised by fixtures and/or the live test. T04 timing-skew handling was observed in CSV flags. T08 verified independent sampling and the missing initial CPU interval. Unsupported counter fixtures, burst pressure, deliberate queue overflow, PID reuse/controller exit, configured real capacity and shaped links remain untested.

| ID | Test | Expected outcome |
|---|---|---|
| T01 | Fixed port-counter fixture: delta 100 packets/10000 bytes over 1 s | 100 pps, 10000 bytes/s, 80000 bits/s. Actual interval used; reset/unsupported/first sample becomes missing, never zero. |
| T02 | One Packet-In, malformed source, repeated snapshot and inherited handler registration | Count exactly once before forwarding/suppression; malformed source remains a CP event but invalidates source entropy; no duplicate cycle consumption or duplicate handler. |
| T03 | Multipart completion, interleaved DPIDs/XIDs, timeout, reconnect with reused XID | No partial/stale/old-epoch merge; quality flags preserve missingness; late replies cannot rewrite finished batches. |
| T04 | Excessive sampling gap, shifted DP/CP boundaries and missed poll | Invalid interval/alignment correctly flagged; a stale sample is not counted twice; no false joint-plane evidence. |
| T05 | Stable learned-rule set with counters increasing on two of three rules; then insert/delete/reset a rule | active_flow_count=2 for comparable interval; unavailable after rule-set change/reset; learned_flow_count remains installed inventory. |
| T06 | Source-count fixtures: [4], [2,2], empty, cap overflow, parse loss | Entropy 0, 1 bit, missing, missing, missing respectively; sample scope explicitly Packet-In sources; bounded memory. |
| T07 | Table-0 reply plus flow-cookie subsets, extra table, unavailable flow reply | Correct absolute entry counts, independent validity and no assumed capacity percentage; no port-row double-counting in aggregates. |
| T08 | Independent process sampler, initial sample, Ryu busy loop/exit and PID reuse | First CPU result missing; CPU/RSS identify only Ryu; sampler continues outside event loop; exit/reuse is failure, not 0% load. |
| T09 | Learning forwarding and configured timeouts on both switches | Original L2 behavior preserved, receiver prelearned, learned priorities/cookies/timeouts consistent across treatments. |
| T10 | Log/source/flow bounds under pressure | Bounded memory and summary logs; caps/loss visible; no silent fabricated complete dataset. |

## Historical P3 acceptance design

| ID | Test | Expected outcome |
|---|---|---|
| D01 | At/either side of all high and low thresholds; two high/three low windows; intermediate values | >= high and <= low semantics correct; DP packet OR byte trigger; CP trigger independent; deterministic hysteresis and reset of streaks. |
| D02 | Invalid one/both plane inputs and duplicate/out-of-order evaluate | Invalid plane emits unknown, cannot clear alarm; valid other plane can trigger; duplicate/out-of-order cycle rejected. |
| D03 | Identical features with offline label/scenario mutation and forbidden config keys | Identical predictions; detector has no label access; controller projection rejects labels/unknown keys. |
| D04 | DP on s1/h2 and CP on s2/h3 in one aligned cycle, versus nonoverlapping alerts | Coordinated multi-port requests for contemporaneous evidence; historical alerts do not become joint A3 detection. |
| D05 | Enabled/disabled on identical fixture streams | Same pure decisions before action-induced input changes; disabled mode emits no mitigation writes/resets. |
| D06 | Drop rule content, duplicate decisions and inter-switch target | Exact priority/table/cookie/in_port, empty forwarding actions, finite hard timeout, one rule per target; inter-switch action rejected. |
| D07 | FlowMod error, barrier without rule, partial switch failure, missing acknowledgement | No false verification/containment; per-target error/timeout records; no retry flood or fictional atomic success. |
| D08 | Rule expiry/FlowRemoved, absence verification, continuing attack and observation gate | No expiry claim solely from timer; clear detector state only on confirmed absence; at least 3 s observation before another action. |
| D09 | Quiet CP under drops, high ingress RX and benign traffic on same port | Quiet CP is not automatic source recovery; DP dropping can work while RX stays high; collateral probe loss is measured. |

## Historical P4–P6 acceptance design

| ID | Test | Expected outcome |
|---|---|---|
| W01 | A0/A1 workload verification | Scheduled benign streams preserved; fixed DP flow learned after warmup; actual offered rates and incidental CP traffic recorded. |
| W02 | A2 source-MAC sequence, wraparound and L2 match | Sustained actual misses at selected calibrated rate; UDP-port-only churn is a negative control; source sequence excludes legitimate MACs. |
| W03 | A3 generator overlap, delayed/failed starts | Truth uses actual sends; no overlap means not a valid joint episode; detection output cannot redefine truth. |
| W04 | Eight-cell smoke matrix and interrupt/watchdog/error paths | A0-A3 each disabled/enabled; bounded generators; retained errors and owner-scoped cleanup on every exit. Smoke results are not evaluation claims. |
| M01 | Probe fixture: 100 scheduled, 95 unique on-time received, duplicates/late packets | Delivery=0.95 and stream survives default criterion; duplicates/late arrivals do not improve score; missed sends stay in denominator. |
| M02 | Metric fixture: onset 10 s, detect 12 s, send 12.1 s, verify 12.4 s, containment confirmed 15 s | Detection latency 2 s; dispatch delay 0.1 s; verification delay 0.3 s; time-to-containment 5 s. These are planned synthetic expectations, not measured results. |
| M03 | DP/CP alerts in different cycles; false alarm before actual onset | No joint detection from max(historical times); pre-onset alert is a false positive, not zero-latency detection. |
| M04 | Dead controller, generator underrun, attack ending, absent bins, unverified drop | None alone qualifies as defense containment; stalled/missing evidence is indeterminate; healthy disabled pressure reduction is not attributed to defense. |
| M05 | Recovery probe deadline exceeds final bin end; rule absence arrives late | Confirmation timestamp includes the latest required evidence/deadline; service recovery differs from rule expiry. |
| M06 | No detection/containment/recovery by observation end; unknown onset; A0 | Censored latency with bound, invalid onset, or not applicable respectively; never zero-filled. Failed defense attempts retained. |
| M07 | Occupancy/resource duplication on four port rows; sample gaps; paired CPU 40% vs 25% | No duplicate weighting; gaps uncovered; enabled-minus-disabled CPU overhead = 15 percentage points, not 15% relative. No capacity percentage derived. |
| M08 | Window TP/FN/FP/TN, episode unknown outcomes and missing telemetry | Correct per-plane/network denominators; reported coverage; conservative episode lower bound counts unknown outcomes; no favorable deletion of hard runs. |
| R01 | Separate calibration/evaluation manifests, frozen thresholds, seeded paired order and clean run reset | No threshold tuning on evaluation outcomes; only defense toggle differs within a matched pair; no residual rules, MAC learning or detector state. |
| R02 | Repeated eight-cell evaluation | Initial target 24 runs plus all failed attempts; actual valid/completed counts reported, not assumed. |
| R03 | Recompute CSVs/plots from raw artifacts | Reproducible numbers, units, scope, conditional means, censor counts and limitations; no fabricated measurements. |

## Exit and approval rule

Phase 0 ends with reviewed documentation and a Git checkpoint, then waits for user approval. It does not install dependencies or run the planned checks. The exact next phase is P1 environment verification after explicit instruction. All implementation, compatibility, topology, isolation, detector/mitigation behavior and experimental performance remain untested.

## Documentation-only detection/response review - 2026-11-14

Reviewed controller/ryu_app.py, controller/telemetry.py, lab/verify_telemetry.py, existing collector fixtures and project design/evidence documents. Existing P2 results above are historical and were not rerun. No Ryu/Mininet process, attack scenario, threshold calibration, detector or mitigation test was executed for this review.

The proposed batch interface in INTERFACES.md refines D01-D09. Add the following acceptance cases; all are NOT RUN:

| ID | Proposed test | Expected outcome |
|---|---|---|
| D10 | Whole-batch duplicate/missing ports, malformed rates, epoch regression, cycle skip | Reject invalid batches without partial mutation; skipped cycles break streaks; reconnect resets only affected state |
| D11 | DP/CP high on different switches, exact 0.5 s intersection, insufficient overlap, stale latch only | Joint true only with current qualified high evidence and sufficient overlap; record contributing pairs |
| D12 | Calibration/startup bursts, normal rule expiry, reconnect, intermediate values | Measured false positives and documented separation limits; no scenario-based exemption or tuning on evaluation data |
| D13 | Repeated alerts on active rules and queued Packet-Ins after verification | No timeout refresh or duplicate installation; events counted but blocked port not forwarded through Packet-Out |
| D14 | Reconnect while rule present, error/late barrier, absence unavailable | Epoch-safe reconciliation; unknown action state prevents repeated writes; no false recovery |
| D15 | Post-removal boundary-straddling windows and invalid observation windows | Only wholly post-removal evidence can justify recontainment; invalid data is never recovery |
| D16 | MAC-map growth, huge multipart evidence, writer exit, queue overflow, shutdown | Bounded state/evidence, visible losses and durable final status; no silent success |
| D17 | Missing external resource samples, global versus host Packet-In totals | Preserve telemetry rows with null resource values; expose scope/gap differences |
| D18 | Same input stream enabled/disabled before response, traffic on flagged/unflagged host ports | Identical pure decisions; no disabled writes; measure collateral on all predeclared benign streams |

Threshold boundaries and equality, disabled-mode parity, timestamp ordering, rule priority/cookie/timeout, source reset and per-plane unknown handling remain required. Benign smoke success does not imply any of these defense tests passed.

Review validation result: PASS - git diff --check, six-file documentation-only scope check, balanced Markdown fences and review-date checks. Manual contract review covered batch identity, threshold units, unknown states, epoch correlation and event/metric separation. No current validation failures; no runtime tests executed. Git emitted only line-ending normalization warnings.

## Phase 3 fixtures and live benign regression

Executed on the existing Python 3.8.10 Ubuntu lab with Ryu 4.34, OVS 2.13.8 and Mininet 2.3.0.

| Test | Actual result |
|---|---|
| Original collector unittest suite | PASS. All four tests preserved. |
| D10-D12 detector fixtures | PASS. Malformed batches leave state intact, epochs and gaps reset streaks, equality and hysteresis behave as specified, and joint detection requires sufficient current overlap. Thresholds are synthetic test inputs. |
| D13-D15 Ryu adapter fixtures | PASS. Actual Ryu message objects serialize, duplicate writes are suppressed, verification follows the barrier, and errors, expiry, reconnect and clean recovery windows are exercised. Switch replies are fixtures. |
| D16 evidence and MAC fixtures | PASS. LRU eviction, bounded raw fragments, queue overflow, write failure and shutdown accounting exercised. |
| D17 missing resource and Packet-In scope fixture | PASS. Missing resource joins retain nulls and global counters include an event excluded from host-port features. |
| D18 shared-input parity and collateral fixture | PASS. Pure decisions match for the same batches. Disabled mode emits no mitigation writes and the handler suppresses only the selected verified-active ingress. |
| Phase 2 live benign pair | PASS. 12/12 pings before and after reconnect in each mode, OpenFlow 1.3 on both switches, learning, stats, resources and complete shutdown evidence. |
| Phase 3 live benign pair | PASS. Same connectivity checks with configured shadow and enabled modes, a decision per cycle and no action under temporary smoke-only settings. |

The final unit suite reports 18 passes. Injected evidence failures emitted expected error logs. One repeat command reached the P3 smoke step with an expired temporary config path and failed before controller startup. Recreated smoke settings yielded two successful P3 runs. The smoke thresholds deliberately keep the action path idle and have no calibration value.

Pending measurements include live response effectiveness, benign collateral under actual mitigation, overload behavior, calibrated window/episode performance, response cost, and full experiment metrics.

## Phase 3 hardening verification

Fixture suite: 28 passed, 0 failed on Python 3.8.10 (18 existing cases retained, 10 new tests). The existing reconnect and expiry cases assert the approved ordered inventory and retained hold policy. New tests cover surviving rules, stale connection replies, delayed FlowRemoved, exhausted retries, incomplete inventories, OpenFlow errors, ambiguous rules, forwarding holds, observation gaps and reconnects, cooperative shutdown timeout, publication failure before rename, directory fsync failure after rename, and artifact validation before export. Injected writer failures produced expected error logs.

| Live benign configuration | Before reconnect | After reconnect | Feature rows |
|---|---:|---:|---:|
| Phase 2 instrumentation off | 12/12 | 12/12 | 112 |
| Phase 2 instrumentation on | 12/12 | 12/12 | 108 |
| Phase 3 shadow mode | 12/12 | 12/12 | 52 |
| Phase 3 enabled | 12/12 | 12/12 | 52 |

Live suite: 4 passed, 0 failed. All runs verified OpenFlow 1.3, learning, forwarding, telemetry, cleanup, clean controller exit and validated evidence before export. Artifacts were written under /tmp/sdn-p3-hardening.MdRFJs in the Ubuntu lab. The enabled run exercised live empty-inventory reconciliation. Surviving rules, failed recovery and filesystem errors were tested with fixtures. Live surviving-rule expiry, a genuinely blocked filesystem, attack response effectiveness and calibration remain unmeasured.
