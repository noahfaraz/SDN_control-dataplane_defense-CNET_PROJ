# Progress

## Local live dashboard complete — 2026-11-25, Asia/Karachi

Added `lab/dashboard.py`, `lab/dashboard_worker.py`, `lab/dashboard_static/{index.html,style.css,app.js}`, `Start-Dashboard.ps1`, `docs/DASHBOARD.md` and `tests/test_dashboard.py`. Updated README, architecture, interfaces, dataset-schema notes, project context, test plan, experiment log and this progress entry. The app starts the existing finite four-host benign diagnostic, projects fresh logs to localhost, offers defense on/off, Start/Stop/restart and displays validated results. No controller, detector, mitigation, evidence, topology or requirements file was changed for this addition.

Verification: 76/76 combined fixture tests passed (62 prior plus 14 new), zero failures; JS syntax and launcher parsing passed. Three new live benign runs completed with 679/634/663 validated events, plus one interrupted run whose result stayed unaccepted. Browser controls, history and summary download worked. Stop/restart left no bridges or controller listener. [Exact live records](EXPERIMENT_LOG.md) and [checks/untested paths](TEST_PLAN.md).

The user can now launch from PowerShell as documented in [DASHBOARD.md](DASHBOARD.md). The verification server was stopped cleanly after browser checks, leaving port 8088 available for the user's launcher. Results history is session-scoped and raw files live under /tmp/sdn-dashboard-runs. Existing research results and provisional thresholds are preserved. Exact next task: user rehearsal through the Windows launcher and demo with defense off, then on. Further attack evaluation or topology expansion is outside this dashboard addition.

## Current handoff — 2026-11-15, Asia/Karachi

The offline evaluation and write-up are complete for the available data. The archived Mininet pair shows benign rule verification, collateral loss, and forwarding after removal. The A2/A3 fixtures show how the implementation recognizes concurrent pressure and how the evaluator computes response costs from scripted evidence. Both threshold configurations remain provisional. [Final report](../results/final-evaluation/report.md).

| Phase | Implemented and verified | Still open |
|---|---|---|
| 0–1 | Research design, pinned WSL lab and OpenFlow 1.3 connectivity | No new setup needed for the current checkout |
| 2 | Learning switch, native telemetry, integrity checks and live reconnect | Capacity percentage requires independently verified table capacity |
| 3 | Rule detector, finite ingress mitigation, epoch-safe recovery and shutdown fix | Live reconnect with an in-flight drop and live action failure were not exercised |
| 4 | Benign A0/A1/A2 runs, A3 overlap view, synthetic replay and validated exports | Independent pressure labels and supported final thresholds |
| 5 | Retained-evidence comparisons, paired live benign diagnostics, and synthetic response-cost scoring | Independently labeled attack outcomes and paired process measurements during active mitigation |
| 6 | Offline component ablation, retained resource analysis, four figures, and the three-paper comparison | Matched operational measurements against published methods |
| 7 | Report, assignment checklist, and verified offline reproduction instructions | Course Phase 2 submission and instructor feedback were unavailable for reconciliation |

Git baseline `730d882` records the original Phase 5 evaluation. The retained-evidence recheck passed 43 tests and validated both recorded probe sessions. The prior live post-fix run finalized 641/641 records. The recheck used saved artifacts and ran offline.

The new analysis ran 96 comparisons across four detector policies and two provisional settings. It confirmed the DP-only origin of the historical A1 benign alarms and the effect of the 500 ms overlap requirement. The resource analysis recovered nine CPU intervals and ten RSS samples per archived Phase 2 mode. The legacy toggle logged extra telemetry and predates active mitigation. [Ablation report](../results/offline-ablation/report.md) · [Observed resource samples](../results/final-evaluation/legacy-resources.json).

Prior external evidence screening found that `OpenSDNDataset-master.zip` contains generation code and topology files, with zero recorded traces or label files. The public LAN-SDN-NIDS listing exposes aggregates and the documented attacks ran sequentially. For A3, independent ground truth requires synchronized measurements for both workloads and evidence of overlap in the same run. [LAN-SDN-NIDS dataset record](https://doi.org/10.21950/QMAXKP).

The [synthetic A2/A3 bundle](../results/synthetic-a2-a3/manifest.json) passed structural validation. Its [offline detector replay](../results/synthetic-a2-a3-replay/report.md) processed 13 fixtures under both provisional settings. Both detected the matched A2 and A3 episodes, met the 500 ms boundary and rejected a positive joint alarm at 499 ms. The wider setting missed the byte-rate-only A3 episode, and the reconnect case was indeterminate.

The [offline response and cost analysis](../results/synthetic-a2-a3-response/report.md) scored all 13 fixtures and two matched pairs, preserving unconfirmed containment and recovery where proof was incomplete. The working-tree suite passed 62 tests, and the tracked checkpoint passed 61. The documented replay, ablation, calibration and archival recheck reproduced their results, and the four figures were checked visually and by regeneration. This milestone ran from saved files. [Test plan](TEST_PLAN.md).

The remaining task is submission review against the course rubric. The reproduction guide maps the seven assignment requirements to their evidence. Live attack detection, containment and recovery, full mitigation CPU/RSS, and a verified table capacity remain unmeasured. [Reproduction guide and checklist](../results/final-evaluation/REPRODUCE.md).

## Historical Phase 5 evaluation

Replayed the retained Phase 4 observations and synthetic cases under both provisional threshold sets. Completed a paired live benign diagnostic with mitigation disabled and enabled, including reconnect and evidence finalization checks. The enabled run verified and removed two finite ingress rules on h1, with collateral loss and forwarding recovery measured. All 41 tests passed. See [the evaluation report](../results/phase5_evaluation/report.md) and [the experiment log](EXPERIMENT_LOG.md). Independent attack sensitivity, mitigation effectiveness, and frozen thresholds remain open. Continue with a separately authorized analysis or independent evidence review.

## Historical Phase 4 operational comparison

Completed the comparison pipeline for live benign observations, normalized trace inputs and synthetic fixtures. Ran ordinary live A2, reused its same-run DP/CP measurement intervals for A3, and replayed both provisional sets. 37 fixtures and the live reconnect and interruption checks passed. Phase 5 later used this evidence.

Last updated 2026-11-14, Asia/Karachi.

## Historical Phase 2–3 status

Phase 2 completed in the dedicated Ubuntu 20.04.6 WSL 2 lab with Python 3.8.10, Mininet 2.3.0, OVS 2.13.8 and Ryu 4.34. The user approved the detection and response design, and Phase 3 implementation and fixture verification are complete.

## Files

Created `controller/ryu_app.py`, `controller/telemetry.py`, `lab/verify_telemetry.py`, `tests/test_telemetry.py` and `results/benign_telemetry.csv`. Extended the existing stock smoke harness for reuse. Updated README, project context, architecture, interfaces, data schema, test plan and experiment log.

## Verified results

- Four Python 3.8 collector tests passed. Both benign Mininet modes passed OpenFlow 1.3 verification, MAC learning, exercised forwarding rules, 12/12 pings before and after s2 reconnect, and cleanup.
- Verified periodic port, flow and table statistics, Packet-In counts, process CPU/RSS, and new baselines after reconnect. The final off/on runs exported 44/40 rows. The committed example comes from the off run.
- The initial start timed out after an evidence attribute shadowed Ryu's internal event queue. An immediate retry hit a TCP bind issue, and a later reconnect check used an old OVS UUID. The fixes passed both final runs.
- Occupancy percentage is blank in the smoke data because no verified table limit was available. The real-capacity branch, logger overflow under pressure, process exit/PID reuse, shaped links and evaluation workloads remain untested.

Prior checkpoints are `50c8302` and `078303a`. The Phase 2 checkpoint records benign forwarding and telemetry.

## Historical Phase 4 exit status

Phase 4 delivered the live benign dataset pipeline and offline detector replay. The retained benign results exposed alarms under ordinary load. Threshold selection remained unresolved when Phase 5 began.

## Prior design review deliverables

Updated INTERFACES.md with the unified batch decision contract, thresholds/calibration, temporal joint evidence, bounded response/recovery, benign collateral and source-review findings. Synchronized ARCHITECTURE.md, DATASET_SCHEMA.md, PROJECT_CONTEXT.md and TEST_PLAN.md. Updated this progress record. No files were created and no Python, requirements or results files were modified.

Validation for this task is documentation-only: source inspection and static consistency/whitespace checks. No runtime tests were rerun. Detector, mitigation, calibration and new acceptance cases remain NOT RUN. Review findings are not claimed as reproduced test failures. Historical Phase 2 passes and corrected failures remain recorded above.

Actual review checks passed: git diff --check, documentation-only changed-file scope, balanced fences and review dates. No current check failed. Runtime detector/response and calibration remain untested.

## Phase 3 deliverables

Created controller/defense.py, controller/mitigation.py, controller/evidence.py, tests/test_defense.py and tests/test_response.py. Updated the Ryu application, added a completed-snapshot reader to telemetry, and updated the benign verifier to retain every feature row and check final evidence integrity. Updated README, interfaces, architecture, dataset schema, context and test plan. The pure detector checkpoint is 4a494e4.

All 18 fixtures passed, including the four original collector tests. The final P2 and P3 benign smoke pairs passed OpenFlow 1.3 connectivity, learning, 12/12 pings before and after reconnect, telemetry export and graceful shutdown checks. A final P3 rerun initially stopped before launching Mininet because its temporary config path was missing. Fresh temporary configs resolved it. No live containment, calibrated detection performance or collateral rate has been established.

## Phase 3 hardening complete

Implemented current-epoch mitigation recovery and separate forwarding holds. A barrier and bounded cookie-scoped inventory establish safe rearm. Exhausted recovery stays visible and retains the hold. The benign supervisor now requires successful shutdown and validates status types, counters, JSONL identity and sequence, and raw omission indicators before exporting the CSV.

Changed controller/mitigation.py, controller/ryu_app.py, controller/evidence.py, lab/verify_environment.py, lab/verify_telemetry.py and tests/test_response.py. Added tests/test_evidence_hardening.py. Updated INTERFACES.md, DATASET_SCHEMA.md, TEST_PLAN.md and this progress entry. The detector and its thresholds are unchanged.

Verification: 28/28 fixtures and 4/4 benign live reconnect runs passed. Reconnect with a surviving rule and filesystem publication failures were exercised with fixtures. Live workload calibration and response effectiveness remain untested. Phase 3 work stops here. The Phase 4 plan has been updated from the full brief.

## Updated Phase 4 plan

[PHASE_4_PLAN.md](PHASE_4_PLAN.md) records the work order, files, live benign measurements, offline pressure scenarios, telemetry gaps, validation checks and rule threshold calibration. The phase table in PROJECT_CONTEXT.md points to this plan.

Implemented the fixed topology, bounded A0/A1 workloads, run manifests and validated native and five-cycle CSVs. Ran live fitting and held-out benign workloads, replayed the existing detector and saved the provisional thresholds and alarm counts. A2 and A3 behavior was exercised with synthetic fixtures.

Final verification passed 31 unit tests, one live benign reconnect regression, and a live interruption and concurrent-runner check. Retained the final three workload runs and calibration report in the sibling workspace directory `phase4-evidence-2InpD9`. See [EXPERIMENT_LOG.md](EXPERIMENT_LOG.md) for exact counts. The controller modules and pinned lab environment were preserved.

Replayed the 12 A1 benign alarm windows and traced them to two HTTP endpoints, two consecutive high windows per endpoint, and alarm persistence into one low window per endpoint. A benign-only sensitivity check using the wider load envelope eliminated alarms on the replayed runs. Its A1 result is in-sample. The three runs remain calibration and benign-check evidence.
