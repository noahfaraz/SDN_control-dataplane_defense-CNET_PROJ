# Phase 4 implementation plan

The operational comparison supports live A0/A1 measurements, ordinary live A2 Packet-In observations, A3 same-run interval overlap, normalized trace import and synthetic A2/A3 regression cases. The A3 live view uses measured DP and CP from one run. See [EXPERIMENT_LOG.md](EXPERIMENT_LOG.md) for results and limits.

This document retains the Phase 4 plan and its implemented scope. The two threshold sets remain provisional. The later Phase 5 diagnostics compare retained observations and measure benign mitigation behavior. The repeated evaluation matrix remains open.

## Work and files

1. **Topology and runner.** Add `lab/topology.py` and `lab/experiment.py`. Reuse the fixed host-to-port map, Mininet startup and teardown, OVS isolation checks, Ryu launcher, process sampler, and strict evidence validator in the existing benign harness. Give each experiment a deterministic ID and seed and each attempt a distinct run ID. Validate the local endpoints and limits, use exclusive run directories and a lab lock, enforce workload and run deadlines, and clean up only resources owned by the run. Preserve failed manifests and logs.
2. **Workload and evidence.** Add `lab/traffic.py` for ordinary network tests within the lab. Record scheduled and actual start/stop times, host and ingress identities, endpoints, counts, and receiver observations when available. Use the same Linux monotonic clock as the controller and record its boot ID. Use disposable lab processes for HTTP and optional iPerf3, with the existing pinned environment and Python standard library.
3. **Dataset and calibration.** Add `lab/dataset.py` for validated joins and CSV export, and `lab/calibrate.py` for offline replay and threshold reporting. Use the existing controller configuration and evidence formats. The five Phase 3 controller modules are outside the edit scope. If the existing evidence validator needs to move for reuse, retain its checks and the benign harness entry point.
4. **Tests and documentation.** Add `tests/test_experiment.py`, `tests/test_dataset.py`, and targeted calibration fixtures. Update README, INTERFACES, DATASET_SCHEMA, TEST_PLAN, ARCHITECTURE, PROGRESS, and EXPERIMENT_LOG with the implemented commands, schemas, limitations, and actual results.

## Scenario coverage

| Scenario | Planned evidence |
|---|---|
| A0, benign baseline | Live ICMP and HTTP with varying benign intensity, plus optional iPerf3 if installed. Measure ordinary ingress rates, Packet-Ins and observed alarms. |
| A1, data-plane load | Live rate-limited throughput measurement between fixed lab hosts. Record configured and observed load and send/receive counts. Label it as a benign load test. |
| A2, control-plane pressure | Measure ordinary live Packet-Ins during benign connection setup. Exercise pressure detection offline with suitable existing traces, if available, or explicitly synthetic telemetry fixtures. |
| A3, overlapping plane pressure | Exercise joint detection offline using paired DP/CP input with documented overlap. Label synthetic inputs explicitly and report them separately from live measurements. |

Attack generators, source-MAC spoofing, and automated offensive runs are outside this implementation plan. Live A0/A1 data support operational checks and benign calibration observations. A2/A3 fixture results support logic verification. They cannot establish live attack separation or mitigation effectiveness.

## Windows and calibration

- Export native near-one-second records and derive five-second analysis windows offline. Compute rates from deltas and the actual observed intervals. Keep DP, CP and flow validity separate, record coverage, and preserve nulls and counter reset flags. Preserve boundaries and use only supporting intervals with sufficient coverage. Five-second export does not alter detector timing.
- Join playback or run truth offline using run ID, connection epoch, switch, ingress port and timestamp. Record schedule and observed source/receiver evidence independently of decisions. Use controller Packet-In counts to check CP observations at ingress/window resolution. The existing controller does not expose individual Packet-In timestamps or causal traffic attribution. Retain transition windows and exclude them from the relevant steady-state scores. Require a verified intersection of activity intervals for combined labels.
- Report learned-flow inventory and valid active-flow counts. Export absolute table entries and use an occupancy percentage only when capacity is verified. Mark precise new-flow counts unavailable where snapshots cannot establish them.
- Use whole calibration runs to compare benign bursts and available labeled observations. Replay the existing detector with candidate high and low DP packet-rate, DP bit-rate, and CP Packet-In-rate values, using the original cycle order and hysteresis. Save distributions, false-alarm counts with denominators, usable-window coverage, configuration and rationale. Freeze all six values only when the evidence supports them. Report unsupported thresholds as unresolved and retain separate evaluation run IDs for Phase 5.

## Acceptance and deliverables

- Run existing Phase 3 fixtures and the benign Mininet reconnect smoke. Check bounded shutdown, interruption cleanup, isolation, concurrent launch rejection and preservation of incomplete runs.
- Verify telemetry timestamps, mixed traffic labels, temporal overlap, resets, missing intervals, schema types, unique keys and evidence validation before CSV export.
- Deliver commands, a run manifest and raw evidence per attempt, validated window CSVs, row counts and class distributions by provenance, coverage and missingness summaries, calibration records and supported threshold values, and exact test and experiment results. Report excluded, failed and untested cases explicitly.
