# Reproduce the offline evaluation

Start in `sdn-security`. All analysis commands below read saved files and write new outputs. They require no elevated Linux privileges or running Mininet topology. The existing Python 3.8.10 WSL virtual environment provides the project dependencies, including imports used when parsing archived Mininet artifacts.

## 1. Rebuild the fixture scores and ablation

```bash
cd '/mnt/c/Users/hp/Documents/ChatGPT/CNET projct/sdn-security'
sdn_python=/opt/sdn-lab/venv/bin/python
sdn_repro=$(mktemp -d /tmp/sdn-offline-review.XXXXXX)

"$sdn_python" -B -m lab.replay_synthetic results/synthetic-a2-a3 "$sdn_repro/replay"
"$sdn_python" -B -m lab.evaluate_synthetic_response results/synthetic-a2-a3 \
  "$sdn_repro/replay/summary.json" "$sdn_repro/response"
"$sdn_python" -B -m lab.ablate_sdn results/synthetic-a2-a3 "$sdn_repro/ablation" \
  --benign-snapshot results/offline-ablation/benign-inputs.json

for item in report.md summary.json decisions.jsonl; do
  cmp "results/synthetic-a2-a3-replay/$item" "$sdn_repro/replay/$item"
done
for item in report.md summary.json; do
  cmp "results/synthetic-a2-a3-response/$item" "$sdn_repro/response/$item"
  cmp "results/offline-ablation/$item" "$sdn_repro/ablation/$item"
done
```

`cmp` prints nothing when files match. The normalized benign snapshot embeds source file digests and all detector inputs needed by the ablation. The fixture manifest includes raw record hashes and scenario truth. The larger report and JSON outputs record per-case counts, uncertainty from missing windows and censored observations, A2/A3 response attribution, and both threshold configurations. [Input manifest](../synthetic-a2-a3/manifest.json) · [Detector replay](../synthetic-a2-a3-replay/report.md) · [Response analysis](../synthetic-a2-a3-response/report.md) · [Ablation](../offline-ablation/report.md).

## 2. Check the saved benign calibration and diagnostics

These commands use the archived raw logs in sibling workspace directories. If you have a fresh Git checkout, copy those archives to the documented paths first. The committed reports and normalized inputs are sufficient for reading the results and rebuilding the figures.

```bash
sdn_phase4=../phase4-evidence-2InpD9
sdn_observed=../phase4-comparison-fd817965/a2-retry
sdn_diagnostics=../phase5-live-e92OrZ

"$sdn_python" -B -m lab.calibrate --fit "$sdn_phase4/a0-fit" \
  --check "$sdn_phase4/a0-check" "$sdn_phase4/a1-check" --output "$sdn_repro/original.json"
"$sdn_python" -B -m lab.calibrate --fit "$sdn_phase4/a0-fit" "$sdn_phase4/a1-check" \
  --check "$sdn_phase4/a0-check" --output "$sdn_repro/wide.json"
"$sdn_python" -B -m lab.evaluate --retained "$sdn_phase4" --observed "$sdn_observed" \
  --mitigation "$sdn_diagnostics/benign-disabled" "$sdn_diagnostics/benign-enabled" \
  --output "$sdn_repro/benign"
for item in report.md summary.json; do
  diff --strip-trailing-cr "results/phase5-retained-recheck/$item" "$sdn_repro/benign/$item"
done
"$sdn_python" -B -m lab.ablate_sdn results/synthetic-a2-a3 "$sdn_repro/ablation-from-raw" \
  --benign "$sdn_phase4/a0-check" "$sdn_phase4/a1-check" "$sdn_observed"
for item in report.md summary.json benign-inputs.json; do
  cmp "results/offline-ablation/$item" "$sdn_repro/ablation-from-raw/$item"
done
"$sdn_python" -B -m lab.summarize_retained_resources ../tmp/p2-off-final ../tmp/p2-on-final \
  "$sdn_repro/legacy-resources.json"
cmp results/final-evaluation/legacy-resources.json "$sdn_repro/legacy-resources.json"
```

The original and wider settings match the [threshold table](report.md#2-data-preprocessing-and-calibration). The retained benign recheck validates 580 and 583 controller events for the two mitigation runs. The legacy pair contributes 18 valid CPU intervals and 20 RSS samples in total.

## 3. Rebuild the four figures

Use a separate plotting interpreter, leaving the pinned controller environment available for the regression suite. Figure reproduction was verified with Python 3.12.14, ReportLab 4.4.9, pypdfium2 5.13.0 and Pillow 13.0.0. From `sdn-security`, with that plotting interpreter available as `python`, choose an output directory that does not yet exist.

```bash
python -B -m lab.plot_final_evaluation results evaluation-figures
```

- `ablation.png` reads the saved policy comparison.
- `benign-delivery.png` reads the retained probe totals and per-rule delivery.
- `synthetic-timing.png` reads fixture truth, decisions, and rule, containment and recovery timestamps.
- `retained-resources.png` reads weighted means and elapsed-time process samples from the historical benign pair.

## 4. Run the regression suite

```bash
"$sdn_python" -B -m unittest discover -s tests -v
```

The suite covers the collector, detector, response adapter, evidence finalization, dataset, calibration, replay, cost calculations and ablations. The shutdown regression starts a local Ryu process and sends it a process signal. The suite uses no Mininet workload. [Test results](../../docs/TEST_PLAN.md).

## Assignment checklist

| Requirement | Deliverable | Evidence limitation |
|---|---|---|
| 1. Implement the proposed methodology | Ryu project, fixed topology and documented revised rule-based approach | Original course Phase 2 submission and class feedback were unavailable for reconciliation |
| 2. Dataset and preprocessing | Validated native and five-cycle windows, independent fixture labels, separate benign fitting/check run IDs, and retained and synthetic manifests | Live recordings contain ordinary traffic. A2/A3 pressure cases are constructed |
| 3. Baseline evaluation | Defense-off probe run, matched synthetic treatments, and DP-only and CP-only detector baselines with confusion counts, coverage and episode latencies | The enabled synthetic cases model outcomes. Independent attack performance is unmeasured |
| 4. Graphical results | Four figures covering ablation, probe delivery, response timing and process usage | Each plot uses its labeled source and scope |
| 5. Comparison with research | The three original papers, their named baseline results and endpoint comparisons | Datasets, labels and timing differ across studies |
| 6. Component ablation | Four policies, two settings and 96 run/configuration comparisons on shared inputs | Variants were evaluated at the detection layer. Counterfactual network and response costs are unmeasured |
| 7. Results analysis and discussion | Findings, operational costs and limitations for both research questions | Thresholds remain provisional. Attack effectiveness, full mitigation CPU/RSS and table capacity percentage are unavailable |

[Final report](report.md) · [Literature comparison](related-work.md) · [Run ledger](../../docs/EXPERIMENT_LOG.md#run-ledger).
