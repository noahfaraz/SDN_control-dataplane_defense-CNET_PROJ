# Comparison with the three research papers

The unit of analysis matters for each comparison. The prototype scores DP and CP at the ingress-window level and joint pressure at the network-cycle and episode levels. Its only retained runtime response observation is a forced-rule diagnostic during benign traffic. The paper values below are reported results from their own evaluation settings.

## Zhao et al. — DMSTG-AD

DMSTG-AD combines time-varying graph structure and temporal traffic features for labeled intrusion detection. Table 6 reports these binary classification results. Each cell gives accuracy / F1, as percentages. The empty cells indicate an unreported result in that table. [Primary paper, Table 6](https://pmc.ncbi.nlm.nih.gov/articles/PMC13149864/#Tab6).

| Method | CIC-IDS2017 | InSDN |
|---|---:|---:|
| E-GraphSAGE | 95.41 / 95.22 | 99.81 / 99.81 |
| GCN | 96.12 / 96.07 | 99.83 / 99.83 |
| GAT | 94.41 / 94.23 | 99.78 / 99.78 |
| CNN-BiLSTM | — | 97.77 / 97.51 |
| XMF-GNN | 98.72 / 98.78 | — |
| DMSTG-AD | 99.12 / 99.11 | 99.92 / 99.92 |

DMSTG-AD's weighted multiclass F1 was 99.32% on CIC-IDS2017 and 99.87% on InSDN. Table 9 lists its 2.35 MB model, mean sample time of 0.11 ms and reported throughput of 55.78 samples/s. Mean processing time in the same table is 0.0016 ms for E-GraphSAGE, 0.0028 ms for GCN and 0.0034 ms for GAT. These per-sample processing numbers have a different start and end from the prototype's scripted onset-to-decision measurement. [Primary paper, Tables 7–9](https://pmc.ncbi.nlm.nih.gov/articles/PMC13149864/#Tab7).

In the paper's separate multiclass accuracy comparison, DMSTG-AD scored 99.34% against 97.43% for XMF-GNN, 98.32% for improved GraphSAGE, and 98.57% for XDLTDS on CIC-IDS2017. Its InSDN result was 99.88%, compared with 99.11% for E-GraphSAGE, 97.12% for CNN-BiLSTM, and 97.10% for GRAN. Removing cross-attention lowered accuracy by 3.22 and 1.31 percentage points on the respective datasets. The SDN project's overlap ablation measures only whether two supported plane alarms qualify as one joint observation. [Primary paper, Figures 7, 8 and 14](https://pmc.ncbi.nlm.nih.gov/articles/PMC13149864/).

This paper provides a traffic-classification reference. Its results give no shared measurement for finite switch-rule verification, joint DP/CP containment, or benign probes surviving a drop. The prototype likewise has no result on the paper's labeled test partitions.

## Mehra et al. — SAE-CNN-LSTM

The study used CIC-DDoS2019 and UNSW-NB15, and a Ryu/Mininet evaluation with four topology types. Table 22 reports the following results. Percentages and seconds in paired cells follow the order star/mesh, then tree/random. [Primary paper, Tables 11 and 22](https://link.springer.com/content/pdf/10.1186/s13677-026-00865-x.pdf#page=23).

| Method | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | False positives (%) | Mitigation (s) |
|---|---:|---:|---:|---:|---:|---:|
| SAE-CNN-LSTM | 99.2 / 98.9 | 98.7 / 98.4 | 98.9 / 98.6 | 98.8 / 98.5 | 0.9 / 1.0 | 1.2 / 1.4 |
| Graph-based IDS | 96.8 / 96.5 | 95.4 / 94.8 | 95.7 / 95.2 | 95.6 / 95.0 | 2.3 / 2.6 | 3.7 / 4.0 |
| Signature-based IDS | 94.5 / 94.0 | 92.9 / 92.3 | 93.3 / 92.8 | 93.1 / 92.5 | 3.6 / 3.9 | 4.3 / 4.6 |
| Statistical anomaly detection | 91.2 / 90.6 | 89.5 / 88.3 | 89.9 / 88.9 | 89.7 / 88.6 | 5.1 / 5.5 | 5.0 / 5.3 |

Table 12 reports execution time, CPU usage and memory consumption for four detection methods. The prototype has a short benign Ryu smoke comparison with process CPU and RSS, and no measured active-rule CPU and RSS pair. Hardware, workload, measurement scope and timing differ. [Primary paper, Table 12](https://link.springer.com/content/pdf/10.1186/s13677-026-00865-x.pdf#page=19).

| Detection method | Execution (ms) | CPU (%) | Memory (MB) |
|---|---:|---:|---:|
| Random Forest | 8.9 | 73.2 | 220 |
| SVM | 12.5 | 79.5 | 310 |
| CNN | 15.3 | 85.7 | 450 |
| SAE-CNN-LSTM | 10.8 | 81.3 | 390 |

In the feature-selection comparison, PCA, RFE and SAE report 97.5%, 98.2% and 99.1% accuracy at 12.5, 15.2 and 10.8 ms, respectively. The paper reports F1 of 79.4% for mixed TCP–UDP and 76.2% for mixed TCP–ICMP. These labels describe protocol classes. A3 in the SDN prototype instead labels temporal coincidence of ingress pressure and Packet-In pressure. [Primary paper, Tables 23 and 26](https://link.springer.com/content/pdf/10.1186/s13677-026-00865-x.pdf#page=25).

Mehra et al. offer the closest operational comparison because they evaluate automated rate limiting and filtering on the same controller and emulator families. Their reported 1.2–1.4 s mitigation times use a different endpoint from the 4.069–4.373 ms request-to-verification times from our benign diagnostic and the 5.775 s jointly attributed containment time from our A3 fixture. A shared definition would need the same onset, verification, load and observed containment endpoints. The prototype captures the cost to legitimate probes at the selected and reference ports. [Primary paper, Tables 7 and 22](https://link.springer.com/article/10.1186/s13677-026-00865-x).

## Gowroju et al. — RADIUS

RADIUS evaluates cross-environment intrusion detection with time-dependent state, calibrated scores and benchmark transfers. Table 2 compares the following methods. Table 4 reports accuracy between 97.3% and 98.2% when training and testing datasets differ. The datasets are CICIoT2023, ToN-IoT and UNSW-NB15. The authors identify operational latency, memory and energy on physical testbeds as future validation. [Primary paper, Tables 2 and 4 and Limitations](https://pmc.ncbi.nlm.nih.gov/articles/PMC13482336/).

| Method | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) |
|---|---:|---:|---:|---:|
| CNN | 99.3 | 99.1 | 99.6 | 99.4 |
| EWA | 99.2 | 98.9 | 98.5 | 98.7 |
| MT-EDD | 92.1 | 91.2 | 89.3 | 90.3 |
| RADIUS | 99.8 | 99.5 | 99.8 | 99.7 |

The separate architectural ablation reports F1 of 87.9% for its CNN–RNN variant, 89.2% for EABF/EWA, and 94.5% for RLSCO. The full-model F1 in that table is 99.8%. The headline values above use Table 2. [Primary paper, Table 3](https://pmc.ncbi.nlm.nih.gov/articles/PMC13482336/#Tab3).

The RADIUS study is relevant to detection under distribution shift. In this prototype, the change from ordinary A0 to legitimate HTTP already exposes sensitivity to the benign fitting mix. The prototype's provisional thresholds and three benign replay runs support a narrow sensitivity analysis. The prototype records rule verification and service recovery, which are different endpoints from calibrated score reliability.

## What the available comparison establishes

| Question | Project evidence | Limit of the comparison |
|---|---|---|
| How often does it detect? | Synthetic per-plane and joint confusion counts, episode detection, exclusions, and benign false alarms | Independent attack captures with comparable labels are absent. Fixture coverage cannot rank benchmark accuracy. |
| How much does it stop? | Active ingress rules blocked 50/50 ordinary probes on the selected port while 10/10 reference probes arrived. Scripts separately model A2/A3 pressure and response. | The live observations establish rule behavior and collateral cost. Attack suppression, prevention and multi-plane containment have no matched live result here. |
| How quickly does it act and recover? | Two measured rule verification intervals and post-removal first probes. Scripted onset, containment and recovery are also reported. | Reported sample-processing and attack-mitigation latencies in the papers use other endpoints and conditions. |
| What resources does it cost? | Absolute table entries for both diagnostic runs, benign legacy process measurements, and modeled paired costs | CPU and RSS during active mitigation, comparable hardware/load, and a validated effective table capacity are unavailable. |

[Project evaluation and evidence](report.md).

## References

1. Zhao, J., Zhang, D., He, Q., Lin, M. and Yang, Y. (2026). *DMSTG-AD: an SDN intrusion detection method based on dynamic multi-scale spatio-temporal graph neural network*. Scientific Reports 16, 14528. [DOI](https://doi.org/10.1038/s41598-026-44360-4).
2. Mehra, A. et al. (2026). *SAE-CNN-LSTM-based anomaly detection and mitigation framework for cloud-centric SDN environments*. Journal of Cloud Computing 15, 28. [DOI](https://doi.org/10.1186/s13677-026-00865-x).
3. Gowroju, S. et al. (2026). *Invariant state modelling for robust adaptive intrusion detection in software-defined internet of things environments*. Scientific Reports 16, 25826. [DOI](https://doi.org/10.1038/s41598-026-55503-y).
