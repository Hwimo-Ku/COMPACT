# COMPACT: Task Clustering for Resource-Efficient Multi-output Trees in Programmable Switches

## Overview

COMPACT selects which classification tasks share a decision tree under a TCAM budget without exhaustive model training. It estimates TCAM usage from reference trees, filters candidate sets of task clusters by the budget, and ranks them using SHAP-based feature importance similarity. The selected trees are trained and their TCAM usage is checked using their leaf counts.

A task cluster contains one or more tasks that use the same tree. A set of task clusters covers all tasks, with each task in exactly one cluster.

<p align="center">
  <a href="figures/system_model.svg"><img src="figures/system_model.svg" alt="COMPACT system model" width="850"></a>
</p>

This repository provides controller-side task clustering and a BMv2 packet inference example for seven traffic classification tasks. The prepared P4 programs use the v1model architecture.

## Evaluation Results

The following figures show the thesis evaluation results. Classification accuracy is averaged equally across the seven tasks. TCAM usage is calculated using the Tofino block allocation model: 44 match bits and 512 entries per block, with 288 blocks as the pipeline capacity. BMv2 runs the inference rules; its compiler does not measure Tofino TCAM usage.

### Classification Accuracy and TCAM Reduction

Maximum tree depth is 18. TCAM reduction is relative to the single-task trees at that depth. Best-case and Worst-case are the highest- and lowest-accuracy configurations among the 877 evaluated configurations whose trained-tree TCAM usage fits each budget.

<p align="center">
  <a href="figures/performance_under_tcam_budget.svg"><img src="figures/performance_under_tcam_budget.svg" alt="Classification accuracy and TCAM reduction by TCAM budget" width="850"></a>
</p>

At a 10% TCAM budget, COMPACT achieves 87.08% classification accuracy, compared with 87.11% for single-task trees, and reduces TCAM usage by 40%. At 5%, only the all-task configuration fits the budget, so all three methods select the same configuration.

### Effect of Maximum Tree Depth

COMPACT's TCAM budget is fixed at 10%. The same maximum depth is used for COMPACT and the two baselines at each depth.

<p align="center">
  <a href="figures/effect_of_maximum_tree_depth.svg"><img src="figures/effect_of_maximum_tree_depth.svg" alt="Classification accuracy and TCAM usage by maximum tree depth" width="850"></a>
</p>

### Model Construction Time

The table reports recorded controller-side component timings. At a 10% budget, the reported total is 6.328 s for COMPACT and 81.193 s for exhaustive search, a reduction of 92.21%. These totals combine recorded serial component measurements; they are not the elapsed time of the BMv2 example below. Execution times vary by machine.

<p align="center">
  <a href="figures/model_construction_time.svg"><img src="figures/model_construction_time.svg" alt="Controller-side model construction time" width="1000"></a>
</p>

## Repository Structure

```text
COMPACT/
├── README.md
├── requirements.txt
├── scripts/       # Training, cluster selection, rule export and packet tools
├── p4/            # Prepared BMv2 P4 programs
├── data/          # 153-bit inputs, seven label files and fixed split metadata
├── commands/      # Prepared rules for the default example
├── expected/      # Python model predictions used for packet validation
└── figures/       # System model and evaluation figures
```

Training creates `models/`. Compilation creates `build/`. Packet experiments write `results/`. These generated directories are excluded from version control.

The existing script and P4 filenames are preserved. The strings `top030`, `low030` and `_30` in those filenames are legacy identifiers. Both provided models now use all 153 input bits; they do not select the highest- or lowest-ranked 30 bits.

## Requirements

- Linux with Python 3.8-3.11
- [p4c](https://github.com/p4lang/p4c), providing `p4c-bm2-ss`
- [BMv2](https://github.com/p4lang/behavioral-model), providing `simple_switch` and `simple_switch_CLI`
- `ip` from iproute2 and permission to use `sudo`
- Python packages listed in [requirements.txt](requirements.txt)

Install the Python packages in the environment used for training:

```bash
python3 -m pip install -r requirements.txt
```

The `sudo python3` interpreter used for packet sending and receiving also needs Scapy. Check it with:

```bash
sudo python3 -c "import scapy.all"
```

## Execution Steps

Open **three terminals**. The default example uses **maximum depth 18** and a **10% TCAM budget**. The prepared P4 files match this configuration.

Clone the repository, or download and extract it:

```bash
git clone https://github.com/Hwimo-Ku/COMPACT.git
cd COMPACT
```

Run the commands below from the repository root. If the repository contents are placed at `/home/mncgpu4/COMPACT/COMPACT_sw`, use that directory instead. No account-specific path is required by the Python code.

### Terminal A: Train and Export Rules

```bash
python3 scripts/train_select_export_rules.py --depth 18 --tcam-budget-percent 10
```

The command trains the reference trees, selects the task clusters, exports the selected models and ternary rules, and refreshes the Python prediction files used by the receiver. It checks compatibility with the prepared P4 tables and does not rewrite P4 source code.

Expected selection:

```text
Selected cluster set: {3} | {4} | {5,7} | {1,2,6}
```

The estimated TCAM allocation is 28 blocks, and the allocation calculated from trained-tree leaf counts is 24 blocks. See [data/README.md](data/README.md) for task IDs and input format.

### Terminal A: Compile the Prepared P4 Program

```bash
mkdir -p build logs results

p4c-bm2-ss --p4v 16 \
  -o build/Hwimo_top030_proposed.json \
  p4/hwimo_top030_proposed_bmv2.p4
```

Continue after compilation completes without errors.

### Terminal A: Prepare Interfaces

The example uses two veth pairs: `veth0`/`veth1` and `veth2`/`veth3`. The creation commands below reuse an existing pair. If a named interface already exists, check that it has the expected peer.

```bash
ip link show veth0 >/dev/null 2>&1 || sudo ip link add veth0 type veth peer name veth1
ip link show veth2 >/dev/null 2>&1 || sudo ip link add veth2 type veth peer name veth3

sudo ip link set dev veth0 up
sudo ip link set dev veth1 up
sudo ip link set dev veth2 up
sudo ip link set dev veth3 up

ip -br link
```

All four interfaces must be present and up before starting the switch.

### Terminal A: Start the Switch

```bash
sudo simple_switch \
  --device-id 30 \
  -i 0@veth0 \
  -i 1@veth2 \
  --thrift-port 10090 \
  build/Hwimo_top030_proposed.json
```

Leave this terminal running. Device ID 30 and port 10090 must not be used by another running switch instance.

### Terminal B: Insert Rules and Start the Receiver

Open the repository root in Terminal B, then insert the rules:

```bash
awk 'NF && $1 !~ /^#/' commands/Hwimo_top030_proposed_commands.txt \
  | simple_switch_CLI --thrift-port 10090
```

After confirming that rule insertion completed without errors, start the receiver:

```bash
sudo python3 scripts/receiver.py \
  --program proposed \
  --iface-out veth3 \
  --limit 0
```

Wait until the receiver is listening before starting the sender.

### Terminal C: Send Test Packets

Open the repository root in Terminal C, then run:

```bash
sudo python3 scripts/sender.py \
  --program proposed \
  --iface-in veth1 \
  --limit 0 \
  --send-interval 0.01 \
  --progress-every 1
```

`--limit 0` sends all 20,336 test inputs. Do not run another packet replay tool at the same time.

### Check Results and Stop

Terminal B reports received packets, agreement with Python model predictions, and per-task classification accuracy against the label files. The expected prediction CSV is not the ground-truth label file.

```text
results/RecvPkt_Hwimo_top030_proposed.txt
results/bmv2_top030_proposed_receiver_summary.json
results/bmv2_top030_proposed_receiver_predictions.csv
```

After the test, press `Ctrl+C` in Terminal A to stop the switch.

## Additional Tools

For controller-side selection without running BMv2:

```bash
python3 scripts/cluster_set_selection.py --depth 18 --tcam-budget-percent 10
```

This prints the selected clusters, estimated and trained-tree TCAM allocations, and task-wise Python accuracy. It does not deploy rules to a switch. See [scripts/README.md](scripts/README.md) for the other tools.

The selector accepts other depths and budgets, but the provided P4 example is prepared for depth 18 and a 10% budget. A different selected configuration may need corresponding P4 tables before packet inference can be run.

## Troubleshooting

- **`OSError: [Errno 19] No such device`**: check `ip -br link`. The sender requires `veth1`, and the receiver requires `veth3`. Create missing pairs and bring all four interfaces up.
- **Rule insertion cannot connect**: keep Terminal A running and use thrift port `10090` in the rule insertion command.
- **Selected clusters differ from the prepared P4 tables**: use the default depth and budget, matching input files and pinned training dependencies, or prepare P4 tables for the new configuration.
- **Receiver remains waiting**: verify that it started before the sender, check interface and switch status, and compare the selected and received packet counts. Missing packets must not be interpreted as a completed full test.

Local checks have verified training, rule/model prediction agreement, and P4/rule/packet layout compatibility. They do not replace a successful P4 compilation and packet replay in the target Linux environment.
