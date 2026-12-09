# COMPACT: Task Clustering for Resource-Efficient Multi-output Trees in Programmable Switches

## Overview

COMPACT selects which classification tasks share a decision tree under a TCAM budget without exhaustive model training. It estimates TCAM usage from reference trees, filters candidate sets by the budget, and ranks them using SHAP-based feature importance similarity. The selected trees are trained and their TCAM usage is checked using their leaf counts.

<p align="center">
  <a href="figures/system_model.svg"><img src="figures/system_model.svg" alt="COMPACT system model" width="850"></a>
</p>

This repository provides task clustering and a BMv2 inference example for seven traffic classification tasks with a shared 153-bit input vector.

## Evaluation Results

Classification accuracy is averaged equally across the seven tasks. TCAM usage is calculated using the Tofino block allocation model.

### Classification Accuracy and TCAM Reduction

Maximum tree depth is 18, and TCAM reduction is measured relative to single-task trees. Best-case and Worst-case are the highest- and lowest-accuracy configurations whose trained-tree TCAM usage fits each budget, among the 877 evaluated configurations.

<p align="center">
  <a href="figures/performance_under_tcam_budget.svg"><img src="figures/performance_under_tcam_budget.svg" alt="Classification accuracy and TCAM reduction by TCAM budget" width="850"></a>
</p>

At a 10% TCAM budget, COMPACT achieves 87.08% classification accuracy, compared with 87.11% for single-task trees, while using 40% less TCAM.

### Effect of Maximum Tree Depth

COMPACT's TCAM budget is fixed at 10%. All three schemes use the same maximum depth at each evaluation point.

<p align="center">
  <a href="figures/effect_of_maximum_tree_depth.svg"><img src="figures/effect_of_maximum_tree_depth.svg" alt="Classification accuracy and TCAM usage by maximum tree depth" width="850"></a>
</p>

### Model Construction Time

The table compares recorded controller-side component times. At a 10% budget, their sum is 92.21% lower for COMPACT than for exhaustive search.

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
├── data/          # 153-bit inputs, task labels and train/test split metadata
├── commands/      # Switch rules for the default example
├── expected/      # Python model predictions for packet validation
└── figures/       # System model and evaluation figures
```

See [data/README.md](data/README.md) for task IDs and input format. Training creates `models/`, compilation creates `build/`, and packet experiments write `results/`.

## Requirements

- Linux with Python 3.8-3.11
- [p4c](https://github.com/p4lang/p4c), providing `p4c-bm2-ss`
- [BMv2](https://github.com/p4lang/behavioral-model), providing `simple_switch` and `simple_switch_CLI`
- `ip` from iproute2 and permission to use `sudo`
- Python packages in [requirements.txt](requirements.txt)

```bash
python3 -m pip install -r requirements.txt
```

Scapy must also be available to the Python interpreter used with `sudo`.

## Execution Steps

Open **three terminals** and run all commands from the repository root. The prepared P4 example uses **maximum depth 18** and a **10% TCAM budget**.

```bash
git clone https://github.com/Hwimo-Ku/COMPACT.git
cd COMPACT
```

### Terminal A: Train and Export Rules

```bash
python3 scripts/train_select_export_rules.py --depth 18 --tcam-budget-percent 10
```

This trains the reference and selected trees, exports inference rules, and updates the receiver's model prediction files.

Expected selection:

```text
Selected cluster set: {3} | {4} | {5,7} | {1,2,6}
```

### Terminal A: Compile P4

```bash
mkdir -p build logs results

p4c-bm2-ss --p4v 16 \
  -o build/Hwimo_top030_proposed.json \
  p4/hwimo_top030_proposed_bmv2.p4
```

### Terminal A: Prepare Interfaces

Create the two veth pairs if missing, and bring all four interfaces up.

```bash
ip link show veth0 >/dev/null 2>&1 || sudo ip link add veth0 type veth peer name veth1
ip link show veth2 >/dev/null 2>&1 || sudo ip link add veth2 type veth peer name veth3

sudo ip link set dev veth0 up
sudo ip link set dev veth1 up
sudo ip link set dev veth2 up
sudo ip link set dev veth3 up

ip -br link
```

### Terminal A: Start the Switch

```bash
sudo simple_switch \
  --device-id 30 \
  -i 0@veth0 \
  -i 1@veth2 \
  --thrift-port 10090 \
  build/Hwimo_top030_proposed.json
```

Leave this terminal running.

### Terminal B: Insert Rules and Start the Receiver

```bash
awk 'NF && $1 !~ /^#/' commands/Hwimo_top030_proposed_commands.txt \
  | simple_switch_CLI --thrift-port 10090
```

After inserting the rules, start the receiver:

```bash
sudo python3 scripts/receiver.py \
  --program proposed \
  --iface-out veth3 \
  --limit 0
```

### Terminal C: Send Test Packets

Start the sender after the receiver is listening:

```bash
sudo python3 scripts/sender.py \
  --program proposed \
  --iface-in veth1 \
  --limit 0 \
  --send-interval 0.01 \
  --progress-every 1
```

`--limit 0` sends all 20,336 test inputs.

### Check Results and Stop

Terminal B reports agreement with Python model predictions and per-task accuracy against the task labels. Logs and results are saved under `results/`.

After the test, press `Ctrl+C` in Terminal A to stop the switch.
