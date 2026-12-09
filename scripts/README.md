# Script Guide

Run these scripts from the repository root. Filenames from the original implementation are retained.

| Script | Role |
|---|---|
| `train_select_export_rules.py` | Train reference and selected trees, export rules and models, check the prepared P4 tables, and refresh replay prediction files |
| `cluster_set_selection.py` | Controller-side cluster selection and Python accuracy evaluation |
| `sender.py` | Send feature packets through `veth1` |
| `receiver.py` | Receive predictions on `veth3`, compare Python predictions and labels, and save results |
| `check_top030_mapping.py` | Inspect the trained models' feature-index mapping |
| `recv_progress.py` | Inspect saved receiver progress |
| `generate_top030_bmv2_artifacts.py` | Maintenance tool for preparing P4, rules and expected predictions from exported models |
| `generate_low030_mtl_all_bmv2_artifacts.py` | Maintenance entry point for the all-task baseline |
| `validate_top030_bmv2_packet_replay.py` | Combined packet replay validation |
| `validate_top030_bmv2_packet_replay_live.py` | Combined packet replay validation with live output |
| `run_top030_bmv2_once_v4_packetprint.sh` | Existing optional automated compile-and-replay runner |

The normal example in the [root README](../README.md) uses individual commands and the prepared P4 files. It does not require either maintenance generator or the shell runner.

The shell runner is an alternative to manual sender/receiver execution. It reconfigures `veth0`-`veth3` and stops existing `simple_switch` processes, so use it only on a dedicated test VM. Its default thrift port is 9090; the manual README commands consistently use 10090.

## Default Example

```bash
python3 scripts/train_select_export_rules.py --depth 18 --tcam-budget-percent 10
```

The prepared P4 tables match `{3} | {4} | {5,7} | {1,2,6}` and use a 153-bit key. Changing the budget or depth in controller-only selection does not automatically prepare a new switch program.

The `expected/` CSV files contain model predictions for rule validation. Classification accuracy is calculated against `data/task*_label_i.txt`, not against those prediction CSVs.
