# Input Data

The provided traffic features and labels are used for seven classification tasks based on ISCXVPN2016 and ISCXTor2016 traffic. This directory contains the prepared inputs used by the example, not the original packet captures.

## Files and Task IDs

| File | Content |
|---|---|
| `153_input.txt` | 153-bit binary input vectors, one per row |
| `test_input_153.txt` | Identical full input sequence, retained for sender compatibility |
| `task1_label_i.txt` | VPN detection labels |
| `task2_label_i.txt` | Tor detection labels |
| `task3_label_i.txt` | Service category labels |
| `task4_label_i.txt` | Application labels |
| `task5_label_i.txt` | Flow size labels |
| `task6_label_i.txt` | Flow duration labels |
| `task7_label_i.txt` | Average packet length labels |
| `test_meta.txt` | Fixed train/test boundary |

Every input row and its seven label rows refer to the same sample. Label files contain integer class IDs. Keep the row order aligned across all files.

## Fixed Train/Test Split

There are 59,502 rows: the first 39,166 are training inputs, and the remaining 20,336 are test inputs. The scripts use this fixed boundary; they do not randomly split the files on each run.

```text
n_total=59502
start_idx=39166
n_test=20336
```

Both input files contain all 59,502 rows. Despite its filename, `test_input_153.txt` must not be shortened to the test suffix: sender and receiver tools read the boundary from `test_meta.txt`. Packet sample IDs 0-20,335 refer to rows within that test suffix.

## Feature Layout

Bit positions below are zero-based, from left to right in each text row.

| Field | Width | Positions |
|---|---:|---|
| IP length | 16 | 0-15 |
| IP protocol | 8 | 16-23 |
| Source IP address | 32 | 24-55 |
| Destination IP address | 32 | 56-87 |
| TCP source port | 16 | 88-103 |
| TCP destination port | 16 | 104-119 |
| TCP flags | 6 | 120-125 |
| IP TTL | 8 | 126-133 |
| IP flags | 3 | 134-136 |
| TCP window | 16 | 137-152 |

The earlier 169-bit representation included a 16-bit IP identification field. It is already removed from these 153-bit files. Do not apply that removal a second time.
