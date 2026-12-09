#!/usr/bin/env python3
"""
Train/export the selected COMPACT set and a full-input all-task baseline.

Uses cluster_set_selection.py for shared-153-bit TCAM-budget selection.
Legacy 030 filenames are preserved as program identifiers, not feature widths.
Exports trained models and ternary commands only; does not rewrite switch or packet-replay code.
"""

from __future__ import annotations

import argparse
import cluster_set_selection as selector
import json
import math
import pickle
import warnings
from itertools import chain, combinations
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

from tqdm import tqdm

import numpy as np

if "bool" not in np.__dict__:
    setattr(np, "bool", np.bool_)

if "int" not in np.__dict__:
    setattr(np, "int", int)

warnings.filterwarnings(
    "ignore",
    message="In the future `np.bool`",
)

try:
    import shap
except ModuleNotFoundError as exc:
    raise SystemExit(
        "[ERROR] Python package 'shap' is not installed.\n"
        "Install it with: python3 -m pip install --user shap"
    ) from exc

from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier


TASK_NAME_BY_NUM = {
    1: "vpn",
    2: "tor",
    3: "service",
    4: "app",
    5: "flow_size",
    6: "flow_duration",
    7: "avg_pkt_len",
}

FEATURE_LENGTHS_169 = {
    "ip_len": 16,
    "ip_proto": 8,
    "ip_src": 32,
    "ip_dst": 32,
    "tcp_sport": 16,
    "tcp_dport": 16,
    "tcp_flags": 6,
    "ip_id": 16,
    "ip_ttl": 8,
    "ip_flags": 3,
    "tcp_window": 16,
}

FEATURE_START_169 = {
    "ip_len": 0,
    "ip_proto": 16,
    "ip_src": 24,
    "ip_dst": 56,
    "tcp_sport": 88,
    "tcp_dport": 104,
    "tcp_flags": 120,
    "ip_id": 126,
    "ip_ttl": 142,
    "ip_flags": 150,
    "tcp_window": 153,
}

FIELD_ORDER = [
    "ip_len",
    "ip_proto",
    "ip_src",
    "ip_dst",
    "tcp_sport",
    "tcp_dport",
    "tcp_flags",
    "ip_ttl",
    "ip_flags",
    "tcp_window",
]

GLOBAL_WIDTH = 169
COMPACT_WIDTH = 153

REMOVED_GLOBAL_START = 126
REMOVED_GLOBAL_END_EXCL = 142

COMPACT_TO_GLOBAL = (
    list(range(0, REMOVED_GLOBAL_START))
    + list(
        range(
            REMOVED_GLOBAL_END_EXCL,
            GLOBAL_WIDTH,
        )
    )
)

BIT_TO_FIELD_169: Dict[int, str] = {}

for field_name, start in FEATURE_START_169.items():
    for bit_idx in range(
        start,
        start + FEATURE_LENGTHS_169[field_name],
    ):
        BIT_TO_FIELD_169[bit_idx] = field_name

BIT_TO_FIELD: Dict[int, str] = {
    compact_idx: BIT_TO_FIELD_169[global_idx]
    for compact_idx, global_idx
    in enumerate(COMPACT_TO_GLOBAL)
}

MASKS_169 = {
    1:
        "0" * 16
        + "0" * 8
        + "1" * 32
        + "1" * 32
        + "0" * 16
        + "1" * 16
        + "0" * 6
        + "0" * 16
        + "1" * 8
        + "1" * 3
        + "1" * 16,

    2:
        "1" * 16
        + "0" * 8
        + "1" * 32
        + "1" * 32
        + "1" * 16
        + "1" * 16
        + "0" * 6
        + "0" * 16
        + "0" * 8
        + "0" * 3
        + "1" * 16,

    3:
        "0" * 16
        + "0" * 8
        + "1" * 32
        + "0" * 32
        + "1" * 16
        + "1" * 16
        + "0" * 6
        + "0" * 16
        + "1" * 8
        + "1" * 3
        + "1" * 16,

    4:
        "0" * 16
        + "0" * 8
        + "1" * 32
        + "0" * 32
        + "1" * 16
        + "1" * 16
        + "0" * 6
        + "0" * 16
        + "1" * 8
        + "1" * 3
        + "1" * 16,

    5:
        "1" * 16
        + "1" * 8
        + "0" * 32
        + "0" * 32
        + "0" * 16
        + "1" * 16
        + "1" * 6
        + "0" * 16
        + "0" * 8
        + "1" * 3
        + "1" * 16,

    6:
        "1" * 16
        + "1" * 8
        + "0" * 32
        + "1" * 32
        + "1" * 16
        + "0" * 16
        + "1" * 6
        + "0" * 16
        + "0" * 8
        + "0" * 3
        + "1" * 16,

    7:
        "1" * 16
        + "0" * 8
        + "1" * 32
        + "1" * 32
        + "0" * 16
        + "0" * 16
        + "0" * 6
        + "0" * 16
        + "1" * 8
        + "1" * 3
        + "1" * 16,
}


def compact_mask_from_169(
    mask_169: str,
) -> str:
    if len(mask_169) != GLOBAL_WIDTH:
        raise ValueError(
            f"expected 169-bit mask, "
            f"got {len(mask_169)}"
        )

    return "".join(
        mask_169[global_idx]
        for global_idx in COMPACT_TO_GLOBAL
    )


MASKS = {
    task_id: compact_mask_from_169(mask)
    for task_id, mask in MASKS_169.items()
}


def default_root() -> Path:
    here = Path(__file__).resolve()

    if here.parent.name == "scripts":
        return here.parent.parent

    return here.parent


def canonical_cluster(
    cluster: Iterable[int],
) -> Tuple[int, ...]:
    out = tuple(
        sorted(int(x) for x in cluster)
    )

    for task_id in out:
        if task_id not in TASK_NAME_BY_NUM:
            raise ValueError(
                f"unknown task id: {task_id}"
            )

    return out


def canonical_cluster_set(
    cluster_set: Iterable[Iterable[int]],
) -> Tuple[Tuple[int, ...], ...]:
    clusters = [
        canonical_cluster(cluster)
        for cluster in cluster_set
    ]

    return tuple(
        sorted(
            clusters,
            key=lambda cluster: (
                len(cluster),
                cluster,
            ),
        )
    )


def cluster_to_str(
    cluster: Iterable[int],
) -> str:
    return (
        "{"
        + ",".join(
            str(x)
            for x in canonical_cluster(cluster)
        )
        + "}"
    )


def cluster_set_to_str(
    cluster_set: Iterable[Iterable[int]],
) -> str:
    return " | ".join(
        cluster_to_str(cluster)
        for cluster
        in canonical_cluster_set(cluster_set)
    )


def cluster_slug(
    cluster: Sequence[int],
) -> str:
    return (
        "cluster_"
        + "_".join(
            str(task)
            for task in canonical_cluster(cluster)
        )
    )


def parse_task_set(
    value: str,
) -> List[int]:
    tasks = [
        int(item.strip())
        for item
        in value.replace("{", "").replace("}", "").split(",")
        if item.strip()
    ]

    if not tasks:
        raise ValueError(
            f"invalid task set: {value}"
        )

    if len(tasks) != len(set(tasks)):
        raise ValueError(
            f"duplicated task in task set: {value}"
        )

    for task in tasks:
        if task not in TASK_NAME_BY_NUM:
            raise ValueError(
                f"unknown task id: {task}"
            )

    return sorted(tasks)


def mask_to_indices(
    mask_str: str,
) -> List[int]:
    return [
        index
        for index, bit in enumerate(mask_str)
        if bit == "1"
    ]


def read_bitstrings(
    path: Path,
    width: int = COMPACT_WIDTH,
) -> List[str]:
    with path.open(
        "r",
        encoding="utf-8",
        errors="replace",
    ) as file:
        rows = [
            line.strip().split()[0]
            for line in file
            if line.strip()
        ]

    widths = sorted(
        set(len(row) for row in rows)
    )

    if widths != [width]:
        raise ValueError(
            f"{path}: expected {width}-bit rows, "
            f"observed widths={widths}"
        )

    return rows


def read_label_file(
    path: Path,
) -> np.ndarray:
    with path.open(
        "r",
        encoding="utf-8",
        errors="replace",
    ) as file:
        values = [
            int(line.strip().split()[0])
            for line in file
            if line.strip()
        ]

    return np.asarray(
        values,
        dtype=np.int64,
    )


def bitstrings_to_numpy(
    bitstrings: Sequence[str],
    selected_indices: Sequence[int],
) -> np.ndarray:
    return np.asarray(
        [
            [
                1 if row[int(index)] == "1" else 0
                for index in selected_indices
            ]
            for row in bitstrings
        ],
        dtype=np.uint8,
    )


def set_partitions(
    items: Sequence[int],
):
    items = tuple(items)

    if not items:
        yield tuple()
        return

    first = items[0]

    for smaller in set_partitions(
        items[1:]
    ):
        for index in range(len(smaller)):
            new_block = tuple(
                sorted(
                    (first,)
                    + smaller[index]
                )
            )

            yield canonical_cluster_set(
                list(smaller[:index])
                + [new_block]
                + list(smaller[index + 1:])
            )

        yield canonical_cluster_set(
            ((first,),) + smaller
        )


def minmax(
    values: Sequence[float],
) -> np.ndarray:
    array = np.asarray(
        values,
        dtype=float,
    )

    low = float(np.min(array))
    high = float(np.max(array))

    if abs(high - low) <= 1e-12:
        return np.zeros_like(array)

    return (
        array - low
    ) / (
        high - low
    )


def cosine(
    first: np.ndarray,
    second: np.ndarray,
) -> float:
    norm_first = float(
        np.linalg.norm(first)
    )

    norm_second = float(
        np.linalg.norm(second)
    )

    if (
        norm_first <= 1e-12
        or norm_second <= 1e-12
    ):
        return 0.0

    return float(
        np.dot(first, second)
        / (
            norm_first
            * norm_second
        )
    )


def normalize_l1(
    vector: np.ndarray,
) -> np.ndarray:
    total = float(
        np.sum(
            np.abs(vector)
        )
    )

    if total <= 1e-12:
        return np.zeros_like(
            vector,
            dtype=float,
        )

    return (
        np.asarray(
            vector,
            dtype=float,
        )
        / total
    )


def make_tree(
    seed: int,
    depth: int | None,
) -> DecisionTreeClassifier:
    return DecisionTreeClassifier(
        criterion="gini",
        max_depth=depth,
        min_samples_split=2,
        min_samples_leaf=1,
        random_state=seed,
    )


def get_used_split_features(
    model: DecisionTreeClassifier,
    compact_feature_indices: Sequence[int],
) -> set[int]:
    used_local = np.unique(
        model.tree_.feature[
            model.tree_.feature >= 0
        ]
    ).astype(int)

    compact_feature_array = np.asarray(
        compact_feature_indices,
        dtype=int,
    )

    return set(
        int(value)
        for value
        in compact_feature_array[
            used_local
        ].tolist()
    )






















def classes_by_output(
    model: Any,
) -> List[np.ndarray]:
    number_of_outputs = int(
        getattr(
            model,
            "n_outputs_",
            1,
        )
    )

    classes = getattr(
        model,
        "classes_",
        None,
    )

    if number_of_outputs == 1:
        if isinstance(classes, list):
            return [
                np.asarray(classes[0])
            ]

        return [
            np.asarray(classes)
        ]

    return [
        np.asarray(output_classes)
        for output_classes in classes
    ]


def leaf_prediction(
    model: Any,
    leaf_id: int,
    tasks: Sequence[int],
) -> Dict[int, int]:
    leaf_values = (
        model.tree_.value[
            leaf_id
        ]
    )

    classes = classes_by_output(
        model
    )

    prediction: Dict[
        int,
        int,
    ] = {}

    for output_index, task in enumerate(tasks):
        values = np.asarray(
            leaf_values[output_index]
        )[
            :len(
                classes[output_index]
            )
        ]

        class_position = int(
            np.argmax(values)
        )

        prediction[int(task)] = int(
            classes[output_index][
                class_position
            ]
        )

    return prediction


def branch_constraint(
    threshold: float,
    branch: str,
):
    allowed = [
        bit
        for bit in (0, 1)
        if (
            bit <= threshold
            if branch == "left"
            else bit > threshold
        )
    ]

    if allowed == [0]:
        return 0

    if allowed == [1]:
        return 1

    if allowed == [0, 1]:
        return None

    return "impossible"


def bitstr_to_hex(bit_string: str) -> str:
    hexadecimal_width = int(
        math.ceil(len(bit_string) / 4.0)
    )

    return f"0x{int(bit_string, 2):0{hexadecimal_width}x}"

def export_tree_rules(
    model: Any,
    tasks: Sequence[int],
    suffix: str,
    key_width: int,
) -> List[Dict[str, Any]]:
    tree = model.tree_

    rules: List[
        Dict[str, Any]
    ] = []

    def recurse(
        node_id: int,
        constraints: Dict[int, int],
    ) -> None:
        left_child = int(
            tree.children_left[node_id]
        )

        right_child = int(
            tree.children_right[node_id]
        )

        is_leaf = (
            left_child == right_child
            or left_child < 0
        )

        if is_leaf:
            value_bits = [
                "0"
            ] * key_width

            mask_bits = [
                "0"
            ] * key_width

            for local_index, value in constraints.items():
                value_bits[local_index] = (
                    "1"
                    if value
                    else "0"
                )

                mask_bits[local_index] = "1"

            key_bits = "".join(
                value_bits
            )

            mask_string = "".join(
                mask_bits
            )

            prediction = leaf_prediction(
                model=model,
                leaf_id=node_id,
                tasks=tasks,
            )

            rules.append(
                {
                    "table": (
                        f"tb_hwimo_tree_"
                        f"{suffix}"
                    ),
                    "action": (
                        f"set_pred_"
                        f"{suffix}"
                    ),
                    "leaf_id": int(
                        node_id
                    ),
                    "key_bits": key_bits,
                    "mask_bits": (
                        mask_string
                    ),
                    "key_hex": (
                        bitstr_to_hex(
                            key_bits
                        )
                    ),
                    "mask_hex": (
                        bitstr_to_hex(
                            mask_string
                        )
                    ),
                    "priority": 1,
                    "pred": {
                        f"task{task}": int(
                            prediction[task]
                        )
                        for task in tasks
                    },
                    "params": [
                        int(
                            prediction[task]
                        )
                        for task in tasks
                    ],
                }
            )

            return

        feature = int(
            tree.feature[node_id]
        )

        threshold = float(
            tree.threshold[node_id]
        )

        for branch, child in (
            ("left", left_child),
            ("right", right_child),
        ):
            constraint = branch_constraint(
                threshold=threshold,
                branch=branch,
            )

            if constraint == "impossible":
                continue

            next_constraints = dict(
                constraints
            )

            if constraint is not None:
                old_constraint = (
                    next_constraints.get(
                        feature
                    )
                )

                if (
                    old_constraint is not None
                    and old_constraint
                    != constraint
                ):
                    continue

                next_constraints[
                    feature
                ] = int(constraint)

            recurse(
                node_id=child,
                constraints=next_constraints,
            )

    recurse(
        node_id=0,
        constraints={},
    )

    return rules


def rule_predict_one(
    key_bits: str,
    rules: Sequence[Dict[str, Any]],
    tasks: Sequence[int],
) -> Dict[int, int]:
    key_value = int(
        key_bits,
        2,
    )

    for rule in rules:
        mask_value = int(
            rule["mask_bits"],
            2,
        )

        rule_value = int(
            rule["key_bits"],
            2,
        )

        if (
            key_value
            & mask_value
        ) == (
            rule_value
            & mask_value
        ):
            return {
                int(task): int(value)
                for task, value
                in zip(
                    tasks,
                    rule["params"],
                )
            }

    raise RuntimeError(
        "no ternary rule matched"
    )


def verify_rules(
    model: DecisionTreeClassifier,
    X_test: np.ndarray,
    rules: Sequence[Dict[str, Any]],
    tasks: Sequence[int],
) -> None:
    model_prediction = np.asarray(
        model.predict(X_test)
    )

    if model_prediction.ndim == 1:
        model_prediction = (
            model_prediction.reshape(
                -1,
                1,
            )
        )

    for row_index, row in enumerate(X_test):
        key_bits = "".join(
            "1" if int(value) else "0"
            for value in row.tolist()
        )

        rule_prediction = (
            rule_predict_one(
                key_bits=key_bits,
                rules=rules,
                tasks=tasks,
            )
        )

        for output_index, task in enumerate(tasks):
            model_value = int(
                model_prediction[
                    row_index,
                    output_index,
                ]
            )

            rule_value = int(
                rule_prediction[
                    int(task)
                ]
            )

            if model_value != rule_value:
                raise RuntimeError(
                    "rule verification failed: "
                    f"row={row_index}, "
                    f"task={task}, "
                    f"model={model_value}, "
                    f"rule={rule_value}"
                )


def write_json(
    path: Path,
    value: Any,
) -> None:
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    path.write_text(
        json.dumps(
            value,
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )


def write_selected_feature_files(
    cluster_dir: Path,
    selected_compact: np.ndarray,
    selected_global: np.ndarray,
    feature_k: int,
) -> Dict[str, Path]:
    npy_path = (
        cluster_dir
        / "selected_feature_indices.npy"
    )

    json_path = (
        cluster_dir
        / "selected_feature_indices.json"
    )

    csv_path = (
        cluster_dir
        / "selected_feature_indices.csv"
    )

    # 기존 pipeline에 맞춰 global 169-bit index 저장
    np.save(
        npy_path,
        selected_global,
    )

    write_json(
        json_path,
        {
            "index_space": (
                "global_169"
            ),
            "feature_k": int(
                feature_k
            ),
            "selected_feature_indices": (
                selected_global.tolist()
            ),
            "selected_compact_indices": (
                selected_compact.tolist()
            ),
        },
    )

    with csv_path.open(
        "w",
        encoding="utf-8",
    ) as file:
        file.write(
            "rank,"
            "global_index,"
            "compact_index,"
            "field\n"
        )

        for rank, (
            global_index,
            compact_index,
        ) in enumerate(
            zip(
                selected_global.tolist(),
                selected_compact.tolist(),
            ),
            start=1,
        ):
            field = BIT_TO_FIELD[
                int(compact_index)
            ]

            file.write(
                f"{rank},"
                f"{global_index},"
                f"{compact_index},"
                f"{field}\n"
            )

    return {
        "npy": npy_path,
        "json": json_path,
        "csv": csv_path,
    }


def train_export_cluster(
    cluster: Sequence[int],
    selected_compact_indices: Sequence[int],
    all_bitstrings: Sequence[str],
    train_idx: np.ndarray,
    test_idx: np.ndarray,
    labels: Dict[int, Dict[str, np.ndarray]],
    seed: int,
    depth: int,
    output_root: Path,
    feature_k: int,
    selection_name: str,
    model: Any = None,
    artifact_k: int = 30,
) -> Dict[str, Any]:
    cluster = canonical_cluster(
        cluster
    )

    suffix = "_".join(
        str(task)
        for task in cluster
    )

    cluster_dir = (
        output_root
        / cluster_slug(cluster)
    )

    cluster_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    X_all = bitstrings_to_numpy(
        bitstrings=all_bitstrings,
        selected_indices=(
            selected_compact_indices
        ),
    )

    X_train = X_all[
        train_idx
    ]

    X_test = X_all[
        test_idx
    ]

    Y_train = np.column_stack(
        [
            labels[task]["train"]
            for task in cluster
        ]
    )

    Y_test = np.column_stack(
        [
            labels[task]["test"]
            for task in cluster
        ]
    )

    if model is None:
        model = make_tree(seed=seed, depth=depth)
        model.fit(X_train, Y_train)

    Y_prediction = np.asarray(
        model.predict(X_test)
    )

    if Y_prediction.ndim == 1:
        Y_prediction = (
            Y_prediction.reshape(
                -1,
                1,
            )
        )

    task_accuracy = {
        int(task): float(
            accuracy_score(
                Y_test[
                    :,
                    output_index,
                ],
                Y_prediction[
                    :,
                    output_index,
                ],
            )
            * 100.0
        )
        for output_index, task
        in enumerate(cluster)
    }

    selected_compact = np.asarray(
        selected_compact_indices,
        dtype=np.int64,
    )

    selected_global = np.asarray(
        [
            COMPACT_TO_GLOBAL[
                int(compact_index)
            ]
            for compact_index
            in selected_compact_indices
        ],
        dtype=np.int64,
    )

    model_path = (
        cluster_dir
        / (
            "model_mtl_feature_selected_"
            f"{selection_name}_"
            f"{artifact_k}.pkl"
        )
    )

    results_path = (
        cluster_dir
        / "results.json"
    )

    rules_path = (
        cluster_dir
        / "rules.json"
    )

    with model_path.open(
        "wb"
    ) as file:
        pickle.dump(
            model,
            file,
        )

    selected_paths = (
        write_selected_feature_files(
            cluster_dir=cluster_dir,
            selected_compact=(
                selected_compact
            ),
            selected_global=(
                selected_global
            ),
            feature_k=feature_k,
        )
    )

    rules = export_tree_rules(
        model=model,
        tasks=cluster,
        suffix=suffix,
        key_width=len(
            selected_compact_indices
        ),
    )

    verify_rules(
        model=model,
        X_test=X_test,
        rules=rules,
        tasks=cluster,
    )

    write_json(
        rules_path,
        {
            "cluster": list(cluster),
            "cluster_str": (
                cluster_to_str(cluster)
            ),
            "tasks": [
                TASK_NAME_BY_NUM[task]
                for task in cluster
            ],
            "table": (
                f"tb_hwimo_tree_"
                f"{suffix}"
            ),
            "action": (
                f"set_pred_"
                f"{suffix}"
            ),
            "key_width": len(
                selected_compact_indices
            ),
            "selected_compact_indices": (
                selected_compact.tolist()
            ),
            "selected_global_indices": (
                selected_global.tolist()
            ),
            "num_entries": len(rules),
            "entries": rules,
        },
    )

    results = {
        "cluster": list(cluster),
        "cluster_str": (
            cluster_to_str(cluster)
        ),
        "task_names": [
            TASK_NAME_BY_NUM[task]
            for task in cluster
        ],
        "feature_selection": "shared_153",
        "legacy_filename_tag": "030",
        "feature_k": int(
            feature_k
        ),
        "depth_limit": int(
            depth
        ),
        "selected_feature_indices_are": (
            "global_169_bit_indices"
        ),
        "selected_feature_indices": (
            selected_global.tolist()
        ),
        "selected_compact_indices": (
            selected_compact.tolist()
        ),
        "task_accuracy_percent": (
            task_accuracy
        ),
        "average_accuracy_percent": float(
            np.mean(
                list(
                    task_accuracy.values()
                )
            )
        ),
        "tree_node_count": int(
            model.tree_.node_count
        ),
        "tree_depth": int(
            model.tree_.max_depth
        ),
        "rule_count": int(
            len(rules)
        ),
        "rule_self_check": "passed",
        "files": {
            "model": str(
                model_path
            ),
            "selected_feature_indices_npy": str(
                selected_paths["npy"]
            ),
            "selected_feature_indices_json": str(
                selected_paths["json"]
            ),
            "selected_feature_indices_csv": str(
                selected_paths["csv"]
            ),
            "rules": str(
                rules_path
            ),
            "results": str(
                results_path
            ),
        },
    }

    write_json(
        results_path,
        results,
    )

    return {
        **results,
        "suffix": suffix,
        "rules": rules,
        "model_dir": str(
            cluster_dir
        ),
    }


def commands_for_result(
    result: Dict[str, Any],
    heading: str,
) -> List[str]:
    suffix = result["suffix"]

    table_name = (
        "MyIngress."
        f"tb_hwimo_tree_{suffix}"
    )

    action_name = (
        "MyIngress."
        f"set_pred_{suffix}"
    )

    lines = [
        heading,
        (
            "# cluster "
            f"{result['cluster_str']}"
        ),
    ]

    for rule in result["rules"]:
        parameters = " ".join(
            str(value)
            for value in rule["params"]
        )

        lines.append(
            f"table_add "
            f"{table_name} "
            f"{action_name} "
            f"{rule['key_hex']}"
            f"&&&"
            f"{rule['mask_hex']} "
            f"=> "
            f"{parameters} "
            f"{int(rule['priority'])}"
        )

    lines.append("")

    return lines


def collect_task_accuracies(
    results: Sequence[Dict[str, Any]],
    active_tasks: Sequence[int],
) -> Tuple[
    Dict[int, float],
    float,
]:
    task_accuracy_by_id: Dict[
        int,
        float,
    ] = {}

    for result in results:
        for task_id, accuracy in (
            result[
                "task_accuracy_percent"
            ].items()
        ):
            task_accuracy_by_id[
                int(task_id)
            ] = float(accuracy)

    missing_tasks = (
        set(active_tasks)
        - set(task_accuracy_by_id)
    )

    if missing_tasks:
        raise RuntimeError(
            "Missing task accuracy for: "
            f"{sorted(missing_tasks)}"
        )

    overall_average = float(
        np.mean(
            [
                task_accuracy_by_id[task]
                for task in active_tasks
            ]
        )
    )

    return (
        task_accuracy_by_id,
        overall_average,
    )











def main():
    parser = argparse.ArgumentParser(description='COMPACT TCAM-budget selection and BMv2 export')
    selector.add_selection_arguments(parser, summary=False)
    args = parser.parse_args()
    if selector.parse_task_set(args.tasks) != list(range(1, 8)):
        parser.error('The existing sender/receiver packet format requires all seven tasks')
    context = selector.prepare_selection(args)
    if args.check_only:
        print(f"Inputs ready: train={len(context['train_idx'])}, test={len(context['test_idx'])}, width=153")
        return
    root = context['root']
    labels = {t: dict(train=context['labels'][t][context['train_idx']],
                      test=context['labels'][t][context['test_idx']]) for t in context['tasks']}
    selected = context['selected']
    print('Selected cluster set:', selected['cluster_set_str'])
    results = []
    for cluster in tqdm(selected['cluster_set'], desc='Proposed clusters', unit='cluster'):
        results.append(train_export_cluster(cluster=cluster, selected_compact_indices=list(range(153)),
            all_bitstrings=context['lines'], train_idx=context['train_idx'], test_idx=context['test_idx'],
            labels=labels, seed=args.seed, depth=args.depth, output_root=root / 'models' / 'top_030',
            feature_k=153, selection_name='top', model=context['models'][cluster], artifact_k=30))
    commands = root / 'commands' / 'Hwimo_top030_proposed_commands.txt'
    commands.parent.mkdir(parents=True, exist_ok=True)
    command_lines = ['# COMPACT shared-153-bit rules; legacy program filename retained', '']
    for result in results:
        command_lines.extend(commands_for_result(result, '# Proposed'))
    commands.write_text('\n'.join(command_lines), encoding='utf-8')
    summary = selector.selection_summary(context, args)
    summary.update(program='proposed', commands_file=str(commands),
                   clusters=[dict(cluster=r['cluster'], cluster_str=r['cluster_str'], model_dir=r['model_dir'],
                                  rule_count=r['rule_count']) for r in results])
    task_acc, mean_acc = collect_task_accuracies(results, context['tasks'])
    summary.update(task_accuracy_percent=task_acc, overall_average_accuracy_percent=mean_acc)
    write_json(root / 'models' / 'top_030' / 'selected_cluster_set.json', summary)

    # Preserve the original MTL-all filenames; both methods now use the same 153-bit inputs.
    all_tasks = tuple(context['tasks'])
    baseline = train_export_cluster(cluster=all_tasks, selected_compact_indices=list(range(153)),
        all_bitstrings=context['lines'], train_idx=context['train_idx'], test_idx=context['test_idx'],
        labels=labels, seed=args.seed, depth=args.depth, output_root=root / 'models' / 'low_030',
        feature_k=153, selection_name='low', model=context['models'][all_tasks], artifact_k=30)
    baseline_commands = root / 'commands' / 'Hwimo_low030_mtl_all_commands.txt'
    baseline_commands.write_text('\n'.join(commands_for_result(baseline, '# MTL-all shared-153-bit baseline')),
                                 encoding='utf-8')
    write_json(root / 'models' / 'low_030' / 'mtl_all_low_summary.json',
        dict(program='mtl_all', cluster=list(all_tasks), feature_selection='shared_153', feature_k=153,
             legacy_filename_tag='030', depth=args.depth, commands_file=str(baseline_commands),
             task_accuracy_percent=baseline['task_accuracy_percent'],
             overall_average_accuracy_percent=baseline['average_accuracy_percent']))
    print('Proposed rule commands:', commands)
    print('MTL-all rule commands:', baseline_commands)
    # P4 source is prepared in advance. Refresh only model predictions for replay.
    import re
    from generate_top030_bmv2_artifacts import program_configs, load_cluster, write_expected
    test_lines = [context['lines'][int(i)] for i in context['test_idx']]
    test_labels = {t: context['labels'][t][context['test_idx']] for t in context['tasks']}
    p4_names = {'Hwimo_top030_proposed': 'hwimo_top030_proposed_bmv2.p4',
                'Hwimo_low030_mtl_all': 'hwimo_low030_mtl_all_bmv2.p4'}
    for program, configs in program_configs(root, 'both').items():
        p4_path = root / 'p4' / p4_names[program]
        p4 = p4_path.read_text(encoding='utf-8')
        expected_tables = {'tb_hwimo_tree_' + cfg['suffix'] for cfg in configs}
        if set(re.findall(r'\btable\s+(tb_hwimo_tree_\w+)\s*\{', p4)) != expected_tables:
            raise RuntimeError('Selected clusters differ from the prepared P4 tables: ' + str(p4_path))
        clusters = [load_cluster(root, cfg) for cfg in configs]
        for cluster in clusters:
            block = re.search(r'\btable\s+tb_hwimo_tree_' + re.escape(cluster.suffix)
                              + r'\s*\{(.*?)default_action', p4, re.S)
            capacity = re.search(r'\bsize\s*=\s*(\d+)', block.group(1)) if block else None
            if capacity is None or int(capacity.group(1)) < len(cluster.rules):
                raise RuntimeError('Trained rules exceed the prepared P4 table size: ' + cluster.cluster)
            if not re.search(r'bit<153>\s+key_' + re.escape(cluster.suffix) + r'\s*;', p4):
                raise RuntimeError('Prepared P4 must use the shared 153-bit tree input')
        write_expected(root, program, clusters, test_lines, test_labels)


if __name__ == '__main__':
    main()
