#!/usr/bin/env python3
"""
COMPACT shared-153-bit, fixed-split TCAM-budget selector.

Reference training, training-only SHAP, leaf-based filtering and post-training budget verification.
The filenames used by the original BMv2 package are retained.
"""

from __future__ import annotations

import argparse
import ast
import json
import math
from fractions import Fraction
import sys
import warnings
from collections import deque
from itertools import chain, combinations
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Tuple

import numpy as np

if "bool" not in np.__dict__:
    setattr(np, "bool", np.bool_)
if "int" not in np.__dict__:
    setattr(np, "int", int)

warnings.filterwarnings("ignore", message="In the future `np.bool`")

try:
    import shap
except ModuleNotFoundError:
    raise SystemExit(
        "[ERROR] Python package 'shap' is not installed.\n"
        "Install it on the server with:\n"
        "  python3 -m pip install --user shap\n"
    )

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

BIT_TO_FIELD_169: Dict[int, str] = {}
for field_name, start in FEATURE_START_169.items():
    for bit_idx in range(start, start + FEATURE_LENGTHS_169[field_name]):
        BIT_TO_FIELD_169[bit_idx] = field_name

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
    + list(range(REMOVED_GLOBAL_END_EXCL, GLOBAL_WIDTH))
)

GLOBAL_TO_COMPACT = {
    global_idx: compact_idx
    for compact_idx, global_idx in enumerate(COMPACT_TO_GLOBAL)
}

BIT_TO_FIELD: Dict[int, str] = {
    compact_idx: BIT_TO_FIELD_169[global_idx]
    for compact_idx, global_idx in enumerate(COMPACT_TO_GLOBAL)
}


MASKS_169 = {
    1: "0" * 16 + "0" * 8 + "1" * 32 + "1" * 32 + "0" * 16 + "1" * 16 + "0" * 6 + "0" * 16 + "1" * 8 + "1" * 3 + "1" * 16,
    2: "1" * 16 + "0" * 8 + "1" * 32 + "1" * 32 + "1" * 16 + "1" * 16 + "0" * 6 + "0" * 16 + "0" * 8 + "0" * 3 + "1" * 16,
    3: "0" * 16 + "0" * 8 + "1" * 32 + "0" * 32 + "1" * 16 + "1" * 16 + "0" * 6 + "0" * 16 + "1" * 8 + "1" * 3 + "1" * 16,
    4: "0" * 16 + "0" * 8 + "1" * 32 + "0" * 32 + "1" * 16 + "1" * 16 + "0" * 6 + "0" * 16 + "1" * 8 + "1" * 3 + "1" * 16,
    5: "1" * 16 + "1" * 8 + "0" * 32 + "0" * 32 + "0" * 16 + "1" * 16 + "1" * 6 + "0" * 16 + "0" * 8 + "1" * 3 + "1" * 16,
    6: "1" * 16 + "1" * 8 + "0" * 32 + "1" * 32 + "1" * 16 + "0" * 16 + "1" * 6 + "0" * 16 + "0" * 8 + "0" * 3 + "1" * 16,
    7: "1" * 16 + "0" * 8 + "1" * 32 + "1" * 32 + "0" * 16 + "0" * 16 + "0" * 6 + "0" * 16 + "1" * 8 + "1" * 3 + "1" * 16,
}


def compact_mask_from_169(mask_169: str) -> str:
    if len(mask_169) != GLOBAL_WIDTH:
        raise ValueError(f"expected 169-bit mask, got {len(mask_169)}")
    return "".join(mask_169[gidx] for gidx in COMPACT_TO_GLOBAL)


MASKS = {
    task_id: compact_mask_from_169(mask)
    for task_id, mask in MASKS_169.items()
}


def default_root() -> Path:
    here = Path(__file__).resolve()
    if here.parent.name == "scripts":
        return here.parent.parent
    return here.parent


def canonical_cluster(cluster: Iterable[int]) -> Tuple[int, ...]:
    out = tuple(sorted(int(x) for x in cluster))
    for task_id in out:
        if task_id not in TASK_NAME_BY_NUM:
            raise ValueError(f"unknown task id: {task_id}")
    return out


def canonical_cluster_set(cluster_set: Iterable[Iterable[int]]) -> Tuple[Tuple[int, ...], ...]:
    clusters = [canonical_cluster(c) for c in cluster_set]
    return tuple(sorted(clusters, key=lambda c: (len(c), c)))


def cluster_to_str(cluster: Iterable[int]) -> str:
    c = canonical_cluster(cluster)
    return "{" + ",".join(str(x) for x in c) + "}"


def cluster_set_to_str(cluster_set: Iterable[Iterable[int]]) -> str:
    return " | ".join(cluster_to_str(c) for c in canonical_cluster_set(cluster_set))


def parse_task_set(s: str) -> List[int]:
    s = s.strip()
    if not s:
        raise ValueError("empty task set")

    s = s.replace("{", "").replace("}", "")
    tasks = [int(x.strip()) for x in s.split(",") if x.strip()]

    if len(tasks) != len(set(tasks)):
        raise ValueError(f"duplicated task in task set: {s}")

    for t in tasks:
        if t not in TASK_NAME_BY_NUM:
            raise ValueError(f"unknown task id: {t}")

    return sorted(tasks)


def task_names(cluster: Iterable[int]) -> str:
    return ",".join(TASK_NAME_BY_NUM[t] for t in canonical_cluster(cluster))


def mask_to_indices(mask_str: str) -> List[int]:
    return [idx for idx, bit in enumerate(mask_str) if bit == "1"]


def read_bitstrings(path: Path, width: int = COMPACT_WIDTH) -> List[str]:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        rows = [line.strip().split()[0] for line in f if line.strip()]

    widths = sorted(set(len(x) for x in rows))
    if widths != [width]:
        raise ValueError(f"{path}: expected {width}-bit rows, observed widths={widths}")

    for i, row in enumerate(rows[:1000]):
        if any(ch not in "01" for ch in row):
            raise ValueError(f"{path}: non-binary value observed near row {i}")

    return rows


def read_label_file(path: Path) -> np.ndarray:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return np.asarray(
            [int(line.strip().split()[0]) for line in f if line.strip()],
            dtype=np.int64,
        )


def bitstrings_to_numpy(bitstrings: Sequence[str], selected_indices: Sequence[int]) -> np.ndarray:
    selected_indices = [int(i) for i in selected_indices]
    return np.asarray(
        [[int(row[i]) for i in selected_indices] for row in bitstrings],
        dtype=np.int8,
    )


def check_required_training_files(data_dir: Path, packet_file: str, active_tasks: Sequence[int]) -> None:
    required = [data_dir / packet_file]
    required += [data_dir / f"task{int(t)}_label_i.txt" for t in active_tasks]

    missing = []

    for path in required:
        if path.exists() and path.is_file():
            try:
                n_lines = sum(1 for _ in open(path, "r", encoding="utf-8", errors="replace"))
            except Exception:
                n_lines = "unknown"
            # print(f"[OK]      {path}  lines={n_lines}")
        else:
            # print(f"[MISSING] {path}")
            missing.append(path)

    if missing:
        raise FileNotFoundError(
            "Required training input file(s) are missing:\n"
            + "\n".join(str(x) for x in missing)
        )


def set_partitions(items: Sequence[int]):
    items = tuple(items)

    if len(items) == 0:
        yield tuple()
        return

    first = items[0]

    for smaller in set_partitions(items[1:]):
        for i in range(len(smaller)):
            new_block = tuple(sorted((first,) + smaller[i]))
            new_cluster_set = list(smaller[:i]) + [new_block] + list(smaller[i + 1:])
            yield canonical_cluster_set(new_cluster_set)

        yield canonical_cluster_set(((first,),) + smaller)


def cosine(a: np.ndarray, b: np.ndarray) -> float:
    a = np.asarray(a, dtype=float)
    b = np.asarray(b, dtype=float)
    na = float(np.linalg.norm(a))
    nb = float(np.linalg.norm(b))
    if na <= 1e-12 or nb <= 1e-12:
        return 0.0
    return float(np.dot(a, b) / (na * nb))

def normalize_l1(v: np.ndarray) -> np.ndarray:
    v = np.asarray(v, dtype=float)
    s = float(np.sum(np.abs(v)))
    if s <= 1e-12:
        return np.zeros_like(v)
    return v / s

def make_tree(seed: int, depth: int | None) -> DecisionTreeClassifier:
    return DecisionTreeClassifier(
        criterion="gini",
        max_depth=depth,
        min_samples_split=2,
        min_samples_leaf=1,
        random_state=seed,
    )

def get_used_split_features(model: DecisionTreeClassifier, compact_feature_indices: Sequence[int]) -> set[int]:
    tree_ = model.tree_
    used_local = np.unique(tree_.feature[tree_.feature >= 0]).astype(int)
    compact_feature_indices = np.asarray(compact_feature_indices, dtype=int)
    used_compact = compact_feature_indices[used_local]
    return set(int(x) for x in used_compact.tolist())

def compute_mean_abs_shap(model, inputs, batch_size=128):
    """Predicted-class absolute TreeSHAP, evaluated on training rows only."""
    classes = np.asarray(model.classes_)
    total = np.zeros(inputs.shape[1], dtype=float)
    explainer = shap.TreeExplainer(model)
    for start in range(0, len(inputs), batch_size):
        chunk = inputs[start:start + batch_size]
        predicted = model.predict(chunk)
        class_ids = np.searchsorted(classes, predicted)
        raw = explainer.shap_values(chunk, check_additivity=True)
        if isinstance(raw, list):
            values = np.stack(raw, axis=2)
        else:
            values = np.asarray(raw)
        if values.ndim == 2:
            if len(classes) != 1:
                raise ValueError('Ambiguous two-dimensional classification SHAP output')
            matrix = values
        elif values.shape == (len(chunk), inputs.shape[1], len(classes)):
            matrix = values[np.arange(len(chunk)), :, class_ids]
        elif values.shape == (len(classes), len(chunk), inputs.shape[1]):
            matrix = values[class_ids, np.arange(len(chunk)), :]
        elif values.shape == (len(chunk), len(classes), inputs.shape[1]):
            matrix = values[np.arange(len(chunk)), class_ids, :]
        else:
            raise ValueError(f'Unsupported SHAP output shape: {values.shape}')
        total += np.abs(matrix).sum(axis=0)
    return total / len(inputs)


def add_selection_arguments(parser, summary=True):
    parser.add_argument('--base-dir', type=Path, default=default_root())
    parser.add_argument('--data-dir', type=Path)
    parser.add_argument('--packet-file', default='153_input.txt')
    parser.add_argument('--tasks', default='1,2,3,4,5,6,7')
    parser.add_argument('--depth', type=int, default=18)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--tcam-budget-percent', type=float, default=10.0)
    parser.add_argument('--total-tcam-blocks', type=int, default=288)
    parser.add_argument('--shap-samples', type=int, default=426)
    parser.add_argument('--shap-batch-size', type=int, default=128)
    parser.add_argument('--cluster-mean-weight', type=float, default=0.5)
    parser.add_argument('--singleton-policy', choices=['include_one', 'include_zero', 'exclude'], default='include_one')
    parser.add_argument('--feature-k', type=int, choices=[153], default=153,
                        help='Shared 153-bit input; the earlier Top-30 policy is not used')
    parser.add_argument('--check-only', action='store_true')
    if summary:
        parser.add_argument('--summary-json', type=Path)


def load_inputs(args):
    root = args.base_dir.resolve()
    data_dir = args.data_dir.resolve() if args.data_dir else root / 'data'
    tasks = parse_task_set(args.tasks)
    check_required_training_files(data_dir, args.packet_file, tasks)
    lines = read_bitstrings(data_dir / args.packet_file)
    labels = {t: read_label_file(data_dir / f'task{t}_label_i.txt') for t in tasks}
    if not lines or any(len(y) != len(lines) for y in labels.values()):
        raise ValueError('Feature and task-label row counts do not match')
    meta = {}
    meta_path = data_dir / 'test_meta.txt'
    if not meta_path.is_file():
        raise FileNotFoundError(f'Fixed train/test metadata is required: {meta_path}')
    for line in meta_path.read_text(encoding='utf-8').splitlines():
        if '=' in line:
            key, value = line.split('=', 1)
            meta[key.strip()] = value.strip()
    start = int(meta['start_idx'])
    n_test = int(meta['n_test'])
    if start <= 0 or n_test <= 0 or start + n_test != len(lines):
        raise ValueError('Expected training rows followed by the complete fixed test split')
    if 'n_total' in meta and int(meta['n_total']) != len(lines):
        raise ValueError('test_meta.txt n_total does not match the input data')
    train_idx = np.arange(start, dtype=int)
    test_idx = np.arange(start, start + n_test, dtype=int)
    x = bitstrings_to_numpy(lines, range(COMPACT_WIDTH))
    return dict(root=root, data_dir=data_dir, tasks=tasks, lines=lines, labels=labels,
                x=x, train_idx=train_idx, test_idx=test_idx,
                feature_indices=list(range(COMPACT_WIDTH)), meta=meta)


def calculated_tcam_blocks(leaves, width=COMPACT_WIDTH):
    """Tofino allocation model, not a BMv2 memory measurement."""
    return int(math.ceil(Fraction(width, 44)) * math.ceil(Fraction(leaves) / 512))


def cluster_similarity(cluster, vectors, mean_weight, singleton_policy):
    if len(cluster) == 1:
        return {'include_one': 1.0, 'include_zero': 0.0, 'exclude': math.nan}[singleton_policy]
    pairs = [float(np.clip(cosine(vectors[a], vectors[b]), 0.0, 1.0))
             for a, b in combinations(cluster, 2)]
    return mean_weight * float(np.mean(pairs)) + (1.0 - mean_weight) * min(pairs)


def rank_candidate_sets(context, models, vectors, args):
    tasks = context['tasks']
    used = {t: get_used_split_features(models[(t,)], context['feature_indices']) for t in tasks}
    splits = {c: int(np.count_nonzero(m.tree_.feature >= 0)) for c, m in models.items()}
    all_tasks = tuple(tasks)
    r_all = sum(len(v) for v in used.values()) - len(set().union(*used.values()))
    delta = sum(splits[(t,)] for t in tasks) - splits[all_tasks]
    if len(tasks) > 1 and r_all <= 0:
        raise ValueError('Reference feature overlap must be positive for the leaf estimator')
    estimates = {}
    rows = []
    for part in sorted(set(set_partitions(tasks)), key=cluster_set_to_str):
        r_total, blocks, weighted, weight_total = 0, 0, 0.0, 0
        for cluster in part:
            if cluster not in estimates:
                overlap = sum(len(used[t]) for t in cluster) - len(set().union(*(used[t] for t in cluster)))
                reduction = Fraction(delta * overlap, r_all) if r_all else Fraction(0)
                leaves = Fraction(1 + sum(splits[(t,)] for t in cluster)) - reduction
                if leaves < 1:
                    raise ValueError(f'Estimated leaf count below one for {cluster}')
                estimates[cluster] = dict(overlap=overlap, leaves=leaves,
                    blocks=calculated_tcam_blocks(leaves),
                    similarity=cluster_similarity(cluster, vectors, args.cluster_mean_weight, args.singleton_policy))
            item = estimates[cluster]
            r_total += item['overlap']
            blocks += item['blocks']
            if not math.isnan(item['similarity']):
                weighted += len(cluster) * item['similarity']
                weight_total += len(cluster)
        rows.append(dict(cluster_set=part, cluster_set_str=cluster_set_to_str(part),
                         resource_gain_saved_features=r_total, estimated_tcam_blocks=blocks,
                         shap_similarity=weighted / weight_total if weight_total else 0.0,
                         num_clusters=len(part)))
    rows.sort(key=lambda r: (-r['shap_similarity'], -r['resource_gain_saved_features'], r['cluster_set_str']))
    return rows, dict(reference_split_reduction=delta, reference_feature_overlap=r_all)


def fit_cluster(context, cluster, models, args):
    cluster = tuple(cluster)
    if cluster not in models:
        target = context['labels'][cluster[0]][context['train_idx']] if len(cluster) == 1 else np.column_stack(
            [context['labels'][t][context['train_idx']] for t in cluster])
        model = make_tree(args.seed, args.depth)
        model.fit(context['x'][context['train_idx']], target)
        models[cluster] = model
    return models[cluster]


def prepare_selection(args):
    if args.depth <= 0 or args.shap_samples <= 0 or args.shap_batch_size <= 0:
        raise ValueError('Depth and SHAP sample/batch counts must be positive')
    if not 0 < args.tcam_budget_percent <= 100 or args.total_tcam_blocks <= 0:
        raise ValueError('TCAM budget must be in (0, 100] and capacity must be positive')
    if not 0 <= args.cluster_mean_weight <= 1:
        raise ValueError('Cluster mean weight must be between zero and one')
    context = load_inputs(args)
    if args.check_only:
        return context
    models = {}
    tasks = context['tasks']
    for task in tasks:
        fit_cluster(context, (task,), models, args)
    fit_cluster(context, tuple(tasks), models, args)
    train = context['train_idx']
    shap_idx = train[np.linspace(0, len(train) - 1, min(args.shap_samples, len(train)), dtype=int)]
    vectors = {t: normalize_l1(compute_mean_abs_shap(models[(t,)], context['x'][shap_idx], args.shap_batch_size))
               for t in tasks}
    rows, reference = rank_candidate_sets(context, models, vectors, args)
    cap = Fraction(str(args.tcam_budget_percent)) * args.total_tcam_blocks / 100
    feasible = [r for r in rows if r['estimated_tcam_blocks'] <= cap]
    chosen = feasible[0] if feasible else None
    attempts = []
    allocation_step = math.ceil(Fraction(COMPACT_WIDTH, 44))
    while chosen is not None:
        actual = sum(calculated_tcam_blocks(fit_cluster(context, c, models, args).get_n_leaves())
                     for c in chosen['cluster_set'])
        attempts.append(dict(cluster_set=chosen['cluster_set_str'],
                             estimated_tcam_blocks=chosen['estimated_tcam_blocks'], actual_tcam_blocks=actual))
        if actual <= cap:
            chosen = dict(chosen, actual_tcam_blocks=actual)
            break
        lower = chosen['estimated_tcam_blocks'] - allocation_step
        allowed = []
        while lower >= allocation_step and not allowed:
            allowed = [r for r in rows if r['estimated_tcam_blocks'] == lower]
            lower -= allocation_step
        chosen = allowed[0] if allowed else None
    fallback = False
    if chosen is None:
        all_set = canonical_cluster_set([tuple(tasks)])
        all_case = next(r for r in rows if r['cluster_set'] == all_set)
        actual = calculated_tcam_blocks(models[tuple(tasks)].get_n_leaves())
        if actual <= cap:
            chosen = dict(all_case, actual_tcam_blocks=actual)
            fallback = True
    if chosen is None:
        raise RuntimeError('No candidate set has been verified to fit the TCAM budget')
    context.update(models=models, selected=chosen, candidates=rows, reference=reference,
                   shap_train_indices=shap_idx, selection_attempts=attempts,
                   reselection_attempts=max(len(attempts) - 1, 0), used_all_task_fallback=fallback)
    return context


def evaluate_selected(context):
    tasks = context['tasks']
    test = context['test_idx']
    accuracy = {}
    for cluster in context['selected']['cluster_set']:
        pred = np.asarray(context['models'][cluster].predict(context['x'][test]))
        if pred.ndim == 1:
            pred = pred[:, None]
        for column, task in enumerate(cluster):
            accuracy[task] = float(accuracy_score(context['labels'][task][test], pred[:, column]) * 100.0)
    return accuracy


def selection_summary(context, args):
    chosen = context['selected']
    return dict(selected_cluster_set=chosen['cluster_set_str'],
                selection_mode='Estimated-TCAM filtering -> bit-level SHAP similarity -> trained-leaf verification',
                tcam_budget_percent=args.tcam_budget_percent, total_tcam_blocks=args.total_tcam_blocks,
                estimated_tcam_blocks=chosen['estimated_tcam_blocks'], actual_tcam_blocks=chosen['actual_tcam_blocks'],
                shap_similarity=chosen['shap_similarity'], num_candidate_cluster_sets=len(context['candidates']),
                num_estimated_feasible_sets=sum(Fraction(r['estimated_tcam_blocks']) <=
                    Fraction(str(args.tcam_budget_percent)) * args.total_tcam_blocks / 100 for r in context['candidates']),
                depth=args.depth, feature_k=COMPACT_WIDTH, train_rows=len(context['train_idx']),
                test_rows=len(context['test_idx']), shap_rows=len(context['shap_train_indices']),
                reselection_attempts=context['reselection_attempts'],
                used_all_task_fallback=context['used_all_task_fallback'],
                selection_attempts=context['selection_attempts'], **context['reference'])


def main():
    parser = argparse.ArgumentParser(description='COMPACT fixed-split TCAM-budget cluster-set selection')
    add_selection_arguments(parser)
    args = parser.parse_args()
    context = prepare_selection(args)
    if args.check_only:
        print(f"Inputs ready: train={len(context['train_idx'])}, test={len(context['test_idx'])}, width=153")
        return
    summary = selection_summary(context, args)
    accuracy = evaluate_selected(context)
    summary['task_accuracy_percent'] = accuracy
    summary['average_accuracy_percent'] = float(np.mean(list(accuracy.values())))
    print('Selected cluster set:', summary['selected_cluster_set'])
    print('TCAM blocks: estimated=', summary['estimated_tcam_blocks'], 'trained=', summary['actual_tcam_blocks'])
    for task in context['tasks']:
        print(f"task{task} {TASK_NAME_BY_NUM[task]}: {accuracy[task]:.2f}%")
    if args.summary_json:
        path = args.summary_json if args.summary_json.is_absolute() else context['root'] / args.summary_json
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(summary, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
