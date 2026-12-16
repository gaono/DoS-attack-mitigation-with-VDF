#!/usr/bin/env python3
"""Pairwise comparison of stateful vs stateless split-protocol runs.

Compares two run directories (one stateful, one stateless) from the same
experiment type and reports key differences.

Usage:
    python3 scripts/split/compare_split_runs.py <stateful_dir> <stateless_dir>
"""
import csv
import hashlib
import json
import os
import sys


def load_jsonl(path):
    records = []
    if not os.path.isfile(path):
        return records
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def load_metrics_csv(path):
    rows = []
    if not os.path.isfile(path):
        return rows
    with open(path, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(row)
    return rows


def compute_configuration_id(manifest):
    from scripts.split.manifest import compute_configuration_id as _compute
    return _compute(manifest)


def grant_rate(records):
    grants = sum(1 for r in records
                 if r.get("outcome") in ("completed_granted", "completed_redeemed"))
    total = len(records)
    return (grants / total if total > 0 else 0.0), grants, total


def compare(stateful_dir, stateless_dir):
    print("=== Pairwise Comparison: Stateful vs Stateless ===\n")

    for label, d in [("Stateful", stateful_dir), ("Stateless", stateless_dir)]:
        manifest_path = os.path.join(d, "manifest.json")
        if not os.path.isfile(manifest_path):
            print(f"  {label}: manifest.json missing — cannot compare")
            return

        with open(manifest_path, "r") as f:
            manifest = json.load(f)

        config_id = compute_configuration_id(manifest)
        print(f"  {label} run: {d}")
        print(f"    configuration_id: {config_id}")
        print(f"    selector_mode: {manifest.get('selector_mode')}")
        print(f"    params_sha256: {manifest.get('params_sha256', 'unknown')[:16]}...")

    # Load legit records
    sf_legit = load_jsonl(os.path.join(stateful_dir, "legit_client.jsonl"))
    sl_legit = load_jsonl(os.path.join(stateless_dir, "legit_client.jsonl"))

    sf_rate, sf_grants, sf_total = grant_rate(sf_legit)
    sl_rate, sl_grants, sl_total = grant_rate(sl_legit)

    print(f"\n  Legit grant rate:")
    print(f"    Stateful:  {sf_rate:.4f} ({sf_grants}/{sf_total})")
    print(f"    Stateless: {sl_rate:.4f} ({sl_grants}/{sl_total})")

    # Load final metrics
    sf_metrics = load_metrics_csv(os.path.join(stateful_dir, "server_metrics.csv"))
    sl_metrics = load_metrics_csv(os.path.join(stateless_dir, "server_metrics.csv"))

    if sf_metrics and sl_metrics:
        sf_final = sf_metrics[-1]
        sl_final = sl_metrics[-1]

        print(f"\n  Final pending_current:")
        print(f"    Stateful:  {sf_final.get('pending_current', 'N/A')}")
        print(f"    Stateless: {sl_final.get('pending_current', 'N/A')}")

        print(f"\n  Capacity rejections:")
        print(f"    Stateful:  {sf_final.get('pending_capacity_rejections', 'N/A')}")
        print(f"    Stateless: {sl_final.get('pending_capacity_rejections', 'N/A')}")

        print(f"\n  Replay current:")
        print(f"    Stateful:  {sf_final.get('replay_current', 'N/A')}")
        print(f"    Stateless: {sl_final.get('replay_current', 'N/A')}")

    # Configuration ID match check
    sf_manifest = json.load(open(os.path.join(stateful_dir, "manifest.json")))
    sl_manifest = json.load(open(os.path.join(stateless_dir, "manifest.json")))
    sf_cid = compute_configuration_id(sf_manifest)
    sl_cid = compute_configuration_id(sl_manifest)

    print(f"\n  Configuration match: {'YES' if sf_cid == sl_cid else 'NO — configurations differ!'}")
    if sf_cid != sl_cid:
        print(f"    Stateful  config_id: {sf_cid}")
        print(f"    Stateless config_id: {sl_cid}")

    print()


def main():
    if len(sys.argv) < 3:
        print("Usage: compare_split_runs.py <stateful_dir> <stateless_dir>",
              file=sys.stderr)
        sys.exit(1)
    compare(sys.argv[1], sys.argv[2])


if __name__ == "__main__":
    main()
