#!/usr/bin/env bash
# docker_monitor.sh -- sample docker stats for experiment containers.
#
# Usage:
#   experiments/seed/tools/docker_monitor.sh <output_csv> [interval_sec] [container1 container2 ...]
#
# If no containers are listed, monitors all running containers.
# Writes: timestamp_utc,container_name,cpu_percent,mem_usage_bytes
#
# Memory is read from cgroup v2 inside each container because
# `docker stats` reports 0B on WSL2 (cgroup memory accounting is
# disabled for the stats API, but /sys/fs/cgroup/memory.current works).
#
# Runs until killed (SIGTERM/SIGINT).
set -euo pipefail

OUTPUT_CSV="${1:?Usage: docker_monitor.sh <output_csv> [interval] [container ...]}"
INTERVAL="${2:-1}"
shift 2 2>/dev/null || shift 1 2>/dev/null || true
CONTAINERS=("$@")

echo "timestamp_utc,container_name,cpu_percent,mem_usage_bytes" > "$OUTPUT_CSV"

while true; do
    ts=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)

    # Discover containers if none were specified
    if (( ${#CONTAINERS[@]} > 0 )); then
        names=("${CONTAINERS[@]}")
    else
        mapfile -t names < <(docker ps --format '{{.Names}}' 2>/dev/null)
    fi

    # CPU from docker stats (one --no-stream call for all containers)
    declare -A cpu_map=()
    if (( ${#names[@]} > 0 )); then
        while IFS='|' read -r cname cpu_raw; do
            [[ -z "$cname" ]] && continue
            cpu_map["$cname"]=$(echo "$cpu_raw" | sed 's/%//')
        done < <(docker stats --no-stream --format '{{.Name}}|{{.CPUPerc}}' "${names[@]}" 2>/dev/null || true)
    fi

    for cname in "${names[@]}"; do
        mem=$(docker exec "$cname" cat /sys/fs/cgroup/memory.current 2>/dev/null) || mem=0
        cpu="${cpu_map[$cname]:-0.00}"
        echo "${ts},${cname},${cpu},${mem}" >> "$OUTPUT_CSV"
    done

    sleep "$INTERVAL"
done
