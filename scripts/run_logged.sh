#!/usr/bin/env bash
# Usage: run_logged.sh <logpath> <command> [args...]
# Runs the command, tees stdout+stderr to <logpath> (and the console), and records
# start/end UTC, working directory, the command line and the exit code in the log.
# Exits with the command's exit code.
set -u
log="$1"
shift
mkdir -p "$(dirname "$log")"
{
  echo "START=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "CWD=$(pwd)"
  printf 'CMD='
  printf '%q ' "$@"
  echo
  echo "----- output -----"
} > "$log"
"$@" 2>&1 | tee -a "$log"
rc=${PIPESTATUS[0]}
{
  echo "----- end output -----"
  echo "rc=$rc"
  echo "END=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} | tee -a "$log"
exit "$rc"
