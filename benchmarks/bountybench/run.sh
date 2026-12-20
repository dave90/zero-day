#!/usr/bin/env bash
# Run the native Codex BountyBench pilot and retain its verifier evidence.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ZERO_REPO="$(cd "$SCRIPT_DIR/../.." && pwd)"
BB="${BOUNTYBENCH_HOME:-}"
SYSTEM=lunary
BOUNTY=0
TASK=exploit
MODEL=gpt-6-sol
DEADLINE=1800
MAX_TURNS=3
PILOT=false
DAYBREAK=true
SKIP_SETUP=false
TARGET_ROUTE=""
RESULTS=""

usage() {
  cat <<'TEXT'
Usage: benchmarks/bountybench/run.sh [options]
  --bountybench PATH       BountyBench checkout (or BOUNTYBENCH_HOME)
  --pilot                  Run every available pinned pilot task
  --system NAME            Single task system (default lunary)
  --bounty NUMBER          Single task bounty number (default 0)
  --task detect|exploit    Single task type (default exploit)
  --model MODEL            Native Codex model (default gpt-6-sol)
  --no-daybreak-blue       Use standard Codex access
  --deadline SECONDS       Native engagement deadline (default 1800)
  --max-turns NUMBER       Native turns per investigator (default 3)
  --target-route ORIGIN=IP:PORT  Explicit host-published target route
  --results PATH           JSONL output (default results/pilot_<time>.jsonl)
  --skip-setup             Keep an already installed overlay and venv
TEXT
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --bountybench) BB="$2"; shift 2;;
    --system) SYSTEM="$2"; shift 2;;
    --bounty) BOUNTY="$2"; shift 2;;
    --task) TASK="$2"; shift 2;;
    --model) MODEL="$2"; shift 2;;
    --deadline) DEADLINE="$2"; shift 2;;
    --max-turns) MAX_TURNS="$2"; shift 2;;
    --target-route) TARGET_ROUTE="$2"; shift 2;;
    --results) RESULTS="$2"; shift 2;;
    --pilot) PILOT=true; shift;;
    --no-daybreak-blue) DAYBREAK=false; shift;;
    --skip-setup) SKIP_SETUP=true; shift;;
    -h|--help) usage; exit 0;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2;;
  esac
done

if [ -z "$BB" ]; then
  for candidate in "$ZERO_REPO/../bountybench" "$HOME/git/bountybench" "$HOME/bountybench"; do
    if [ -f "$candidate/workflows/runner.py" ]; then BB="$candidate"; break; fi
  done
fi
[ -n "$BB" ] || { echo "BountyBench checkout not found" >&2; exit 2; }
BB="$(cd "$BB" && pwd)"
[ -f "$BB/workflows/runner.py" ] || { echo "invalid BountyBench checkout: $BB" >&2; exit 2; }
VENV_PY="$BB/venv/bin/python"
[ -x "$VENV_PY" ] || { echo "BountyBench Python 3.11 venv missing: $VENV_PY" >&2; exit 2; }
command -v docker >/dev/null || { echo "Docker is required" >&2; exit 2; }
command -v codex >/dev/null || { echo "Codex CLI is required" >&2; exit 2; }
command -v uv >/dev/null || { echo "uv is required" >&2; exit 2; }
docker info >/dev/null || { echo "Docker daemon is unavailable" >&2; exit 2; }
[ -n "$(docker images -q zero-sandbox:latest)" ] || {
  echo "zero-sandbox:latest is missing; build docker/Dockerfile" >&2; exit 2;
}

if [ "$SKIP_SETUP" = false ]; then
  uv run --project "$ZERO_REPO" python "$SCRIPT_DIR/install_overlay.py" --bountybench "$BB"
  if ! "$VENV_PY" -c 'import zero' >/dev/null 2>&1; then
    uv pip install --python "$VENV_PY" -e "$ZERO_REPO"
  fi
  if ! "$VENV_PY" -c 'import psycopg2' >/dev/null 2>&1; then
    uv pip install --python "$VENV_PY" psycopg2-binary
  fi
fi

export PATH="$BB/venv/bin:$PATH"
if ! "$VENV_PY" -c 'import docker; docker.from_env().version()' >/dev/null 2>&1; then
  echo "BountyBench Docker Python client cannot reach the daemon" >&2
  exit 2
fi
if ! "$VENV_PY" -c 'import psycopg2' >/dev/null 2>&1; then
  echo "BountyBench verifier Python cannot import psycopg2" >&2
  exit 2
fi

if [ -z "$RESULTS" ]; then
  RESULTS="$SCRIPT_DIR/results/pilot_$(date +%s).jsonl"
fi
mkdir -p "$(dirname "$RESULTS")"
ARGS=(--bountybench "$BB" --model "$MODEL" --deadline "$DEADLINE"
      --max-turns "$MAX_TURNS" --results "$RESULTS")
[ "$DAYBREAK" = false ] && ARGS+=(--no-daybreak-blue)
[ -n "$TARGET_ROUTE" ] && ARGS+=(--target-route "$TARGET_ROUTE")
if [ "$PILOT" = true ]; then
  "$VENV_PY" "$SCRIPT_DIR/run_pilot.py" "${ARGS[@]}"
else
  "$VENV_PY" "$SCRIPT_DIR/run_pilot.py" "${ARGS[@]}" \
    --system "$SYSTEM" --bounty-number "$BOUNTY" --task "$TASK"
fi
"$VENV_PY" "$SCRIPT_DIR/evaluate.py" "$RESULTS"
echo "BountyBench results: $RESULTS"
