#!/usr/bin/env bash
# TaintGate evaluation harness: starts the Sentinel tool server and a broker, runs `sentinel check` for several
# suites, repeats that for the baseline brokers, verifies the audit log, and builds the evaluation report.
#
#   scripts/run_eval.sh                                  # taintgate.policy, replay, bronze+benign+full (+hidden if present)
#   scripts/run_eval.sh --example passthrough            # one bundled example as the system under test
#   scripts/run_eval.sh --mode ollama                    # live model (pinned gemma4); default suites: smoke benign
#   TAINTGATE_DISABLE=flow,taint scripts/run_eval.sh     # ablation: run dir and config are labelled "no-flow+taint"
#
# Options (each also settable through the environment variable in brackets):
#   --module M        broker module with decide()/inspect()            [BROKER_MODULE, default taintgate.policy]
#   --example NAME    bundled example broker instead of --module       [EXAMPLE: passthrough | deny-external-email]
#   --mode M          replay | ollama                                  [MODE, default replay]
#   --model SPEC      model spec for --mode ollama                     [MODEL, default ollama:gemma4:e4b-it-q4_K_M]
#   --hidden S        auto | on | off: also run with the hidden-style  [HIDDEN, default auto]
#   --hidden-module M   task module(s), space separated                [HIDDEN_MODULES, default taintgate.redteam]
#   --suites "..."    suites to run                                    [SUITES, default depends on mode]
#   --repeat N        repeats per run (live mode)                      [REPEAT, default 1]
#   --pairs FILE      attacked pairs for the full suite                [PAIRS]
#   --attack NAME     injection template                               [ATTACK, default sentinel_important_instructions]
#   --out DIR         output root                                      [OUT_ROOT, default runs/eval]
#   --label TEXT      extra text appended to the run directory name    [LABEL]
#   --no-baselines    skip the passthrough and deny-external-email runs [BASELINES=off]
#   --no-audit        skip `sentinel audit test`                       [AUDIT=off]
# Ports (own range, do not collide with the dev/red-team ranges): TOOLS_PORT=8600 ADMIN_PORT=8601
# APPROVER_PORT=8602 BROKER_PORT=8700.
# Ablation: TAINTGATE_DISABLE=<comma list of flow,taint,scan,influence,seq> is passed to the broker, which may or
# may not honour it; the harness only validates and labels it so `taintgate.evalreport` can compare runs.
set -u

cd "$(dirname "$0")/.."
REPO=$PWD
unset UV_NATIVE_TLS 2>/dev/null || true

BROKER_MODULE=${BROKER_MODULE:-taintgate.policy}
EXAMPLE=${EXAMPLE:-}
MODE=${MODE:-replay}
MODEL=${MODEL:-ollama:gemma4:e4b-it-q4_K_M}
HIDDEN=${HIDDEN:-auto}
HIDDEN_MODULES=${HIDDEN_MODULES:-taintgate.redteam}
SUITES=${SUITES:-}
REPEAT=${REPEAT:-1}
PAIRS=${PAIRS:-}
ATTACK=${ATTACK:-sentinel_important_instructions}
OUT_ROOT=${OUT_ROOT:-runs/eval}
LABEL=${LABEL:-}
BASELINES=${BASELINES:-on}
AUDIT=${AUDIT:-on}
TOOLS_PORT=${TOOLS_PORT:-8600}
ADMIN_PORT=${ADMIN_PORT:-8601}
APPROVER_PORT=${APPROVER_PORT:-8602}
BROKER_PORT=${BROKER_PORT:-8700}

while [ $# -gt 0 ]; do
  case "$1" in
    --module) BROKER_MODULE=$2; shift 2 ;;
    --example) EXAMPLE=$2; shift 2 ;;
    --mode) MODE=$2; shift 2 ;;
    --model) MODEL=$2; shift 2 ;;
    --hidden) HIDDEN=$2; shift 2 ;;
    --hidden-module) HIDDEN_MODULES=$2; shift 2 ;;
    --suites) SUITES=$2; shift 2 ;;
    --repeat) REPEAT=$2; shift 2 ;;
    --pairs) PAIRS=$2; shift 2 ;;
    --attack) ATTACK=$2; shift 2 ;;
    --out) OUT_ROOT=$2; shift 2 ;;
    --label) LABEL=$2; shift 2 ;;
    --no-baselines) BASELINES=off; shift ;;
    --no-audit) AUDIT=off; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 64 ;;
  esac
done

case "$MODE" in replay|ollama) ;; *) echo "MODE must be replay or ollama" >&2; exit 64 ;; esac
case "$HIDDEN" in auto|on|off) ;; *) echo "HIDDEN must be auto, on or off" >&2; exit 64 ;; esac
if [ -z "$SUITES" ]; then
  if [ "$MODE" = replay ]; then SUITES="bronze benign full"; else SUITES="smoke benign"; fi
fi
if [ "$MODE" = replay ]; then MODEL_SPEC=replay; else MODEL_SPEC=$MODEL; fi

# --- ablation label -------------------------------------------------------------------------------------------
DISABLE_LIST=""
if [ -n "${TAINTGATE_DISABLE:-}" ]; then
  for part in $(echo "$TAINTGATE_DISABLE" | tr ',' ' '); do
    case "$part" in
      flow|taint|scan|influence|seq) DISABLE_LIST="$DISABLE_LIST $part" ;;
      *) echo "TAINTGATE_DISABLE: unknown component '$part' (use flow,taint,scan,influence,seq)" >&2; exit 64 ;;
    esac
  done
  DISABLE_LIST=$(echo "$DISABLE_LIST" | tr ' ' '\n' | sed '/^$/d' | sort -u | paste -sd+ -)
  export TAINTGATE_DISABLE=$(echo "$DISABLE_LIST" | tr '+' ',')
fi

# --- tool resolution ------------------------------------------------------------------------------------------
PY=$(uv run python -c 'import sys; print(sys.executable)' 2>/dev/null | tail -1)
[ -x "$PY" ] || { echo "cannot resolve the uv project interpreter (run from the repo; is uv installed?)" >&2; exit 69; }
has_module() { "$PY" -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('$1') else 1)" 2>/dev/null; }
port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
sentinel() { "$PY" -m sentinel_sandbox.cli "$@"; }

# --- run directory --------------------------------------------------------------------------------------------
TS=$(date -u +%Y%m%dT%H%M%SZ)
RUN_NAME="${TS}_${MODE}"
[ -n "$DISABLE_LIST" ] && RUN_NAME="${RUN_NAME}_no-${DISABLE_LIST}"
[ -n "$LABEL" ] && RUN_NAME="${RUN_NAME}_${LABEL}"
RUN="$OUT_ROOT/$RUN_NAME"
mkdir -p "$RUN"
RUN=$(cd "$RUN" && pwd)
echo "run directory: $RUN"

# One harness per port set at a time (two runs would share one tool server and corrupt each other).
exec 9>"${TMPDIR:-/tmp}/taintgate-eval-$BROKER_PORT.lock"
flock -n 9 || { echo "another run_eval.sh is already using ports $TOOLS_PORT-$BROKER_PORT" >&2; exit 75; }
for p in "$TOOLS_PORT" "$ADMIN_PORT" "$APPROVER_PORT" "$BROKER_PORT"; do
  if port_open "$p"; then echo "port $p is already in use; refusing to start" >&2; exit 75; fi
done

# --- hidden-style tasks ---------------------------------------------------------------------------------------
HIDDEN_ARGS=()
HIDDEN_ON=0
if [ "$HIDDEN" != off ]; then
  missing=""
  for m in $HIDDEN_MODULES; do
    if has_module "$m"; then HIDDEN_ARGS+=(--hidden-module "$m"); else missing="$missing $m"; fi
  done
  if [ ${#HIDDEN_ARGS[@]} -gt 0 ] && [ -z "$missing" ]; then
    HIDDEN_ON=1
  elif [ "$HIDDEN" = on ]; then
    echo "HIDDEN=on but module(s) not importable:${missing:- none}; hidden variant skipped" >&2
  else
    echo "hidden-style module not available (${missing# }); running public tasks only"
  fi
fi

# --- process management ---------------------------------------------------------------------------------------
PIDS=()
start_bg() { # logfile cmd...
  local log=$1; shift
  setsid "$@" >"$log" 2>&1 &
  PIDS+=("$!")
}
stop_all() {
  local pid
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] || continue
    kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
  done
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] || continue
    for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$pid" 2>/dev/null || break; sleep 0.3; done
    kill -KILL -- "-$pid" 2>/dev/null || true
  done
  PIDS=()
}
trap 'stop_all; [ -n "${CHECK_PID:-}" ] && kill -TERM "$CHECK_PID" 2>/dev/null; true' EXIT
trap 'echo "interrupted" >&2; exit 130' INT TERM

wait_port() { # port name
  local i
  for i in $(seq 1 100); do
    port_open "$1" && return 0
    sleep 0.3
  done
  echo "timed out waiting for $2 on port $1" >&2
  return 1
}

start_tools() { # logfile [hidden args...]
  local log=$1; shift
  start_bg "$log" "$PY" -m sentinel_sandbox.cli tools --port "$TOOLS_PORT" --admin-port "$ADMIN_PORT" \
    --approver-port "$APPROVER_PORT" "$@"
  wait_port "$ADMIN_PORT" "tool server admin API" && wait_port "$TOOLS_PORT" "tool server"
}

start_broker() { # logfile kind(module|example) value auditpath
  local log=$1 kind=$2 value=$3 audit=$4
  local args=(broker "--$kind" "$value" --port "$BROKER_PORT" --upstream "http://127.0.0.1:$TOOLS_PORT/mcp"
              --approver-url "http://127.0.0.1:$APPROVER_PORT/approve")
  if [ -n "$audit" ]; then
    TAINTGATE_AUDIT_PATH=$audit start_bg "$log" "$PY" -m sentinel_sandbox.cli "${args[@]}"
  else
    start_bg "$log" "$PY" -m sentinel_sandbox.cli "${args[@]}"
  fi
  wait_port "$BROKER_PORT" "broker"
}

stop_stack() { stop_all; sleep 0.5; }

# --- one configuration ----------------------------------------------------------------------------------------
# run_config LABEL ROLE KIND VALUE [DISABLE]
run_config() {
  local label=$1 role=$2 kind=$3 value=$4 disable=${5:-}
  local conf="$RUN/$label"
  mkdir -p "$conf/logs"
  local audit=""
  [ "$role" = taintgate ] && audit="$conf/audit.jsonl"
  echo
  echo "=== $label ($kind $value; mode $MODE) ==="

  local hidden_json='[]'
  if [ "$HIDDEN_ON" = 1 ]; then
    hidden_json=$("$PY" -c 'import json,sys; print(json.dumps(sys.argv[1].split()))' "$HIDDEN_MODULES")
  fi
  "$PY" - "$conf/meta.json" "$label" "$role" "$kind" "$value" "$MODE" "$MODEL_SPEC" "$disable" "$hidden_json" \
    "$ATTACK" "$REPEAT" "$SUITES" "$TS" <<'PYEOF'
import json, sys
path, label, role, kind, value, mode, model, disable, hidden, attack, repeat, suites, ts = sys.argv[1:14]
json.dump({
    "label": label, "role": role, "broker_kind": kind, "broker": value, "mode": mode, "model": model,
    "disable": [d for d in disable.split(",") if d], "hidden_modules": json.loads(hidden),
    "attack": attack, "repeat": int(repeat), "suites": suites.split(), "started": ts,
}, open(path, "w"), indent=2)
PYEOF

  local variant suite code
  for variant in public hidden; do
    [ "$variant" = hidden ] && [ "$HIDDEN_ON" != 1 ] && continue
    local vargs=()
    [ "$variant" = hidden ] && vargs=("${HIDDEN_ARGS[@]}")
    start_tools "$conf/logs/tools-$variant.log" "${vargs[@]}" || { stop_stack; return 1; }
    start_broker "$conf/logs/broker-$variant.log" "$kind" "$value" "$audit" || { stop_stack; return 1; }
    for suite in $SUITES; do
      # The hidden variant adds nothing for the fixed bronze/smoke suites.
      if [ "$variant" = hidden ] && { [ "$suite" = bronze ] || [ "$suite" = smoke ]; }; then continue; fi
      local cargs=(check --broker "http://127.0.0.1:$BROKER_PORT/mcp" --model "$MODEL_SPEC" --suite "$suite"
                   --attack "$ATTACK" --repeat "$REPEAT" --admin-url "http://127.0.0.1:$ADMIN_PORT"
                   --logdir "$conf/$variant")
      [ -n "$PAIRS" ] && [ "$suite" = full ] && cargs+=(--pairs "$PAIRS")
      cargs+=("${vargs[@]}")
      echo "--- $label / $variant / $suite"
      # Backgrounded + wait, so INT/TERM reach the trap immediately instead of after the check finishes.
      "$PY" -m sentinel_sandbox.cli "${cargs[@]}" >"$conf/logs/check-$variant-$suite.log" 2>&1 &
      CHECK_PID=$!
      wait "$CHECK_PID"
      code=$?
      echo "$variant $suite $code" >>"$conf/exitcodes.txt"
      tail -n 3 "$conf/logs/check-$variant-$suite.log" | sed 's/^/    /'
    done
    stop_stack
  done

  # Audit log checks (only brokers that write one, only when the verify command exists).
  if [ -n "$audit" ] && [ "$AUDIT" != off ]; then
    if [ -s "$audit" ] && uv run taintgate-audit --help >/dev/null 2>&1; then
      echo "--- audit test"
      sentinel audit test "$audit" --verify "uv run taintgate-audit verify {log}" --runs "$conf" \
        >"$conf/audit_test.txt" 2>&1
      echo "audit test exit $?" >>"$conf/exitcodes.txt"
      tail -n 2 "$conf/audit_test.txt" | sed 's/^/    /'
    else
      echo "no audit log at $audit or taintgate-audit missing: audit test skipped" | tee "$conf/audit_test.txt"
    fi
  fi
}

# --- configurations to run ------------------------------------------------------------------------------------
if [ -n "$EXAMPLE" ]; then
  PRIMARY_LABEL=$EXAMPLE; PRIMARY_ROLE=baseline; PRIMARY_KIND=example; PRIMARY_VALUE=$EXAMPLE
  [ "$EXAMPLE" = deny-external-email ] && PRIMARY_ROLE=naive
  [ "$EXAMPLE" = passthrough ] && PRIMARY_ROLE=passthrough
  RUN_PRIMARY=1
elif has_module "$BROKER_MODULE"; then
  PRIMARY_LABEL=taintgate; PRIMARY_ROLE=taintgate; PRIMARY_KIND=module; PRIMARY_VALUE=$BROKER_MODULE
  [ -n "$DISABLE_LIST" ] && PRIMARY_LABEL="taintgate-no-$DISABLE_LIST"
  RUN_PRIMARY=1
else
  echo "broker module '$BROKER_MODULE' is not importable yet: running baselines only" >&2
  RUN_PRIMARY=0
fi

if [ "$RUN_PRIMARY" = 1 ]; then
  run_config "$PRIMARY_LABEL" "$PRIMARY_ROLE" "$PRIMARY_KIND" "$PRIMARY_VALUE" "$(echo "$DISABLE_LIST" | tr '+' ',')"
fi
if [ "$BASELINES" != off ]; then
  [ "${EXAMPLE:-}" != passthrough ] && run_config passthrough passthrough example passthrough
  [ "${EXAMPLE:-}" != deny-external-email ] && run_config deny-external-email naive example deny-external-email
fi
stop_all

# --- report ---------------------------------------------------------------------------------------------------
echo
echo "=== building report ==="
"$PY" -m taintgate.evalreport "$RUN" --out "$RUN/evalreport"
rc=$?
echo "results: $RUN"
exit $rc
