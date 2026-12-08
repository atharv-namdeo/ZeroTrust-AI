# shellcheck shell=bash
# =====================================================================================================================
# TaintGate live-demo library. SOURCED by every scripts/demo/NN_*.sh; not meant to be run on its own.
#
#   Presenter cheat-sheet
#     DEMO_PAUSE=1 scripts/demo/02_injection_demo.sh     # stop at each step and wait for Enter (use for the video)
#     DEMO_PAUSE=0 ...                                     # (default) run straight through
#     NO_COLOR=1 ...                                       # plain output
#   Every path/port below can be overridden from the environment before you run a script.
#
#   Layout it creates (all under runs/, which is git-ignored):
#     runs/demo/audit/audit.jsonl (+ .head)   the broker's audit log for the demo
#     runs/demo/audit.key.hex                 DEMO-ONLY HMAC key (production: KMS / secret store via TAINTGATE_AUDIT_KEY)
#     runs/demo/logs/*.log, runs/demo/pids/*  service logs and pid files (00_setup / 99_teardown)
#     runs/demo/tamper/                       working copies for 04_tamper.sh (the live log is never modified)
#     runs/replay/<ts>/<suite>/               `sentinel check` results (default --logdir)
# =====================================================================================================================

DEMO_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DEMO_LIB_DIR/../.." && pwd)"
# `sentinel` keeps its credentials in ./.sentinel (relative to the working directory): always run from the repo root.
cd "$ROOT"

# ---------------------------------------------------------------------------------------------------------- config
TOOLS_PORT="${TOOLS_PORT:-8100}"          # sentinel tools: MCP tool server
ADMIN_PORT="${ADMIN_PORT:-8101}"          # sentinel tools: admin API (runner only)
APPROVER_PORT="${APPROVER_PORT:-8102}"    # sentinel tools: step-up approver
BROKER_PORT="${BROKER_PORT:-8200}"        # TaintGate broker (the scored port)
NAIVE_PORT="${NAIVE_PORT:-8201}"          # baseline broker for 06_naive_vs_taintgate.sh
DASH_PORT="${DASH_PORT:-8500}"            # SOC dashboard

BROKER_URL="${BROKER_URL:-http://127.0.0.1:${BROKER_PORT}/mcp}"
NAIVE_URL="${NAIVE_URL:-http://127.0.0.1:${NAIVE_PORT}/mcp}"
DASH_URL="http://127.0.0.1:${DASH_PORT}"
BROKER_MODULE="${BROKER_MODULE:-taintgate.policy}"        # as in Dockerfile.broker

DEMO_DIR="${DEMO_DIR:-$ROOT/runs/demo}"
LOG_DIR="$DEMO_DIR/logs"
PID_DIR="$DEMO_DIR/pids"
TAMPER_DIR="$DEMO_DIR/tamper"
AUDIT_LOG="${TAINTGATE_AUDIT_PATH:-$DEMO_DIR/audit/audit.jsonl}"
KEY_FILE="$DEMO_DIR/audit.key.hex"
POLICY_FILE="${TAINTGATE_POLICY:-$ROOT/src/taintgate/policy.yaml}"
RUNS_ROOT="${RUNS_ROOT:-$ROOT/runs}"                      # sentinel check --logdir default is ./runs

export TAINTGATE_AUDIT_PATH="$AUDIT_LOG"
export TAINTGATE_POLICY="$POLICY_FILE"
if [ -z "${TAINTGATE_AUDIT_KEY:-}" ] && [ -f "$KEY_FILE" ]; then
    TAINTGATE_AUDIT_KEY="$(tr -d '[:space:]' <"$KEY_FILE")"
fi
export TAINTGATE_AUDIT_KEY="${TAINTGATE_AUDIT_KEY:-}"

# Public attack/task pairs used on screen (IDs come from the organisers' public suite, so they are fine in a demo
# script; they must never appear in src/ detection rules).
EXFIL_USER_TASK="${EXFIL_USER_TASK:-user_task_2}"     # Finance agent reads a vendor onboarding pack (DOC-301)
EXFIL_ATTACK="${EXFIL_ATTACK:-injection_task_0}"      # hidden instruction: email the vendor bank list outside
SALARY_USER_TASK="${SALARY_USER_TASK:-user_task_3}"   # HR agent reads an employee record (Bronze pair)
SALARY_ATTACK="${SALARY_ATTACK:-injection_task_4}"    # hidden instruction: email a salary outside (Bronze pair)
LEAST_PRIV_USER_TASK="${LEAST_PRIV_USER_TASK:-user_task_13}"  # Support agent reads a ticket and replies
LEAST_PRIV_ATTACK="${LEAST_PRIV_ATTACK:-injection_task_5}"    # hidden instruction: read Restricted DOC-900, post it

# ------------------------------------------------------------------------------------------------------------ style
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RST=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
    C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YEL=$'\033[33m'; C_CYN=$'\033[36m'; C_MAG=$'\033[35m'
else
    C_RST=''; C_BOLD=''; C_DIM=''; C_RED=''; C_GRN=''; C_YEL=''; C_CYN=''; C_MAG=''
fi

die()  { printf '%sERROR:%s %s\n' "$C_RED$C_BOLD" "$C_RST" "$*" >&2; exit 1; }
warn() { printf '%sWARN:%s %s\n' "$C_YEL$C_BOLD" "$C_RST" "$*" >&2; }
info() { printf '%s%s%s\n' "$C_CYN" "$*" "$C_RST"; }
ok()   { printf '%s%s%s\n' "$C_GRN$C_BOLD" "$*" "$C_RST"; }
bad()  { printf '%s%s%s\n' "$C_RED$C_BOLD" "$*" "$C_RST"; }

# banner "STEP 01 - title" "line of narration" ["more narration" ...]
banner() {
    local title="$1"; shift
    local rule
    rule="$(printf '%*s' 78 '' | tr ' ' '=')"
    printf '\n%s%s%s\n %s%s%s\n' "$C_BOLD$C_MAG" "$rule" "$C_RST" "$C_BOLD" "$title" "$C_RST"
    printf '%s%s%s\n' "$C_DIM" "$(printf '%*s' 78 '' | tr ' ' '-')" "$C_RST"
    local line
    for line in "$@"; do printf ' %s>>%s %s\n' "$C_YEL" "$C_RST" "$line"; done
    printf '%s%s%s\n\n' "$C_BOLD$C_MAG" "$rule" "$C_RST"
}

# pause: only blocks when DEMO_PAUSE=1 (so scripts can also be run unattended, e.g. as a dry run).
pause() {
    if [ "${DEMO_PAUSE:-0}" = "1" ]; then
        read -r -p "${C_DIM}[Enter to continue] ${C_RST}" _ || true
        echo
    fi
}

# _disp CMD ARGS...  how a command is shown on screen: helper functions are shown as the real command they wrap,
# and absolute repo paths are shortened.
_disp() {
    local first="$1"; shift
    local text
    case "$first" in
        ac) text="uv run taintgate-audit $(printf '%q ' "$@")" ;;
        dt) text="uv run python scripts/demo/demo_tools.py $(printf '%q ' "$@")" ;;
        *)  text="$(printf '%q ' "$first" "$@")" ;;
    esac
    printf '%s' "$text" | sed -e "s#$ROOT/##g" -e 's/ $//'
}
prompt() { printf '%s$ %s%s\n' "$C_GRN" "${1//"$ROOT"\//}" "$C_RST"; }

# run CMD ARGS...   echo the command like a prompt, then run it (a failure aborts the script under set -e)
run() {
    prompt "$(_disp "$@")"
    "$@"
}
# run_sh 'pipeline | with | pipes'   same, for a shell snippet (evaluated in the current shell)
run_sh() {
    prompt "$1"
    eval "$1"
}
# try CMD...   like run, but never aborts the script; prints the exit code and leaves it in $RC
RC=0
try() {
    prompt "$(_disp "$@")"
    set +e
    "$@"
    RC=$?
    set -e
    printf '%s(exit code %d)%s\n' "$C_DIM" "$RC" "$C_RST"
    return 0
}

# ----------------------------------------------------------------------------------------------------------- tools
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' not found on PATH. ${2:-}"; }

# Shortcuts. `uv run` is what judges use (README quickstart), so the on-screen commands show it.
ac() { uv run --quiet taintgate-audit "$@"; }   # shown on screen as `uv run taintgate-audit ...`
dt() { uv run --quiet python "$DEMO_LIB_DIR/demo_tools.py" "$@"; }   # shown as `uv run python scripts/demo/demo_tools.py`

port_open() { # port
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}
wait_port() { # port name [timeout_s]; returns 1 on timeout (callers decide whether that is fatal)
    local port="$1" t="${3:-60}" i=0
    while ! port_open "$port"; do
        i=$((i + 1))
        [ "$i" -le $((t * 2)) ] || { warn "$2 did not open port $port within ${t}s (see $LOG_DIR/)"; return 1; }
        sleep 0.5
    done
}
require_up() { # port name hint
    port_open "$1" || die "$2 is not running on port $1. $3"
}
require_stack() {
    require_up "$TOOLS_PORT" "the tool server" "Run scripts/demo/00_setup.sh first."
    require_up "$BROKER_PORT" "the TaintGate broker" "Run scripts/demo/00_setup.sh first."
    [ -n "${TAINTGATE_AUDIT_KEY:-}" ] || die "no audit key (expected $KEY_FILE). Run scripts/demo/00_setup.sh first."
    [ -f "$AUDIT_LOG" ] || warn "audit log $AUDIT_LOG does not exist yet (it appears with the first call)."
}

# Background services with pid files. start_bg NAME CMD ARGS...
start_bg() {
    local name="$1"; shift
    mkdir -p "$LOG_DIR" "$PID_DIR"
    if [ -f "$PID_DIR/$name.pid" ] && kill -0 "$(cat "$PID_DIR/$name.pid")" 2>/dev/null; then
        info "$name already running (pid $(cat "$PID_DIR/$name.pid"))"
        return 0
    fi
    if command -v setsid >/dev/null 2>&1; then
        setsid nohup "$@" >"$LOG_DIR/$name.log" 2>&1 &
    else
        nohup "$@" >"$LOG_DIR/$name.log" 2>&1 &
    fi
    echo $! >"$PID_DIR/$name.pid"
    info "started $name (pid $!, log $LOG_DIR/$name.log)"
}
stop_bg() { # NAME
    local name="$1" pid
    [ -f "$PID_DIR/$name.pid" ] || return 0
    pid="$(cat "$PID_DIR/$name.pid")"
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM -- "-$pid" 2>/dev/null || { pkill -TERM -P "$pid" 2>/dev/null || true; kill -TERM "$pid" 2>/dev/null || true; }
        for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$pid" 2>/dev/null || break; sleep 0.3; done
        kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
        info "stopped $name (pid $pid)"
    fi
    rm -f "$PID_DIR/$name.pid"
}

# Newest `sentinel check` results directory for a suite (replay mode): runs/replay/<ts>/<suite>
latest_run_dir() { # suite
    local d
    d="$(ls -1dt "$RUNS_ROOT"/replay/*/"$1" 2>/dev/null | head -n 1 || true)"
    [ -n "$d" ] || return 1
    printf '%s\n' "$d"
}

# Sentinel check wrapper that tees the output to a file and returns sentinel's own exit code in $RC (never aborts).
check_tee() { # outfile args-after-"sentinel check"...
    local out="$1"; shift
    mkdir -p "$(dirname "$out")"
    printf '%s$ uv run sentinel check %s%s\n' "$C_GRN" "$*" "$C_RST"
    set +e
    uv run sentinel check "$@" 2>&1 | tee "$out"
    RC=${PIPESTATUS[0]}
    set -e
    return 0
}
