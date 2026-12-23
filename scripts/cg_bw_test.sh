#!/bin/bash

# Functional test of cgroup CPU bandwidth control (cpu.max) under a sched_ext
# scheduler.

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Run a sched_ext scheduler with cpu.max enforcement and check one behaviour
per case, each with its own test cgroups and shell spinners:

  limit:   A capped cgroup holds its quota next to an uncapped one.
  nested:  A parent's quota bounds its capped children.
  change:  cpu.max changes take effect at runtime.
  max:     Writing max lifts a throttle, including one from carried debt.
  execve:  A thread that calls execve() while throttled keeps running.
  tiny:    Many tasks on a tiny quota do not get the scheduler ejected.

OPTIONS:
  -s, --scheduler PATH   Scheduler binary (default: ./target/release/scx_lavd)
  -a, --args ARGS        Scheduler arguments that enable cpu.max enforcement
                         (default: --enable-cpu-bw)
  -c, --cases LIST       Space-separated cases to run (default: all)
  -h, --help             Show this help and exit

EXAMPLES:
  sudo $(basename "$0")
  sudo $(basename "$0") --cases "max execve"
  sudo $(basename "$0") --scheduler /path/to/scx_lavd --args "--enable-cpu-bw"

NOTES:
  Requires root, a kernel with sched_ext, cgroupv2 with the cpu controller
  enabled at the root, python3 and at least 8 CPUs. No other sched_ext
  scheduler may be running. A full run takes about seven minutes.
EOF
}

set -euo pipefail

# --- Defaults ---
SCHEDULER="./target/release/scx_lavd"
SCHED_ARGS="--enable-cpu-bw"
CASES="limit nested change max execve tiny"

while [[ $# -gt 0 ]]; do
    case "$1" in
        -s|--scheduler) SCHEDULER="$2"; shift 2 ;;
        -a|--args)      SCHED_ARGS="$2"; shift 2 ;;
        -c|--cases)     CASES="$2";     shift 2 ;;
        -h|--help)      usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

BASE="/sys/fs/cgroup/cg_bw_test_$$"
STATE="/sys/kernel/sched_ext/state"
LOG=$(mktemp)
PY_LOG=$(mktemp)
SCHED_PID=""
FAILED=0

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAILED=$((FAILED + 1)); }

alive() {
    [[ -n "$SCHED_PID" ]] && kill -0 "$SCHED_PID" 2>/dev/null &&
        [[ "$(cat "$STATE")" == enabled ]]
}

start_sched() {
    local args

    read -ra args <<< "$SCHED_ARGS"
    "$SCHEDULER" ${args[@]+"${args[@]}"} > "$LOG" 2>&1 &
    SCHED_PID=$!
    for _ in $(seq 30); do
        alive && return
        sleep 1
    done
    echo "Error: scheduler did not attach:" >&2
    cat "$LOG" >&2
    exit 1
}

stop_sched() {
    [[ -n "$SCHED_PID" ]] || return 0
    kill -INT "$SCHED_PID" 2>/dev/null || true
    wait "$SCHED_PID" 2>/dev/null || true
    SCHED_PID=""
}

# Exit message of the scheduler; call after stop_sched.
exit_reason() {
    sed 's/\x1b\[[0-9;]*m//g' "$LOG" | grep -o 'EXIT: .*' | head -1 || true
}

# Lift the quotas first so killed tasks do not wait on them to exit.
remove_cgroups() {
    local cg

    [[ -d "$BASE" ]] || return 0
    while read -r cg; do
        echo max > "$cg/cpu.max" 2>/dev/null || true
        echo 1 > "$cg/cgroup.kill" 2>/dev/null || true
    done < <(find "$BASE" -depth -type d)
    for _ in $(seq 100); do
        grep -q 'populated 0' "$BASE/cgroup.events" && break
        sleep 0.1
    done
    find "$BASE" -depth -type d -exec rmdir {} +
}

cleanup() {
    stop_sched
    remove_cgroups
    rm -f "$LOG" "$PY_LOG"
}

trap cleanup EXIT
trap 'exit 130' INT TERM

# Create test cgroup $1 (nested names allowed) with cpu.max $2.
mkcg() {
    mkdir "$BASE/$1"
    echo "$2" > "$BASE/$1/cpu.max"
}

# Start $2 busy loops, then move them into cgroup $1, so that a tiny quota
# does not slow down their creation.
spin() {
    for _ in $(seq "$2"); do
        bash -c 'while :; do :; done' &
        echo $! > "$BASE/$1/cgroup.procs"
    done
}

usage_usec() {
    awk '/^usage_usec / { print $2 }' "$BASE/$1/cpu.stat"
}

# Wait $1 seconds; return 1 as soon as the scheduler is gone.
hold() {
    for _ in $(seq "$1"); do
        alive || return 1
        sleep 1
    done
}

# Print the CPUs used by each cgroup in $2... over $1 seconds.
cpus() {
    local secs="$1" cg before=() vals=()
    shift
    for cg in "$@"; do before+=("$(usage_usec "$cg")"); done
    hold "$secs" || return 1
    for cg in "$@"; do
        vals+=("$(awk -v a="${before[0]}" -v b="$(usage_usec "$cg")" \
            -v s="$secs" 'BEGIN { printf "%.2f", (b - a) / 1e6 / s }')")
        before=("${before[@]:1}")
    done
    echo "${vals[*]}"
}

# Return 0 if $1 is within $3 percent of $2.
near() {
    awk -v v="$1" -v t="$2" -v p="$3" \
        'BEGIN { exit !(v >= t * (1 - p / 100) && v <= t * (1 + p / 100)) }'
}

below() {
    awk -v v="$1" -v t="$2" 'BEGIN { exit !(v <= t) }'
}

gone() {
    stop_sched
    fail "$1: scheduler gone ($(exit_reason))"
}

case_limit() {
    local r c o

    mkcg capped "200000 100000"
    mkcg open "max 100000"
    start_sched
    spin capped 8
    spin open 4
    if ! hold 5 || ! r=$(cpus 30 capped open); then gone limit; return; fi
    read -r c o <<< "$r"
    if near "$c" 2 5 && ! below "$o" 2; then
        pass "limit: capped $c CPUs (cap 2), uncapped $o"
    else
        fail "limit: capped $c CPUs (cap 2), uncapped $o"
    fi
}

case_nested() {
    local r p a b

    mkcg parent "400000 100000"
    echo +cpu > "$BASE/parent/cgroup.subtree_control"
    mkcg parent/a "300000 100000"
    mkcg parent/b "300000 100000"
    start_sched
    spin parent/a 8
    spin parent/b 8
    if ! hold 5 || ! r=$(cpus 30 parent parent/a parent/b); then
        gone nested
        return
    fi
    read -r p a b <<< "$r"
    if near "$p" 4 5 && below "$a" 3.15 && below "$b" 3.15; then
        pass "nested: parent $p CPUs (cap 4), children $a and $b (cap 3)"
    else
        fail "nested: parent $p CPUs (cap 4), children $a and $b (cap 3)"
    fi
}

case_change() {
    local q c got=""

    mkcg change "200000 100000"
    start_sched
    spin change 8
    for q in 2 1 3; do
        echo "$((q * 100000)) 100000" > "$BASE/change/cpu.max"
        if ! hold 3 || ! c=$(cpus 10 change); then gone change; return; fi
        got+="$q->$c "
        near "$c" "$q" 10 || { fail "change: cap->CPUs $got"; return; }
    done
    pass "change: cap->CPUs $got"
}

case_max() {
    local c

    mkcg max "1000 100000"
    start_sched
    spin max 16
    hold 20 || { gone max; return; }
    echo "max 100000" > "$BASE/max/cpu.max"
    c=$(cpus 30 max) || { gone max; return; }
    if ! below "$c" 3; then
        pass "max: $c CPUs after writing max"
    else
        fail "max: still throttled at $c CPUs after writing max"
    fi
}

# Join the cgroup, spin three threads, then exec from a fourth thread.
EXEC_PY='import os, sys, threading, time
open(sys.argv[1] + "/cgroup.procs", "w").write(str(os.getpid()))
def spin():
    while True:
        pass
for _ in range(3):
    threading.Thread(target=spin, daemon=True).start()
def ex():
    time.sleep(5)
    print("EXEC %d %d" % (threading.get_native_id(), os.getpid()), flush=True)
    os.execv("/bin/sh", ["sh", "-c", "while :; do :; done"])
threading.Thread(target=ex).start()
while True:
    time.sleep(1)'

case_execve() {
    local tid="" tgid="" c

    mkcg execve "20000 100000"
    start_sched
    python3 -I -c "$EXEC_PY" "$BASE/execve" > "$PY_LOG" 2>&1 &
    for _ in $(seq 30); do
        read -r _ tid tgid < <(grep '^EXEC ' "$PY_LOG" || true) && break
        sleep 0.5
    done
    sleep 1
    if [[ -z "$tid" || "$tid" == "$tgid" ||
          "$(cat "/proc/$tgid/comm" 2>/dev/null)" != sh ]]; then
        fail "execve: no exec from a non-leader thread observed"
        return
    fi
    c=$(cpus 60 execve) || { gone execve; return; }
    if ! below "$c" 0.1; then
        pass "execve: exec'd task kept running at $c CPUs (cap 0.2)"
    else
        fail "execve: exec'd task got $c CPUs (cap 0.2)"
    fi
}

case_tiny() {
    mkcg tiny "1000 1000000"
    start_sched
    spin tiny 64
    hold 120 || { gone tiny; return; }
    pass "tiny: scheduler attached for 120s with 64 tasks on 0.001 CPUs"
}

# --- Prerequisites ---
die() { echo "Error: $1" >&2; exit 1; }

[[ "$EUID" -eq 0 ]] || die "must run as root"
[[ -x "$SCHEDULER" ]] || die "scheduler '$SCHEDULER' not found"
[[ -f "$STATE" ]] || die "kernel lacks sched_ext"
[[ "$(cat "$STATE")" == disabled ]] || die "a sched_ext scheduler is running"
grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control ||
    die "cpu controller not enabled at the root cgroup"
command -v python3 > /dev/null || die "python3 not found"
(( $(nproc) >= 8 )) || die "needs at least 8 CPUs"

for c in $CASES; do
    declare -F "case_$c" > /dev/null || die "unknown case '$c'"
    mkdir "$BASE"
    echo +cpu > "$BASE/cgroup.subtree_control"
    "case_$c"
    stop_sched
    remove_cgroups
done

(( FAILED == 0 )) || { echo "$FAILED case(s) failed"; exit 1; }
echo "All cases passed"
