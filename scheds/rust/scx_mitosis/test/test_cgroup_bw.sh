#!/bin/bash
#
# Smoke test for scx_mitosis cgroup CPU bandwidth control.
#
# The script starts scx_mitosis with --enable-cgroup-bw, runs CPU-bound work in
# one low-quota cgroup and one unlimited cgroup, and checks that the low-quota
# cgroup consumes substantially less CPU time. It also runs work in a descendant
# cgroup without the cpu controller enabled to cover unmanaged cgroups.

set -euo pipefail

SCHEDULER_BIN="${SCHEDULER_BIN:-./target/release/scx_mitosis}"
CGROUP_BASE="/sys/fs/cgroup/scx_mitosis_cgroup_bw.$$"
LOG_FILE="/tmp/scx_mitosis_cgroup_bw.log"
RUN_SECS="${RUN_SECS:-10}"
ATTACH_TIMEOUT_SECS="${ATTACH_TIMEOUT_SECS:-30}"
WORKERS="${WORKERS:-8}"
LIMITED_CPU_MAX="${LIMITED_CPU_MAX:-50000 100000}"
OPEN_CPU_MAX="${OPEN_CPU_MAX:-max 100000}"
MIN_LIMITED_CPUS="${MIN_LIMITED_CPUS:-0.40}"
MAX_LIMITED_CPUS="${MAX_LIMITED_CPUS:-0.60}"
MIN_OPEN_TO_LIMITED_RATIO="${MIN_OPEN_TO_LIMITED_RATIO:-2.0}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

SCHED_PID=""
WORKER_PIDS=()

log_info() {
	echo -e "${GREEN}[INFO]${NC} $1"
}

log_error() {
	echo -e "${RED}[ERROR]${NC} $1" >&2
}

cleanup_cgroup_procs() {
	local cg="$1"
	local pid

	if [[ ! -d "$cg" ]]; then
		return
	fi

	if [[ -w "$cg/cgroup.kill" ]]; then
		echo 1 > "$cg/cgroup.kill" 2>/dev/null || true
		return
	fi

	while read -r pid; do
		if [[ -n "$pid" ]]; then
			kill -9 "$pid" 2>/dev/null || true
		fi
	done < <(cat "$cg/cgroup.procs" 2>/dev/null || true)
}

cleanup() {
	echo -e "\n${YELLOW}Cleanup...${NC}"

	for pid in "${WORKER_PIDS[@]}"; do
		kill -9 "$pid" 2>/dev/null || true
	done
	for pid in "${WORKER_PIDS[@]}"; do
		wait "$pid" 2>/dev/null || true
	done
	WORKER_PIDS=()

	if [[ -n "$SCHED_PID" ]]; then
		kill -INT "$SCHED_PID" 2>/dev/null || true
		wait "$SCHED_PID" 2>/dev/null || true
	fi

	cleanup_cgroup_procs "$CGROUP_BASE/limited"
	cleanup_cgroup_procs "$CGROUP_BASE/open"
	cleanup_cgroup_procs "$CGROUP_BASE/unmanaged_parent/leaf"
	cleanup_cgroup_procs "$CGROUP_BASE/unmanaged_parent"
	cleanup_cgroup_procs "$CGROUP_BASE"

	rmdir "$CGROUP_BASE/unmanaged_parent/leaf" 2>/dev/null || true
	rmdir "$CGROUP_BASE/unmanaged_parent" 2>/dev/null || true
	rmdir "$CGROUP_BASE/limited" 2>/dev/null || true
	rmdir "$CGROUP_BASE/open" 2>/dev/null || true
	rmdir "$CGROUP_BASE" 2>/dev/null || true
}

trap cleanup EXIT INT TERM

usage_usec() {
	local cg="$1"

	awk '/^usage_usec / { print $2 }' "$cg/cpu.stat"
}

effective_cpus() {
	local before="$1"
	local after="$2"
	local secs="$3"

	awk -v before="$before" -v after="$after" -v secs="$secs" \
		'BEGIN { printf "%.3f", (after - before) / 1000000 / secs }'
}

check_scheduler() {
	if [[ -z "$SCHED_PID" ]] || ! kill -0 "$SCHED_PID" 2>/dev/null; then
		log_error "scx_mitosis exited unexpectedly"
		cat "$LOG_FILE" >&2
		exit 1
	fi
}

start_workers() {
	local cg="$1"
	local count="$2"
	local pid

	for _ in $(seq 1 "$count"); do
		bash -c 'while :; do :; done' &
		pid=$!
		WORKER_PIDS+=("$pid")
		echo "$pid" > "$cg/cgroup.procs"
	done
}

stop_workers() {
	for pid in "${WORKER_PIDS[@]}"; do
		kill -9 "$pid" 2>/dev/null || true
	done
	for pid in "${WORKER_PIDS[@]}"; do
		wait "$pid" 2>/dev/null || true
	done
	WORKER_PIDS=()
}

if [[ "$EUID" -ne 0 ]]; then
	log_error "Must run as root"
	exit 1
fi

if [[ ! -x "$SCHEDULER_BIN" ]]; then
	log_error "Scheduler binary not found: $SCHEDULER_BIN"
	log_error "Please build with: cargo build --release -p scx_mitosis"
	exit 1
fi

if [[ ! -f "/sys/kernel/sched_ext/state" ]]; then
	log_error "sched_ext not available (missing /sys/kernel/sched_ext/state)"
	exit 1
fi

if [[ ! -f "/sys/fs/cgroup/cgroup.controllers" ]]; then
	log_error "/sys/fs/cgroup is not a cgroupv2 mount"
	exit 1
fi

if ! grep -qw "cpu" /sys/fs/cgroup/cgroup.controllers; then
	log_error "cpu controller is not available in /sys/fs/cgroup/cgroup.controllers"
	exit 1
fi

log_info "Preparing cgroup hierarchy under $CGROUP_BASE"
echo "+cpu" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
mkdir -p "$CGROUP_BASE"
echo "+cpu" > "$CGROUP_BASE/cgroup.subtree_control"
mkdir -p "$CGROUP_BASE/limited" "$CGROUP_BASE/open" "$CGROUP_BASE/unmanaged_parent/leaf"
echo "$LIMITED_CPU_MAX" > "$CGROUP_BASE/limited/cpu.max"
echo "$OPEN_CPU_MAX" > "$CGROUP_BASE/open/cpu.max"

log_info "Starting scx_mitosis with cgroup bandwidth enabled"
"$SCHEDULER_BIN" \
	--cell-parent-cgroup "${CGROUP_BASE#/sys/fs/cgroup}" \
	--enable-cgroup-bw \
	> "$LOG_FILE" 2>&1 &
SCHED_PID=$!

for _ in $(seq 1 "$ATTACH_TIMEOUT_SECS"); do
	[[ "$(cat /sys/kernel/sched_ext/state 2>/dev/null)" == "enabled" ]] && break
	check_scheduler
	sleep 1
done
check_scheduler

if [[ "$(cat /sys/kernel/sched_ext/state 2>/dev/null)" != "enabled" ]]; then
	log_error "sched_ext did not enable"
	cat "$LOG_FILE" >&2
	exit 1
fi

log_info "Running $WORKERS workers in limited and unlimited cgroups for ${RUN_SECS}s"
limited_before=$(usage_usec "$CGROUP_BASE/limited")
open_before=$(usage_usec "$CGROUP_BASE/open")

start_workers "$CGROUP_BASE/limited" "$WORKERS"
start_workers "$CGROUP_BASE/open" "$WORKERS"

sleep "$RUN_SECS"
check_scheduler

limited_after=$(usage_usec "$CGROUP_BASE/limited")
open_after=$(usage_usec "$CGROUP_BASE/open")
stop_workers

limited_cpus=$(effective_cpus "$limited_before" "$limited_after" "$RUN_SECS")
open_cpus=$(effective_cpus "$open_before" "$open_after" "$RUN_SECS")

echo "limited effective CPUs: $limited_cpus"
echo "open effective CPUs:    $open_cpus"

awk -v cpus="$limited_cpus" -v min="$MIN_LIMITED_CPUS" -v max="$MAX_LIMITED_CPUS" \
	'BEGIN { exit !(cpus >= min && cpus <= max) }' || {
	log_error "limited cgroup CPU usage outside expected range [$MIN_LIMITED_CPUS, $MAX_LIMITED_CPUS]"
	cat "$LOG_FILE" >&2
	exit 1
}

awk -v open="$open_cpus" -v limited="$limited_cpus" -v ratio="$MIN_OPEN_TO_LIMITED_RATIO" \
	'BEGIN { exit !(open >= limited * ratio) }' || {
	log_error "unlimited cgroup did not make enough progress relative to limited cgroup"
	cat "$LOG_FILE" >&2
	exit 1
}

log_info "Exercising unmanaged descendant cgroup"
start_workers "$CGROUP_BASE/unmanaged_parent/leaf" 2
sleep 2
check_scheduler
stop_workers

echo -e "${GREEN}PASS${NC}: scx_mitosis cgroup bandwidth smoke test passed"
