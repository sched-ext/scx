/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) 2025 Andrea Righi <arighi@nvidia.com>
 */
#include <scx/common.bpf.h>
#include <scx/percpu.bpf.h>
#include <lib/pmu.h>
#include "intf.h"

char _license[] SEC("license") = "GPL";

/*
 * Maximum amount of CPUs supported by the scheduler when flat or preferred
 * idle CPU scan is enabled.
 */
#define MAX_CPUS	1024

/*
 * Maximum amount of NUMA nodes supported by the scheduler.
 */
#define MAX_NODES	1024

/*
 * Maximum amount of GPUs supported by the scheduler.
 */
#define MAX_GPUS	32

/*
 * Shared DSQ used to schedule tasks in deadline mode when the system is
 * saturated.
 *
 * When system is not saturated tasks will be dispatched to the local DSQ
 * in round-robin mode.
 */
#define SHARED_DSQ		0

/*
 * Thresholds for applying hysteresis to CPU performance scaling:
 *  - CPUFREQ_LOW_THRESH: below this level, reduce performance to minimum
 *  - CPUFREQ_HIGH_THRESH: above this level, raise performance to maximum
 *
 * Values between the two thresholds retain the current smoothed performance level.
 */
#define CPUFREQ_LOW_THRESH	(SCX_CPUPERF_ONE / 4)
#define CPUFREQ_HIGH_THRESH	(SCX_CPUPERF_ONE - SCX_CPUPERF_ONE / 4)

/*
 * Subset of CPUs to prioritize.
 */
private(COSMOS) struct bpf_cpumask __kptr *primary_cpumask;

/*
 * Complement of @primary_cpumask (only initialized when a primary domain
 * is defined): CPUs that can be used only when the primary domain is
 * overloaded.
 */
private(COSMOS) struct bpf_cpumask __kptr *nonprimary_cpumask;

/*
 * Set to true when @primary_cpumask is empty (primary domain includes all
 * the CPU).
 */
const volatile bool primary_all = true;

/*
 * Allow tasks to leave the primary domain for a full-idle core, instead of
 * sharing an SMT core in the domain.
 */
const volatile bool primary_smt_spill;

/*
 * Enable flat iteration to find idle CPUs (fast but inaccurate).
 */
const volatile bool flat_idle_scan = false;

/*
 * CPUs in the system have SMT is enabled.
 */
const volatile bool smt_enabled = true;

/*
 * Enable preferred cores prioritization.
 */
const volatile bool preferred_idle_scan = false;

/*
 * CPUs sorted by their capacity in descendent order.
 */
const volatile u64 preferred_cpus[MAX_CPUS];

/*
 * Cache CPU capacity values.
 */
const volatile u64 cpu_capacity[MAX_CPUS];

/*
 * True when all CPUs have the same capacity (no capacity asymmetry).
 */
const volatile bool all_cpus_same_capacity = false;

/*
 * Enable cpufreq integration.
 */
const volatile bool cpufreq_enabled = true;

/*
 * Enable NUMA optimizations.
 */
const volatile bool numa_enabled;

/*
 * Enable automatic GPU affinity.
 */
const volatile bool gpu_enabled = true;

/*
 * Enable address space affinity.
 */
const volatile bool mm_affinity;

/*
 * ID of perf-event being tracked. 0 for "no event".
 */
const volatile u64 perf_config;

/*
 * Performance counter threshold to classify a task as event heavy.
 */
volatile u64 perf_threshold;

/*
 * Sticky perf event (0x0 = disabled). When task's count for this event
 * exceeds perf_sticky_threshold, keep it on the same CPU.
 */
const volatile u64 perf_sticky;

/*
 * Threshold for sticky event; task is kept on same CPU when exceeded.
 */
volatile u64 perf_sticky_threshold;

/*
 * Disable high-resolution preemption enforcement.
 */
const volatile bool time_preemption;

/*
 * Ignore synchronous wakeup events.
 */
const volatile bool no_wake_sync;

/*
 * Disable early clearing of idle CPU state.
 */
const volatile bool no_early_clear;

/*
 * Default time slice.
 */
const volatile u64 slice_ns = 1000000ULL;

/*
 * Maximum runtime that can be charged to a task.
 */
const volatile u64 slice_lag = 20000000ULL;

/*
 * Per-CPU contention threshold, in the range [0 .. 1024], to determine
 * when a CPU is busy: a CPU is considered busy when it has had tasks
 * waiting to run for more than this fraction of time.
 *
 * 0 = contention tracking disabled: every CPU is always considered busy
 * (pure deadline mode) and no contention state is ever updated (the
 * branches are resolved at load time, since this is read-only data frozen
 * at that point).
 */
const volatile u64 busy_threshold;

/*
 * Maximum time (ns) that tasks are allowed to wait in a shared DSQ before
 * the primary domain is considered overloaded, allowing tasks to spill to
 * the non-primary CPUs (0 = tasks are always contained in the primary
 * domain).
 */
const volatile u64 overload_thresh_ns;

/*
 * Scheduler statistics.
 */
volatile u64 nr_event_dispatches;
volatile u64 nr_ev_sticky_dispatches;
volatile u64 nr_gpu_dispatches;
volatile u64 nr_overload_events;

/*
 * Scheduler's exit status.
 */
UEI_DEFINE(uei);

/*
 * Maximum amount of CPUs supported by the system.
 */
static u64 nr_cpu_ids;

/*
 * Maximum possible NUMA node number.
 */
const volatile u32 nr_node_ids;

/*
 * Current system vruntime.
 */
static u64 vtime_now;

/*
 * Per-task context.
 */
struct task_ctx {
	struct bpf_cpumask __kptr *cpumask;
	u64 last_run_at;
	u64 exec_runtime;
	u64 wakeup_freq;
	u64 last_woke_at;
	u64 last_utime;
	u64 perf_events;
	u64 perf_sticky_events;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_ctx);
} task_ctx_stor SEC(".maps");

/*
 * NUMA node context.
 */
struct node_ctx {
        struct bpf_cpumask __kptr *cpumask;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, u32);
	__type(value, struct node_ctx);
	__uint(max_entries, MAX_NODES);
} node_ctx_stor SEC(".maps");

struct node_ctx *try_lookup_node_ctx(int node)
{
	return bpf_map_lookup_elem(&node_ctx_stor, &node);
}

/*
 * CPU -> NUMA node mapping.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_CPUS);
	__type(key, u32);	/* cpu_id */
	__type(value, u32);	/* node_id */
} cpu_node_map SEC(".maps");

static int cpu_node(s32 cpu)
{
	u32 *id;

	if (!numa_enabled)
		return 0;

	id = bpf_map_lookup_elem(&cpu_node_map, &cpu);
	if (!id)
		return -ENOENT;

	return *id;
}

/*
 * GPU -> node mapping.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_GPUS);
	__type(key, u32);	/* nvml_id */
	__type(value, u32);	/* node_id */
} gpu_node_map SEC(".maps");

/*
 * Process TGID -> NUMA node mapping for GPU workload tasks. NVML identifies
 * GPU processes, and userspace may include peer processes from the same
 * workload cgroup.
 */
#define MAX_GPU_PIDS	8192

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_GPU_PIDS);
	__type(key, u32);	/* process tgid */
	__type(value, u32);	/* node_id */
} gpu_pid_map SEC(".maps");

/*
 * Look up the preferred NUMA node for a process TGID from the userspace-
 * provided GPU workload list. Returns a node id or a negative
 * error.
 */
static int gpu_node_by_tgid(u32 tgid)
{
	u32 *node;

	if (!gpu_enabled || !numa_enabled)
		return -ENOENT;

	node = bpf_map_lookup_elem(&gpu_pid_map, &tgid);
	if (!node)
		return -ENOENT;

	return *node;
}

/*
 * Return a local task context from a generic task.
 */
struct task_ctx *try_lookup_task_ctx(const struct task_struct *p)
{
	return bpf_task_storage_get(&task_ctx_stor,
					(struct task_struct *)p, 0, 0);
}

/*
 * Per-CPU context.
 */
struct cpu_ctx {
	u64 last_update;
	u64 perf_lvl;
	u64 busy_avg;
	u64 busy_eval_at;
	u64 acc_utime;
	bool busy;
	struct bpf_cpumask __kptr *smt;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, struct cpu_ctx);
	__uint(max_entries, 1);
} cpu_ctx_stor SEC(".maps");

/*
 * Return a CPU context.
 */
struct cpu_ctx *try_lookup_cpu_ctx(s32 cpu)
{
	const u32 idx = 0;
	return bpf_map_lookup_percpu_elem(&cpu_ctx_stor, &idx, cpu);
}

static void update_counters(struct task_struct *p, struct task_ctx *tctx)
{
	u64 delta = 0;
	u64 sticky_delta = 0;

	if (perf_config) {
		scx_pmu_read(p, perf_config, &delta, true);
		tctx->perf_events = delta;
	}

	if (perf_sticky) {
		scx_pmu_read(p, perf_sticky, &sticky_delta, true);
		tctx->perf_sticky_events = sticky_delta;
	}
}

/*
 * Return true if the task is triggering too many PMU events (migration event).
 */
static inline bool is_event_heavy(const struct task_ctx *tctx)
{
	return perf_config && tctx->perf_events > perf_threshold;
}

/*
 * Return true if the task exceeds the sticky event threshold and should
 * stay on the same CPU.
 */
static inline bool is_sticky_event_heavy(const struct task_ctx *tctx)
{
	return perf_sticky && tctx->perf_sticky_events > perf_sticky_threshold;
}

/*
 * Exponential weighted moving average (EWMA).
 *
 * Copied from scx_lavd. Returns the new average as:
 *
 *	new_avg := (old_avg * .75) + (new_val * .25);
 */
static u64 calc_avg(u64 old_val, u64 new_val)
{
	return (old_val - (old_val >> 2)) + (new_val >> 2);
}

/*
 * Update the average frequency of an event.
 *
 * The frequency is computed from the given interval since the last event
 * and combined with the previous frequency using an exponential weighted
 * moving average.
 */
static u64 update_freq(u64 freq, u64 interval)
{
        u64 new_freq;

        new_freq = (100 * NSEC_PER_MSEC) / interval;
        return calc_avg(freq, new_freq);
}

/*
 * Update CPU load and scale target performance level accordingly.
 */
static void update_cpu_load(struct task_struct *p, u64 slice)
{
	u64 now = bpf_ktime_get_ns();
	s32 cpu = scx_bpf_task_cpu(p);
	u64 perf_lvl, delta_t;
	struct cpu_ctx *cctx;

	if (!cpufreq_enabled)
		return;

	cctx = try_lookup_cpu_ctx(cpu);
	if (!cctx)
		return;

	/*
	 * Evaluate dynamic cpuperf scaling factor using the average CPU
	 * utilization, normalized in the range [0 .. SCX_CPUPERF_ONE].
	 */
	delta_t = now - cctx->last_update;
	if (!delta_t)
		return;

	/*
	 * Refresh target performance level.
	 */
	perf_lvl = MIN(slice * SCX_CPUPERF_ONE / delta_t, SCX_CPUPERF_ONE);
	cctx->perf_lvl = calc_avg(cctx->perf_lvl, perf_lvl);
	cctx->last_update = now;
}

/*
 * Apply target cpufreq performance level to @cpu.
 */
static void update_cpufreq(s32 cpu)
{
	struct cpu_ctx *cctx;
	u64 perf_lvl;

	if (!cpufreq_enabled)
		return;

	cctx = try_lookup_cpu_ctx(cpu);
	if (!cctx)
		return;

	/*
	 * Apply target performance level to the cpufreq governor.
	 */
	if (cctx->perf_lvl >= CPUFREQ_HIGH_THRESH)
		perf_lvl = SCX_CPUPERF_ONE;
	else if (cctx->perf_lvl <= CPUFREQ_LOW_THRESH)
		perf_lvl = SCX_CPUPERF_ONE / 2;
	else
		perf_lvl = cctx->perf_lvl;

	scx_bpf_cpuperf_set(cpu, perf_lvl);
}

/*
 * Return the global system shared DSQ.
 */
static inline u64 shared_dsq(s32 cpu)
{
	return numa_enabled ? cpu_node(cpu) : SHARED_DSQ;
}

/*
 * Primary domain overload detection.
 *
 * When a primary domain is defined, tasks are contained in it and are not
 * allowed to spill to the non-primary CPUs, unless the primary domain is
 * overloaded.
 *
 * Instantaneous saturation (no idle primary CPU at a given moment) is not
 * a reliable overload signal: bursty workloads can saturate the domain for
 * microseconds at a time (e.g., barrier wakeups) and spilling in response
 * to such transients just moves work to worse CPUs (typically the SMT
 * siblings of the primary CPUs).
 *
 * Overload is instead defined in terms of sustained queueing delay, per
 * NUMA node: @node_empty_ts tracks the last time the node's shared DSQ was
 * observed empty from ops.dispatch(), so a shared DSQ that has been
 * continuously backlogged for longer than @overload_thresh_ns means the
 * primary domain can't keep up and waiting is costing more than running on
 * a non-primary CPU.
 *
 * When that happens the node is marked overloaded for a short decay window
 * (@overload_until): spilling is allowed while the window keeps being
 * renewed by backlogged enqueues and stops automatically once the backlog
 * drains, without the ping-pong that an instantaneous threshold would
 * cause.
 */
#define OVERLOAD_WINDOW_NS	(25ULL * NSEC_PER_MSEC)

static u64 node_empty_ts[MAX_NODES];
static u64 overload_until[MAX_NODES];

/*
 * Return true if the primary domain is overloaded on @node, false
 * otherwise.
 */
static bool is_primary_overloaded(int node)
{
	if (primary_all || !overload_thresh_ns)
		return false;

	if (node < 0 || node >= MAX_NODES)
		return false;

	return time_before(bpf_ktime_get_ns(), overload_until[node]);
}

/*
 * Wake up an idle non-primary CPU (close to @from_cpu) to start draining
 * the shared DSQ.
 */
static void kick_idle_nonprimary(s32 from_cpu)
{
	const struct cpumask *nonpri = cast_mask(nonprimary_cpumask);
	s32 cpu;

	if (!nonpri)
		return;

	if (numa_enabled)
		cpu = __COMPAT_scx_bpf_pick_idle_cpu_node(nonpri,
					__COMPAT_scx_bpf_cpu_node(from_cpu), 0);
	else
		cpu = scx_bpf_pick_idle_cpu(nonpri, 0);

	if (cpu >= 0)
		scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
}

/*
 * Update the overload state of @node after inserting a task into its
 * shared DSQ from @cpu.
 */
static void update_primary_overload(s32 cpu, int node)
{
	u64 now;

	if (primary_all || !overload_thresh_ns)
		return;

	if (node < 0 || node >= MAX_NODES)
		return;

	/*
	 * The shared DSQ has been empty recently: the primary domain is
	 * keeping up with the load.
	 */
	now = bpf_ktime_get_ns();
	if (time_delta(now, node_empty_ts[node]) < overload_thresh_ns)
		return;

	if (!is_primary_overloaded(node))
		__sync_fetch_and_add(&nr_overload_events, 1);
	overload_until[node] = now + OVERLOAD_WINDOW_NS;

	/*
	 * Idle non-primary CPUs are never picked and never kicked during
	 * normal operation, so nothing would drain the backlog without an
	 * explicit wakeup.
	 */
	kick_idle_nonprimary(cpu);
}

/*
 * Return true if task @p can run on NUMA node @node, false otherwise.
 */
static bool can_use_node(const struct task_struct *p, int node)
{
	struct node_ctx *nctx;

	if (!numa_enabled)
		return true;

	if (p->nr_cpus_allowed == nr_cpu_ids)
		return true;

	nctx = try_lookup_node_ctx(node);
	if (!nctx || !nctx->cpumask ||
	    !bpf_cpumask_intersects(cast_mask(nctx->cpumask), p->cpus_ptr))
		return false;

	return true;
}

/*
 * If the task's thread group is in gpu_pid_map and should run on a different
 * node, pick a CPU on the preferred GPU node. Returns the CPU id (>= 0) on
 * success, or a negative value if the task is not GPU-bound, is already on
 * the right node, or no suitable CPU was found.
 */
static s32 pick_cpu_on_gpu_node(const struct task_struct *p, int node,
				struct task_ctx *tctx)
{
	struct node_ctx *nctx;
	struct bpf_cpumask *mask;
	int target_node;

	target_node = gpu_node_by_tgid(p->tgid);
	if (target_node < 0 || target_node == node || !can_use_node(p, target_node))
		return -ENOENT;

	nctx = try_lookup_node_ctx(target_node);
	if (!nctx || !nctx->cpumask)
		return -ENOENT;

	mask = tctx->cpumask;
	if (!mask || !bpf_cpumask_and(mask, cast_mask(nctx->cpumask), p->cpus_ptr))
		return -ENOENT;

	return __COMPAT_scx_bpf_pick_idle_cpu_node(cast_mask(mask), target_node, 0);
}

/*
 * Return true if @p still wants to run, false otherwise.
 */
static bool is_task_queued(const struct task_struct *p)
{
	return p->scx.flags & SCX_TASK_QUEUED;
}

/*
 * Return true if @p can only run on a single CPU, false otherwise.
 */
static inline bool is_pcpu_task(const struct task_struct *p)
{
	return p->nr_cpus_allowed == 1 || is_migration_disabled(p);
}

/*
 * Per-CPU user utilization tracking.
 *
 * This determines, per CPU, when the scheduler needs to switch to
 * deadline-mode (using a shared DSQ) vs round-robin mode (using per-CPU
 * local DSQs).
 *
 * The signal is the fraction of wall time the CPU spends executing user
 * code, deliberately excluding system time: sleep-intensive workloads
 * (frequent short sleeps and wakeups) burn most of their CPU time in the
 * kernel, and for them tasks should stay on their CPU / local DSQ to
 * reduce the scheduling overhead and the balancing pressure in
 * ops.dispatch(). Only CPUs running sustained user work are worth the
 * extra migrations that deadline mode brings.
 *
 * The user time of the running task (p->utime deltas, charged in
 * ops.tick() and ops.stopping()) is accumulated per CPU and periodically
 * folded into an EWMA (@busy_avg) of the user utilization, normalized in
 * the range [0 .. 1024] of wall time. The busy state is derived from the
 * EWMA with hysteresis (enter at @busy_threshold, exit at 3/4 of it) to
 * avoid flapping between the two modes around the threshold. Idle CPUs
 * don't tick, so a CPU with no recent evaluations is considered not
 * busy.
 */
#define BUSY_EVAL_NS	(10ULL * NSEC_PER_MSEC)
#define BUSY_STALE_NS	(50ULL * NSEC_PER_MSEC)

/*
 * Charge the user time accumulated by @p (running on @cpu) since the
 * last update and periodically refresh the CPU's busy state.
 */
static void update_cpu_busy(struct task_struct *p, s32 cpu)
{
	struct cpu_ctx *cctx;
	struct task_ctx *tctx;
	u64 now, delta_t, util;

	if (!busy_threshold)
		return;

	cctx = try_lookup_cpu_ctx(cpu);
	tctx = try_lookup_task_ctx(p);
	if (!cctx || !tctx)
		return;

	cctx->acc_utime += p->utime - tctx->last_utime;
	tctx->last_utime = p->utime;

	now = bpf_ktime_get_ns();
	delta_t = time_delta(now, cctx->busy_eval_at);
	if (delta_t < BUSY_EVAL_NS)
		return;

	util = MIN(cctx->acc_utime * 1024 / delta_t, 1024);
	cctx->busy_avg = calc_avg(cctx->busy_avg, util);
	cctx->acc_utime = 0;
	cctx->busy_eval_at = now;

	if (!cctx->busy && cctx->busy_avg >= busy_threshold)
		cctx->busy = true;
	else if (cctx->busy && cctx->busy_avg < busy_threshold - busy_threshold / 4)
		cctx->busy = false;
}

/*
 * Return true if the given CPU is busy (running sustained user work),
 * false otherwise.
 *
 * @cpu should be the CPU of interest: prev_cpu in select_cpu/enqueue, or
 * scx_bpf_task_cpu(p) in tick.
 */
static inline bool is_cpu_busy(s32 cpu)
{
	struct cpu_ctx *cctx;

	/*
	 * Utilization tracking disabled: always use deadline mode.
	 */
	if (!busy_threshold)
		return true;

	cctx = try_lookup_cpu_ctx(cpu);
	if (!cctx)
		return true;

	/*
	 * No recent evaluations: the CPU has been (mostly) idle, hence
	 * not busy.
	 */
	if (time_delta(bpf_ktime_get_ns(), cctx->busy_eval_at) > BUSY_STALE_NS)
		return false;

	return cctx->busy;
}

/*
 * Return the SMT sibling CPU of a @cpu.
 */
static s32 smt_sibling(s32 cpu)
{
	const struct cpumask *smt;
	struct cpu_ctx *cctx;

	cctx = try_lookup_cpu_ctx(cpu);
	if (!cctx)
		return cpu;

	smt = cast_mask(cctx->smt);
	if (!smt)
		return cpu;

	return bpf_cpumask_first(smt);
}

/*
 * Return the cpumask of idle CPUs within the NUMA node that contains @cpu.
 *
 * If NUMA support is disabled, @cpu is ignored.
 */
static inline const struct cpumask *get_idle_cpumask(s32 cpu)
{
	if (!numa_enabled)
		return scx_bpf_get_idle_cpumask();

	return __COMPAT_scx_bpf_get_idle_cpumask_node(__COMPAT_scx_bpf_cpu_node(cpu));
}

/*
 * Return the cpumask of idle SMT cores within the NUMA node that contains
 * @cpu.
 *
 * If NUMA support is disabled, @cpu is ignored.
 */
static inline const struct cpumask *get_idle_smtmask(s32 cpu)
{
	if (!numa_enabled)
		return scx_bpf_get_idle_smtmask();

	return __COMPAT_scx_bpf_get_idle_smtmask_node(__COMPAT_scx_bpf_cpu_node(cpu));
}

/*
 * Return true if the CPU is part of a fully busy SMT core, false
 * otherwise.
 *
 * If @primary is set, only consider the idle CPUs in the primary domain,
 * unless the domain is overloaded and tasks are allowed to leave it.
 *
 * If SMT is disabled or SMT contention avoidance is disabled, always
 * return false (since there's no SMT contention or it's ignored).
 */
static bool is_smt_contended_in_domain(s32 cpu, const struct cpumask *primary)
{
	const struct cpumask *idle_mask;
	bool is_contended = false;

	if (!smt_enabled)
		return false;

	/*
	 * If the sibling SMT CPU is not idle and there are other full-idle
	 * SMT cores available, consider the current CPU as contended.
	 */
	idle_mask = get_idle_cpumask(cpu);
	if (!bpf_cpumask_test_cpu(smt_sibling(cpu), idle_mask)) {
		if (primary && !is_primary_overloaded(cpu_node(cpu)))
			is_contended = bpf_cpumask_intersects(idle_mask, primary);
		else
			is_contended = !bpf_cpumask_empty(idle_mask);
	}
	scx_bpf_put_cpumask(idle_mask);

	return is_contended;
}

static bool is_smt_contended(s32 cpu)
{
	return is_smt_contended_in_domain(cpu, NULL);
}

/*
 * Return true if @cpu is valid, otherwise trigger an error and return
 * false.
 */
static inline bool is_cpu_valid(s32 cpu)
{
	u64 max_cpu = MIN(nr_cpu_ids, MAX_CPUS);

	if (cpu < 0 || cpu >= max_cpu) {
		scx_bpf_error("invalid CPU id: %d", cpu);
		return false;
	}
	return true;
}

/*
 * Return true if @this_cpu and @that_cpu are in the same LLC, false
 * otherwise.
 */
static inline bool cpus_share_cache(s32 this_cpu, s32 that_cpu)
{
	if (this_cpu == that_cpu)
		return true;

	if (!is_cpu_valid(this_cpu) || !is_cpu_valid(that_cpu))
		return false;

	return cpu_llc_id(this_cpu) == cpu_llc_id(that_cpu);
}
/*
 * Return true if @this_cpu is faster than @that_cpu, false otherwise.
 */
static inline bool is_cpu_faster(s32 this_cpu, s32 that_cpu)
{
	if (all_cpus_same_capacity || this_cpu == that_cpu)
		return false;

	if (!is_cpu_valid(this_cpu) || !is_cpu_valid(that_cpu))
		return false;

	return cpu_capacity[this_cpu] > cpu_capacity[that_cpu];
}

/*
 * Return true if @cpu is in the primary domain, false otherwise.
 */
static inline bool is_primary_cpu(s32 cpu)
{
	const struct cpumask *mask = cast_mask(primary_cpumask);

	if (primary_all)
		return true;

	return mask && bpf_cpumask_test_cpu(cpu, mask);
}

static inline bool is_cpu_idle(s32 cpu)
{
	struct task_struct *p;

	p = __COMPAT_scx_bpf_cpu_curr(cpu);

	return p ? p->flags & PF_IDLE : false;
}

/*
 * Test if a CPU is idle.
 *
 * If no_early_clear is true, leave the idle state intact so that concurrent
 * wakeups can stack tasks on the same cache. Otherwise, atomically test and
 * clear the idle state.
 */
static inline bool test_cpu_idle(s32 cpu)
{
	return no_early_clear ? is_cpu_idle(cpu) : scx_bpf_test_and_clear_cpu_idle(cpu);
}

/*
 * Try to pick the best idle CPU based on the @preferred_cpus ranking.
 * Return a full-idle SMT core if @do_idle_smt is true, or any idle CPU if
 * @do_idle_smt is false.
 */
static s32 pick_idle_cpu_pref_smt(struct task_struct *p, s32 prev_cpu, bool is_prev_allowed,
				  const struct cpumask *primary, const struct cpumask *smt)
{
	static u32 last_cpu;
	u64 max_cpus = MIN(nr_cpu_ids, MAX_CPUS);
	int i, start;

	if (is_prev_allowed &&
	    (!primary || bpf_cpumask_test_cpu(prev_cpu, primary)) &&
	    (!smt || bpf_cpumask_test_cpu(prev_cpu, smt)) &&
	    test_cpu_idle(prev_cpu))
		return prev_cpu;

	start = last_cpu;
	bpf_for(i, 0, max_cpus) {
		/*
		 * If @preferred_idle_scan is true, always scan the CPUs in
		 * the preferred order, otherwise rotate the CPUs to
		 * distribute the load more evenly.
		 */
		s32 cpu = preferred_idle_scan ?
				preferred_cpus[i] : (start + i) % max_cpus;

		if ((cpu == prev_cpu) || !bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
			continue;

		if ((!primary || bpf_cpumask_test_cpu(cpu, primary)) &&
		    (!smt || bpf_cpumask_test_cpu(cpu, smt)) &&
		    test_cpu_idle(cpu)) {
			if (!preferred_idle_scan)
				last_cpu = cpu + 1;
			return cpu;
		}
	}

	return -EBUSY;
}

/*
 * Return the optimal idle CPU for task @p or -EBUSY if no idle CPU is
 * found.
 */
static s32 pick_idle_cpu_flat(struct task_struct *p, s32 prev_cpu)
{
	const struct cpumask *smt, *primary;
	bool is_prev_allowed = bpf_cpumask_test_cpu(prev_cpu, p->cpus_ptr);
	s32 cpu;

	primary = !primary_all ? cast_mask(primary_cpumask) : NULL;
	smt = smt_enabled ? get_idle_smtmask(prev_cpu) : NULL;

	/*
	 * If the task can't migrate, there's no point looking for other
	 * CPUs.
	 */
	if (p->nr_cpus_allowed == 1 || is_migration_disabled(p)) {
		if (test_cpu_idle(prev_cpu)) {
			cpu = prev_cpu;
			goto out;
		}
	}

	if (!primary_all) {
		if (smt_enabled) {
			/*
			 * Try to pick a full-idle core in the primary
			 * domain.
			 */
			cpu = pick_idle_cpu_pref_smt(p, prev_cpu, is_prev_allowed, primary, smt);
			if (cpu >= 0)
				goto out;

			/*
			 * Try to pick a full-idle core outside the primary
			 * domain before sharing a core in it.
			 */
			if (primary_smt_spill) {
				cpu = pick_idle_cpu_pref_smt(p, prev_cpu, is_prev_allowed, NULL, smt);
				if (cpu >= 0)
					goto out;
			}
		}

		/*
		 * Try to pick any idle CPU in the primary domain.
		 */
		cpu = pick_idle_cpu_pref_smt(p, prev_cpu, is_prev_allowed, primary, NULL);
		if (cpu >= 0)
			goto out;

		/*
		 * Contain the task in the primary domain, unless the
		 * domain is overloaded.
		 */
		if (primary && bpf_cpumask_intersects(p->cpus_ptr, primary) &&
		    !is_primary_overloaded(cpu_node(prev_cpu))) {
			cpu = -EBUSY;
			goto out;
		}
	}

	if (smt_enabled) {
		/*
		 * Try to pick any full-idle core in the system.
		 */
		cpu = pick_idle_cpu_pref_smt(p, prev_cpu, is_prev_allowed, NULL, smt);
		if (cpu >= 0)
			goto out;
	}

	/*
	 * Try to pick any idle CPU in the system.
	 */
	cpu = pick_idle_cpu_pref_smt(p, prev_cpu, is_prev_allowed, NULL, NULL);

out:
	if (smt)
		scx_bpf_put_cpumask(smt);

	return cpu;
}

/*
 * Return true in case of a task wakeup, false otherwise.
 */
static inline bool is_wakeup(u64 wake_flags)
{
	return wake_flags & SCX_WAKE_TTWU;
}

/*
 * Pick an optimal idle CPU for task @p (as close as possible to
 * @prev_cpu).
 *
 * Return the CPU id or a negative value if an idle CPU can't be found.
 */
static s32 pick_idle_cpu(struct task_struct *p, s32 prev_cpu, s32 this_cpu,
			 u64 wake_flags, bool from_enqueue)
{
	const struct cpumask *mask = cast_mask(primary_cpumask);
	s32 cpu;

	/*
	 * Use lightweight idle CPU scanning when flat or preferred idle
	 * scan is enabled, unless the system is busy, in which case the
	 * cpumask-based scanning is more efficient.
	 */
	if ((flat_idle_scan || preferred_idle_scan) && !is_cpu_busy(prev_cpu))
		return pick_idle_cpu_flat(p, prev_cpu);

	/*
	 * Clear the wake sync bit if synchronous wakeups are disabled.
	 */
	if (no_wake_sync)
		wake_flags &= ~SCX_WAKE_SYNC;

	/*
	 * On wakeup if the waker's CPU is faster than the wakee's CPU, try
	 * to move the wakee closer to the waker.
	 *
	 * In presence of hybrid cores this helps to naturally migrate
	 * tasks over to the faster cores.
	 */
	if (primary_all && is_wakeup(wake_flags) && this_cpu >= 0 &&
	    is_cpu_faster(this_cpu, prev_cpu)) {
		/*
		 * If both the waker's CPU and the wakee's CPU are in the
		 * same LLC and the wakee's CPU is a fully idle SMT core,
		 * don't migrate.
		 */
		if (cpus_share_cache(this_cpu, prev_cpu) &&
		    !is_smt_contended(prev_cpu) &&
		    test_cpu_idle(prev_cpu))
			return prev_cpu;

		prev_cpu = this_cpu;
	}

	/*
	 * Fallback to the old API if the kernel doesn't support
	 * scx_bpf_select_cpu_and().
	 *
	 * This is required to support kernels <= 6.16.
	 */
	if (!__COMPAT_HAS_scx_bpf_select_cpu_and) {
		bool is_idle = false;

		if (from_enqueue)
			return -EBUSY;

		cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);

		return is_idle ? cpu : -EBUSY;
	}

	/*
	 * If a primary domain is defined, try to pick an idle CPU from there
	 * first.
	 */
	if (!primary_all && mask && bpf_cpumask_intersects(p->cpus_ptr, mask)) {
		/*
		 * Try to pick a full-idle core, first in the primary domain
		 * and then outside of it, before sharing a core in the
		 * domain.
		 *
		 * A sync wakeup can return the waker's CPU even if its core
		 * is not idle: allow this only in the primary domain.
		 */
		if (primary_smt_spill) {
			cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags, mask,
						     SCX_PICK_IDLE_CORE);
			if (cpu >= 0)
				return cpu;

			cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags & ~SCX_WAKE_SYNC,
						     p->cpus_ptr, SCX_PICK_IDLE_CORE);
			if (cpu >= 0)
				return cpu;
		}

		cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags, mask, 0);
		if (cpu >= 0)
			return cpu;

		/*
		 * Contain the task in the primary domain, unless the
		 * domain is overloaded.
		 */
		if (!is_primary_overloaded(cpu_node(prev_cpu)))
			return -EBUSY;
	}

	/*
	 * Pick any idle CPU usable by the task.
	 */
	return scx_bpf_select_cpu_and(p, prev_cpu, wake_flags, p->cpus_ptr, 0);
}

/*
 * Return a time slice scaled by the task's weight.
 */
static u64 task_slice(const struct task_struct *p)
{
	return scale_by_task_weight(p, slice_ns);
}

/*
 * Calculate and return the virtual deadline for the given task.
 *
 *  The deadline is defined as:
 *
 *    deadline = vruntime + exec_vruntime
 *
 * Here, `vruntime` represents the task's total accumulated runtime,
 * inversely scaled by its weight, while `exec_vruntime` accounts the
 * runtime accumulated since the last sleep event, also inversely scaled by
 * the task's weight.
 *
 * Fairness is driven by `vruntime`, while `exec_vruntime` helps prioritize
 * tasks that sleep frequently and use the CPU in short bursts (resulting
 * in a small `exec_vruntime` value), which are typically latency critical.
 *
 * Additionally, to prevent over-prioritizing tasks that sleep for long
 * periods of time, the vruntime credit they can accumulate while sleeping
 * is limited by @slice_lag, which is also scaled based on the task's
 * weight.
 *
 * To prioritize tasks that sleep frequently over those with long sleep
 * intervals, @slice_lag is also adjusted in function of the task's wakeup
 * frequency: tasks that sleep often have a bigger slice lag, allowing them
 * to accumulate more time-slice credit than tasks with infrequent, long
 * sleeps.
 */
static u64 task_dl(struct task_struct *p, struct task_ctx *tctx)
{
	u64 lag_scale = MAX(tctx->wakeup_freq, 1);
	u64 vsleep_max = scale_by_task_weight(p, slice_lag * lag_scale);
	u64 vtime_min = vtime_now - vsleep_max;

	if (time_before(p->scx.dsq_vtime, vtime_min))
		scx_bpf_task_set_dsq_vtime(p, vtime_min);

	return p->scx.dsq_vtime + scale_by_task_weight_inverse(p, tctx->exec_runtime);
}

/*
 * Initialize a new cpumask, return 0 in case of success or a negative
 * value otherwise.
 */
static int init_cpumask(struct bpf_cpumask **p_cpumask)
{
	struct bpf_cpumask *mask;

	mask = *p_cpumask;
	if (mask)
		return 0;

	mask = bpf_cpumask_create();
	if (!mask)
		return -ENOMEM;

	mask = bpf_kptr_xchg(p_cpumask, mask);
	if (mask)
		bpf_cpumask_release(mask);

	return *p_cpumask ? 0 : -ENOMEM;
}

SEC("syscall")
int enable_sibling_cpu(struct domain_arg *input)
{
	struct cpu_ctx *cctx;
	struct bpf_cpumask *mask, **pmask;
	int err = 0;

	cctx = try_lookup_cpu_ctx(input->cpu_id);
	if (!cctx)
		return -ENOENT;

	pmask = &cctx->smt;
	err = init_cpumask(pmask);
	if (err)
		return err;

	bpf_rcu_read_lock();
	mask = *pmask;
	if (mask)
		bpf_cpumask_set_cpu(input->sibling_cpu_id, mask);
	bpf_rcu_read_unlock();

	return err;
}

/*
 * Called from user-space to add CPUs to the the primary domain.
 */
SEC("syscall")
int enable_primary_cpu(struct cpu_arg *input)
{
	struct bpf_cpumask *mask;
	int err = 0;

	err = init_cpumask(&primary_cpumask);
	if (err)
		return err;

	bpf_rcu_read_lock();
	mask = primary_cpumask;
	if (mask)
		bpf_cpumask_set_cpu(input->cpu_id, mask);
	bpf_rcu_read_unlock();

	return err;
}

/*
 * Return true if the task should attempt a migration, false otherwise.
 */
static bool task_should_migrate(struct task_struct *p, u64 enq_flags)
{
	/*
	 * Attempt a migration on wakeup (task was not running) and only if
	 * ops.select_cpu() has not been called already.
	 */
	return !__COMPAT_is_enq_cpu_selected(enq_flags) && !scx_bpf_task_running(p);
}

/*
 * Return true if a task that only @cpu can run is waiting in @cpu's shared
 * DSQ.
 *
 * The kernel skips ops.dispatch() entirely while a CPU's local DSQ is not
 * empty (see dispatch_one()), so tasks stacked on a local DSQ silently
 * outrank the whole deadline-ordered shared DSQ. A task pinned to @cpu can
 * therefore wait in the shared DSQ forever: remote CPUs walk past it in
 * scx_bpf_dsq_move_to_local() and @cpu never gets to ops.dispatch().
 *
 * The shared DSQ is ordered by deadline and the deadline of a task that is
 * not running is fixed at insertion time, so a starving task climbs to the
 * head as the queue drains: peeking at the head is enough to notice it.
 */
static bool shared_dsq_has_pinned_waiter(s32 cpu)
{
	const struct task_struct *p = __COMPAT_scx_bpf_dsq_peek(shared_dsq(cpu));

	return p && is_pcpu_task(p) && scx_bpf_task_cpu(p) == cpu;
}

/*
 * Direct dispatch @p to the local DSQ of @cpu from ops.select_cpu().
 *
 * Insert with SCX_ENQ_IMMED so that the kernel bounces @p back through
 * ops.enqueue() (and from there into the shared DSQ, where the deadline
 * ordering applies) whenever @p can't run on @cpu right away. This keeps
 * the local DSQ a pure "run now" fast path instead of an unbounded queue
 * that outranks the shared DSQ.
 *
 * On kernels without SCX_ENQ_IMMED the flag reads as 0, so fall back to
 * skipping the direct dispatch when a task only @cpu can run is already
 * waiting: @p then falls through to ops.enqueue() on its own.
 */
static void direct_dispatch_local(struct task_struct *p, s32 cpu)
{
	if (!SCX_ENQ_IMMED && shared_dsq_has_pinned_waiter(cpu))
		return;

	scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, task_slice(p), SCX_ENQ_IMMED);
}

/*
 * Return true if a shared DSQ insertion needs an explicit CPU kick.
 *
 * ops.select_cpu() normally provides the wakeup side effect for unbound
 * tasks. Affinity-constrained and migration-disabled tasks can otherwise end
 * up waiting in a shared DSQ with no eligible CPU checking it, so always kick
 * their previous CPU.
 */
static bool task_needs_shared_dsq_kick(struct task_struct *p, u64 enq_flags)
{
	return p->nr_cpus_allowed != nr_cpu_ids || is_migration_disabled(p) ||
	       task_should_migrate(p, enq_flags);
}

/*
 * Return true if a task is waking up another task that share the same
 * address space, false otherwise.
 */
static inline bool
is_wake_affine(const struct task_struct *waker, const struct task_struct *wakee)
{
	return mm_affinity &&
		!(waker->flags & PF_EXITING) && wakee->mm && (wakee->mm == waker->mm);
}

s32 BPF_STRUCT_OPS(cosmos_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
	const struct task_struct *current = (void *)bpf_get_current_task_btf();
	struct task_ctx *tctx;
	bool is_busy = is_cpu_busy(prev_cpu);
	s32 cpu, this_cpu = bpf_get_smp_processor_id();
	bool is_this_cpu_allowed = bpf_cpumask_test_cpu(this_cpu, p->cpus_ptr);

	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return prev_cpu;

	/*
	 * Make sure @prev_cpu is usable, otherwise try to move close to
	 * the waker's CPU. If the waker's CPU is also not usable, then
	 * pick the first usable CPU.
	 */
	if (!bpf_cpumask_test_cpu(prev_cpu, p->cpus_ptr))
		prev_cpu = is_this_cpu_allowed ? this_cpu : bpf_cpumask_first(p->cpus_ptr);

	/*
	 * When the waker and wakee share the same address space and were previously
	 * running on the same CPU, there's a high chance of finding hot cache data
	 * on that CPU. In such cases, prefer keeping the wakee on the same CPU.
	 *
	 * This optimization is applied only when the system is not saturated,
	 * to avoid introducing too much unfairness.
	 */
	if (is_wake_affine(current, p) && !is_busy) {
		if (this_cpu == prev_cpu) {
			direct_dispatch_local(p, this_cpu);
			return this_cpu;
		}
	}

	/*
	 * If GPU affinity is enabled and the task's TGID is in gpu_pid_map
	 * but not on the GPU's node, try to pick a CPU on the GPU node.
	 */
	if (gpu_enabled && numa_enabled) {
		cpu = pick_cpu_on_gpu_node(p, cpu_node(prev_cpu), tctx);
		if (cpu >= 0) {
			__sync_fetch_and_add(&nr_gpu_dispatches, 1);
			direct_dispatch_local(p, cpu);
			return cpu;
		}
	}

	/*
	 * Try to find an idle CPU and dispatch the task directly to the
	 * target CPU.
	 *
	 * Since we only use local DSQs, there's no reason to bounce the
	 * task to ops.enqueue(). Dispatching directly from here, even if
	 * we can't find an idle CPU, allows to save some locking overhead.
	 */
	cpu = pick_idle_cpu(p, prev_cpu, is_this_cpu_allowed ? this_cpu : -1,
			    wake_flags, false);
	if (cpu >= 0 || !is_busy)
		direct_dispatch_local(p, cpu >= 0 ? cpu : prev_cpu);

	return cpu >= 0 ? cpu : prev_cpu;
}

void BPF_STRUCT_OPS(cosmos_tick, struct task_struct *p)
{
	struct task_ctx *tctx;

	/*
	 * Refresh the CPU user utilization state (resolved to a no-op at
	 * load time when utilization tracking is disabled).
	 */
	if (busy_threshold)
		update_cpu_busy(p, scx_bpf_task_cpu(p));

	if (!time_preemption)
		return;

	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return;

	/*
	 * Force preemption if the task has exceeded its time slice and
	 * either:
	 * - SMT contention has changed since we started running
	 *   (sibling went busy or idle), triggering rescheduling so
	 *   select_cpu can make a better placement decision, or
	 * - the system is busy and there are tasks waiting in the
	 *   local or shared DSQ.
	 */
	if (time_delta(bpf_ktime_get_ns(), tctx->last_run_at) > task_slice(p)) {
		s32 cpu = scx_bpf_task_cpu(p);
		bool cpu_busy = scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL_ON | cpu) ||
				scx_bpf_dsq_nr_queued(shared_dsq(cpu));

		if (is_smt_contended(cpu) || (is_cpu_busy(cpu) && cpu_busy))
			scx_bpf_task_set_slice(p, 0);
	}
}

void BPF_STRUCT_OPS(cosmos_enqueue, struct task_struct *p, u64 enq_flags)
{
	s32 prev_cpu = scx_bpf_task_cpu(p), cpu;
	int node = cpu_node(prev_cpu);
	struct task_ctx *tctx;

	/*
	 * Dispatch the task to the shared DSQ, using the deadline-based
	 * scheduling.
	 */
	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return;

	/*
	 * If the task's TGID is in gpu_pid_map (GPU workload process), prefer the
	 * GPU NUMA node. If we're on a different node, migrate to the GPU
	 * node.
	 */
	if (gpu_enabled && numa_enabled && !is_pcpu_task(p) &&
	    task_should_migrate(p, enq_flags)) {
		cpu = pick_cpu_on_gpu_node(p, node, tctx);
		if (cpu >= 0) {
			__sync_fetch_and_add(&nr_gpu_dispatches, 1);
			scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | cpu,
					   task_slice(p), enq_flags);
			return;
		}
	}

	/*
	 * Attempt to immediately dispatch sticky event-heavy tasks to the
	 * same CPU.
	 */
	if (is_sticky_event_heavy(tctx) &&
	    (is_primary_cpu(prev_cpu) || is_pcpu_task(p)) &&
	    !is_smt_contended(prev_cpu)) {
		const struct task_struct *q = __COMPAT_scx_bpf_dsq_peek(shared_dsq(prev_cpu));

		/*
		 * If a per-CPU task is waiting to acquire the CPU, skip
		 * direct dispatch to prevent starvation.
		 */
		if (!q || q->nr_cpus_allowed > 1) {
			scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, task_slice(p), enq_flags);
			__sync_fetch_and_add(&nr_ev_sticky_dispatches, 1);
			return;
		}
	}

	/*
	 * Attempt to dispatch directly to an idle CPU if the task can
	 * migrate.
	 */
	if (task_should_migrate(p, enq_flags) ||
	    !is_cpu_idle(prev_cpu) ||
	    (!is_pcpu_task(p) && is_smt_contended(prev_cpu)) ||
	    (!is_pcpu_task(p) && (is_event_heavy(tctx) || !is_primary_cpu(prev_cpu)))) {
		if (is_pcpu_task(p))
			cpu = test_cpu_idle(prev_cpu) ? prev_cpu : -EBUSY;
		else
			cpu = pick_idle_cpu(p, prev_cpu, -1, 0, true);
		if (cpu >= 0) {
			scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | cpu,
					   task_slice(p), enq_flags | SCX_ENQ_IMMED);
			if (is_event_heavy(tctx) && cpu != prev_cpu)
				__sync_fetch_and_add(&nr_event_dispatches, 1);
			return;
		}
	}

	/*
	 * Keep using the same CPU if that CPU is not busy.
	 */
	if (!is_cpu_busy(prev_cpu) &&
	    (is_primary_cpu(prev_cpu) || is_pcpu_task(p))) {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | prev_cpu, task_slice(p), enq_flags);
		return;
	}

	/*
	 * Dispatch the task to the shared DSQ.
	 */
	scx_bpf_dsq_insert_vtime(p, shared_dsq(prev_cpu),
				 task_slice(p), task_dl(p, tctx), enq_flags);

	if (task_needs_shared_dsq_kick(p, enq_flags))
		scx_bpf_kick_cpu(prev_cpu, SCX_KICK_IDLE);

	/*
	 * Detect a sustained backlog in the shared DSQ and, in that case,
	 * allow tasks to spill to the non-primary CPUs.
	 */
	update_primary_overload(prev_cpu, node);
}

/*
 * Return true if @idle has a CPU of the primary domain that @p can use,
 * false otherwise.
 */
static bool has_idle_primary_cpu(const struct task_struct *p,
				 const struct cpumask *idle,
				 const struct cpumask *primary)
{
	s32 cpu;

	if (!bpf_cpumask_intersects(idle, primary))
		return false;

	if (bpf_cpumask_subset(primary, p->cpus_ptr))
		return true;

	bpf_for(cpu, 0, nr_cpu_ids) {
		if (bpf_cpumask_test_cpu(cpu, idle) &&
		    bpf_cpumask_test_cpu(cpu, primary) &&
		    bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
			return true;
	}

	return false;
}

/*
 * Return true if a task that can use the primary domain can keep running on
 * @cpu when @primary_smt_spill is enabled, false if it should migrate.
 *
 * This must match the order used by pick_idle_cpu(), otherwise the task
 * gives up its CPU without finding a better one.
 */
static bool keep_running_smt_spill(const struct task_struct *p, s32 cpu,
				   const struct cpumask *primary)
{
	const struct cpumask *idle = get_idle_cpumask(cpu);
	const struct cpumask *smt = get_idle_smtmask(cpu);
	s32 sibling = smt_sibling(cpu);
	bool is_shared, keep = true;

	/*
	 * Cores without SMT have no valid sibling and are never shared.
	 */
	is_shared = sibling != cpu && sibling < nr_cpu_ids &&
		    !bpf_cpumask_test_cpu(sibling, idle);

	/*
	 * Leave a shared core only for a full-idle one.
	 */
	if (is_shared && bpf_cpumask_intersects(smt, p->cpus_ptr))
		keep = false;

	/*
	 * Outside the primary domain, return there only if the task doesn't
	 * end up sharing a core, unless it is already sharing one.
	 */
	if (!bpf_cpumask_test_cpu(cpu, primary) &&
	    has_idle_primary_cpu(p, is_shared ? idle : smt, primary))
		keep = false;

	scx_bpf_put_cpumask(smt);
	scx_bpf_put_cpumask(idle);

	return keep;
}

/*
 * Return true if the task can keep running on its current CPU from
 * ops.dispatch(), false if the task should migrate.
 */
static bool keep_running(const struct task_struct *p, s32 cpu)
{
	const struct cpumask *primary;

	/*
	 * Do not keep running if the task doesn't need to run.
	 */
	if (!is_task_queued(p))
		return false;

	/*
	* If the task can only run on this CPU, keep it running.
	*/
	if (is_pcpu_task(p))
		return true;

	/*
	 * If the task is not running in a full-idle SMT core and there are
	 * full-idle SMT cores available in the system, give it a chance to
	 * migrate elsewhere.
	 */
	primary = !primary_all ? cast_mask(primary_cpumask) : NULL;
	if (!primary)
		return !is_smt_contended(cpu);

	/*
	 * If the task can leave the primary domain to avoid SMT contention,
	 * keep it running unless there is a better CPU for it.
	 */
	if (primary_smt_spill && bpf_cpumask_intersects(p->cpus_ptr, primary))
		return bpf_cpumask_test_cpu(cpu, p->cpus_ptr) &&
		       keep_running_smt_spill(p, cpu, primary);

	/*
	 * If the task is in the primary domain, it is contained there: an
	 * idle CPU outside of it doesn't help.
	 */
	if (bpf_cpumask_test_cpu(cpu, primary))
		return !smt_enabled ||
		       (bpf_cpumask_test_cpu(cpu, p->cpus_ptr) &&
			!is_smt_contended_in_domain(cpu, primary));

	/*
	 * If the task is not in the primary domain, give it a chance to
	 * migrate.
	 */
	if (bpf_cpumask_intersects(p->cpus_ptr, primary))
		return false;

	return !is_smt_contended(cpu);
}

void BPF_STRUCT_OPS(cosmos_dispatch, s32 cpu, struct task_struct *prev)
{
	/*
	 * Check if the there's any task waiting in the shared DSQ and
	 * dispatch.
	 */
	if (scx_bpf_dsq_move_to_local(shared_dsq(cpu), 0))
		return;

	/*
	 * The shared DSQ is empty (or contains no task that can run
	 * here): refresh the timestamp used to detect a sustained backlog
	 * on this node.
	 */
	if (!primary_all && overload_thresh_ns) {
		int node = cpu_node(cpu);

		if (node >= 0 && node < MAX_NODES)
			node_empty_ts[node] = bpf_ktime_get_ns();
	}

	/*
	 * If the previous task expired its time slice, but no other task
	 * wants to run on this CPU, give it another time slot if the CPU
	 * is on the primary domain.
	 */
	if (prev && keep_running(prev, cpu))
		scx_bpf_task_set_slice(prev, task_slice(prev));
}

void BPF_STRUCT_OPS(cosmos_runnable, struct task_struct *p, u64 enq_flags)
{
	u64 now = bpf_ktime_get_ns(), delta_t;
	struct task_ctx *tctx;

	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return;

	/*
	 * Reset exec runtime (accumulated execution time since last
	 * sleep).
	 */
	tctx->exec_runtime = 0;

	/*
	 * Update the task's wakeup frequency based on the time since
	 * the last wakeup, then cap the result at 1024 to avoid large
	 * spikes.
	 */
	delta_t = now - tctx->last_woke_at;
	tctx->wakeup_freq = update_freq(tctx->wakeup_freq, delta_t);
	tctx->wakeup_freq = MIN(tctx->wakeup_freq, 1024);
	tctx->last_woke_at = now;
}

void BPF_STRUCT_OPS(cosmos_running, struct task_struct *p)
{
	struct task_ctx *tctx;

	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return;

	/*
	 * Save a timestamp when the task begins to run (used to evaluate
	 * the used time slice).
	 */
	tctx->last_run_at = bpf_ktime_get_ns();

	/*
	 * Snapshot the task's user time, so that only the user time
	 * accumulated on this CPU is charged to it.
	 */
	if (busy_threshold)
		tctx->last_utime = p->utime;

	/*
	 * Update current system's vruntime.
	 */
	if (time_before(vtime_now, p->scx.dsq_vtime))
		vtime_now = p->scx.dsq_vtime;

	/*
	 * Refresh cpufreq performance level.
	 */
	update_cpufreq(scx_bpf_task_cpu(p));

	/*
	 * Capture performance counter baseline when task starts running.
	 */
	if (perf_config || perf_sticky)
		scx_pmu_event_start(p, false);
}

/*
 * Return the time slice normalized by @cpu's capacity.
 */
static u64 scale_by_cpu_capacity(u64 slice, s32 cpu)
{
	if (all_cpus_same_capacity || !is_cpu_valid(cpu))
		return slice;

	return slice * cpu_capacity[cpu] / SCX_CPUPERF_ONE;
}

void BPF_STRUCT_OPS(cosmos_stopping, struct task_struct *p, bool runnable)
{
	s32 cpu = scx_bpf_task_cpu(p);
	struct task_ctx *tctx;
	u64 slice;

	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return;

	/* Update task's performance counters */
	if (perf_config || perf_sticky) {
		scx_pmu_event_stop(p);
		update_counters(p, tctx);
	}

	/*
	 * Charge the user time accumulated on this CPU before the task
	 * releases it.
	 */
	if (busy_threshold) {
		struct cpu_ctx *cctx = try_lookup_cpu_ctx(cpu);

		if (cctx) {
			cctx->acc_utime += p->utime - tctx->last_utime;
			tctx->last_utime = p->utime;
		}
	}

	/*
	 * Evaluate the used time slice.
	 */
	slice = bpf_ktime_get_ns() - tctx->last_run_at;

	/*
	 * Scale used time slice by CPU capacity: time spent on slower CPU
	 * is charged less time than running on faster CPU.
	 */
	slice = scale_by_cpu_capacity(slice, cpu);

	/*
	 * Update the vruntime and the total accumulated runtime since last
	 * sleep.
	 *
	 * Cap the maximum accumulated time since last sleep to @slice_lag,
	 * to prevent starving CPU-intensive tasks.
	 */
	scx_bpf_task_set_dsq_vtime(p, p->scx.dsq_vtime + (scale_by_task_weight_inverse(p, slice)));
	tctx->exec_runtime = MIN(tctx->exec_runtime + slice, slice_lag);

	/*
	 * Update per-CPU statistics.
	 */
	update_cpu_load(p, slice);
}

void BPF_STRUCT_OPS(cosmos_enable, struct task_struct *p)
{
	scx_bpf_task_set_dsq_vtime(p, vtime_now);
}

s32 BPF_STRUCT_OPS_SLEEPABLE(cosmos_init_task, struct task_struct *p,
			     struct scx_init_task_args *args)
{
	struct task_ctx *tctx;
	int ret;

	tctx = bpf_task_storage_get(&task_ctx_stor, p, 0,
				    BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!tctx)
		return -ENOMEM;

	if (perf_config || perf_sticky) {
		ret = scx_pmu_task_init(p);
		if (ret)
			return ret;
	}

	if (gpu_enabled && numa_enabled) {
		ret = init_cpumask(&tctx->cpumask);
		if (ret) {
			if (perf_config || perf_sticky)
				scx_pmu_task_fini(p);
			return ret;
		}
	}

	return 0;
}

void BPF_STRUCT_OPS(cosmos_exit_task, struct task_struct *p,
		   struct scx_exit_task_args *args)
{
	if (perf_config || perf_sticky)
		scx_pmu_task_fini(p);
}

/*
 * Initialize a NUMA node context.
 *
 * Return 0 if @node contains at least one CPU, -ENODEV if it is CPU-less, or
 * another negative errno on failure.
 */
static int init_node(int node)
{
	struct bpf_cpumask *cpumask;
	struct node_ctx *nctx;
	bool has_cpus = false;
	u32 cpu;
	int ret;

	nctx = try_lookup_node_ctx(node);
	if (!nctx)
		return -ENOENT;

	ret = init_cpumask(&nctx->cpumask);
	if (ret)
		return ret;

	bpf_rcu_read_lock();
	cpumask = nctx->cpumask;
	if (!cpumask) {
		ret = -EINVAL;
		goto out_unlock;
	}
	bpf_for(cpu, 0, nr_cpu_ids) {
		if (cpu_node(cpu) == node) {
			bpf_cpumask_set_cpu(cpu, cpumask);
			has_cpus = true;
		}
	}
out_unlock:
	bpf_rcu_read_unlock();

	if (ret)
		return ret;
	return has_cpus ? 0 : -ENODEV;
}

/*
 * Initialize @nonprimary_cpumask as the complement of the primary domain.
 */
static int init_nonprimary_cpumask(void)
{
	const struct cpumask *primary;
	struct bpf_cpumask *mask;
	int err = 0, cpu;

	err = init_cpumask(&nonprimary_cpumask);
	if (err)
		return err;

	bpf_rcu_read_lock();
	mask = nonprimary_cpumask;
	primary = cast_mask(primary_cpumask);
	if (!mask || !primary) {
		err = -EINVAL;
		goto out_unlock;
	}
	bpf_for(cpu, 0, nr_cpu_ids) {
		if (!bpf_cpumask_test_cpu(cpu, primary))
			bpf_cpumask_set_cpu(cpu, mask);
	}
out_unlock:
	bpf_rcu_read_unlock();

	return err;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(cosmos_init)
{
	u64 now = bpf_ktime_get_ns();
	int err;
	int cpu;

	nr_cpu_ids = scx_bpf_nr_cpu_ids();

	if (!primary_all) {
		err = init_nonprimary_cpumask();
		if (err) {
			scx_bpf_error("failed to init non-primary cpumask: %d", err);
			return err;
		}
	}

	/*
	 * Consider all the shared DSQs as just drained, so that the
	 * overload detection starts from a clean state.
	 */
	bpf_for(cpu, 0, MAX_NODES)
		node_empty_ts[cpu] = now;

	/*
	 * Create separate per-node DSQs if NUMA optimization is enabled,
	 * otherwise use a single shared DSQ.
	 */
	if (numa_enabled) {
		int node;

		bpf_for(node, 0, nr_node_ids) {
			/*
			 * Skip per-node DSQ creation for nodes that failed to
			 * initialize, including CPU-less NUMA nodes (e.g.,
			 * GPU-memory or CXL-memory nodes): with no CPU to
			 * consume from it, the DSQ would never be used.
			 */
			err = init_node(node);
			if (err)
				continue;

			err = scx_bpf_create_dsq(node, node);
			if (err) {
				scx_bpf_error("failed to create node DSQ %d: %d", node, err);
				return err;
			}
		}
	} else {
		err = scx_bpf_create_dsq(SHARED_DSQ, -1);
		if (err) {
			scx_bpf_error("failed to create shared DSQ: %d", err);
			return err;
		}
	}

	if (perf_config) {
		err = scx_pmu_install(perf_config);
		if (err)
			return err;
	}

	if (perf_sticky) {
		err = scx_pmu_install(perf_sticky);
		if (err)
			return err;
	}

	return 0;
}

void BPF_STRUCT_OPS(cosmos_exit, struct scx_exit_info *ei)
{
	if (perf_config)
		scx_pmu_uninstall(perf_config);

	if (perf_sticky)
		scx_pmu_uninstall(perf_sticky);

	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(cosmos_ops,
	       .select_cpu		= (void *)cosmos_select_cpu,
	       .enqueue			= (void *)cosmos_enqueue,
	       .dispatch		= (void *)cosmos_dispatch,
	       .tick                    = (void *)cosmos_tick,
	       .runnable		= (void *)cosmos_runnable,
	       .running			= (void *)cosmos_running,
	       .stopping		= (void *)cosmos_stopping,
	       .enable			= (void *)cosmos_enable,
	       .init_task		= (void *)cosmos_init_task,
	       .exit_task		= (void *)cosmos_exit_task,
	       .init			= (void *)cosmos_init,
	       .exit			= (void *)cosmos_exit,
	       .timeout_ms		= 5000,
	       .name			= "cosmos");
