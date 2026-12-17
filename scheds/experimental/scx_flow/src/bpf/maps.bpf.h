// SPDX-License-Identifier: GPL-2.0
/*
 * Global state of the flow scheduler.
 *
 * Userspace fills in the topology tables before the program is loaded, so
 * the hot paths look up the LLC, NUMA node and core group of a CPU with a
 * plain array access. The tables also carry the online CPUs, the L3 size
 * of each LLC and, when the CPUs differ in capacity, the capacity of each
 * CPU. Each CPU publishes what it is running in its own cache line for the
 * preemption and statistics code to read. With --helicoprion, each cgroup
 * also keeps its weight and busy task counts here, and the system keeps
 * the totals and whether the cgroups compete for the CPUs. Each CPU also
 * has a timer that ends slices on time, see slice.bpf.h, and each LLC one
 * that goes off when a waiting task is due, see preempt.bpf.h. The
 * averages that the policy reads are defined in ewma.bpf.h, which also
 * holds the state they keep in the task, in the system statistics and in
 * the state of a CPU. Small helpers at the end of the file read and change
 * this state, so the policy code names what it wants instead of the fields
 * that hold it.
 *
 * Copyright (c) 2026 Galih Tama <galpt@v.recipes>
 */
#ifndef __FLOW_MAPS_BPF_H
#define __FLOW_MAPS_BPF_H

#include "intf.h"

static __always_inline u64 flow_min(u64 a, u64 b)
{
	return a < b ? a : b;
}

static __always_inline u64 flow_max(u64 a, u64 b)
{
	return a > b ? a : b;
}

enum flow_tunables {
	FLOW_NSEC_PER_SEC		= 1000000000,
	FLOW_SLICE_MIN_NS		= 500000,	/* 0.5 ms */
	FLOW_SLICE_MAX_NS		= 5000000,	/* 5 ms */
	FLOW_SLICE_BOOST_MAX_NS		= 20000000,	/* 20 ms */

	/*
	 * CPU time per wakeup that a task may spend between sched_yield()
	 * calls without it counting toward its burst, see flow_charge_yield().
	 */
	FLOW_YIELD_CREDIT_NS		= FLOW_SLICE_BOOST_MAX_NS,
	FLOW_TARGETED_LATENCY_NS	= 10000000,	/* 10 ms */

	/*
	 * A CPU that started a latency critical task within FLOW_FAST_WAKE_NS
	 * wakes up quickly, see flow_note_fast_wake().
	 */
	FLOW_FAST_WAKE_NS		= 2000000000,	/* 2 s */

	/* How far the virtual time of a task may trail or lead the clock. */
	FLOW_VTIME_LAG_NS		= FLOW_SLICE_MAX_NS,

	/*
	 * How far it may lead while cgroups compete, see flow_cgrp_stat. A
	 * task of a cgroup that is over its share is charged for several
	 * times its CPU time, and needs room for that.
	 */
	FLOW_VTIME_LEAD_NS		= FLOW_SLICE_BOOST_MAX_NS,

	/* Burst length beyond which the deadline offset stops growing. */
	FLOW_BURST_MAX_NS		= 500000000,	/* 500 ms */

	/*
	 * Burst length from which a task no longer counts as running briefly.
	 */
	FLOW_RUNTIME_MAX_NS		= 100 * FLOW_TARGETED_LATENCY_NS,

	/* Highest event rate counted in lat_cri, one per 10 us. */
	FLOW_FREQ_MAX			= 100000,

	FLOW_STAT_INTERVAL_NS		= 10000000,	/* 10 ms */

	FLOW_CPUPERF_REFRESH_NS		= 1000000,	/* 1 ms */
	FLOW_PREEMPT_SHIFT		= 1,
	FLOW_VICTIM_PROBES		= 4,
	FLOW_CLOCK_RETRIES		= 8,
	FLOW_WEIGHT_DFLT		= 100,
	FLOW_WEIGHT_MAX			= 10000,
	FLOW_OPS_TIMEOUT_MS		= 20000,

	/*
	 * Tasks of a DSQ looked at for one that is due before a running task
	 * and may run on its CPU.
	 */
	FLOW_AHEAD_DEPTH		= 4,

	/*
	 * When the CPUs differ in capacity, see flow_pick_by_capacity(): the
	 * longest average burst of a task that counts as latency critical
	 * for the fast CPUs, and how often it has to sleep for that.
	 */
	FLOW_SLEEPER_BURST_NS		= FLOW_SLICE_MAX_NS,
	FLOW_SLEEPER_WAIT_HZ		= 20,

	/* Priorities below this one belong to realtime and deadline tasks. */
	FLOW_MAX_RT_PRIO		= 100,

	/*
	 * A task that wakes up another one and goes to sleep before it has
	 * run for FLOW_SYNC_WAKE_NS gains FLOW_SYNC_SCORE_STEP points, up to
	 * FLOW_SYNC_SCORE_MAX, and loses half of its points when it runs for
	 * longer. New tasks start with none. Once a task has
	 * FLOW_SYNC_SCORE_MIN points, the task it keeps waking up takes over
	 * its CPU. Only tasks whose bursts average under FLOW_SYNC_WAKE_NS
	 * hand over a CPU. A task that takes over a CPU, and the partner it
	 * preempted, get FLOW_SYNC_SLICE_NS, so a wrong guess costs no more
	 * than that.
	 */
	FLOW_SYNC_WAKE_NS		= 50000,	/* 50 us */
	FLOW_SYNC_SLICE_NS		= 100000,	/* 100 us */
	FLOW_SYNC_SCORE_STEP		= 2,
	FLOW_SYNC_SCORE_MIN		= 6,
	FLOW_SYNC_SCORE_MAX		= 8,

	/*
	 * The shortest wait a queued task is allowed, see
	 * flow_allowed_wait(). A running task gives way to one due before it
	 * once it had a minimum slice, at the next tick, so a shorter wait
	 * would count the normal turnover of a busy CPU as a miss.
	 */
	FLOW_WAIT_MIN_NS		= 2 * FLOW_SLICE_MIN_NS,

	/*
	 * How long before a latency critical task is due its LLC looks at
	 * whether it still waits. It covers how late the timer goes off, the
	 * IPI to the victim and its switch, a few tens of microseconds in all.
	 */
	FLOW_DUE_LEAD_NS		= 50000,	/* 50 us */

	/* How often a task that keeps taking over CPUs is scored again. */
	FLOW_RESCORE_NS			= 1000000,	/* 1 ms */

	/*
	 * How far a task must run ahead before it moves the system virtual
	 * time.
	 */
	FLOW_VTIME_GRAIN_NS		= 50000,	/* 50 us */

	/*
	 * A cgroup period is this many runs of the statistics timer. The
	 * charge of a task is scaled by a factor in fixed point, where
	 * FLOW_FACTOR_ONE is 1.
	 */
	FLOW_CGRP_PERIOD_RUNS		= 10,
	FLOW_FACTOR_SHIFT		= 10,
	FLOW_FACTOR_ONE			= 1 << FLOW_FACTOR_SHIFT,
	FLOW_FACTOR_MIN			= FLOW_FACTOR_ONE / 16,
	FLOW_FACTOR_MAX			= FLOW_FACTOR_ONE * 16,
};

enum flow_dsq_ids {
	FLOW_CPU_DSQ_BASE		= 0x1000,
	FLOW_LLC_DSQ_BASE		= 0x2000,
	FLOW_FALLBACK_DSQ		= 0x6100,
};

enum flow_task_flags {
	FLOW_FLAG_SYNC_WAKEUP		= 1 << 0,
	FLOW_FLAG_HARDIRQ_WAKEUP	= 1 << 1,
	FLOW_FLAG_SOFTIRQ_WAKEUP	= 1 << 2,
	/* preempted by its own wakee */
	FLOW_FLAG_YIELDED		= 1 << 3,
	/* woke up a task since it woke up */
	FLOW_FLAG_WOKE			= 1 << 4,
	/* not queued since it joined */
	FLOW_FLAG_NEW			= 1 << 5,
	FLOW_FLAG_GAVE_WAY		= 1 << 6,	/* gave way to a task */
	/* moved back in its queue once */
	FLOW_FLAG_MOVED_BACK		= 1 << 7,
};

#define FLOW_CPUPERF_IDLE	(SCX_CPUPERF_ONE / 2)

#include "ewma.bpf.h"

/* How a task is charged while cgroups compete, see flow_refresh_cgrp(). */
struct flow_cgrp_share {
	/* CPU time charged since the last busy count */
	u64	busy_ns;
	u32	factor;			/* share of its cgroup */
	u32	period;			/* cgroup period of the last refresh */
};

/*
 * Most of the fields that only --helicoprion uses, for the cgroup charge
 * and the hand-offs, are in the last 32 bytes.
 */
struct flow_task_ctx {
	u64	vtime;			/* virtual time, see flow_charge() */
	u64	run_start_ns;		/* sum_exec_runtime at run start */
	u64	sum_exec_ns;		/* sum_exec_runtime already charged */
	struct flow_task_ewma	ewma;	/* averages of its bursts and rates */
	u32	lat_cri;		/* latency criticality */
	/* lat_cri of the last waker, until scored */
	u32	lat_cri_waker;
	/* lat_cri of the last wakee, until scored */
	u32	lat_cri_wakee;
	u32	flags;			/* FLOW_FLAG_* */
	/* CPU whose nr_pinned counts this task */
	s32	pinned_cpu;
	/* how reliably it sleeps after waking others */
	u32	sync_score;
	u64	due_clk;		/* when it should run, 0 once it ran */
	u64	score_clk;		/* when last scored at a CPU hand-off */
	struct flow_cgrp_share	cgrp;	/* charge while cgroups compete */
	/* pid of the task that last woke it up */
	s32	last_waker;
	u32	yield_ns;		/* burst forgiven since waking */
};

struct flow_cpu_state {
	/* expected stop of curr, 0 if not a victim */
	u64	est_stopping_clk;
	/* when the CPU ran out of work, 0 if busy */
	u64	idle_start_clk;
	u64	cpuperf_commit_clk;	/* when the perf target was last sent */
	/* lat_cri of tasks started this period */
	u64	sum_lat_cri;
	/* when curr would have woken up, had it run throughout */
	u64	burst_start_clk;
	u32	nr_sched;		/* tasks started this period */
	/* highest lat_cri started this period */
	u32	max_lat_cri;
	u32	lat_cri;		/* lat_cri of curr */
	u32	nr_pinned;		/* pinned tasks waiting for this CPU */
	u32	cpuperf_cur;		/* last perf target sent */
	u32	idled;			/* went idle this period */
	u32	busy;			/* never went idle in the last period */
	/* when a wakee last took this CPU over */
	u64	handoff_clk;
	u64	slice_end_clk;		/* slice timer deadline, 0 if unset */
	u64	lat_crit_clk;		/* last start of a critical task */
	u32	fast_wake;		/* keep out of deep idle, pmqos.rs */
} __attribute__((aligned(64)));

/*
 * The system virtual time changes whenever a task that runs in short
 * bursts starts, so it gets a cache line of its own instead of sharing one
 * with the statistics every enqueue reads.
 */
struct flow_clock {
	u64	vtime_now;		/* never moves backward */
} __attribute__((aligned(64)));

/* Weight and busy task counts of a cgroup, kept in its cgroup storage. */
struct flow_cgrp_ctx {
	struct bpf_spin_lock	lock;
	u32	weight;			/* cpu.weight */
	u32	period;			/* cgroup period that nr_busy counts */
	u32	nr_busy;		/* busy tasks counted in that period */
	/* busy tasks counted in the period before */
	u32	nr_busy_prev;
};

/*
 * Busy tasks of all cgroups. The timer starts a new period every
 * FLOW_CGRP_PERIOD_RUNS runs, and the tasks count themselves into it.
 * The cgroups compete for the CPUs when the last finished period had busy
 * tasks in at least two cgroups, and more of them than CPUs.
 */
struct flow_cgrp_stat {
	/* weight of the cgroups with a busy task */
	u64	weight_sum;
	u64	weight_sum_prev;	/* the same for the period before */
	u32	nr_busy;		/* busy tasks in this period */
	u32	nr_busy_prev;		/* busy tasks in the period before */
	/* cgroups with a busy task in this period */
	u32	nr_groups;
	u32	active;			/* the cgroups compete in this period */
	u32	period;			/* number of the period being counted */
} __attribute__((aligned(64)));

struct flow_sys_stat {
	u64	nr_queued;		/* tasks waiting in flow DSQs */
	struct flow_lat_ewma	lat;	/* lat_cri of the tasks that ran */
	/* lat_cri needed to preempt another task */
	u64	thr_lat_cri;
	u64	saturated;		/* no CPU was idle while tasks waited */
} __attribute__((aligned(64)));

/* Wakeup latency tuning and cgroup weights, enabled by --helicoprion. */
const volatile bool flow_helicoprion;

const volatile u32 flow_nr_cpus = 1;
const volatile u32 flow_nr_usable = 1;	/* online CPUs, see the loader */
const volatile u32 flow_nr_llcs = 1;
const volatile u32 flow_nr_groups;
/* online CPUs, see flow_nr_usable */
const volatile u32 flow_cpu_ids[FLOW_MAX_CPUS];
const volatile u32 flow_cpu_llc[FLOW_MAX_CPUS];
const volatile u32 flow_cpu_group[FLOW_MAX_CPUS];
/* the CPU itself without SMT */
const volatile u32 flow_cpu_sibling[FLOW_MAX_CPUS];
const volatile u32 flow_llc_node[FLOW_MAX_LLCS];
const volatile u32 flow_llc_kb[FLOW_MAX_LLCS];

/*
 * Set when the CPUs differ in capacity, as on hybrid processors, see
 * capacity.rs. flow_cpu_cap then holds the capacity of each CPU, where the
 * fastest has SCX_CPUPERF_ONE. Every path that looks at capacities checks
 * flow_hybrid first, so the verifier drops them on other machines.
 */
const volatile bool flow_hybrid;
const volatile u32 flow_cpu_cap[FLOW_MAX_CPUS];

private(FLOW) struct bpf_cpumask flow_llc_cpumask[FLOW_MAX_LLCS];
private(FLOW) struct bpf_cpumask flow_group_cpumask[FLOW_MAX_GROUPS];

/* CPUs of the LLCs with the largest L3, set when the LLC sizes differ. */
private(FLOW) struct bpf_cpumask flow_big_cache_cpumask;
bool flow_has_big_cache;

/*
 * With flow_hybrid, the CPUs of the highest capacity, those of the lowest,
 * all but those of the lowest and all but those of the highest, see
 * flow_pick_in_caps().
 */
enum flow_cap_masks {
	FLOW_CAP_TOP,
	FLOW_CAP_LOW,
	FLOW_CAP_ABOVE_LOW,
	FLOW_CAP_BELOW_TOP,
	FLOW_NR_CAP_MASKS,
};

private(FLOW) struct bpf_cpumask flow_cap_cpumask[FLOW_NR_CAP_MASKS];

/* With flow_hybrid: some CPUs are neither the fastest nor the slowest. */
bool flow_cap_mid;

struct flow_cpu_state flow_cpu_states[FLOW_MAX_CPUS];
struct flow_clock flow_clock;
struct flow_sys_stat flow_sys_stat;
struct flow_cgrp_stat flow_cgrp_stat;
u64 flow_llc_nr_queued[FLOW_MAX_LLCS];
u32 flow_llc_nr_cpus[FLOW_MAX_LLCS];	/* online CPUs per LLC */

/*
 * Set once a task went to the fallback DSQ. Until then, ops.dispatch()
 * skips that DSQ, which would always be empty.
 */
bool flow_fallback_used;

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct flow_task_ctx);
} task_ctx_stor SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_CGRP_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct flow_cgrp_ctx);
} cgrp_ctx_stor SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct flow_cpu_stats);
} cpu_stats SEC(".maps");

struct flow_timer {
	struct bpf_timer timer;
};

enum flow_timer_clock {
	FLOW_CLOCK_MONOTONIC	= 1,
	FLOW_CLOCK_BOOTTIME	= 7,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct flow_timer);
} stat_timer SEC(".maps");

/*
 * One timer per LLC that goes off when a latency critical task waiting
 * there is about to be due, see preempt.bpf.h.
 */
struct flow_due_timer {
	struct bpf_timer timer;
	u64	armed_clk;		/* when it goes off, 0 if unset */
	/* a latency critical task started late */
	u32	late;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, FLOW_MAX_LLCS);
	__type(key, u32);
	__type(value, struct flow_due_timer);
} due_timer SEC(".maps");

/* One timer per CPU that ends slices on time, see slice.bpf.h. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, FLOW_MAX_CPUS);
	__type(key, u32);
	__type(value, struct flow_timer);
} slice_timer SEC(".maps");

/*
 * The clock of every time stamp. Stamps are compared between CPUs, and
 * scx_bpf_now() returns the runqueue clock of the calling CPU, which can be
 * a hundred milliseconds behind on a CPU whose clock was not updated for a
 * while.
 */
static __always_inline u64 flow_now(void)
{
	return bpf_ktime_get_ns();
}

static __always_inline bool flow_cpu_valid(s32 cpu)
{
	return cpu >= 0 && (u32)cpu < flow_nr_cpus && (u32)cpu < FLOW_MAX_CPUS;
}

/* With flow_hybrid: the capacity of @cpu, SCX_CPUPERF_ONE for the fastest. */
static __always_inline u32 flow_capacity(s32 cpu)
{
	return flow_cpu_cap[cpu];
}

/*
 * What each mode adds, named by what it does so that the policy code does
 * not test the flags itself. Every one reads its flag where it is called,
 * and the flags are volatile, so a call can not move past other volatile
 * accesses.
 */
static __always_inline bool flow_moves_clock_in_grains(void)
{
	return flow_helicoprion;
}

static __always_inline bool flow_learns_sync(void)
{
	return flow_helicoprion;
}

static __always_inline bool flow_counts_idle_periods(void)
{
	return flow_helicoprion;
}

/* The cgroups compete for the CPUs, so their weights are followed. */
static __always_inline bool flow_cgrp_active(void)
{
	return flow_helicoprion && READ_ONCE(flow_cgrp_stat.active);
}

/* @cpu must have passed flow_cpu_valid(). */
static __always_inline u32 flow_llc_of(s32 cpu)
{
	u32 llc = flow_cpu_llc[cpu];

	return llc < flow_nr_llcs && llc < FLOW_MAX_LLCS ? llc : 0;
}

/*
 * The LLC @i places after @llc, for stealing from the other LLCs in turn.
 * Only an LLC in the node of @llc counts if @same_node is set, and only one
 * outside of it if not. Returns -1 for any other LLC.
 */
static __always_inline s32 flow_peer_llc(u32 llc, u32 i, bool same_node)
{
	u32 other = (llc + i) % flow_nr_llcs;

	if (llc >= FLOW_MAX_LLCS || other >= FLOW_MAX_LLCS ||
	    (flow_llc_node[other] == flow_llc_node[llc]) != same_node)
		return -1;
	return other;
}

/*
 * The system virtual time and the statistics that the policy reads. The
 * timer of stats.bpf.h writes them once per period.
 */
static __always_inline u64 flow_vtime_now(void)
{
	return READ_ONCE(flow_clock.vtime_now);
}

static __always_inline u64 flow_avg_lat_cri(void)
{
	return flow_lat_ewma_avg(&flow_sys_stat.lat);
}

static __always_inline bool flow_saturated(void)
{
	return READ_ONCE(flow_sys_stat.saturated);
}

/* The number of tasks waiting in the DSQs of @llc, as the timer counted. */
static __always_inline u64 flow_llc_queued(u32 llc)
{
	return READ_ONCE(flow_llc_nr_queued[llc]);
}

/* The queues: one DSQ per CPU for pinned tasks, one per LLC for the rest. */
static __always_inline u64 flow_cpu_dsq(s32 cpu)
{
	return FLOW_CPU_DSQ_BASE + cpu;
}

static __always_inline u64 flow_llc_dsq(u32 llc)
{
	return FLOW_LLC_DSQ_BASE + llc;
}

/* The online CPUs of @llc, at least one. */
static __always_inline u32 flow_llc_cpus(u32 llc)
{
	u32 nr = llc < FLOW_MAX_LLCS ? READ_ONCE(flow_llc_nr_cpus[llc]) : 1;

	return nr ? nr : 1;
}

static __always_inline struct bpf_cpumask *flow_llc_mask(u32 llc)
{
	return MEMBER_VPTR(flow_llc_cpumask, [llc]);
}

static __always_inline struct bpf_cpumask *flow_group_mask(u32 group)
{
	return MEMBER_VPTR(flow_group_cpumask, [group]);
}

static __always_inline struct bpf_cpumask *flow_cap_mask(u32 which)
{
	return MEMBER_VPTR(flow_cap_cpumask, [which]);
}

/*
 * The state of a CPU, for a @cpu that passed flow_cpu_valid(). The pinned
 * count is the number of pinned tasks that wait for the CPU.
 */
static __always_inline struct flow_cpu_state *flow_cpu_state(s32 cpu)
{
	return &flow_cpu_states[cpu];
}

static __always_inline u32 flow_nr_pinned(s32 cpu)
{
	return READ_ONCE(flow_cpu_states[cpu].nr_pinned);
}

static __always_inline void flow_pin_to(s32 cpu)
{
	__sync_fetch_and_add(&flow_cpu_states[cpu].nr_pinned, 1);
}

static __always_inline void flow_unpin_from(s32 cpu)
{
	__sync_fetch_and_sub(&flow_cpu_states[cpu].nr_pinned, 1);
}

/* The queue of a CPU holds tasks that wait for it, pinned or not. */
static __always_inline bool flow_cpu_dsq_busy(s32 cpu)
{
	return flow_nr_pinned(cpu) || scx_bpf_dsq_nr_queued(flow_cpu_dsq(cpu)) > 0;
}

/*
 * What the other files read and write of a CPU. Each takes the state that
 * flow_cpu_state() returned, so the address is worked out once.
 */
static __always_inline u32 flow_cs_lat_cri(struct flow_cpu_state *cs)
{
	return READ_ONCE(cs->lat_cri);
}

static __always_inline void flow_cs_set_lat_cri(struct flow_cpu_state *cs, u32 lat_cri)
{
	WRITE_ONCE(cs->lat_cri, lat_cri);
}

static __always_inline u64 flow_cs_est_stop(struct flow_cpu_state *cs)
{
	return READ_ONCE(cs->est_stopping_clk);
}

static __always_inline void flow_cs_set_est_stop(struct flow_cpu_state *cs, u64 stop)
{
	WRITE_ONCE(cs->est_stopping_clk, stop);
}

/* Take the stop stamp @stop away, true if nobody else did first. */
static __always_inline bool flow_cs_claim(struct flow_cpu_state *cs, u64 stop)
{
	return __sync_bool_compare_and_swap(&cs->est_stopping_clk, stop, 0);
}

static __always_inline u64 flow_cs_burst_start(struct flow_cpu_state *cs)
{
	return READ_ONCE(cs->burst_start_clk);
}

static __always_inline void flow_cs_set_burst_start(struct flow_cpu_state *cs, u64 clk)
{
	WRITE_ONCE(cs->burst_start_clk, clk);
}

static __always_inline u64 flow_cs_handoff(struct flow_cpu_state *cs)
{
	return READ_ONCE(cs->handoff_clk);
}

static __always_inline void flow_cs_set_handoff(struct flow_cpu_state *cs, u64 now)
{
	WRITE_ONCE(cs->handoff_clk, now);
}

static __always_inline u64 flow_cs_idle_start(struct flow_cpu_state *cs)
{
	return READ_ONCE(cs->idle_start_clk);
}

static __always_inline u32 flow_cs_busy(struct flow_cpu_state *cs)
{
	return READ_ONCE(cs->busy);
}

static __always_inline void flow_cs_set_busy(struct flow_cpu_state *cs, bool busy)
{
	WRITE_ONCE(cs->busy, busy);
}

static __always_inline u32 flow_cs_nr_pinned(struct flow_cpu_state *cs)
{
	return READ_ONCE(cs->nr_pinned);
}

/* The last performance target sent to the CPU, and how long ago. */
static __always_inline u32 flow_cs_perf(struct flow_cpu_state *cs)
{
	return READ_ONCE(cs->cpuperf_cur);
}

static __always_inline u64 flow_cs_perf_age(struct flow_cpu_state *cs, u64 now)
{
	return now - READ_ONCE(cs->cpuperf_commit_clk);
}

/*
 * Send a performance target for @cpu. Callers either hold the rq lock of
 * @cpu (ops.running() and ops.tick() on their own CPU) or hold no rq lock
 * at all (the timer), in which case the kernel takes the lock of @cpu.
 */
static __always_inline void flow_cpuperf_commit(s32 cpu, struct flow_cpu_state *cs,
						u32 perf, u64 now)
{
	scx_bpf_cpuperf_set(cpu, perf);
	WRITE_ONCE(cs->cpuperf_cur, perf);
	WRITE_ONCE(cs->cpuperf_commit_clk, now);
}

/*
 * The timer takes the samples of a CPU for the period that ended. Each
 * call returns what was added since the last one and starts from zero.
 */
static __always_inline u64 flow_cs_take_sum_lat_cri(struct flow_cpu_state *cs)
{
	return __atomic_exchange_n(&cs->sum_lat_cri, 0, __ATOMIC_RELAXED);
}

static __always_inline u32 flow_cs_take_nr_sched(struct flow_cpu_state *cs)
{
	return __atomic_exchange_n(&cs->nr_sched, 0, __ATOMIC_RELAXED);
}

static __always_inline u32 flow_cs_take_max_lat_cri(struct flow_cpu_state *cs)
{
	return __atomic_exchange_n(&cs->max_lat_cri, 0, __ATOMIC_RELAXED);
}

static __always_inline u32 flow_cs_take_idled(struct flow_cpu_state *cs)
{
	return __atomic_exchange_n(&cs->idled, 0, __ATOMIC_RELAXED);
}

/*
 * The preemption code reads the latency criticality of the task that a CPU
 * runs and when it is expected to stop. A CPU without a stop stamp is no
 * victim, as it is idle or was already claimed.
 */
static __always_inline void flow_cs_clear_victim(struct flow_cpu_state *cs)
{
	WRITE_ONCE(cs->lat_cri, 0);
	WRITE_ONCE(cs->est_stopping_clk, 0);
}

/*
 * @cs has nothing to run. Its idle time counts from the first call since it
 * last had a task, and with --helicoprion the period counts it as idle.
 */
static __always_inline void flow_cs_go_idle(struct flow_cpu_state *cs)
{
	if (flow_counts_idle_periods() && !READ_ONCE(cs->idled))
		WRITE_ONCE(cs->idled, 1);
	if (!READ_ONCE(cs->idle_start_clk))
		WRITE_ONCE(cs->idle_start_clk, flow_now());
	WRITE_ONCE(cs->slice_end_clk, 0);
}

/* @cs has a task to run, which ends its idle time. */
static __always_inline void flow_cs_leave_idle(struct flow_cpu_state *cs)
{
	WRITE_ONCE(cs->idle_start_clk, 0);
}

static __always_inline struct flow_task_ctx *flow_task_ctx(struct task_struct *p)
{
	return bpf_task_storage_get(&task_ctx_stor, p, 0, 0);
}

/* The latency criticality of @t, as it was last scored. */
static __always_inline u32 flow_lat_cri(const struct flow_task_ctx *t)
{
	return t->lat_cri;
}

/* What @t ran since it woke up, and where that count starts over. */
static __always_inline u64 flow_acc(const struct flow_task_ctx *t)
{
	return flow_ewma_acc(&t->ewma);
}

static __always_inline void flow_restart_burst(struct flow_task_ctx *t)
{
	flow_ewma_restart(&t->ewma);
	t->yield_ns = 0;
}

/*
 * Take up to @ns of what @t may still have forgiven for sched_yield()
 * since it woke up, see FLOW_YIELD_CREDIT_NS.
 */
static __always_inline u64 flow_take_yield_credit(struct flow_task_ctx *t, u64 ns)
{
	u64 used = flow_min(t->yield_ns, FLOW_YIELD_CREDIT_NS);
	u64 credit = flow_min(ns, FLOW_YIELD_CREDIT_NS - used);

	t->yield_ns = used + credit;
	return credit;
}

/*
 * The wall clock time by which @t, queued for a CPU, should run, see
 * flow_allowed_wait(). Zero when it went straight to an idle CPU, and
 * once it ran, so that each wait is checked once.
 */
static __always_inline u64 flow_due(const struct flow_task_ctx *t)
{
	return t->due_clk;
}

static __always_inline void flow_set_due(struct flow_task_ctx *t, u64 clk)
{
	t->due_clk = clk;
}

static __always_inline u64 flow_take_due(struct flow_task_ctx *t)
{
	u64 clk = t->due_clk;

	t->due_clk = 0;
	return clk;
}

/* The virtual time of @t. */
static __always_inline u64 flow_vtime_of(const struct flow_task_ctx *t)
{
	return t->vtime;
}

/* @cs started the task of @t. The timer folds these samples every period. */
static __always_inline void flow_cs_count_run(struct flow_cpu_state *cs,
					      const struct flow_task_ctx *t)
{
	if (flow_lat_cri(t) > READ_ONCE(cs->max_lat_cri))
		WRITE_ONCE(cs->max_lat_cri, flow_lat_cri(t));
	__sync_fetch_and_add(&cs->sum_lat_cri, flow_lat_cri(t));
	__sync_fetch_and_add(&cs->nr_sched, 1);
}

/* The flags of a task, see enum flow_task_flags. */
static __always_inline bool flow_has_flag(const struct flow_task_ctx *t, u32 flags)
{
	return t->flags & flags;
}

static __always_inline void flow_set_flag(struct flow_task_ctx *t, u32 flags)
{
	t->flags |= flags;
}

static __always_inline void flow_clear_flag(struct flow_task_ctx *t, u32 flags)
{
	t->flags &= ~flags;
}

/* Clear @flags and tell whether any of them was set. */
static __always_inline bool flow_take_flag(struct flow_task_ctx *t, u32 flags)
{
	bool was_set = t->flags & flags;

	t->flags &= ~flags;
	return was_set;
}

static __always_inline void flow_stat_inc(enum flow_stat_idx idx)
{
	struct flow_cpu_stats *st;
	u32 zero = 0;

	st = bpf_map_lookup_elem(&cpu_stats, &zero);
	if (st)
		st->cnt[idx]++;
}

/* Queue @p on the local DSQ of the CPU it runs on, due at @deadline. */
static __always_inline void flow_insert_local(struct task_struct *p, u64 slice, u64 deadline,
					      u64 flags)
{
	scx_bpf_task_set_dsq_vtime(p, deadline);
	scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, slice, flags);
}

/* Tasks without a context or a usable CPU wait in the fallback DSQ. */
static __always_inline void flow_enqueue_fallback(struct task_struct *p, u64 enq_flags)
{
	WRITE_ONCE(flow_fallback_used, true);
	scx_bpf_dsq_insert(p, FLOW_FALLBACK_DSQ, FLOW_SLICE_MIN_NS, enq_flags);
	flow_stat_inc(FLOW_STAT_FALLBACK);
}

#endif /* __FLOW_MAPS_BPF_H */
