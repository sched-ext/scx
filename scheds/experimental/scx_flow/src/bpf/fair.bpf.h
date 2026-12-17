// SPDX-License-Identifier: GPL-2.0
/*
 * Task ordering for the flow scheduler.
 *
 * Every task carries a virtual time that advances with the CPU time it
 * consumes, scaled by the inverse of its weight and by how long it has been
 * computing without a break. The system virtual time follows the tasks
 * that run in short bursts. A task that sleeps a lot falls behind it and
 * gets a bounded credit when it wakes up, while a task that keeps the CPU
 * busy runs ahead of it, by a bounded amount, and therefore behind
 * everybody that waited.
 *
 * The deadline of a task is its virtual time plus an offset: a full slice
 * plus the length of the current burst, divided by the latency criticality.
 * It keeps growing while a task runs without sleeping and remains tiny for
 * tasks that only run briefly before blocking again. CPU time that a task
 * spends spinning in sched_yield() is charged, but within a bound it does
 * not count toward its burst, see flow_charge_yield().
 *
 * Latency criticality rewards tasks that sleep often, wake up other tasks
 * often and run briefly once awake. Each factor goes through a binary
 * logarithm so that no single one dominates. A waker and its wakee share
 * part of their score, which keeps a producer and its consumers close.
 *
 * When the CPUs differ in capacity, CPU time counts as the work it got
 * done, see flow_work_on(): a millisecond on a core of half the capacity
 * of the fastest counts as half a millisecond. The charges, the bursts
 * and everything decided from the bursts, such as the latency criticality,
 * the deadline offset and whether a task computes for long, then come out
 * the same whichever core a task ran on. Only the slice is given in the
 * time of the CPU it runs on, see slice.bpf.h.
 *
 * With --helicoprion, the CPUs are shared between cgroups by their
 * cpu.weight while they compete, that is while busy tasks of at least two
 * cgroups outnumber the CPUs. Every 100 ms, a task counts as busy in its
 * cgroup if it was charged a maximum slice since it was last counted, so
 * tasks that mostly sleep do not make their cgroup look big. The charge of
 * a task is then scaled by a factor: a cgroup with more busy tasks than
 * its weight earns charges each of them more, one with fewer charges each
 * of them less, so that its busy tasks together get the share its weight
 * asks for. The charge then no longer grows with the length of the burst,
 * and tasks that compute for long move the system virtual time and may
 * run further ahead of it, as the clamp would otherwise even out the
 * factors. While the cgroups do not compete, the weights decide nothing
 * and the penalty for computing without a break applies as it does
 * without --helicoprion.
 *
 * Copyright (c) 2026 Galih Tama <galpt@v.recipes>
 */
#ifndef __FLOW_FAIR_BPF_H
#define __FLOW_FAIR_BPF_H

#include "maps.bpf.h"
#include "slice.bpf.h"

static __always_inline bool flow_is_pinned(const struct task_struct *p)
{
	return p->nr_cpus_allowed == 1 || is_migration_disabled(p);
}

/*
 * @p is a user thread that may only run on one CPU, as a game thread that
 * was bound with taskset is. That CPU is the only one it can get, so it
 * owns the CPU, see flow_owner_waits(). Kernel threads bound to a CPU do
 * not count, as they wake up far too often to move other tasks away. Nor
 * does a task that was preempted while it had migration disabled, which
 * the kernel binds to its CPU only until it runs again.
 */
static __always_inline bool flow_owns_cpu(const struct task_struct *p)
{
	return p->nr_cpus_allowed == 1 && !is_migration_disabled(p) &&
	       !(p->flags & PF_KTHREAD);
}

/* Most tasks may run anywhere, which spares a look at their CPU mask. */
static __always_inline bool flow_may_run_on(const struct task_struct *p, s32 cpu)
{
	return p->nr_cpus_allowed >= flow_nr_cpus || bpf_cpumask_test_cpu(cpu, p->cpus_ptr);
}

/*
 * @p, waiting in a shared queue, may be moved to @cpu. The CPU mask of a task
 * can lag behind a migration it has disabled, which is checked as well.
 */
static __always_inline bool flow_task_fits(const struct task_struct *p, s32 cpu)
{
	return flow_may_run_on(p, cpu) && !(is_migration_disabled(p) && scx_bpf_task_cpu(p) != cpu);
}

static __always_inline u64 flow_task_weight(const struct task_struct *p)
{
	u64 weight = p->scx.weight ?: FLOW_WEIGHT_DFLT;

	/*
	 * Kernel and I/O workers often sit on the critical path of user tasks.
	 */
	if (p->flags & (PF_KTHREAD | PF_WQ_WORKER | PF_IO_WORKER))
		weight += weight >> 1;
	return flow_min(weight, FLOW_WEIGHT_MAX);
}

/* @ran of CPU time, scaled by the weight of @p against the default weight. */
static __always_inline u64 flow_by_weight(const struct task_struct *p, u64 ran)
{
	return ran * FLOW_WEIGHT_DFLT / flow_task_weight(p);
}

static __always_inline u32 flow_log2_u64(u64 v)
{
	u32 r = 0;

	if (v >= 1ULL << 32) {
		v >>= 32;
		r += 32;
	}
	if (v >= 1ULL << 16) {
		v >>= 16;
		r += 16;
	}
	if (v >= 1ULL << 8) {
		v >>= 8;
		r += 8;
	}
	if (v >= 1ULL << 4) {
		v >>= 4;
		r += 4;
	}
	if (v >= 1ULL << 2) {
		v >>= 2;
		r += 2;
	}
	if (v >= 1ULL << 1)
		r += 1;
	return r;
}

/*
 * Virtual time charged to @p for @ran of CPU time, when it has been running
 * for @acc since it last woke up. A burst that fits in a boosted slice is
 * charged at the weight of the task. Beyond that, the charge grows by one
 * multiple of the runtime each time the burst roughly doubles, so a task
 * that keeps a CPU busy without ever sleeping steadily loses ground to
 * tasks that do sleep, while tasks that all behave that way still share
 * the CPUs evenly.
 */
static __always_inline u64 flow_charge(const struct task_struct *p, u64 ran, u64 acc)
{
	u64 scale = 1 + flow_log2_u64(acc / FLOW_SLICE_BOOST_MAX_NS + 1);

	return flow_by_weight(p, ran) * scale;
}

/* Expected length of the current burst, see flow_ewma_burst(). */
static __always_inline u64 flow_burst(const struct flow_task_ctx *t)
{
	return flow_ewma_burst(&t->ewma);
}

/*
 * A run of @p begins. The CPU time that the kernel accounted for @p so far
 * is where the run starts, see flow_ran().
 */
static __always_inline void flow_begin_stint(const struct task_struct *p,
					     struct flow_task_ctx *t)
{
	t->run_start_ns = p->se.sum_exec_runtime;
}

/*
 * CPU time @p got in its current run, as the kernel accounted it. The
 * kernel brings sum_exec_runtime up to date from the clock of the runqueue
 * right before ops.tick(), before ops.dispatch() when @p is the task that
 * is switching out, and before ops.stopping(), which are the callbacks
 * that ask, so the count is exact and no clock is read here.
 */
static __always_inline u64 flow_ran(const struct task_struct *p, const struct flow_task_ctx *t)
{
	return p->se.sum_exec_runtime - t->run_start_ns;
}

/* Charge @used of CPU time to @p, which continues its current burst. */
static __always_inline void flow_charge_run(const struct task_struct *p, struct flow_task_ctx *t,
					    u64 used)
{
	flow_ewma_add_run(&t->ewma, used);
	t->vtime += flow_charge(p, used, flow_acc(t));
}

/*
 * Once per cgroup period, count @p as a busy task of its cgroup if it was
 * charged at least FLOW_SLICE_MAX_NS since its last count, and work out by
 * how much its charge is scaled. A cgroup with n of the b busy tasks gets
 * n/b of the CPUs when every task is charged alike, but its weight w out
 * of the s that all busy cgroups add up to asks for w/s. Charging each of
 * its tasks n*s/(w*b) closes the gap. All the numbers come from the last
 * finished period, and the factor is one when any of them is missing.
 */
static __noinline void flow_refresh_cgrp(struct task_struct *p, struct flow_task_ctx *t)
{
	u32 period = READ_ONCE(flow_cgrp_stat.period);
	u64 b = READ_ONCE(flow_cgrp_stat.nr_busy_prev);
	u64 s = READ_ONCE(flow_cgrp_stat.weight_sum_prev);
	bool busy = t->cgrp.busy_ns >= FLOW_SLICE_MAX_NS;
	u64 n = 0, w = 0, factor;
	struct flow_cgrp_ctx *cc;
	struct cgroup *cgrp;
	bool first = false;

	if (t->cgrp.period == period)
		return;
	t->cgrp.period = period;
	t->cgrp.busy_ns = 0;
	t->cgrp.factor = FLOW_FACTOR_ONE;

	cgrp = scx_bpf_task_cgroup(p);
	if (!cgrp)
		return;
	cc = bpf_cgrp_storage_get(&cgrp_ctx_stor, cgrp, 0, 0);
	if (cc) {
		bpf_spin_lock(&cc->lock);
		if (cc->period != period) {
			cc->nr_busy_prev = cc->period + 1 == period ? cc->nr_busy : 0;
			cc->nr_busy = 0;
			cc->period = period;
		}
		if (busy)
			first = !cc->nr_busy++;
		n = cc->nr_busy_prev;
		w = cc->weight;
		bpf_spin_unlock(&cc->lock);
	}
	bpf_cgroup_release(cgrp);

	if (busy)
		__sync_fetch_and_add(&flow_cgrp_stat.nr_busy, 1);
	if (first) {
		__sync_fetch_and_add(&flow_cgrp_stat.nr_groups, 1);
		__sync_fetch_and_add(&flow_cgrp_stat.weight_sum, w);
	}

	if (!n || !w || !b || !s)
		return;
	factor = n * s * FLOW_FACTOR_ONE / (w * b);
	t->cgrp.factor = flow_min(flow_max(factor, FLOW_FACTOR_MIN), FLOW_FACTOR_MAX);
}

/*
 * Virtual time that @p is charged for @ran of CPU time while cgroups
 * compete: the weight of the task and the factor of its cgroup. The charge
 * does not grow with the length of the burst as flow_charge() does. That
 * growth outruns the clamp of flow_clamp_vtime(), which would put every
 * task that computes for a while at the upper end of it, whatever its
 * cgroup.
 */
static __always_inline u64 flow_charge_cgrp(const struct task_struct *p,
					    const struct flow_task_ctx *t, u64 ran)
{
	return (flow_by_weight(p, ran) * t->cgrp.factor) >> FLOW_FACTOR_SHIFT;
}

/*
 * Charge the CPU time that @p used since it was last charged. The kernel
 * accounts it exactly in sum_exec_runtime, so --helicoprion charges it
 * when the task wakes up or is queued again instead of every time it
 * stops running, as the work done on the CPU it last ran on. While
 * cgroups compete, the charge follows the cgroup of the task, see
 * flow_refresh_cgrp(), which counts the busy tasks by their CPU time.
 * Returns the work charged.
 */
static __always_inline u64 flow_charge_exec(struct task_struct *p, struct flow_task_ctx *t)
{
	u64 sum = p->se.sum_exec_runtime;
	u64 used = sum - t->sum_exec_ns;

	t->sum_exec_ns = sum;
	t->cgrp.busy_ns += used;
	flow_refresh_cgrp(p, t);
	used = flow_work_of(p, used);

	if (!flow_cgrp_active()) {
		flow_charge_run(p, t, used);
		return used;
	}
	flow_ewma_add_run(&t->ewma, used);
	t->vtime += flow_charge_cgrp(p, t, used);
	return used;
}

/*
 * @p called sched_yield(), so the CPU time it used since it was last
 * charged went to waiting for another thread rather than to its own work.
 * It is charged now, in full, and a new run starts, so that the next
 * sched_yield() only looks at the time after this one. Up to
 * FLOW_YIELD_CREDIT_NS of it per wakeup is then taken off its burst, which
 * spares a thread that spins in sched_yield() the long-burst charge, the
 * later deadline and the hog test. A task that computes and calls
 * sched_yield() now and then gains no more than that per wakeup, and its
 * virtual time grows as before.
 */
static __always_inline void flow_charge_yield(struct task_struct *p, struct flow_task_ctx *t)
{
	u64 used;

	if (flow_helicoprion) {
		used = flow_charge_exec(p, t);
	} else {
		used = flow_work_of(p, flow_ran(p, t));
		flow_charge_run(p, t, used);
	}
	flow_begin_stint(p, t);

	flow_ewma_forgive(&t->ewma, flow_take_yield_credit(t, used));
}

/*
 * @t went to sleep, which ends its burst. @now is when it went to sleep,
 * or with --helicoprion when it woke up again. Either comes once per
 * sleep, so the interval between two of them says how often it sleeps.
 */
static __always_inline void flow_end_burst(struct flow_task_ctx *t, u64 now)
{
	flow_ewma_end_burst(&t->ewma, now);
}

/* The task of @wt woke up the task of @t at @now. */
static __always_inline void flow_note_wakeup(struct flow_task_ctx *t, struct flow_task_ctx *wt,
					     u64 now)
{
	flow_ewma_note_wake(&wt->ewma, now);

	t->lat_cri_waker = wt->lat_cri;
	wt->lat_cri_wakee = t->lat_cri;
}

static u32 flow_calc_lat_cri(const struct task_struct *p, const struct flow_task_ctx *t)
{
	u64 burst = flow_burst(t);
	u64 wait = flow_ewma_wait_hz(&t->ewma), wake = flow_ewma_wake_hz(&t->ewma);
	u64 runtime_ft, inherit;
	u32 lat_cri;

	/*
	 * A task that ran for T without sleeping sleeps at most 1/T times a
	 * second.
	 */
	if (flow_acc(t))
		wait = flow_min(wait, FLOW_NSEC_PER_SEC / flow_acc(t));
	wait = flow_min(wait, FLOW_FREQ_MAX) + 1;
	wake = flow_min(wake, FLOW_FREQ_MAX) + 1;

	runtime_ft = 1;
	if (burst < FLOW_RUNTIME_MAX_NS)
		runtime_ft += (FLOW_RUNTIME_MAX_NS - burst) / FLOW_SLICE_MIN_NS;

	/*
	 * The two logarithms add up to less than 64, so the square fits easily.
	 */
	lat_cri = flow_log2_u64(wait * wake) + flow_log2_u64(runtime_ft * flow_task_weight(p));
	lat_cri = lat_cri * lat_cri ?: 1;

	/* Inherit at most a quarter of the own score from the wake chain. */
	inherit = flow_max(t->lat_cri_waker, t->lat_cri_wakee) >> 3;
	lat_cri += flow_min(inherit, lat_cri >> 2);

	if (flow_has_flag(t, FLOW_FLAG_SYNC_WAKEUP))
		lat_cri += 2;
	if (flow_has_flag(t, FLOW_FLAG_HARDIRQ_WAKEUP | FLOW_FLAG_SOFTIRQ_WAKEUP))
		lat_cri += 2;
	if (flow_is_pinned(p))
		lat_cri += 1;
	return lat_cri;
}

/*
 * How far past its virtual time a task that has run for @acc since waking
 * up is due, see the top of the file.
 */
static __always_inline u64 flow_deadline_offset(const struct flow_task_ctx *t, u64 acc)
{
	return (FLOW_SLICE_MAX_NS + flow_min(acc, FLOW_BURST_MAX_NS)) / t->lat_cri;
}

/*
 * Deadline of a task at virtual time @vtime that has run for @acc since
 * waking up.
 */
static __always_inline u64 flow_deadline(const struct flow_task_ctx *t, u64 vtime, u64 acc)
{
	return vtime + flow_deadline_offset(t, acc);
}

/*
 * How long @t may wait for a CPU once it is queued: its deadline offset,
 * taken as wall time, but at least FLOW_WAIT_MIN_NS and at most the
 * budget, which is what the slices of everybody waiting for a CPU add up
 * to. A latency critical task thus has to run soon, and a task that
 * computes for long may wait for the others.
 */
static __always_inline u64 flow_allowed_wait(const struct flow_task_ctx *t)
{
	u64 wait = flow_deadline_offset(t, flow_acc(t));

	return flow_min(flow_max(wait, FLOW_WAIT_MIN_NS), FLOW_TARGETED_LATENCY_NS);
}

/*
 * Keep the virtual time of @t within FLOW_VTIME_LAG_NS of the system
 * virtual time, or within FLOW_VTIME_LEAD_NS ahead of it while cgroups
 * compete. The lower bound caps the credit of a task that slept, the
 * upper bound caps how far a task that kept computing can fall behind the
 * others.
 */
static __always_inline void flow_clamp_vtime(struct flow_task_ctx *t)
{
	u64 vtime_now = flow_vtime_now();
	u64 lead = flow_cgrp_active() ? FLOW_VTIME_LEAD_NS : FLOW_VTIME_LAG_NS;

	if (time_before(t->vtime, vtime_now - FLOW_VTIME_LAG_NS))
		t->vtime = vtime_now - FLOW_VTIME_LAG_NS;
	else if (time_after(t->vtime, vtime_now + lead))
		t->vtime = vtime_now + lead;
}

/*
 * Refresh the latency criticality of @p, which uses up what it inherited
 * from its last wakeup, keep its virtual time in range and return its
 * deadline.
 */
static u64 flow_score_task(const struct task_struct *p, struct flow_task_ctx *t)
{
	t->lat_cri = flow_calc_lat_cri(p, t);
	t->lat_cri_waker = 0;
	t->lat_cri_wakee = 0;
	flow_clamp_vtime(t);
	return flow_deadline(t, t->vtime, flow_acc(t));
}

/*
 * Deadline of @t when it takes over the CPU of the task it waits for at
 * @now, which can happen hundreds of thousands of times a second. Its
 * latency criticality moves slowly, so it is scored again at most every
 * FLOW_RESCORE_NS. Its virtual time is kept in range every time.
 */
static __always_inline u64 flow_handoff_deadline(const struct task_struct *p,
						 struct flow_task_ctx *t, u64 now)
{
	flow_restart_burst(t);
	if (now - t->score_clk < FLOW_RESCORE_NS) {
		flow_clamp_vtime(t);
		return flow_deadline(t, t->vtime, 0);
	}
	t->score_clk = now;
	return flow_score_task(p, t);
}

#endif /* __FLOW_FAIR_BPF_H */
