// SPDX-License-Identifier: GPL-2.0
/*
 * Slices of the flow scheduler.
 *
 * Each CPU hands out a budget of FLOW_TARGETED_LATENCY_NS at a time. A task
 * that starts running gets the budget split evenly over itself and the
 * tasks that wait for its CPU, counted right then from the DSQ of the CPU
 * and its share of the DSQ of its LLC. The slices of a CPU and of the tasks
 * waiting for it then add up to at most the budget, unless so many wait
 * that the minimum slice takes over. Tasks are queued with the longest
 * slice there is and ops.running() cuts it to size, see flow_calc_slice().
 * The split goes by count rather than by weight: the weight already sets
 * how fast a task is charged virtual time, and so how often it runs, and
 * splitting by weight as well would count it twice.
 *
 * The kernel looks at a slice only at a tick or when the task stops, so
 * a slice could run up to a tick too long, and the budget of a busy CPU
 * would stretch by a tick for every task that waits. A timer of each CPU
 * ends every slice on time instead, whatever the tick rate, see
 * flow_time_slice().
 *
 * CPU time counts as the work it got done, see flow_work_on(): the time,
 * scaled by the capacity of the CPU and by the share of its highest clock
 * it ran at. A burst then has the same length on a slow core, under a
 * power saving governor or a thermal cap as at full speed, and a game
 * thread is not taken for a hog because its CPU clocked down. Bursts,
 * charges, deadlines and the hog tests all go by work. flow_time_on()
 * turns work back into the time that a given CPU takes for it, since a
 * slice and the budget are time: they bound how long others wait.
 *
 * Copyright (c) 2026 Galih Tama <galpt@v.recipes>
 */
#ifndef __FLOW_SLICE_BPF_H
#define __FLOW_SLICE_BPF_H

#include "maps.bpf.h"

/*
 * The work that @cpu gets done per nanosecond, where SCX_CPUPERF_ONE is the
 * fastest CPU at its highest clock. The kernel works out the clock share
 * from the cycle counters at every tick, so both ends of a run shorter
 * than a tick mostly read the same value. A run is charged at the value
 * read when it stops: an average of both ends would take two reads and be
 * no closer for a run over several ticks. Kernels without
 * scx_bpf_cpuperf_cur() count the capacity alone. FLOW_SPEED_MIN keeps a
 * CPU that barely runs from turning a little work into a huge time.
 */
static __always_inline u64 flow_speed(s32 cpu)
{
	u64 perf = SCX_CPUPERF_ONE;

	if (bpf_ksym_exists(scx_bpf_cpuperf_cur))
		perf = scx_bpf_cpuperf_cur(cpu);
	perf = flow_min(perf, SCX_CPUPERF_ONE);
	return flow_max(flow_capacity(cpu) * perf / SCX_CPUPERF_ONE, FLOW_SPEED_MIN);
}

/*
 * @ns of CPU time on @cpu, counted as the time the fastest CPU at its
 * highest clock would take for the same work. A task on a slow or clocked
 * down core is then charged for the work it got done, rather than for the
 * time the core took to do it. Times too long to scale without overflow
 * are left as they are, which no run comes close to.
 */
static __always_inline u64 flow_work_on(s32 cpu, u64 ns)
{
	if (!flow_cpu_valid(cpu) || ns > FLOW_SCALE_NS_MAX)
		return ns;
	return ns * flow_speed(cpu) / SCX_CPUPERF_ONE;
}

/* flow_work_on() for the CPU that @p last ran on. */
static __always_inline u64 flow_work_of(const struct task_struct *p, u64 ns)
{
	return flow_work_on(scx_bpf_task_cpu(p), ns);
}

/* The CPU time that @cpu takes for @work, counted as by flow_work_on(). */
static __always_inline u64 flow_time_on(s32 cpu, u64 work)
{
	if (!flow_cpu_valid(cpu) || work > FLOW_SCALE_NS_MAX)
		return work;
	return work * SCX_CPUPERF_ONE / flow_speed(cpu);
}

/*
 * A task that has run for @acc of work since it woke up computes without
 * a break once that is more than a boosted slice.
 */
static __always_inline bool flow_long_burst(u64 acc)
{
	return acc >= FLOW_SLICE_BOOST_MAX_NS;
}

/*
 * Tasks waiting for @cpu: those in its own DSQ and its share of those in
 * the DSQ of its LLC, rounded up, since every CPU of the LLC serves that
 * one.
 */
static __always_inline u64 flow_nr_waiting(s32 cpu)
{
	u32 llc = flow_llc_of(cpu);
	u64 shared = scx_bpf_dsq_nr_queued(flow_llc_dsq(llc));
	u32 nr = flow_llc_cpus(llc);

	return scx_bpf_dsq_nr_queued(flow_cpu_dsq(cpu)) + (shared + nr - 1) / nr;
}

/*
 * The share of the budget of a CPU for a task that starts on it while
 * @waiting other tasks wait for it: the budget split evenly over all of
 * them, within the minimum and maximum slice.
 */
static __always_inline u64 flow_budget_slice(u64 waiting)
{
	u64 slice = FLOW_TARGETED_LATENCY_NS / (waiting + 1);

	return flow_min(flow_max(slice, FLOW_SLICE_MIN_NS), FLOW_SLICE_MAX_NS);
}

/*
 * The slice of @t as it starts on @cpu, see flow_budget_slice(). A task
 * whose bursts outlast it but still end within the boost limit gets its
 * whole burst instead while nothing waits for @cpu. A waiting task that
 * turns up later then takes the CPU at the next tick if it is due first,
 * see flow_tick_preempt(), so the boost costs no latency. A task that
 * never stops is not boosted. The burst is weighed in the time that @cpu
 * takes for it.
 */
static u64 flow_calc_slice(const struct flow_task_ctx *t, s32 cpu)
{
	u64 waiting, slice, burst;

	if (!flow_cpu_valid(cpu))
		return FLOW_SLICE_MAX_NS;
	waiting = flow_nr_waiting(cpu);
	slice = flow_budget_slice(waiting);
	if (waiting)
		return slice;
	burst = flow_time_on(cpu, flow_ewma_burst(&t->ewma));
	if (burst >= slice && burst < FLOW_SLICE_BOOST_MAX_NS)
		return flow_min(burst + FLOW_SLICE_MIN_NS, FLOW_SLICE_BOOST_MAX_NS);
	return slice;
}

/*
 * A pinned task cannot go elsewhere, so cut a long slice on @cpu short for
 * it, to the share of the budget that the running task would get now.
 */
static __always_inline void flow_trim_for_pinned(struct task_struct *p, s32 cpu,
						 struct flow_cpu_state *cs)
{
	u64 slice;

	if (!flow_cs_nr_pinned(cs))
		return;
	slice = flow_budget_slice(flow_nr_waiting(cpu));
	if (p->scx.slice > slice)
		scx_bpf_task_set_slice(p, slice);
}

/*
 * The slice timer of a CPU went off: if the slice it was set for is over,
 * interrupt the task. A task that started since then set the timer again
 * or cleared the end, and so did a CPU that went idle.
 */
static int flow_slice_timer_fn(void *map, int *key, struct flow_timer *ft)
{
	s32 cpu = bpf_get_smp_processor_id();
	struct flow_cpu_state *cs;
	u64 end;

	if (!flow_cpu_valid(cpu))
		return 0;
	cs = flow_cpu_state(cpu);
	end = READ_ONCE(cs->slice_end_clk);
	if (end && !time_before(flow_now(), end)) {
		WRITE_ONCE(cs->slice_end_clk, 0);
		scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT);
	}
	return 0;
}

/* Set up the slice timer of every CPU. Returns zero or a negative error. */
static s32 flow_init_slice_timers(void)
{
	u32 cpu;

	bpf_for(cpu, 0, flow_nr_cpus) {
		struct flow_timer *ft = bpf_map_lookup_elem(&slice_timer, &cpu);
		s32 ret;

		if (!ft)
			return -ESRCH;
		ret = bpf_timer_init(&ft->timer, &slice_timer, FLOW_CLOCK_MONOTONIC);
		if (ret)
			return ret;
		ret = bpf_timer_set_callback(&ft->timer, flow_slice_timer_fn);
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * @slice starts on @cpu at @now. Set the timer of @cpu to end it on time,
 * rather than at the first tick after it.
 */
static __always_inline void flow_time_slice(s32 cpu, struct flow_cpu_state *cs, u64 slice,
					    u64 now)
{
	struct flow_timer *ft;
	u32 key = cpu;

	ft = bpf_map_lookup_elem(&slice_timer, &key);
	if (!ft) {
		WRITE_ONCE(cs->slice_end_clk, 0);
		return;
	}
	WRITE_ONCE(cs->slice_end_clk, now + slice);
	bpf_timer_start(&ft->timer, slice, BPF_F_TIMER_CPU_PIN);
}

#endif /* __FLOW_SLICE_BPF_H */
