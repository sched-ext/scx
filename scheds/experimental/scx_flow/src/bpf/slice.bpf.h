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
 * When the CPUs differ in capacity, CPU time counts as the work it got
 * done, see flow_work_on(), and flow_time_on() turns work back into the
 * time that a given CPU takes for it. A slice is time, so a burst is
 * turned into the time of the CPU it runs on before it sizes a slice.
 *
 * Copyright (c) 2026 Galih Tama <galpt@v.recipes>
 */
#ifndef __FLOW_SLICE_BPF_H
#define __FLOW_SLICE_BPF_H

#include "maps.bpf.h"

/*
 * @ns of CPU time on @cpu, counted as the time the fastest CPU would take
 * for the same work. A task on a slow core is then charged for the work it
 * got done, rather than for the time the core took to do it.
 */
static __always_inline u64 flow_work_on(s32 cpu, u64 ns)
{
	if (!flow_hybrid || !flow_cpu_valid(cpu))
		return ns;
	return ns * flow_capacity(cpu) / SCX_CPUPERF_ONE;
}

/* flow_work_on() for the CPU that @p last ran on. */
static __always_inline u64 flow_work_of(const struct task_struct *p, u64 ns)
{
	return flow_hybrid ? flow_work_on(scx_bpf_task_cpu(p), ns) : ns;
}

/* The CPU time that @cpu takes for @work, counted as by flow_work_on(). */
static __always_inline u64 flow_time_on(s32 cpu, u64 work)
{
	u32 cap;

	if (!flow_hybrid || !flow_cpu_valid(cpu))
		return work;
	cap = flow_capacity(cpu);
	return cap ? work * SCX_CPUPERF_ONE / cap : work;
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
 * @slice, starting at @now, cut short to end by @end when that is set, but
 * not below a minimum slice.
 */
static __always_inline u64 flow_cap_slice(u64 slice, u64 end, u64 now)
{
	u64 left;

	if (!end)
		return slice;
	left = time_after(end, now) ? end - now : 0;
	return flow_min(slice, flow_max(left, FLOW_SLICE_MIN_NS));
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
