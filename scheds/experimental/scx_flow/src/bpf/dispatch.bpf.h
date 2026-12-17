// SPDX-License-Identifier: GPL-2.0
/*
 * Dispatch and task lifecycle for the flow scheduler.
 *
 * A CPU first serves the fallback DSQ, which only holds the rare tasks
 * without a context, then the tasks pinned to it, then its own LLC, then
 * the other LLCs of its node and finally remote LLCs. A task of its own
 * LLC that is due well before the pinned tasks goes first, so pinned tasks
 * cannot starve the LLC, unless the first of them is a latency critical
 * user thread bound to the CPU, see flow_owner_waits(). When nothing is
 * queued anywhere and the previous task still wants to run, it keeps the
 * CPU with a fresh slice. A task that calls sched_yield() gives its CPU to
 * a waiting task that is due before it, see flow_yield().
 *
 * Runtime is charged when a task stops running, from the CPU time that the
 * kernel accounted for the run, as the work done in it when the CPUs differ
 * in capacity, see fair.bpf.h. With --helicoprion, it is charged when the
 * task wakes up or is queued again, from the same count. At every tick, a
 * task that already had a minimum slice gives up the CPU when a waiting
 * task is due before it, see preempt.bpf.h. With --helicoprion, the cgroup
 * callbacks keep the weight of each cgroup for that charge.
 *
 * A busy CPU asks for its highest performance level when a task starts
 * and refreshes the request every tick, because the cpufreq governor
 * drops requests that arrive within its rate limit.
 *
 * Copyright (c) 2026 Galih Tama <galpt@v.recipes>
 */
#ifndef __FLOW_DISPATCH_BPF_H
#define __FLOW_DISPATCH_BPF_H

#include "maps.bpf.h"
#include "fair.bpf.h"
#include "stats.bpf.h"
#include "preempt.bpf.h"
#include "enqueue.bpf.h"

/*
 * Pull a task from another LLC for @cpu of @llc, either in the node of
 * @llc or outside of it. @llc is checked before the loop: clang 19 can
 * fold its check inside flow_peer_llc() into the one of each peer, after
 * it moved the table lookup for @llc out of the loop, and the verifier
 * then rejects that lookup.
 */
static bool flow_steal(s32 cpu, u32 llc, bool same_node)
{
	u32 i;

	if (llc >= FLOW_MAX_LLCS)
		return false;
	bpf_for(i, 1, flow_nr_llcs) {
		s32 other = flow_peer_llc(llc, i, same_node);

		if (other >= 0 && scx_bpf_dsq_move_to_local(flow_llc_dsq(other), 0))
			return true;
	}
	return false;
}

/*
 * A task that computed for longer than a boosted slice without sleeping
 * does not move the system virtual time, so it cannot drag the clock away
 * from the tasks that run in short bursts. While cgroups compete it does,
 * so that the cgroup factors can tell such tasks apart.
 */
static __always_inline bool flow_long_burst(u64 acc)
{
	return acc >= FLOW_SLICE_BOOST_MAX_NS;
}

/*
 * Move a task pinned to @cpu or a task of @llc to the local DSQ of @cpu.
 * Pinned tasks cannot run anywhere else, so they go first unless the head
 * of @llc is due more than a maximum slice before them. Without that
 * limit, CPUs that always have a pinned task waiting would starve the rest
 * of the LLC, as when stress-ng pins two tasks to every CPU. A latency
 * critical owner of the CPU goes first in any case, see flow_owner_waits().
 */
static bool flow_consume_local(s32 cpu, u32 llc)
{
	u64 cpu_dsq = flow_cpu_dsq(cpu), llc_dsq = flow_llc_dsq(llc);
	struct task_struct *pinned = __COMPAT_scx_bpf_dsq_peek(cpu_dsq);

	if (pinned && !flow_owner_waits(cpu) &&
	    flow_queued_ahead(llc_dsq, pinned->scx.dsq_vtime - FLOW_SLICE_MAX_NS, cpu) &&
	    scx_bpf_dsq_move_to_local(llc_dsq, 0))
		return true;
	return scx_bpf_dsq_move_to_local(cpu_dsq, 0) || scx_bpf_dsq_move_to_local(llc_dsq, 0);
}

/*
 * Let @prev, which is still runnable, keep @cpu with a fresh slice. Its run
 * continues without passing through ops.stopping(), so its deadline is
 * refreshed from the virtual time it reached so far. Unless @always is
 * set, @prev only keeps the CPU while nothing queued for @cpu, in its own
 * DSQ or for @llc, is due before it, which spares a switch and a likely
 * move to another core, and not at all right after it gave way in
 * sched_yield(), see flow_yield(), or while the owner of @cpu waits for
 * it and @prev could run elsewhere, see flow_owner_waits(). When the CPUs
 * differ in capacity, a hog that should leave one of the fastest CPUs
 * never keeps it, see flow_hog_leaves(), and moves when it is queued.
 */
static bool flow_keep_prev(s32 cpu, u32 llc, struct task_struct *prev, bool always)
{
	struct flow_cpu_state *cs;
	struct flow_task_ctx *t;
	u64 now, ran, acc, vtime, deadline, slice, stop;
	bool cgrp = flow_cgrp_active();

	if (!prev || !(prev->scx.flags & SCX_TASK_QUEUED) ||
	    !bpf_cpumask_test_cpu(cpu, prev->cpus_ptr))
		return false;
	t = flow_task_ctx(prev);
	if (!t || (!always && flow_take_flag(t, FLOW_FLAG_GAVE_WAY)))
		return false;
	if (!always && !flow_is_pinned(prev) && flow_owner_waits(cpu))
		return false;

	now = flow_now();
	ran = flow_work_on(cpu, flow_ran(prev, t));
	acc = flow_acc(t) + ran;
	if (flow_hybrid && !flow_is_pinned(prev) && flow_hog_leaves(acc, cpu))
		return false;
	vtime = flow_vtime_of(t) +
		(cgrp ? flow_charge_cgrp(prev, t, ran) : flow_charge(prev, ran, acc));
	deadline = flow_deadline(t, vtime, acc);
	if (!always && flow_due_ahead(cpu, llc, deadline))
		return false;

	if (cgrp || !flow_long_burst(acc))
		flow_advance_vtime_now(vtime);
	scx_bpf_task_set_dsq_vtime(prev, deadline);
	slice = flow_calc_slice(t, cpu);
	scx_bpf_task_set_slice(prev, slice);
	stop = flow_est_stop(t, cpu, acc, slice, now);
	cs = flow_cpu_state(cpu);
	flow_cs_set_est_stop(cs, stop);
	flow_time_slice(cpu, cs, slice, now);
	return true;
}

void BPF_STRUCT_OPS(flow_dispatch, s32 cpu, struct task_struct *prev)
{
	struct flow_cpu_state *cs;
	u32 llc;

	if (!flow_cpu_valid(cpu))
		return;
	llc = flow_llc_of(cpu);
	flow_move_back_late(llc);

	if (flow_keep_prev(cpu, llc, prev, false)) {
		flow_stat_inc(FLOW_STAT_KEEP);
		return;
	}
	/* Tasks without a context are rare and would starve behind the rest. */
	if ((READ_ONCE(flow_fallback_used) && scx_bpf_dsq_move_to_local(FLOW_FALLBACK_DSQ, 0)) ||
	    flow_consume_local(cpu, llc)) {
		flow_stat_inc(FLOW_STAT_DISPATCHED);
		return;
	}
	if (flow_steal(cpu, llc, true) || flow_steal(cpu, llc, false)) {
		flow_stat_inc(FLOW_STAT_DISPATCHED);
		flow_stat_inc(FLOW_STAT_STEAL);
		return;
	}
	if (flow_keep_prev(cpu, llc, prev, true)) {
		flow_stat_inc(FLOW_STAT_KEEP);
		return;
	}

	/* The CPU is about to go idle: it is no preemption victim anymore. */
	cs = flow_cpu_state(cpu);
	flow_cs_clear_victim(cs);
	flow_cs_go_idle(cs);
}

void BPF_STRUCT_OPS(flow_running, struct task_struct *p)
{
	struct flow_task_ctx *t = flow_task_ctx(p);
	s32 cpu = scx_bpf_task_cpu(p);
	struct flow_cpu_state *cs;
	u64 now, slice;
	bool late;

	if (!t || !flow_cpu_valid(cpu))
		return;

	now = flow_now();
	if ((!flow_long_burst(flow_acc(t)) || flow_cgrp_active()) &&
	    (!flow_moves_clock_in_grains() ||
	     time_after(flow_vtime_of(t), flow_vtime_now() + FLOW_VTIME_GRAIN_NS)))
		flow_advance_vtime_now(flow_vtime_of(t));
	flow_clear_pinned(t);
	flow_clear_flag(t, FLOW_FLAG_GAVE_WAY | FLOW_FLAG_MOVED_BACK);
	flow_begin_stint(p, t);

	cs = flow_cpu_state(cpu);
	late = flow_check_due(t, now);
	flow_cs_set_lat_cri(cs, flow_lat_cri(t));
	/*
	 * Tasks are queued with the longest slice there is, or a shorter one
	 * that a hand-off of --helicoprion chose, and get their share of the
	 * budget of @cpu here, see slice.bpf.h. A latency critical task that
	 * starts late ends its slice in time for the next one, see
	 * flow_late_slice().
	 */
	slice = flow_min(p->scx.slice, flow_calc_slice(t, cpu));
	if (late)
		slice = flow_late_slice(cpu, slice, now);
	scx_bpf_task_set_slice(p, slice);
	flow_time_slice(cpu, cs, slice, now);
	flow_cs_set_est_stop(cs, flow_est_stop(t, cpu, flow_acc(t), slice, now));
	flow_cs_leave_idle(cs);
	flow_cs_set_burst_start(cs, now - flow_acc(t));
	flow_cs_count_run(cs, t);
	flow_note_lat_crit(cs, t, now);

	if (flow_cs_perf(cs) != SCX_CPUPERF_ONE)
		flow_cpuperf_commit(cpu, cs, SCX_CPUPERF_ONE, now);
}

void BPF_STRUCT_OPS(flow_tick, struct task_struct *p)
{
	struct flow_task_ctx *t = flow_task_ctx(p);
	s32 cpu = scx_bpf_task_cpu(p);
	struct flow_cpu_state *cs;
	u64 now;

	if (!t || !flow_cpu_valid(cpu))
		return;
	cs = flow_cpu_state(cpu);

	now = flow_now();
	if (flow_cs_perf_age(cs, now) >= FLOW_CPUPERF_REFRESH_NS)
		flow_cpuperf_commit(cpu, cs, SCX_CPUPERF_ONE, now);

	/*
	 * A task that is still running a minimum slice after it started is no
	 * waker that is about to sleep. A shorter run can be two tasks that
	 * briefly poll for each other on two CPUs, which says nothing about
	 * how they behave once they share one.
	 */
	if (flow_learns_sync() && flow_ran(p, t) >= FLOW_SLICE_MIN_NS)
		flow_drop_sync(t);

	if (flow_tick_preempt(p, t, cpu))
		return;
	flow_trim_for_pinned(p, cpu, cs);
}

/* @p is charged the CPU time of its run, see flow_ran(). */
void BPF_STRUCT_OPS(flow_stopping, struct task_struct *p, bool runnable)
{
	struct flow_task_ctx *t = flow_task_ctx(p);

	if (!t)
		return;

	flow_charge_run(p, t, flow_work_of(p, flow_ran(p, t)));

	if (runnable)
		flow_stat_inc(FLOW_STAT_PREEMPTED);
}

/*
 * @from calls sched_yield(), as threads do while they spin waiting for
 * another one. When a task that can run on its CPU waits there or in its
 * LLC and is due before @from, @from gives the CPU up: its slice ends and
 * flow_keep_prev() lets it keep the CPU only if that task cannot be
 * dispatched after all. Otherwise @from keeps the CPU and its slice. A
 * thread that spins for a frame would otherwise hand its CPU to every
 * task that waits, however late that task is due, and pay a switch and
 * often a move to another core each time. Either way, the time it spent
 * spinning is charged without counting toward its burst, within a bound,
 * see flow_charge_yield(). A yield to a given task, which only KVM asks
 * for, is not supported and returns false.
 */
bool BPF_STRUCT_OPS(flow_yield, struct task_struct *from, struct task_struct *to)
{
	struct flow_cpu_state *cs;
	struct flow_task_ctx *t;
	s32 cpu;

	if (to)
		return false;
	t = flow_task_ctx(from);
	cpu = scx_bpf_task_cpu(from);
	if (!t || !flow_cpu_valid(cpu)) {
		scx_bpf_task_set_slice(from, 0);
		return false;
	}
	/* Take the pointer from the CPU as checked, not before the check. */
	barrier_var(cpu);
	cs = flow_cpu_state(cpu);

	flow_charge_yield(from, t);
	flow_cs_set_burst_start(cs, flow_now() - flow_acc(t));
	if (flow_due_ahead(cpu, flow_llc_of(cpu), from->scx.dsq_vtime)) {
		flow_set_flag(t, FLOW_FLAG_GAVE_WAY);
		scx_bpf_task_set_slice(from, 0);
		flow_stat_inc(FLOW_STAT_GAVE_WAY);
	}
	return false;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(flow_init_task, struct task_struct *p,
			     struct scx_init_task_args *args)
{
	struct flow_task_ctx *t;

	t = bpf_task_storage_get(&task_ctx_stor, p, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!t)
		return -ENOMEM;
	t->vtime = flow_vtime_now();
	flow_ewma_init(&t->ewma);
	t->run_start_ns = p->se.sum_exec_runtime;
	t->sum_exec_ns = t->run_start_ns;
	t->cgrp.factor = FLOW_FACTOR_ONE;
	t->lat_cri = 1;
	t->pinned_cpu = -1;
	t->flags = FLOW_FLAG_NEW;
	return 0;
}

/*
 * Keep the cpu.weight of @cgrp for flow_refresh_cgrp(). A cgroup whose
 * storage cannot be allocated is charged with a factor of one, which is
 * no reason to fail the load of the scheduler or the creation of the
 * cgroup.
 */
static __always_inline void flow_set_cgrp_weight(struct cgroup *cgrp, u32 weight)
{
	struct flow_cgrp_ctx *cc;

	cc = bpf_cgrp_storage_get(&cgrp_ctx_stor, cgrp, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (cc)
		WRITE_ONCE(cc->weight, weight);
}

s32 BPF_STRUCT_OPS_SLEEPABLE(flow_cgroup_init, struct cgroup *cgrp,
			     struct scx_cgroup_init_args *args)
{
	flow_set_cgrp_weight(cgrp, args->weight);
	return 0;
}

void BPF_STRUCT_OPS(flow_cgroup_set_weight, struct cgroup *cgrp, u32 weight)
{
	flow_set_cgrp_weight(cgrp, weight);
}

/*
 * Largest L3 among the LLCs if the LLCs differ in size, zero if they are
 * all the same or any size is unknown.
 */
static u32 flow_big_cache_kb(void)
{
	u32 llc, kb, min_kb = 0, max_kb = 0;

	bpf_for(llc, 0, flow_nr_llcs) {
		if (llc >= FLOW_MAX_LLCS)
			break;
		kb = flow_llc_kb[llc];
		if (!kb)
			return 0;
		if (!min_kb || kb < min_kb)
			min_kb = kb;
		if (kb > max_kb)
			max_kb = kb;
	}
	return max_kb > min_kb ? max_kb : 0;
}

/*
 * Put each online CPU into the capacity masks that flow_pick_in_caps()
 * looks at, when the CPUs differ in capacity. A CPU that is offline has no
 * capacity in the table.
 */
static void flow_init_cap_masks(void)
{
	u32 i, cap, low = SCX_CPUPERF_ONE;
	s32 cpu;

	bpf_for(i, 0, flow_nr_usable) {
		if (i >= FLOW_MAX_CPUS)
			break;
		cpu = flow_cpu_ids[i];
		if (flow_cpu_valid(cpu) && flow_capacity(cpu) < low)
			low = flow_capacity(cpu);
	}
	bpf_for(i, 0, flow_nr_usable) {
		if (i >= FLOW_MAX_CPUS)
			break;
		cpu = flow_cpu_ids[i];
		if (!flow_cpu_valid(cpu))
			continue;
		cap = flow_capacity(cpu);
		if (cap == SCX_CPUPERF_ONE)
			bpf_cpumask_set_cpu(cpu, &flow_cap_cpumask[FLOW_CAP_TOP]);
		else
			bpf_cpumask_set_cpu(cpu, &flow_cap_cpumask[FLOW_CAP_BELOW_TOP]);
		if (cap == low)
			bpf_cpumask_set_cpu(cpu, &flow_cap_cpumask[FLOW_CAP_LOW]);
		else
			bpf_cpumask_set_cpu(cpu, &flow_cap_cpumask[FLOW_CAP_ABOVE_LOW]);
		if (cap != low && cap != SCX_CPUPERF_ONE)
			flow_cap_mid = true;
	}
}

static s32 flow_init_cpus(void)
{
	u32 cpu, big_kb = flow_big_cache_kb();

	if (flow_hybrid)
		flow_init_cap_masks();
	flow_has_big_cache = big_kb;
	bpf_for(cpu, 0, flow_nr_cpus) {
		struct bpf_cpumask *mask;
		s32 ret;

		if (cpu >= FLOW_MAX_CPUS)
			break;
		ret = scx_bpf_create_dsq(flow_cpu_dsq(cpu), -1);
		if (ret) {
			scx_bpf_error("failed to create the DSQ of CPU %u (%d)", cpu, ret);
			return ret;
		}

		if (big_kb && flow_llc_kb[flow_llc_of(cpu)] == big_kb)
			bpf_cpumask_set_cpu(cpu, &flow_big_cache_cpumask);

		mask = flow_llc_mask(flow_llc_of(cpu));
		if (mask)
			bpf_cpumask_set_cpu(cpu, mask);
		if (flow_nr_groups > flow_nr_llcs) {
			mask = flow_group_mask(flow_cpu_group[cpu]);
			if (mask)
				bpf_cpumask_set_cpu(cpu, mask);
		}
	}
	return 0;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(flow_init)
{
	struct flow_timer *ft;
	u32 i, llc, zero = 0;
	s32 ret;

	if (!flow_nr_cpus || flow_nr_cpus > FLOW_MAX_CPUS ||
	    !flow_nr_llcs || flow_nr_llcs > FLOW_MAX_LLCS ||
	    flow_nr_groups > FLOW_MAX_GROUPS) {
		scx_bpf_error("invalid topology: %u CPUs, %u LLCs, %u groups",
			      flow_nr_cpus, flow_nr_llcs, flow_nr_groups);
		return -EINVAL;
	}

	ret = flow_init_cpus();
	if (ret)
		return ret;
	ret = flow_init_slice_timers();
	if (ret) {
		scx_bpf_error("failed to set up the slice timers (%d)", ret);
		return ret;
	}
	ret = flow_init_due_timers();
	if (ret) {
		scx_bpf_error("failed to set up the due timers (%d)", ret);
		return ret;
	}
	bpf_for(i, 0, flow_nr_usable) {
		u32 cpu;

		if (i >= FLOW_MAX_CPUS)
			break;
		cpu = flow_cpu_ids[i];
		if (cpu < FLOW_MAX_CPUS)
			flow_llc_nr_cpus[flow_llc_of(cpu)]++;
	}

	bpf_for(llc, 0, flow_nr_llcs) {
		ret = scx_bpf_create_dsq(flow_llc_dsq(llc), -1);
		if (ret) {
			scx_bpf_error("failed to create the DSQ of LLC %u (%d)", llc, ret);
			return ret;
		}
	}

	ret = scx_bpf_create_dsq(FLOW_FALLBACK_DSQ, -1);
	if (ret) {
		scx_bpf_error("failed to create the fallback DSQ (%d)", ret);
		return ret;
	}

	ft = bpf_map_lookup_elem(&stat_timer, &zero);
	if (!ft) {
		scx_bpf_error("failed to look up the stat timer");
		return -ESRCH;
	}
	bpf_timer_init(&ft->timer, &stat_timer, FLOW_CLOCK_BOOTTIME);
	bpf_timer_set_callback(&ft->timer, flow_stat_timer_fn);
	ret = bpf_timer_start(&ft->timer, FLOW_STAT_INTERVAL_NS, 0);
	if (ret) {
		scx_bpf_error("failed to start the stat timer (%d)", ret);
		return ret;
	}
	return 0;
}

void BPF_STRUCT_OPS(flow_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

#endif /* __FLOW_DISPATCH_BPF_H */
